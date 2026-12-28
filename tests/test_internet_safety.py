"""
Bộ kiểm thử hồi quy an toàn kết nối Internet, DNS, IP/NAT và chống mất mạng khi chạy thực tế.
Hoàn toàn ngoại tuyến (offline): không gọi DNS công cộng, không sửa cấu hình DNS thật của máy chạy test.
"""

from datetime import datetime, timedelta
from pathlib import Path
import socket
import struct
import sys
import tempfile
import threading
import time
import unittest
from unittest.mock import MagicMock, Mock, patch

from dnslib import QTYPE, RCODE, RR, TXT, A, DNSRecord
from fastapi import HTTPException

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT), str(ROOT / "ogk-agent"), str(ROOT / "ogk-server")]

from core.rate_limit import _request_history, check_rate_limit
from service.app_controller import AppController
from service.dns_proxy import (
    FAMILY_DOH_URLS,
    STANDARD_DOH_URLS,
    LocalDNSProxy,
    _recv_exact,
)
from service.ipc_server import LocalIPCServer
from service.network_guard import (
    WindowsDNSGuard,
    _is_usable_upstream_ipv4,
    is_virtual_or_vpn_adapter,
    restore_system_dns_on_uninstall,
)
from service.policy_enforcer import PolicyEnforcer
from service.sync_client import compute_device_fingerprint, should_trust_env_proxy
from service.win_service import OGKServiceRunner
from tray_ui.ipc_client import TrayIPCClient


class InternetSafetyRegressionTests(unittest.TestCase):
    def _query_udp_direct(self, proxy: LocalDNSProxy, domain: str, qtype: str | int = "A"):
        client = Mock()
        if isinstance(qtype, int):
            packet = DNSRecord.question(domain)
            packet.q.qtype = qtype
        else:
            packet = DNSRecord.question(domain, qtype)
        proxy._handle_dns_Packet(packet.pack(), ("127.0.0.1", 53000), client)
        client.sendto.assert_called_once()
        answer = DNSRecord.parse(client.sendto.call_args.args[0])
        self.assertEqual(answer.header.id, packet.header.id)
        return answer

    def test_01_dns_tcp_listener_and_truncated_udp_upgrade(self):
        """Kiểm tra TCP/53 framing (đa truy vấn trên 1 kết nối) và tự nâng cấp UDP TC=1 -> TCP/53."""
        udp_resolver = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        udp_resolver.bind(("127.0.0.1", 0))
        resolver_port = udp_resolver.getsockname()[1]

        tcp_resolver = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        tcp_resolver.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        tcp_resolver.bind(("127.0.0.1", resolver_port))
        tcp_resolver.listen(4)

        stop_evt = threading.Event()

        def run_udp_truncated():
            udp_resolver.settimeout(0.5)
            while not stop_evt.is_set():
                try:
                    raw, addr = udp_resolver.recvfrom(4096)
                except OSError:
                    continue
                req = DNSRecord.parse(raw)
                rep = req.reply()
                rep.header.tc = 1  # Báo gói UDP bị cắt ngắn (Truncated)
                udp_resolver.sendto(rep.pack(), addr)

        def run_tcp_full():
            tcp_resolver.settimeout(0.5)
            while not stop_evt.is_set():
                try:
                    conn, _ = tcp_resolver.accept()
                except OSError:
                    continue
                with conn:
                    conn.settimeout(2.0)
                    hdr = _recv_exact(conn, 2)
                    if not hdr:
                        continue
                    qlen = struct.unpack("!H", hdr)[0]
                    qraw = _recv_exact(conn, qlen)
                    if not qraw:
                        continue
                    req = DNSRecord.parse(qraw)
                    rep = req.reply()
                    for idx in range(18):
                        rep.add_answer(
                            RR(
                                req.q.qname,
                                QTYPE.TXT,
                                rdata=TXT(f"chunk-{idx:02d}-" + ("x" * 32)),
                                ttl=30,
                            )
                        )
                    rep.add_answer(RR(req.q.qname, QTYPE.A, rdata=A("198.51.100.42"), ttl=30))
                    packed = rep.pack()
                    conn.sendall(struct.pack("!H", len(packed)) + packed)

        t_udp = threading.Thread(target=run_udp_truncated, daemon=True)
        t_tcp = threading.Thread(target=run_tcp_full, daemon=True)
        t_udp.start()
        t_tcp.start()

        proxy = LocalDNSProxy(
            listen_port=0,
            upstream_dns="127.0.0.1",
            upstream_port=resolver_port,
        )
        proxy.update_blocklist(["blocked-game.example"])
        worker = threading.Thread(target=proxy.start_background, daemon=True)
        worker.start()

        try:
            self.assertTrue(proxy.started_event.wait(2.0))
            port = proxy.listen_port

            # 1) Client hỏi qua UDP nhưng upstream trả TC=1 -> Proxy tự lấy bản đầy đủ qua TCP (>512B)
            q_udp = DNSRecord.question("cdn-large.example", "A")
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as cli_udp:
                cli_udp.settimeout(2.0)
                cli_udp.sendto(q_udp.pack(), ("127.0.0.1", port))
                raw_ans, _ = cli_udp.recvfrom(8192)
            self.assertGreater(len(raw_ans), 512)
            parsed_udp = DNSRecord.parse(raw_ans)
            self.assertEqual(parsed_udp.header.tc, 0)
            a_ips = [str(rr.rdata) for rr in parsed_udp.rr if rr.rtype == QTYPE.A]
            self.assertEqual(a_ips, ["198.51.100.42"])

            # 2) Client hỏi trực tiếp qua TCP/53 gửi 2 truy vấn liên tiếp trên cùng 1 kết nối TCP
            with socket.create_connection(("127.0.0.1", port), timeout=2.0) as cli_tcp:
                cli_tcp.settimeout(2.0)
                q1 = DNSRecord.question("blocked-game.example", "A").pack()
                q2 = DNSRecord.question("portal-school.example", "A").pack()
                cli_tcp.sendall(struct.pack("!H", len(q1)) + q1 + struct.pack("!H", len(q2)) + q2)

                h1 = _recv_exact(cli_tcp, 2)
                self.assertIsNotNone(h1)
                r1 = DNSRecord.parse(_recv_exact(cli_tcp, struct.unpack("!H", h1)[0]))
                self.assertEqual(str(r1.rr[0].rdata), "0.0.0.0")
                self.assertEqual(r1.rr[0].ttl, 10)

                h2 = _recv_exact(cli_tcp, 2)
                self.assertIsNotNone(h2)
                r2 = DNSRecord.parse(_recv_exact(cli_tcp, struct.unpack("!H", h2)[0]))
                r2_ips = [str(rr.rdata) for rr in r2.rr if rr.rtype == QTYPE.A]
                self.assertEqual(r2_ips, ["198.51.100.42"])
        finally:
            stop_evt.set()
            proxy.stop()
            udp_resolver.close()
            tcp_resolver.close()
            worker.join(1.0)

    @patch("service.dns_proxy.socket.socket")
    def test_02_safesearch_prevents_https_svcb_and_aaaa_leaks(self, mock_sock):
        """SafeSearch không rò rỉ bản ghi HTTPS (type 65), SVCB (type 64) hoặc AAAA ra upstream."""
        mock_sock.side_effect = AssertionError("Không được chuyển tiếp tên miền SafeSearch ra ngoài")
        proxy = LocalDNSProxy(safe_search_enabled=True)

        for host in ("google.com", "www.google.com", "google.com.vn", "www.google.com.vn"):
            ans_a = self._query_udp_direct(proxy, host, "A")
            self.assertEqual(str(ans_a.rr[0].rdata), "216.239.38.120")

            ans_aaaa = self._query_udp_direct(proxy, host, "AAAA")
            self.assertEqual(ans_aaaa.header.rcode, RCODE.NOERROR)
            self.assertEqual(ans_aaaa.rr, [])

            # QTYPE 65 (HTTPS) và QTYPE 64 (SVCB)
            for qtype_num in (64, 65):
                ans_https = self._query_udp_direct(proxy, host, qtype_num)
                self.assertEqual(ans_https.header.rcode, RCODE.NOERROR)
                self.assertEqual(ans_https.rr, [])

    def test_03_strict_mode_allows_infrastructure_and_respects_doh_allowlist(self):
        """Chế độ strict=True không chặn NCSI/Captive Portal/NTP/OCSP và tôn trọng allowlist cho DoH."""
        proxy = LocalDNSProxy(block_doh_enabled=True)
        proxy.configure_web_filter({"strict": True, "allowlist": ["dns.quad9.net"]})

        for infra_host in (
            "www.msftconnecttest.com",
            "dns.msftncsi.com",
            "connectivitycheck.gstatic.com",
            "detectportal.firefox.com",
            "captive.apple.com",
            "time.windows.com",
            "ocsp.digicert.com",
            "x1.c.lencr.org",
        ):
            self.assertFalse(proxy._is_domain_blocked(infra_host), infra_host)
            self.assertEqual(proxy._decision(infra_host)[0], "allow")

        # DoH mặc định bị chặn nhưng nếu phụ huynh thêm vào allowlist thì phải được mở
        self.assertTrue(proxy._is_domain_blocked("dns.google"))
        self.assertFalse(proxy._is_domain_blocked("dns.quad9.net"))

        # cdn.jsdelivr.net chỉ tự mở khi auto_update=True và không bật strict
        self.assertTrue(proxy._is_domain_blocked("cdn.jsdelivr.net"))
        proxy.configure_web_filter({"strict": False, "auto_update": True})
        self.assertEqual(proxy._decision("cdn.jsdelivr.net")[0], "allow")

    def test_04_ai_classifier_does_not_block_legitimate_auth_domains(self):
        """AI cục bộ không chặn nhầm tên miền đăng nhập/khôi phục mật khẩu nhưng vẫn chặn scam/cờ bạc."""
        proxy = LocalDNSProxy()
        proxy.configure_web_filter(
            {"ai": True, "threats": True, "gambling": True, "adult": True}
        )

        for legit_host in (
            "verify-password.microsoft.com",
            "account-recovery.google.com",
            "login-verify.vietcombank.com.vn",
            "password-auth.github.com",
        ):
            self.assertFalse(proxy._is_domain_blocked(legit_host), legit_host)

        # Tên miền pha trộn từ khóa cảnh báo với từ khóa tài khoản thông thường -> cảnh báo (warn)
        self.assertEqual(proxy._decision("urgent-suspended-account.example")[0], "warn")

        for malicious_host in (
            "claim-prize.example",
            "urgent-suspended-verify.example",
            "giveaway-reward.example",
            "casino-jackpot.example",
            "adult-xxx.example",
        ):
            self.assertTrue(proxy._is_domain_blocked(malicious_host), malicious_host)

    @patch("service.policy_enforcer.flush_windows_dns_cache")
    def test_05_fail_open_and_anti_stalkerware_pause_dns_and_doh_sync(self, _mock_flush):
        """DNS Proxy tự động nhả chặn khi Tray UI tắt (F5) hoặc mất kết nối > 7 ngày (Fail-Open F4)."""
        proxy = LocalDNSProxy()
        counter = MagicMock()
        counter.used_seconds_today = 60
        counter.is_user_session_active.return_value = True

        ipc = MagicMock()
        ipc.is_tray_ui_alive.return_value = True

        enforcer = PolicyEnforcer(
            local_cache=None,
            screentime_counter=counter,
            app_controller=None,
            dns_proxy=proxy,
            ipc_server=ipc,
            max_offline_days=7,
        )

        enforcer.reload_policy(
            {
                "version": 1,
                "weekday_quota_minutes": 120,
                "weekend_quota_minutes": 180,
                "dns_blacklist": ["facebook.com"],
                "web_filter": {"strict": True, "allowlist": []},
            },
            verify_signature=False,
        )
        self.assertTrue(proxy._is_domain_blocked("facebook.com"))
        self.assertTrue(proxy._is_domain_blocked("wikipedia.org"))
        # Không có DoH endpoint nào trong dns_blacklist -> công tắc chặn DoH tự tắt đồng bộ với Dashboard
        self.assertFalse(proxy.block_doh_enabled)

        # 1) Tray UI ngừng phản hồi (F5) -> nhả lọc DNS để không chặn lén
        ipc.is_tray_ui_alive.return_value = False
        enforcer.enforce_cycle()
        self.assertTrue(enforcer.enforcement_paused)
        self.assertTrue(proxy.filtering_paused)
        self.assertFalse(proxy._is_domain_blocked("facebook.com"))
        self.assertFalse(proxy._is_domain_blocked("wikipedia.org"))

        # Tray UI sống lại -> khôi phục lọc DNS
        ipc.is_tray_ui_alive.return_value = True
        enforcer.enforce_cycle()
        self.assertFalse(enforcer.enforcement_paused)
        self.assertFalse(proxy.filtering_paused)
        self.assertTrue(proxy._is_domain_blocked("wikipedia.org"))

        # 2) Mất kết nối Server quá 7 ngày (Fail-Open F4) -> nhả chế độ strict để máy không mất mạng vĩnh viễn
        enforcer.last_server_sync_at = datetime.now() - timedelta(days=8)
        enforcer.enforce_cycle()
        self.assertTrue(enforcer.is_policy_expired())
        self.assertTrue(proxy.filtering_paused)
        self.assertFalse(proxy._is_domain_blocked("wikipedia.org"))

        # Kết nối lại Server -> khôi phục chính sách
        enforcer.mark_server_synced()
        self.assertFalse(proxy.filtering_paused)
        self.assertTrue(proxy._is_domain_blocked("wikipedia.org"))

        # 3) Bật công tắc DoH trên Dashboard (thêm DoH endpoint vào dns_blacklist) -> block_doh_enabled = True
        enforcer.reload_policy(
            {
                "version": 2,
                "dns_blacklist": ["facebook.com", "dns.google"],
                "web_filter": {"strict": False, "allowlist": []},
            },
            verify_signature=False,
        )
        self.assertTrue(proxy.block_doh_enabled)

    @patch("service.dns_proxy.discover_active_router_dns_servers", return_value=[("192.168.1.1", 53)])
    @patch("service.dns_proxy.socket.socket")
    def test_06_doh_rfc8484_fallback_when_outbound_udp53_blocked(self, mock_sock, _mock_router):
        """Khi mạng Wi-Fi chặn toàn bộ cổng UDP/53 ra ngoài, tự động phân giải dự phòng qua DoH RFC 8484."""
        upstream = mock_sock.return_value.__enter__.return_value
        upstream.recv.side_effect = TimeoutError()

        proxy = LocalDNSProxy(upstream_dns="8.8.8.8")
        proxy._running = True
        called_urls = []

        def fake_doh(urls, data, request):
            called_urls.append(urls)
            rep = request.reply()
            rep.add_answer(RR(request.q.qname, QTYPE.A, rdata=A("93.184.216.34"), ttl=60))
            return rep.pack(), rep

        with patch.object(proxy, "_query_upstream_doh_rfc8484", side_effect=fake_doh):
            ans_std = self._query_udp_direct(proxy, "example.com", "A")
            self.assertEqual(str(ans_std.rr[0].rdata), "93.184.216.34")
            self.assertEqual(called_urls[-1], STANDARD_DOH_URLS)

            # Khi bật Family DNS, dự phòng DoH bắt buộc đi qua Cloudflare Families (1.1.1.3)
            proxy.configure_web_filter({"family_dns": True})
            ans_fam = self._query_udp_direct(proxy, "example.com", "A")
            self.assertEqual(str(ans_fam.rr[0].rdata), "93.184.216.34")
            self.assertEqual(called_urls[-1], FAMILY_DOH_URLS)

    def test_07_router_dns_loop_prevention_and_windows_dns_guard(self):
        """Chống vòng lặp DNS 127.0.0.1 và khôi phục sạch cả IPv4 + IPv6 (mock PowerShell, không đụng OS)."""
        local_ips = {"127.0.0.1", "::1", "0.0.0.0", "192.168.1.50"}
        for bad_ip in (
            "127.0.0.1",
            "127.0.0.53",
            "0.0.0.0",
            "169.254.10.20",
            "224.0.0.251",
            "255.255.255.255",
            "192.168.1.50",
        ):
            self.assertIsNone(_is_usable_upstream_ipv4(bad_ip, local_ips), bad_ip)
        self.assertEqual(_is_usable_upstream_ipv4("192.168.1.1", local_ips), "192.168.1.1")

        with tempfile.TemporaryDirectory() as tmp_dir:
            ps_commands: list[str] = []

            def fake_subprocess_run(cmd, **_kwargs):
                if isinstance(cmd, list) and "powershell.exe" in cmd[0].lower():
                    ps_commands.append(cmd[-1])
                res = Mock()
                res.returncode = 0
                res.stdout = ""
                res.stderr = ""
                return res

            fake_adapters_initial = [
                {
                    "ifIndex": 12,
                    "name": "Wi-Fi",
                    "guid": "{11111111-2222-3333-4444-555555555555}",
                    "static_ipv4": "8.8.8.8,1.1.1.1",
                    "static_ipv6": "",
                }
            ]
            fake_adapters_after_apply = [
                {
                    "ifIndex": 12,
                    "name": "Wi-Fi",
                    "guid": "{11111111-2222-3333-4444-555555555555}",
                    "static_ipv4": "",
                    "static_ipv6": "",
                }
            ]

            with (
                patch("service.network_guard.os.name", "nt"),
                patch("service.network_guard.subprocess.run", side_effect=fake_subprocess_run),
                patch("service.network_guard.flush_windows_dns_cache", return_value=True),
                patch(
                    "service.network_guard._query_windows_adapters_dns_state",
                    side_effect=[
                        fake_adapters_initial,
                        fake_adapters_after_apply,
                        [
                            {
                                "ifIndex": 15,
                                "name": "Ethernet",
                                "guid": "{9999}",
                                "static_ipv4": "127.0.0.1",
                                "static_ipv6": "::1",
                            }
                        ],
                    ],
                ),
            ):
                guard = WindowsDNSGuard(data_dir=tmp_dir, manage_system_dns=True)
                self.assertTrue(guard.apply_loopback_dns(ipv6_enabled=True))
                self.assertTrue(Path(guard.backup_path).exists())

                self.assertTrue(guard.restore())
                self.assertFalse(Path(guard.backup_path).exists())
                restore_cmd = ps_commands[-1]
                self.assertIn("-ResetServerAddresses", restore_cmd)
                self.assertIn("'8.8.8.8','1.1.1.1'", restore_cmd)

                # Ngay cả khi người dùng tự cài tay 127.0.0.1 / ::1 (không có file backup), gỡ cài đặt vẫn khôi phục
                self.assertTrue(restore_system_dns_on_uninstall(data_dir=tmp_dir, dry_run=False))
                self.assertIn("-InterfaceIndex 15 -ResetServerAddresses", ps_commands[-1])

    def test_08_ipc_port_fallback_and_client_auto_discovery(self):
        """Khi cổng 49152 bị Windows Ephemeral Port chiếm dụng, Service & Tray tự bắt tay qua cổng dự phòng."""
        blocker = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        occupied_here = False
        try:
            blocker.bind(("127.0.0.1", 49152))
            blocker.listen(1)
            occupied_here = True
        except OSError:
            # Cổng 49152 đã thực sự bận trên máy host -> bài test càng sát thực tế!
            pass

        with tempfile.TemporaryDirectory() as tmp_dir:
            token_path = str(Path(tmp_dir) / "ipc_token.txt")
            server = LocalIPCServer(
                policy_enforcer=None,
                sync_client=None,
                port=49152,
                token_file_path=token_path,
            )
            t_srv = threading.Thread(target=server.start_background, daemon=True)
            t_srv.start()
            try:
                for _ in range(100):
                    if server._running:
                        break
                    time.sleep(0.01)
                self.assertTrue(server._running)
                self.assertIn(server.port, (39152, 39153, 39154))
                self.assertTrue((Path(tmp_dir) / "ipc_port.txt").exists())

                client = TrayIPCClient(token_file_path=token_path, port=49152, timeout=2.0)
                status_resp = client.send_ipc_command("GET_STATUS")
                self.assertTrue(status_resp.get("ok"))
                self.assertEqual(client.port, server.port)
            finally:
                server.stop()
                t_srv.join(1.0)
                if occupied_here:
                    blocker.close()

    def test_09_machine_guid_fingerprint_and_shared_nat_rate_limit(self):
        """Fingerprint giữ nguyên khi đổi MAC Wi-Fi/VPN; Rate Limit không chặn nhầm nhiều máy chung NAT."""
        with patch(
            "service.sync_client._read_windows_machine_guid",
            return_value="12345678-abcd-ef00-1122-334455667788",
        ):
            with patch("service.sync_client.uuid.getnode", return_value=0x112233445566):
                fp_wifi = compute_device_fingerprint()
            with patch("service.sync_client.uuid.getnode", return_value=0xAABBCCDDEEFF):
                fp_vpn = compute_device_fingerprint()
        self.assertEqual(fp_wifi, fp_vpn)

        _request_history.clear()
        shared_nat_req = MagicMock()
        shared_nat_req.client.host = "203.0.113.10"

        check_rate_limit(shared_nat_req, max_requests=2, window_seconds=60, scope="refresh:101")
        check_rate_limit(shared_nat_req, max_requests=2, window_seconds=60, scope="refresh:101")
        with self.assertRaises(HTTPException) as ctx:
            check_rate_limit(shared_nat_req, max_requests=2, window_seconds=60, scope="refresh:101")
        self.assertEqual(ctx.exception.status_code, 429)

        # Thiết bị thứ 2 cùng sau 1 modem NAT (203.0.113.10) vẫn làm mới Token bình thường
        check_rate_limit(shared_nat_req, max_requests=2, window_seconds=60, scope="refresh:102")

    @patch("service.app_controller.psutil.process_iter")
    def test_10_study_hour_protects_system_network_daemons(self, mock_iter):
        """Chế độ Giờ học (is_study_hour) không tắt nhầm dịch vụ mạng nền chạy dưới quyền SYSTEM/NETWORK SERVICE."""
        blocked = []
        controller = AppController(on_app_blocked_callback=lambda exe, reason: blocked.append(exe))

        svc_proc = MagicMock()
        svc_proc.info = {"pid": 90001, "name": "corp-vpn-service.exe"}
        svc_proc.username.return_value = "NT AUTHORITY\\NETWORK SERVICE"

        wifi_proc = MagicMock()
        wifi_proc.info = {"pid": 90002, "name": "wlanext.exe"}
        wifi_proc.username.return_value = "DESKTOP\\ChildUser"

        game_proc = MagicMock()
        game_proc.info = {"pid": 90003, "name": "valorant-launcher.exe"}
        game_proc.username.return_value = "DESKTOP\\ChildUser"

        mock_iter.return_value = [svc_proc, wifi_proc, game_proc]
        controller.scan_and_enforce(
            blacklist_exes=[],
            whitelist_exes=["code.exe"],
            is_study_hour=True,
        )

        svc_proc.terminate.assert_not_called()
        wifi_proc.terminate.assert_not_called()
        game_proc.terminate.assert_called_once()
        self.assertEqual(blocked, ["valorant-launcher.exe"])

    def test_11_virtual_and_vpn_adapters_excluded_from_dns_guard(self):
        """Không bao giờ áp 127.0.0.1 hay reset DNS lên card mạng ảo WSL/Docker/VMware/VPN."""
        for name, desc in (
            ("vEthernet (WSL (Hyper-V firewall))", "Hyper-V Virtual Ethernet Adapter"),
            ("VMware Network Adapter VMnet8", "VMware Virtual Ethernet Adapter for VMnet8"),
            ("VirtualBox Host-Only Network", "VirtualBox Host-Only Ethernet Adapter"),
            ("Tailscale", "Tailscale Tunnel"),
            ("WireGuard", "WireGuard Tunnel"),
            ("CloudflareWARP", "Cloudflare WARP Wintun"),
            ("Bluetooth Network Connection", "Bluetooth Device (Personal Area Network)"),
        ):
            self.assertTrue(is_virtual_or_vpn_adapter(name, desc), f"{name} | {desc}")

        for name, desc in (
            ("Wi-Fi", "Intel(R) Wi-Fi 6E AX211 160MHz"),
            ("Ethernet", "Realtek PCIe GbE Family Controller"),
            ("Ethernet0", "vmxnet3 Ethernet Adapter"),
        ):
            self.assertFalse(is_virtual_or_vpn_adapter(name, desc), f"{name} | {desc}")

        with tempfile.TemporaryDirectory() as tmp_dir:
            ps_commands: list[str] = []

            def fake_subproc(cmd, **_kwargs):
                if isinstance(cmd, list) and "powershell.exe" in cmd[0].lower():
                    ps_commands.append(cmd[-1])
                res = Mock()
                res.returncode = 0
                res.stdout = ""
                res.stderr = ""
                return res

            mixed_adapters = [
                {
                    "ifIndex": 12,
                    "name": "Wi-Fi",
                    "description": "Intel(R) Wi-Fi 6 AX201",
                    "guid": "{WIFI-GUID}",
                    "static_ipv4": "",
                    "static_ipv6": "",
                },
                {
                    "ifIndex": 22,
                    "name": "vEthernet (WSL)",
                    "description": "Hyper-V Virtual Ethernet Adapter",
                    "guid": "{WSL-GUID}",
                    "static_ipv4": "",
                    "static_ipv6": "",
                },
                {
                    "ifIndex": 33,
                    "name": "Tailscale",
                    "description": "Tailscale Tunnel",
                    "guid": "{TS-GUID}",
                    "static_ipv4": "100.100.100.100",
                    "static_ipv6": "",
                },
            ]

            with (
                patch("service.network_guard.os.name", "nt"),
                patch("service.network_guard.subprocess.run", side_effect=fake_subproc),
                patch("service.network_guard.flush_windows_dns_cache", return_value=True),
                patch(
                    "service.network_guard._query_windows_adapters_dns_state",
                    return_value=mixed_adapters,
                ),
            ):
                guard = WindowsDNSGuard(data_dir=tmp_dir, manage_system_dns=True)
                self.assertTrue(guard.apply_loopback_dns(ipv6_enabled=False))
                self.assertEqual(len(ps_commands), 1)
                self.assertIn("-InterfaceIndex 12", ps_commands[0])
                self.assertNotIn("-InterfaceIndex 22", ps_commands[0])
                self.assertNotIn("-InterfaceIndex 33", ps_commands[0])

    def test_12_strict_mode_exempts_ogk_server_host_and_lan_ptr_queries(self):
        """Chế độ strict=True miễn chặn hostname chính OGK-Server và tên miền/PTR mạng LAN nội bộ."""
        proxy = LocalDNSProxy(block_doh_enabled=True)
        proxy.set_server_url("https://ogk-home.giadinh.vn:8443")
        proxy.configure_web_filter({"strict": True, "family_dns": True, "allowlist": []})

        self.assertFalse(proxy._is_domain_blocked("ogk-home.giadinh.vn"))
        self.assertEqual(proxy._decision("ogk-home.giadinh.vn")[0], "allow")
        self.assertTrue(proxy._is_domain_blocked("other.giadinh.vn"))

        for lan_name in (
            "localhost",
            "desktop-cha",
            "printer.local",
            "nas.lan",
            "1.1.168.192.in-addr.arpa",
            "1.0.0.127.in-addr.arpa",
        ):
            self.assertFalse(proxy._is_domain_blocked(lan_name), lan_name)
            self.assertEqual(proxy._decision(lan_name)[0], "allow", lan_name)

        # Nếu phụ huynh cố tình đưa vào danh sách chặn thủ công thì vẫn chặn được
        proxy.update_blocklist(["nas.lan"])
        self.assertTrue(proxy._is_domain_blocked("nas.lan"))

        # Khi dùng IP thuần cho Server thì không lưu thành hostname
        proxy.set_server_url("https://192.168.1.10:8443")
        self.assertIsNone(proxy._server_hostname)

    @patch("service.dns_proxy.discover_active_router_dns_servers", return_value=[("192.168.1.1", 53)])
    @patch("service.dns_proxy.socket.socket")
    def test_13_doh_circuit_breaker_skips_udp_after_udp53_block(self, mock_sock, _mock_router):
        """Sau khi phát hiện UDP/53 bị chặn và DoH thành công, truy vấn kế tiếp đi thẳng DoH không chờ timeout UDP."""
        upstream = mock_sock.return_value.__enter__.return_value
        upstream.recv.side_effect = TimeoutError()

        proxy = LocalDNSProxy(upstream_dns="8.8.8.8")
        proxy._running = True
        proxy.configure_web_filter({"family_dns": True})

        def fake_doh(urls, data, request):
            rep = request.reply()
            rep.add_answer(RR(request.q.qname, QTYPE.A, rdata=A("93.184.216.34"), ttl=60))
            return rep.pack(), rep

        with patch.object(proxy, "_query_upstream_doh_rfc8484", side_effect=fake_doh) as mock_doh:
            # Truy vấn 1: UDP timeout -> rơi sang DoH và bật circuit breaker
            ans1 = self._query_udp_direct(proxy, "example.com", "A")
            self.assertEqual(str(ans1.rr[0].rdata), "93.184.216.34")
            self.assertGreater(mock_sock.call_count, 0)
            self.assertEqual(mock_doh.call_count, 1)

            # Truy vấn 2 ngay sau đó: đi thẳng DoH, KHÔNG mở socket UDP gây treo 3-6 giây
            mock_sock.reset_mock()
            ans2 = self._query_udp_direct(proxy, "wikipedia.org", "A")
            self.assertEqual(str(ans2.rr[0].rdata), "93.184.216.34")
            self.assertEqual(mock_sock.call_count, 0)
            self.assertEqual(mock_doh.call_count, 2)

    def test_14_system_proxy_bypass_for_local_lan_and_dry_run_manage_dns(self):
        """Bỏ qua System HTTP Proxy cho OGK-Server cục bộ/LAN và tôn trọng cờ --dry-run --manage-dns."""
        for local_url in (
            "https://127.0.0.1:8443",
            "https://localhost:8443",
            "https://192.168.1.10:8443",
            "https://10.0.0.5:8443",
            "https://172.20.10.2:8443",
            "https://may-cha.local:8443",
        ):
            self.assertFalse(should_trust_env_proxy(local_url), local_url)

        for public_url in (
            "https://ogk.example.com:8443",
            "https://93.184.216.34:8443",
        ):
            self.assertTrue(should_trust_env_proxy(public_url), public_url)

        with tempfile.TemporaryDirectory() as tmp_dir:
            runner = OGKServiceRunner(
                config_path=str(Path(tmp_dir) / "missing_config.json"),
                db_path=str(Path(tmp_dir) / "agent_cache.db"),
                token_file_path=str(Path(tmp_dir) / "ipc_token.txt"),
                dry_run=True,
                manage_system_dns=True,
            )
            runner.initialize_components()
            self.assertIsNotNone(runner.dns_guard)
            self.assertTrue(runner.dns_guard.manage_system_dns)


if __name__ == "__main__":
    unittest.main(verbosity=2)
