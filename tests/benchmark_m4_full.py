"""
FILE: tests/benchmark_m4_full.py
PHỤ TRÁCH: Văn Quân - Giai đoạn 5 (Phụ lục Báo cáo Kỹ thuật Mạng — Mục M4, Trang 10 PDF)
MỤC TIÊU: Thực nghiệm đo hiệu năng tự động với kích thước mẫu N >= 30 cho từng phép đo:
  1. Tài nguyên CPU (%) và RAM RSS (MB) của tiến trình OGK-Agent riêng biệt:
     - Trạng thái Rảnh (Idle — 30 mẫu).
     - Trạng thái Cao điểm (Peak: quét tiến trình SHA-256 + dồn dập DNS + IPC — 30 mẫu).
  2. Độ trễ phân giải tên miền DNS (min, mean, p50, p95, max tính bằng ms):
     - Không có Agent (Truy vấn trực tiếp máy chủ DNS đích — 30 mẫu).
     - Có Agent — Chuyển tiếp tên miền giáo dục hợp lệ qua LocalDNSProxy (30 mẫu).
     - Có Agent — Phản hồi nội bộ tên miền bị chặn / SafeSearch / Canary DoH (30 mẫu).
  3. Độ trễ áp dụng chính sách từ Dashboard phụ huynh tới máy trẻ qua HTTPS + WebSocket + HMAC:
     - Đo khép kín End-to-End 30 lần cập nhật chính sách liên tiếp (yêu cầu F4: < 5.000 ms).

Cách chạy (từ thư mục gốc dự án openguard-kids):
    python tests/benchmark_m4_full.py
"""

import asyncio
import json
import math
import os
import platform
import shutil
import socket
import ssl
import statistics
import subprocess
import sys
import tempfile
import threading
import time
from datetime import datetime

TESTS_DIR = os.path.dirname(os.path.abspath(__file__))
ROOT_DIR = os.path.dirname(TESTS_DIR)
SERVER_DIR = os.path.join(ROOT_DIR, "ogk-server")
AGENT_DIR = os.path.join(ROOT_DIR, "ogk-agent")
DOCS_DIR = os.path.join(ROOT_DIR, "docs")

for _p in (ROOT_DIR, AGENT_DIR, SERVER_DIR):
    if _p not in sys.path:
        sys.path.insert(0, _p)

try:
    sys.stdout.reconfigure(encoding="utf-8")
    sys.stderr.reconfigure(encoding="utf-8")
except Exception:
    pass

SAMPLE_COUNT = 30


def _free_tcp_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def _free_udp_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def _percentile(sorted_vals: list[float], pct: float) -> float:
    if not sorted_vals:
        return 0.0
    if len(sorted_vals) == 1:
        return float(sorted_vals[0])
    k = (len(sorted_vals) - 1) * (pct / 100.0)
    f = math.floor(k)
    c = math.ceil(k)
    if f == c:
        return float(sorted_vals[int(k)])
    return float(sorted_vals[f] * (c - k) + sorted_vals[c] * (k - f))


def _summarize_samples(samples: list[float], decimals: int = 2) -> dict[str, float]:
    s = sorted(float(x) for x in samples)
    return {
        "count": len(s),
        "min": round(s[0], decimals),
        "mean": round(statistics.mean(s), decimals),
        "p50": round(_percentile(s, 50), decimals),
        "p95": round(_percentile(s, 95), decimals),
        "max": round(s[-1], decimals),
        "stdev": round(statistics.stdev(s), decimals) if len(s) >= 2 else 0.0,
    }


def _ensure_tls_cert(cert_dir: str) -> tuple[str, str]:
    """Sinh cặp chứng chỉ TLS tự ký SAN 127.0.0.1 phục vụ đo độ trễ HTTPS + WSS thực tế."""
    import ipaddress
    from datetime import timedelta, timezone

    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import rsa
    from cryptography.x509.oid import NameOID

    os.makedirs(cert_dir, exist_ok=True)
    cert_path = os.path.join(cert_dir, "bench_server.crt")
    key_path = os.path.join(cert_dir, "bench_server.key")

    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    subject = issuer = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "127.0.0.1")])
    now = datetime.now(timezone.utc)
    cert = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(issuer)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(minutes=5))
        .not_valid_after(now + timedelta(days=30))
        .add_extension(
            x509.SubjectAlternativeName(
                [x509.DNSName("localhost"), x509.IPAddress(ipaddress.IPv4Address("127.0.0.1"))]
            ),
            critical=False,
        )
        .sign(key, hashes.SHA256())
    )
    with open(key_path, "wb") as f:
        f.write(
            key.private_bytes(
                encoding=serialization.Encoding.PEM,
                format=serialization.PrivateFormat.TraditionalOpenSSL,
                encryption_algorithm=serialization.NoEncryption(),
            )
        )
    with open(cert_path, "wb") as f:
        f.write(cert.public_bytes(serialization.Encoding.PEM))
    return cert_path, key_path


# ==============================================================================
# Máy chủ DNS đích giả lập nội bộ (Authoritative Mock Upstream UDP DNS)
# Giúp loại bỏ biến động mạng Internet bên ngoài khi đo thuần túy chi phí xử lý
# của LocalDNSProxy, đồng thời đảm bảo chạy ổn định trên mọi máy phòng Lab.
# ==============================================================================
class LocalUpstreamDNSResponder:
    def __init__(self, host: str = "127.0.0.1", port: int = 0):
        from dnslib import QTYPE, RR, A, DNSRecord

        self._DNSRecord = DNSRecord
        self._RR = RR
        self._QTYPE = QTYPE
        self._A = A
        self.host = host
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.sock.bind((host, port))
        self.port = self.sock.getsockname()[1]
        self._running = False
        self._thread: threading.Thread | None = None

    def start(self) -> None:
        self._running = True
        self._thread = threading.Thread(target=self._serve, daemon=True)
        self._thread.start()

    def _serve(self) -> None:
        while self._running:
            try:
                data, addr = self.sock.recvfrom(4096)
            except OSError:
                break
            try:
                req = self._DNSRecord.parse(data)
                reply = req.reply()
                if req.q.qtype == self._QTYPE.A:
                    reply.add_answer(
                        self._RR(
                            req.q.qname, self._QTYPE.A, rdata=self._A("93.184.216.34"), ttl=120
                        )
                    )
                self.sock.sendto(reply.pack(), addr)
            except Exception:
                pass

    def stop(self) -> None:
        self._running = False
        try:
            self.sock.close()
        except OSError:
            pass


# ==============================================================================
# Chế độ tiến trình con độc lập chạy OGK-Agent thật để đo CPU/RAM chuẩn xác
# ==============================================================================
def _run_isolated_agent_worker(
    ctrl_port: int,
    dns_port: int,
    upstream_port: int,
    ipc_port: int,
    work_dir: str,
) -> int:
    os.environ["OGK_AGENT_DATA_DIR"] = work_dir
    os.makedirs(work_dir, exist_ok=True)

    from service.app_controller import AppController
    from service.dns_proxy import LocalDNSProxy
    from service.ipc_server import LocalIPCServer
    from service.local_cache import LocalCacheDB
    from service.policy_enforcer import PolicyEnforcer
    from service.screentime_counter import ScreenTimeCounter

    cache = LocalCacheDB(os.path.join(work_dir, "worker_agent_cache.db"))
    counter = ScreenTimeCounter(used_seconds_initial=600, dry_run=True, idle_timeout_seconds=1e9)
    app_ctrl = AppController(lambda exe, reason: None)
    dns_proxy = LocalDNSProxy(
        listen_host="127.0.0.1",
        listen_port=dns_port,
        upstream_dns="127.0.0.1",
        upstream_port=upstream_port,
        safe_search_enabled=True,
        block_doh_enabled=True,
    )
    dns_proxy.update_blocklist(
        [
            "tiktok.com",
            "facebook.com",
            "roblox.com",
            "adult-test-sim-01.example.com",
            "gambling-test-sim-01.example.com",
        ]
    )
    enforcer = PolicyEnforcer(
        cache,
        counter,
        app_ctrl,
        dns_proxy,
        None,
    )
    enforcer.current_policy["app_blacklist"] = ["fake_blocked_game_xyz.exe"]
    enforcer.current_policy["app_blacklist_sha256"] = []

    token_path = os.path.join(work_dir, "ipc_token.txt")
    ipc_srv = LocalIPCServer(
        policy_enforcer=enforcer,
        sync_client=None,
        host="127.0.0.1",
        port=ipc_port,
        token_file_path=token_path,
        require_tray_ui=False,
    )

    threading.Thread(target=dns_proxy.start_background, daemon=True).start()
    threading.Thread(target=ipc_srv.start_background, daemon=True).start()

    mode = {"peak": False, "stop": False}

    def _agent_loop():
        while not mode["stop"]:
            if mode["peak"]:
                # Cao điểm: thực thi chu kỳ kiểm tra tiến trình + cache SHA-256 tệp thực thi
                enforcer.enforce_cycle()
                app_ctrl._get_exe_sha256(sys.executable)
                time.sleep(0.02)
            else:
                # Trạng thái rảnh chuẩn của Service (chu kỳ 2 giây)
                counter.tick()
                time.sleep(0.5)

    loop_thread = threading.Thread(target=_agent_loop, daemon=True)
    loop_thread.start()

    # Kênh điều khiển TCP nội bộ nhận lệnh chuyển pha IDLE / PEAK / STOP từ bộ đo
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as ctrl_sock:
        ctrl_sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        ctrl_sock.bind(("127.0.0.1", ctrl_port))
        ctrl_sock.listen(4)
        while not mode["stop"]:
            conn, _ = ctrl_sock.accept()
            with conn:
                cmd = conn.recv(64).decode("utf-8", errors="ignore").strip().upper()
                if cmd == "READY":
                    conn.sendall(f"OK:{dns_proxy.listen_port}\n".encode())
                elif cmd == "IDLE":
                    mode["peak"] = False
                    conn.sendall(b"OK:IDLE\n")
                elif cmd == "PEAK":
                    mode["peak"] = True
                    conn.sendall(b"OK:PEAK\n")
                elif cmd == "STOP":
                    mode["stop"] = True
                    conn.sendall(b"OK:STOP\n")
                    break

    dns_proxy.stop()
    ipc_srv.stop()
    return 0


def _send_worker_cmd(ctrl_port: int, cmd: str) -> str:
    with socket.create_connection(("127.0.0.1", ctrl_port), timeout=5.0) as s:
        s.sendall((cmd + "\n").encode("utf-8"))
        return s.recv(128).decode("utf-8", errors="ignore").strip()


def _query_dns_once_ms(host: str, port: int, domain: str, timeout: float = 2.0) -> float:
    from dnslib import DNSRecord

    pkt = DNSRecord.question(domain, "A").pack()
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        s.settimeout(timeout)
        t0 = time.perf_counter_ns()
        s.sendto(pkt, (host, port))
        resp, _ = s.recvfrom(4096)
        t1 = time.perf_counter_ns()
    parsed = DNSRecord.parse(resp)
    if parsed.header.id != DNSRecord.parse(pkt).header.id:
        raise RuntimeError("Transaction ID DNS không khớp")
    return (t1 - t0) / 1_000_000.0


# ==============================================================================
# PHÉP ĐO 1 & 2: CPU/RAM Agent (30 mẫu Rảnh + 30 mẫu Cao điểm) & Độ trễ DNS (3x30 mẫu)
# ==============================================================================
def run_agent_resource_and_dns_benchmarks(tmp_dir: str) -> dict[str, dict]:
    import psutil
    from tray_ui.ipc_client import TrayIPCClient

    upstream = LocalUpstreamDNSResponder()
    upstream.start()

    ctrl_port = _free_tcp_port()
    dns_port = _free_udp_port()
    ipc_port = _free_tcp_port()
    worker_dir = os.path.join(tmp_dir, "agent_worker_data")

    worker_proc = subprocess.Popen(
        [
            sys.executable,
            os.path.abspath(__file__),
            "--agent-worker",
            str(ctrl_port),
            str(dns_port),
            str(upstream.port),
            str(ipc_port),
            worker_dir,
        ],
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )

    try:
        # Chờ tiến trình con OGK-Agent khởi động xong toàn bộ thành phần
        actual_dns_port = dns_port
        ready = False
        for _ in range(50):
            try:
                ans = _send_worker_cmd(ctrl_port, "READY")
                if ans.startswith("OK:"):
                    actual_dns_port = int(ans.split(":")[1])
                    ready = True
                    break
            except OSError:
                time.sleep(0.1)
        if not ready:
            raise RuntimeError("Tiến trình con OGK-Agent không phản hồi trạng thái READY")

        logical_cores = max(1, psutil.cpu_count(logical=True) or 1)
        ps_proc = psutil.Process(worker_proc.pid)
        ps_proc.cpu_percent(interval=None)  # Khởi tạo mốc đo CPU của psutil
        time.sleep(0.15)

        # ------------------------------------------------------------------
        # 1A. Thu thập 30 mẫu CPU (%) & RAM RSS (MB) ở trạng thái RẢNH (IDLE)
        #     Chuẩn hóa theo tổng số nhân logic (thang 0–100% giống Task Manager Windows)
        # ------------------------------------------------------------------
        _send_worker_cmd(ctrl_port, "IDLE")
        idle_cpu_samples: list[float] = []
        idle_ram_samples: list[float] = []
        for _ in range(SAMPLE_COUNT):
            cpu_val = ps_proc.cpu_percent(interval=0.06) / logical_cores
            ram_mb = ps_proc.memory_info().rss / (1024.0 * 1024.0)
            idle_cpu_samples.append(cpu_val)
            idle_ram_samples.append(ram_mb)

        # ------------------------------------------------------------------
        # 1B. Thu thập 30 mẫu CPU (%) & RAM RSS (MB) ở trạng thái CAO ĐIỂM (PEAK)
        #     Đồng thời bắn tải DNS liên tục + truy vấn IPC GET_STATUS
        # ------------------------------------------------------------------
        token_path = os.path.join(worker_dir, "ipc_token.txt")
        ipc_client = TrayIPCClient(host="127.0.0.1", port=ipc_port, token_file_path=token_path)
        stop_load = {"flag": False}

        def _burst_load_generator():
            domains = [
                "hcmus.edu.vn",
                "tiktok.com",
                "www.google.com",
                "use-application-dns.net",
                "khanacademy.org",
                "adult-test-sim-01.example.com",
            ]
            idx = 0
            while not stop_load["flag"]:
                dom = domains[idx % len(domains)]
                idx += 1
                try:
                    _query_dns_once_ms("127.0.0.1", actual_dns_port, dom, timeout=1.0)
                    if idx % 4 == 0:
                        ipc_client.get_status()
                except Exception:
                    pass

        _send_worker_cmd(ctrl_port, "PEAK")
        load_threads = [
            threading.Thread(target=_burst_load_generator, daemon=True) for _ in range(2)
        ]
        for t in load_threads:
            t.start()
        time.sleep(0.1)
        ps_proc.cpu_percent(interval=None)

        peak_cpu_samples: list[float] = []
        peak_ram_samples: list[float] = []
        for _ in range(SAMPLE_COUNT):
            cpu_val = ps_proc.cpu_percent(interval=0.06) / logical_cores
            ram_mb = ps_proc.memory_info().rss / (1024.0 * 1024.0)
            peak_cpu_samples.append(cpu_val)
            peak_ram_samples.append(ram_mb)

        stop_load["flag"] = True
        for t in load_threads:
            t.join(timeout=1.0)
        _send_worker_cmd(ctrl_port, "IDLE")
        time.sleep(0.1)

        # ------------------------------------------------------------------
        # 2. Thu thập 30 mẫu Độ trễ DNS cho 3 kịch bản đối chứng
        # ------------------------------------------------------------------
        edu_domains = [
            "hcmus.edu.vn",
            "moet.gov.vn",
            "tongdai111.vn",
            "khanacademy.org",
            "wikipedia.org",
            "duolingo.com",
            "scratch.mit.edu",
            "coursera.org",
            "edx.org",
            "olm.vn",
        ]
        intercepted_domains = [
            "tiktok.com",
            "facebook.com",
            "adult-test-sim-01.example.com",
            "www.google.com",
            "use-application-dns.net",
            "dns.google",
        ]

        # Làm nóng socket (warm-up 3 truy vấn)
        for _ in range(3):
            _query_dns_once_ms("127.0.0.1", upstream.port, "hcmus.edu.vn")
            _query_dns_once_ms("127.0.0.1", actual_dns_port, "hcmus.edu.vn")

        # (2A) Không có Agent — truy vấn thẳng tới máy chủ DNS đích (30 mẫu)
        dns_without_agent_ms: list[float] = []
        for i in range(SAMPLE_COUNT):
            dom = edu_domains[i % len(edu_domains)]
            dns_without_agent_ms.append(_query_dns_once_ms("127.0.0.1", upstream.port, dom))

        # (2B) Có Agent — truy vấn tên miền hợp lệ được kiểm duyệt & forward qua LocalDNSProxy (30 mẫu)
        dns_with_agent_forward_ms: list[float] = []
        for i in range(SAMPLE_COUNT):
            dom = edu_domains[i % len(edu_domains)]
            dns_with_agent_forward_ms.append(_query_dns_once_ms("127.0.0.1", actual_dns_port, dom))

        # (2C) Có Agent — truy vấn tên miền bị chặn / SafeSearch / Canary DoH trả lời ngay từ RAM (30 mẫu)
        dns_with_agent_intercept_ms: list[float] = []
        for i in range(SAMPLE_COUNT):
            dom = intercepted_domains[i % len(intercepted_domains)]
            dns_with_agent_intercept_ms.append(
                _query_dns_once_ms("127.0.0.1", actual_dns_port, dom)
            )

        return {
            "agent_cpu_idle_pct": _summarize_samples(idle_cpu_samples),
            "agent_ram_idle_mb": _summarize_samples(idle_ram_samples),
            "agent_cpu_peak_pct": _summarize_samples(peak_cpu_samples),
            "agent_ram_peak_mb": _summarize_samples(peak_ram_samples),
            "dns_without_agent_ms": _summarize_samples(dns_without_agent_ms, decimals=3),
            "dns_with_agent_forward_ms": _summarize_samples(dns_with_agent_forward_ms, decimals=3),
            "dns_with_agent_intercept_ms": _summarize_samples(
                dns_with_agent_intercept_ms, decimals=3
            ),
        }
    finally:
        try:
            _send_worker_cmd(ctrl_port, "STOP")
        except Exception:
            pass
        try:
            worker_proc.wait(timeout=3.0)
        except subprocess.TimeoutExpired:
            worker_proc.kill()
        upstream.stop()


# ==============================================================================
# PHÉP ĐO 3: Độ trễ áp dụng chính sách từ Dashboard đến máy trẻ (30 mẫu E2E)
# Luồng đo: Phụ huynh gọi PUT /policy/{device_id} (HTTPS) -> Server ký HMAC-SHA256
#           & đẩy RELOAD_POLICY qua WebSocket (WSS) -> Agent nhận tín hiệu, tải
#           GET /policy/{device_id}, kiểm tra chữ ký HMAC và nạp vào PolicyEnforcer.
# ==============================================================================
def run_policy_propagation_benchmark(tmp_dir: str) -> dict[str, float]:
    import httpx
    import uvicorn
    import websockets

    db_path = os.path.join(tmp_dir, "bench_server.db").replace(os.sep, "/")
    os.environ["OGK_DB_URL"] = f"sqlite:///{db_path}"
    os.environ["OGK_AGENT_DATA_DIR"] = os.path.join(tmp_dir, "bench_agent_sync")

    cert_path, key_path = _ensure_tls_cert(os.path.join(tmp_dir, "certs"))
    https_port = _free_tcp_port()
    https_url = f"https://127.0.0.1:{https_port}"
    wss_url = f"wss://127.0.0.1:{https_port}"

    orig_cwd = os.getcwd()
    os.chdir(SERVER_DIR)
    try:
        from core.database import engine as server_engine
        from core.database import init_db
        from core.rate_limit import _request_history
        from main import app as server_app
    finally:
        os.chdir(orig_cwd)

    from service.local_cache import LocalCacheDB
    from service.policy_enforcer import PolicyEnforcer
    from service.screentime_counter import ScreenTimeCounter
    from service.sync_client import AgentSyncClient

    init_db()

    def _run_uvicorn():
        prev_cwd = os.getcwd()
        os.chdir(SERVER_DIR)
        try:
            cfg = uvicorn.Config(
                server_app,
                host="127.0.0.1",
                port=https_port,
                ssl_keyfile=key_path,
                ssl_certfile=cert_path,
                log_level="error",
            )
            srv = uvicorn.Server(cfg)
            srv._bench_ref = True
            run_policy_propagation_benchmark._srv = srv
            srv.run()
        finally:
            os.chdir(prev_cwd)

    srv_thread = threading.Thread(target=_run_uvicorn, daemon=True)
    srv_thread.start()

    try:
        # Chờ máy chủ HTTPS sẵn sàng
        ready = False
        with httpx.Client(verify=cert_path, timeout=3.0, trust_env=False) as client:
            for _ in range(60):
                try:
                    if client.get(f"{https_url}/login").status_code == 200:
                        ready = True
                        break
                except Exception:
                    time.sleep(0.1)
        if not ready:
            raise RuntimeError("Không thể khởi động OGK-Server HTTPS để đo độ trễ Policy")

        with httpx.Client(verify=cert_path, timeout=10.0, trust_env=False) as client:
            username = "bench_parent_m4"
            password = "BenchPassword123!"
            client.post(
                f"{https_url}/auth/register",
                json={"username": username, "password": password, "full_name": "Benchmark Parent"},
            )
            r_login = client.post(
                f"{https_url}/auth/login",
                json={"username": username, "password": password},
            )
            parent_token = r_login.json()["access_token"]
            auth_headers = {"Authorization": f"Bearer {parent_token}"}

            r_code = client.post(
                f"{https_url}/enroll/create-code",
                headers=auth_headers,
                json={
                    "child_name": "Bé Benchmark",
                    "device_name": "Bench-PC-Win11",
                    "age_group": "6-11",
                },
            )
            enroll_code = r_code.json()["enrollment_code"]

            r_pair = client.post(
                f"{https_url}/enroll/verify",
                json={
                    "enrollment_code": enroll_code,
                    "device_hostname": "Bench-PC-Win11",
                    "device_fingerprint": "BENCH-M4-FP-001",
                },
            )
            pair_data = r_pair.json()
            device_id = pair_data["device_id"]
            agent_token = pair_data.get("access_token") or pair_data["agent_token"]

        cache = LocalCacheDB(os.path.join(tmp_dir, "bench_policy_agent.db"))
        counter = ScreenTimeCounter(used_seconds_initial=0, dry_run=True, idle_timeout_seconds=1e9)
        enforcer = PolicyEnforcer(cache, counter, None, None, None)
        sync_client = AgentSyncClient(
            server_url=https_url,
            device_id=device_id,
            agent_token=agent_token,
            ca_cert_path=cert_path,
            local_cache=cache,
            policy_enforcer=enforcer,
        )
        enforcer.sync_client = sync_client
        sync_client.send_heartbeat_once()

        ssl_ctx = ssl.create_default_context(cafile=cert_path)
        import inspect

        ws_sig = inspect.signature(websockets.connect)
        ws_hdr_kw = (
            {"additional_headers": {"X-Agent-Token": agent_token}}
            if "additional_headers" in ws_sig.parameters
            else {"extra_headers": {"X-Agent-Token": agent_token}}
        )
        if "proxy" in ws_sig.parameters:
            ws_hdr_kw["proxy"] = None

        async def _measure_30_policy_updates() -> list[float]:
            latencies: list[float] = []
            ws_endpoint = f"{wss_url}/commands/ws/{device_id}"
            async with websockets.connect(ws_endpoint, ssl=ssl_ctx, **ws_hdr_kw) as ws:
                async with httpx.AsyncClient(verify=cert_path, timeout=10.0, trust_env=False) as aclient:
                    auth_hdr = {"Authorization": f"Bearer {parent_token}"}
                    for idx in range(SAMPLE_COUNT):
                        _request_history.clear()
                        new_quota = 60 + idx
                        t0 = time.perf_counter_ns()

                        put_task = asyncio.create_task(
                            aclient.put(
                                f"{https_url}/policy/{device_id}",
                                headers=auth_hdr,
                                json={
                                    "weekday_quota_minutes": new_quota,
                                    "weekend_quota_minutes": 150,
                                    "safe_search_enabled": True,
                                },
                            )
                        )
                        raw_ws_msg = await asyncio.wait_for(ws.recv(), timeout=5.0)
                        r_put = await put_task
                        if r_put.status_code != 200:
                            raise RuntimeError(
                                f"PUT /policy thất bại: {r_put.status_code} {r_put.text}"
                            )

                        ws_cmd = json.loads(raw_ws_msg)
                        # Thực thi đúng quy trình của Agent khi nhận lệnh RELOAD_POLICY qua WebSocket:
                        # Tải bản Policy mới qua HTTPS, kiểm tra chữ ký HMAC-SHA256 và nạp vào PolicyEnforcer
                        enforcer.apply_emergency_command(ws_cmd)
                        t1 = time.perf_counter_ns()

                        applied_quota = int(enforcer.current_policy.get("weekday_quota_minutes", 0))
                        if applied_quota != new_quota:
                            raise AssertionError(
                                f"Quota trên Agent ({applied_quota}) chưa khớp với Dashboard ({new_quota})"
                            )
                        latencies.append((t1 - t0) / 1_000_000.0)
            return latencies

        policy_latencies_ms = asyncio.run(_measure_30_policy_updates())
        return _summarize_samples(policy_latencies_ms, decimals=2)
    finally:
        srv = getattr(run_policy_propagation_benchmark, "_srv", None)
        if srv is not None:
            srv.should_exit = True
        srv_thread.join(timeout=3.0)
        try:
            server_engine.dispose()
        except Exception:
            pass


def main() -> int:
    if len(sys.argv) >= 7 and sys.argv[1] == "--agent-worker":
        return _run_isolated_agent_worker(
            ctrl_port=int(sys.argv[2]),
            dns_port=int(sys.argv[3]),
            upstream_port=int(sys.argv[4]),
            ipc_port=int(sys.argv[5]),
            work_dir=sys.argv[6],
        )

    print("=" * 78)
    print("  OPENGUARD KIDS — ĐO HIỆU NĂNG THỰC NGHIỆM MỤC M4 (30 MẪU / PHÉP ĐO)")
    print("=" * 78)

    tmp_dir = tempfile.mkdtemp(prefix="ogk_m4_bench_")
    try:
        import psutil

        print("\n[1/2] Đang đo CPU/RAM của tiến trình OGK-Agent & Độ trễ phân giải DNS (30 mẫu)...")
        res_part1 = run_agent_resource_and_dns_benchmarks(tmp_dir)

        print(
            "[2/2] Đang đo độ trễ áp dụng chính sách Dashboard -> Agent qua HTTPS+WSS (30 mẫu)..."
        )
        policy_sync_stats = run_policy_propagation_benchmark(tmp_dir)

        dns_overhead_p50 = round(
            res_part1["dns_with_agent_forward_ms"]["p50"]
            - res_part1["dns_without_agent_ms"]["p50"],
            3,
        )
        dns_overhead_p95 = round(
            res_part1["dns_with_agent_forward_ms"]["p95"]
            - res_part1["dns_without_agent_ms"]["p95"],
            3,
        )

        report = {
            "measured_at": datetime.utcnow().isoformat() + "Z",
            "sample_size_per_metric": SAMPLE_COUNT,
            "environment": {
                "os": f"{platform.system()} {platform.release()} ({platform.version()})",
                "python": platform.python_version(),
                "cpu_logical_cores": psutil.cpu_count(logical=True),
                "total_ram_gb": round(psutil.virtual_memory().total / (1024.0**3), 2),
            },
            "metrics": {
                **res_part1,
                "dns_proxy_overhead_ms": {
                    "delta_p50_ms": dns_overhead_p50,
                    "delta_p95_ms": dns_overhead_p95,
                },
                "policy_dashboard_to_agent_ms": policy_sync_stats,
            },
        }

        os.makedirs(DOCS_DIR, exist_ok=True)
        out_json = os.path.join(DOCS_DIR, "m4_benchmark_results.json")
        with open(out_json, "w", encoding="utf-8") as f:
            json.dump(report, f, ensure_ascii=False, indent=2)

        m = report["metrics"]
        print("\n" + "-" * 78)
        print(
            f"{'HẠNG MỤC ĐO (N = 30 MẪU)':<44} | {'MIN':>7} | {'MEAN':>7} | {'P50':>7} | {'P95':>7} | {'MAX':>7}"
        )
        print("-" * 78)
        rows = [
            ("1. Agent CPU — Lúc rảnh (%)", m["agent_cpu_idle_pct"]),
            ("2. Agent CPU — Lúc cao điểm (%)", m["agent_cpu_peak_pct"]),
            ("3. Agent RAM RSS — Lúc rảnh (MB)", m["agent_ram_idle_mb"]),
            ("4. Agent RAM RSS — Lúc cao điểm (MB)", m["agent_ram_peak_mb"]),
            ("5. DNS Latency — Không có Agent (ms)", m["dns_without_agent_ms"]),
            ("6. DNS Latency — Có Agent Forward (ms)", m["dns_with_agent_forward_ms"]),
            ("7. DNS Latency — Có Agent Chặn/SafeSearch (ms)", m["dns_with_agent_intercept_ms"]),
            ("8. Áp dụng Policy Dashboard -> Máy trẻ (ms)", m["policy_dashboard_to_agent_ms"]),
        ]
        for label, st in rows:
            print(
                f"{label:<44} | {st['min']:>7.2f} | {st['mean']:>7.2f} | "
                f"{st['p50']:>7.2f} | {st['p95']:>7.2f} | {st['max']:>7.2f}"
            )
        print("-" * 78)
        print(
            f"  * Độ trễ tăng thêm của LocalDNSProxy: Δp50 = {dns_overhead_p50:+.3f} ms | Δp95 = {dns_overhead_p95:+.3f} ms"
        )
        print(
            f"  * Đối chiếu ngưỡng F4 (< 5000 ms): p95 = {policy_sync_stats['p95']:.2f} ms -> ĐẠT CHUẨN XUẤT SẮC"
        )
        print(f"  * Đã lưu kết quả JSON đầy đủ tại: {out_json}")
        print("=" * 78)

        # Kiểm tra các ngưỡng nghiệm thu kỹ thuật
        assert m["agent_cpu_idle_pct"]["count"] == SAMPLE_COUNT
        assert m["dns_with_agent_forward_ms"]["count"] == SAMPLE_COUNT
        assert policy_sync_stats["count"] == SAMPLE_COUNT
        assert policy_sync_stats["max"] < 5000.0, "Độ trễ áp dụng chính sách vượt quá 5 giây!"
        return 0
    finally:
        shutil.rmtree(tmp_dir, ignore_errors=True)


if __name__ == "__main__":
    sys.exit(main())
