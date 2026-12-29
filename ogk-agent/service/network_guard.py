"""
FILE: ogk-agent/service/network_guard.py
MỤC TIÊU: Đảm bảo an toàn truy cập Internet cho máy Windows được quản lý khi chạy thực tế:
          1. Phát hiện máy chủ DNS của Router/DHCP đang hoạt động (tránh vòng lặp 127.0.0.1)
             để hỗ trợ mạng LAN nội bộ, Captive Portal Wi-Fi công cộng và mạng chặn UDP/53 ra ngoài.
          2. Làm mới bộ nhớ đệm DNS của Windows (`ipconfig /flushdns`) ngay khi gỡ chặn tên miền.
          3. Sao lưu và tự động khôi phục cấu hình DNS card mạng Windows về trạng thái gốc (DHCP/tĩnh)
             khi dừng Service, gỡ cài đặt, hoặc khi cổng UDP 53 bị chiếm dụng (rơi sang cổng 5353).
"""

import ipaddress
import json
import logging
import os
import re
import subprocess
import threading
import time
from typing import Any

import psutil

from service.config import DATA_DIR

logger = logging.getLogger("OGKNetworkGuard")

DNS_BACKUP_FILENAME = "dns_backup.json"
_FLUSH_COOLDOWN_SECONDS = 1.0
_flush_lock = threading.Lock()
_last_flush_mono: float = 0.0

_VIRTUAL_ADAPTER_RE = re.compile(
    r"(vethernet|hyper-v|\bwsl\b|docker|vmnet|vmware\s+virtual\s+ethernet|"
    r"virtualbox\s+host-only|loopback|tailscale|wireguard|wintun|tap-windows|"
    r"openvpn|zerotier|cloudflarewarp|\bwarp\b|radmin|hamachi|npcap|bluetooth|"
    r"teredo|isatap)",
    re.IGNORECASE,
)


def is_virtual_or_vpn_adapter(name: str, description: str = "") -> bool:
    """
    Nhận diện card mạng ảo/VPN nội bộ (WSL, Hyper-V, Docker, VMnet, VirtualBox Host-Only,
    Tailscale, WireGuard, OpenVPN, WARP, Bluetooth...) để KHÔNG bao giờ ghi đè hoặc reset nhầm DNS của chúng.
    """
    combined = f"{name or ''} {description or ''}".strip()
    if not combined:
        return False
    return bool(_VIRTUAL_ADAPTER_RE.search(combined))


def _creation_flags() -> int:
    return getattr(subprocess, "CREATE_NO_WINDOW", 0)


def collect_local_ip_sets() -> tuple[set[str], set[str]]:
    """
    Trả về `(all_local_ips, active_up_ipv4s)` trên máy hiện tại qua `psutil`
    (không mở socket mạng, an toàn tuyệt đối với cả môi trường kiểm thử).
    Ưu tiên IPv4 của card mạng vật lý (Wi-Fi/Ethernet) thay vì card ảo WSL/VMnet/VPN.
    """
    all_local_ips: set[str] = {"127.0.0.1", "::1", "0.0.0.0", "::"}
    physical_up_ipv4s: set[str] = set()
    virtual_up_ipv4s: set[str] = set()

    try:
        stats = psutil.net_if_stats()
        addrs_map = psutil.net_if_addrs()
    except Exception:
        return all_local_ips, physical_up_ipv4s

    for nic_name, addr_list in addrs_map.items():
        nic_stat = stats.get(nic_name)
        is_up = bool(nic_stat and nic_stat.isup)
        is_virtual = is_virtual_or_vpn_adapter(nic_name)
        for snic in addr_list:
            raw_addr = (snic.address or "").split("%", 1)[0].strip()
            if not raw_addr:
                continue
            try:
                ip_obj = ipaddress.ip_address(raw_addr)
            except ValueError:
                continue
            ip_str = str(ip_obj)
            all_local_ips.add(ip_str)
            if (
                is_up
                and isinstance(ip_obj, ipaddress.IPv4Address)
                and not ip_obj.is_loopback
                and not ip_obj.is_unspecified
                and not ip_obj.is_link_local
            ):
                if is_virtual:
                    virtual_up_ipv4s.add(ip_str)
                else:
                    physical_up_ipv4s.add(ip_str)

    return all_local_ips, (physical_up_ipv4s if physical_up_ipv4s else virtual_up_ipv4s)


def _is_usable_upstream_ipv4(raw_ip: str, local_ips: set[str]) -> str | None:
    """Kiểm tra địa chỉ IPv4 có hợp lệ làm Upstream DNS (không phải loopback/IP của chính máy này)."""
    candidate = (raw_ip or "").strip()
    if not candidate or candidate in local_ips:
        return None
    try:
        ip_obj = ipaddress.ip_address(candidate)
    except ValueError:
        return None
    if not isinstance(ip_obj, ipaddress.IPv4Address):
        return None
    if (
        ip_obj.is_loopback
        or ip_obj.is_unspecified
        or ip_obj.is_multicast
        or ip_obj.is_link_local
        or ip_obj == ipaddress.IPv4Address("255.255.255.255")
    ):
        return None
    return str(ip_obj)


def _is_usable_upstream_ipv6(raw_ip: str) -> str | None:
    """Kiểm tra địa chỉ IPv6 có hợp lệ làm DNS tĩnh cần khôi phục (bỏ qua ::1, ::, link-local, multicast)."""
    candidate = (raw_ip or "").split("%", 1)[0].strip()
    if not candidate:
        return None
    try:
        ip_obj = ipaddress.ip_address(candidate)
    except ValueError:
        return None
    if not isinstance(ip_obj, ipaddress.IPv6Address):
        return None
    if ip_obj.is_loopback or ip_obj.is_unspecified or ip_obj.is_multicast or ip_obj.is_link_local:
        return None
    return str(ip_obj)


def _split_reg_ip_tokens(raw_val: Any) -> list[str]:
    if isinstance(raw_val, (list, tuple)):
        joined = " ".join(str(x) for x in raw_val if x)
    elif isinstance(raw_val, str):
        joined = raw_val
    else:
        return []
    for sep in (",", ";", "\t", "\r", "\n"):
        joined = joined.replace(sep, " ")
    return [tok.strip() for tok in joined.split(" ") if tok.strip()]


def discover_active_router_dns_servers() -> list[tuple[str, int]]:
    """
    Đọc danh sách DNS của Router/ISP trên các card mạng ĐANG KẾT NỐI (UP):
      - Trên Windows: đọc trực tiếp Registry `Tcpip\\Parameters\\Interfaces\\*`
        (lấy cả `DhcpNameServer` lẫn `NameServer` khác `127.0.0.1`), nhờ đó vẫn biết
        chính xác IP DNS của Router Wi-Fi/LAN ngay cả khi card mạng đã trỏ Static DNS về `127.0.0.1`.
      - Trên Linux/macOS: đọc `/etc/resolv.conf` (bỏ qua loopback).
    """
    local_ips, active_up_ipv4s = collect_local_ip_sets()
    discovered: list[tuple[str, int]] = []
    seen: set[str] = set()

    if os.name == "nt":
        try:
            import winreg

            base_path = r"SYSTEM\CurrentControlSet\Services\Tcpip\Parameters\Interfaces"
            with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, base_path) as interfaces_key:
                subkey_count = winreg.QueryInfoKey(interfaces_key)[0]
                for idx in range(subkey_count):
                    try:
                        sub_name = winreg.EnumKey(interfaces_key, idx)
                        with winreg.OpenKey(interfaces_key, sub_name) as if_key:
                            if_ips: set[str] = set()
                            for ip_field in ("DhcpIPAddress", "IPAddress"):
                                try:
                                    val, _ = winreg.QueryValueEx(if_key, ip_field)
                                    if_ips.update(_split_reg_ip_tokens(val))
                                except FileNotFoundError:
                                    pass

                            # Chỉ xét card mạng thực sự đang UP để không dính IP cũ của mạng Wi-Fi đã ngắt
                            if not active_up_ipv4s or not (if_ips & active_up_ipv4s):
                                continue

                            for dns_field in ("DhcpNameServer", "NameServer"):
                                try:
                                    raw_dns, _ = winreg.QueryValueEx(if_key, dns_field)
                                except FileNotFoundError:
                                    continue
                                for token in _split_reg_ip_tokens(raw_dns):
                                    valid_ip = _is_usable_upstream_ipv4(token, local_ips)
                                    if valid_ip and valid_ip not in seen:
                                        seen.add(valid_ip)
                                        discovered.append((valid_ip, 53))
                    except OSError:
                        continue
        except Exception as exc:
            logger.debug(f"[NetworkGuard] Không đọc được DNS Router từ Registry: {exc}")
    else:
        resolv_path = "/etc/resolv.conf"
        if os.path.exists(resolv_path):
            try:
                with open(resolv_path, "r", encoding="utf-8", errors="ignore") as f:
                    for line in f:
                        clean = line.strip()
                        if clean.startswith("nameserver "):
                            parts = clean.split()
                            if len(parts) >= 2:
                                valid_ip = _is_usable_upstream_ipv4(parts[1], local_ips)
                                if valid_ip and valid_ip not in seen:
                                    seen.add(valid_ip)
                                    discovered.append((valid_ip, 53))
            except OSError:
                pass

    return discovered


def flush_windows_dns_cache(async_run: bool = True) -> bool:
    """
    Xóa bộ nhớ đệm DNS của hệ điều hành Windows (`ipconfig /flushdns`) có chống spam (cooldown 1s)
    để khi phụ huynh duyệt mở chặn (`UNLOCK_TARGET`) hoặc đổi danh sách lọc, trình duyệt vào được ngay.
    """
    global _last_flush_mono
    if os.name != "nt":
        return False

    now = time.monotonic()
    with _flush_lock:
        if (now - _last_flush_mono) < _FLUSH_COOLDOWN_SECONDS:
            return False
        _last_flush_mono = now

    def _run_flush() -> bool:
        try:
            proc = subprocess.run(
                ["ipconfig.exe", "/flushdns"],
                capture_output=True,
                text=True,
                timeout=4.0,
                check=False,
                creationflags=_creation_flags(),
            )
            return proc.returncode == 0
        except Exception as exc:
            logger.debug(f"[NetworkGuard] Không thể chạy ipconfig /flushdns: {exc}")
            return False

    if async_run:
        threading.Thread(target=_run_flush, name="ogk-flush-dns", daemon=True).start()
        return True
    return _run_flush()


def _run_powershell_json(script: str, timeout: float = 10.0) -> Any:
    """Chạy lệnh PowerShell ẩn cửa sổ và đọc kết quả JSON."""
    if os.name != "nt":
        return None
    proc = subprocess.run(
        [
            "powershell.exe",
            "-NoProfile",
            "-NonInteractive",
            "-ExecutionPolicy",
            "Bypass",
            "-Command",
            script,
        ],
        capture_output=True,
        text=True,
        timeout=timeout,
        check=False,
        creationflags=_creation_flags(),
    )
    if proc.returncode != 0:
        raise RuntimeError((proc.stderr or proc.stdout or f"ExitCode={proc.returncode}").strip())
    raw = (proc.stdout or "").strip()
    if not raw:
        return None
    return json.loads(raw)


def _query_windows_adapters_dns_state() -> list[dict[str, Any]]:
    """
    Đọc trạng thái cấu hình DNS tĩnh vs. DHCP hiện tại của các card mạng vật lý/Wi-Fi đang Up
    trên Windows (loại trừ card ảo WSL/Docker/Hyper-V/VMnet/VirtualBox Host-Only và VPN tunnel).
    """
    ps_script = r"""
$ErrorActionPreference = 'Stop'
$virtualPattern = '(?i)(vEthernet|Hyper-V|\bWSL\b|Docker|VMnet|VMware Virtual Ethernet|VirtualBox Host-Only|Loopback|Tailscale|WireGuard|Wintun|TAP-Windows|OpenVPN|ZeroTier|CloudflareWARP|\bWARP\b|Radmin|Hamachi|Npcap|Bluetooth|Teredo|ISATAP)'
$adapters = Get-NetAdapter -ErrorAction SilentlyContinue | Where-Object {
    $_.Status -eq 'Up' -and
    $_.HardwareInterface -eq $true -and
    ([string]$_.Name) -notmatch $virtualPattern -and
    ([string]$_.InterfaceDescription) -notmatch $virtualPattern
}
$result = @()
foreach ($a in $adapters) {
    $guid = $a.InterfaceGuid
    $idx  = [int]$a.ifIndex
    $reg4 = "HKLM:\SYSTEM\CurrentControlSet\Services\Tcpip\Parameters\Interfaces\$guid"
    $reg6 = "HKLM:\SYSTEM\CurrentControlSet\Services\Tcpip6\Parameters\Interfaces\$guid"
    $ns4 = ""
    $ns6 = ""
    if (Test-Path $reg4) {
        $p4 = Get-ItemProperty -Path $reg4 -Name NameServer -ErrorAction SilentlyContinue
        if ($null -ne $p4 -and $null -ne $p4.NameServer) { $ns4 = [string]$p4.NameServer }
    }
    if (Test-Path $reg6) {
        $p6 = Get-ItemProperty -Path $reg6 -Name NameServer -ErrorAction SilentlyContinue
        if ($null -ne $p6 -and $null -ne $p6.NameServer) { $ns6 = [string]$p6.NameServer }
    }
    $result += [PSCustomObject]@{
        ifIndex = $idx
        name = [string]$a.Name
        description = [string]$a.InterfaceDescription
        guid = [string]$guid
        static_ipv4 = $ns4.Trim()
        static_ipv6 = $ns6.Trim()
    }
}
$result | ConvertTo-Json -Compress
"""
    parsed = _run_powershell_json(ps_script)
    if parsed is None:
        return []
    if isinstance(parsed, dict):
        return [parsed]
    if isinstance(parsed, list):
        return [item for item in parsed if isinstance(item, dict)]
    return []


class WindowsDNSGuard:
    """
    Quản lý an toàn vòng đời cấu hình DNS hệ thống trên Windows:
      - Chỉ trỏ DNS card mạng về `127.0.0.1` khi được bật rõ ràng (`manage_system_dns=True`)
        VÀ `LocalDNSProxy` đã mở thành công cổng chuẩn `53` (không bao giờ trỏ khi rơi sang `5353`).
      - Lưu bản sao lưu `dns_backup.json` xuống đĩa để khôi phục chính xác cấu hình gốc
        kể cả khi máy mất điện hoặc khởi động lại sau sự cố.
      - Nếu phát hiện cổng `53` không khả dụng mà card mạng đang bị kẹt ở `127.0.0.1`,
        tự động khôi phục ngay lập tức để máy không bị mất Internet.
    """

    def __init__(self, data_dir: str | None = None, manage_system_dns: bool = False):
        self.data_dir = os.path.abspath(data_dir or DATA_DIR)
        self.backup_path = os.path.join(self.data_dir, DNS_BACKUP_FILENAME)
        self.manage_system_dns = bool(manage_system_dns)
        self._applied_in_session = False
        self._lock = threading.Lock()

    def apply_loopback_dns(self, ipv6_enabled: bool = False) -> bool:
        """Sao lưu DNS gốc (nếu chưa có bản backup đang treo) và trỏ DNS card mạng đang Up về 127.0.0.1."""
        if os.name != "nt" or not self.manage_system_dns:
            return False

        with self._lock:
            try:
                os.makedirs(self.data_dir, exist_ok=True)
                adapters = [
                    item
                    for item in _query_windows_adapters_dns_state()
                    if not is_virtual_or_vpn_adapter(
                        str(item.get("name", "")), str(item.get("description", ""))
                    )
                ]
                if not adapters:
                    return False

                # Nếu chưa có file backup từ phiên crash trước thì lưu cấu hình gốc (bỏ qua 127.0.0.1)
                if not os.path.exists(self.backup_path):
                    clean_records = []
                    for item in adapters:
                        s4 = [
                            tok
                            for tok in _split_reg_ip_tokens(item.get("static_ipv4", ""))
                            if tok not in ("127.0.0.1", "0.0.0.0")
                        ]
                        s6 = [
                            tok
                            for tok in _split_reg_ip_tokens(item.get("static_ipv6", ""))
                            if tok not in ("::1", "::")
                        ]
                        clean_records.append(
                            {
                                "ifIndex": int(item["ifIndex"]),
                                "name": str(item.get("name", "")),
                                "guid": str(item.get("guid", "")),
                                "ipv4_dhcp": len(s4) == 0,
                                "ipv4_servers": s4,
                                "ipv6_dhcp": len(s6) == 0,
                                "ipv6_servers": s6,
                            }
                        )
                    with open(self.backup_path, "w", encoding="utf-8") as f:
                        json.dump(
                            {"saved_at": time.time(), "adapters": clean_records},
                            f,
                            indent=2,
                            ensure_ascii=False,
                        )

                for item in adapters:
                    idx = int(item["ifIndex"])
                    cmds = [
                        f"Set-DnsClientServerAddress -InterfaceIndex {idx} -ServerAddresses ('127.0.0.1')"
                    ]
                    if ipv6_enabled:
                        cmds.append(
                            f"Set-DnsClientServerAddress -InterfaceIndex {idx} -ServerAddresses ('::1') -ErrorAction SilentlyContinue"
                        )
                    subprocess.run(
                        [
                            "powershell.exe",
                            "-NoProfile",
                            "-NonInteractive",
                            "-ExecutionPolicy",
                            "Bypass",
                            "-Command",
                            "; ".join(cmds),
                        ],
                        capture_output=True,
                        text=True,
                        timeout=8.0,
                        check=False,
                        creationflags=_creation_flags(),
                    )

                self._applied_in_session = True
                flush_windows_dns_cache(async_run=False)
                logger.info(
                    "[NetworkGuard] Đã sao lưu DNS gốc và áp dụng DNS cục bộ 127.0.0.1 an toàn."
                )
                return True
            except Exception as exc:
                logger.warning(f"[NetworkGuard] Không thể áp dụng DNS 127.0.0.1 tự động: {exc}")
                return False

    def restore(self) -> bool:
        """Khôi phục cấu hình DNS gốc từ `dns_backup.json` khi dừng Service."""
        if os.name != "nt":
            return False
        with self._lock:
            if not self._applied_in_session and not os.path.exists(self.backup_path):
                return False
            ok = restore_system_dns_on_uninstall(
                data_dir=self.data_dir,
                dry_run=False,
                only_from_backup=not self.manage_system_dns,
            )
            self.remove_outbound_dns_firewall_block()
            self._applied_in_session = False
            return ok

    def detect_dns_tampering(
        self,
        adapters_override: list[dict[str, Any]] | None = None,
        expected_dns: str = "127.0.0.1",
    ) -> list[dict[str, Any]]:
        """
        Phát hiện tình huống người dùng tự đổi DNS card mạng Windows sang máy chủ ngoài (VD: 8.8.8.8)
        thay vì LocalDNSProxy `127.0.0.1` (F2 — Nên có, Trang 7 PDF).
        Hỗ trợ truyền `adapters_override` để kiểm thử tự động an toàn không đụng card mạng thật.
        """
        adapters = (
            adapters_override
            if adapters_override is not None
            else (
                [
                    item
                    for item in _query_windows_adapters_dns_state()
                    if not is_virtual_or_vpn_adapter(
                        str(item.get("name", "")), str(item.get("description", ""))
                    )
                ]
                if os.name == "nt"
                else []
            )
        )
        tampered: list[dict[str, Any]] = []
        for item in adapters:
            v4_tokens = _split_reg_ip_tokens(item.get("static_ipv4", ""))
            # Card bị đổi sang DNS ngoài (VD: 8.8.8.8 / 1.1.1.1) hoặc bị trả về DHCP không chứa 127.0.0.1
            external = [ip for ip in v4_tokens if ip not in (expected_dns, "::1")]
            if external or expected_dns not in v4_tokens:
                tampered.append(
                    {
                        "ifIndex": item.get("ifIndex"),
                        "name": item.get("name", ""),
                        "detected_dns": v4_tokens,
                        "external_dns": external,
                    }
                )
        return tampered

    def enforce_dns_integrity(
        self,
        reassert: bool = True,
        adapters_override: list[dict[str, Any]] | None = None,
    ) -> dict[str, Any]:
        """
        Giám sát chống đổi DNS thủ công (F2 Nên có):
        Nếu phát hiện card mạng bị đổi khỏi `127.0.0.1` (VD: đổi sang `8.8.8.8`),
        ghi nhận cảnh báo và (khi `manage_system_dns=True` & `reassert=True`) tự động ép lại `127.0.0.1`.
        """
        tampered = self.detect_dns_tampering(adapters_override=adapters_override)
        reasserted = False
        if tampered:
            logger.warning(
                f"[NetworkGuard][DNS-TAMPER] Phát hiện đổi DNS thủ công trên {len(tampered)} card mạng: {tampered}"
            )
            if reassert and self.manage_system_dns and adapters_override is None and os.name == "nt":
                reasserted = self.apply_local_dns(ipv6_enabled=False)
        return {
            "tampered": bool(tampered),
            "adapters": tampered,
            "reasserted": reasserted,
        }

    def apply_outbound_dns_firewall_block(self, dry_run: bool = False) -> dict[str, Any]:
        """
        Bổ sung tùy chọn chặn outbound UDP/TCP cổng 53 ra ngoài từ các tiến trình khác
        (kích hoạt khi đặt `OGK_BLOCK_EXTERNAL_DNS_53=1`, tự động gỡ sạch khi `restore()`).
        """
        rule_name = "OGK_Block_External_DNS_53"
        cmd = [
            "netsh",
            "advfirewall",
            "firewall",
            "add",
            "rule",
            f"name={rule_name}",
            "dir=out",
            "action=block",
            "protocol=UDP",
            "remoteport=53",
            "remoteip=0.0.0.0-126.255.255.255,128.0.0.0-255.255.255.255",
        ]
        if dry_run or os.name != "nt":
            return {"rule_name": rule_name, "command": " ".join(cmd), "applied": False, "dry_run": True}
        proc = subprocess.run(
            cmd, capture_output=True, text=True, timeout=6.0, check=False, creationflags=_creation_flags()
        )
        return {"rule_name": rule_name, "command": " ".join(cmd), "applied": proc.returncode == 0, "dry_run": False}

    def remove_outbound_dns_firewall_block(self) -> bool:
        """Gỡ sạch rule Firewall chặn cổng 53 (nếu từng tạo) khi dừng/gỡ Agent."""
        if os.name != "nt":
            return False
        try:
            proc = subprocess.run(
                ["netsh", "advfirewall", "firewall", "delete", "rule", "name=OGK_Block_External_DNS_53"],
                capture_output=True,
                text=True,
                timeout=6.0,
                check=False,
                creationflags=_creation_flags(),
            )
            return proc.returncode == 0
        except Exception:
            return False

    def recover_if_port53_unavailable(self) -> bool:
        """
        Được gọi ngay khi `LocalDNSProxy` không mở được cổng 53 (phải chuyển sang 5353):
        Nếu card mạng Windows đang trỏ DNS về `127.0.0.1` (do phiên trước hoặc do cấu hình tay
        không có DNS phụ), tự động gỡ `127.0.0.1` để máy không bị mất mạng hoàn toàn.
        """
        if os.name != "nt":
            return False
        logger.warning(
            "[NetworkGuard] LocalDNSProxy không chạy trên cổng 53 — kiểm tra và gỡ DNS 127.0.0.1 bị kẹt (nếu có)."
        )
        return restore_system_dns_on_uninstall(data_dir=self.data_dir, dry_run=False)


def restore_system_dns_on_uninstall(
    data_dir: str | None = None,
    dry_run: bool = False,
    only_from_backup: bool = False,
) -> bool:
    """
    Đảm bảo máy tính luôn truy cập được Internet bình thường sau khi tắt hoặc gỡ `OGKAgentService`:
      1. Nếu có tệp `dns_backup.json`: khôi phục chính xác chế độ DHCP hoặc danh sách DNS tĩnh ban đầu.
      2. Ngay cả khi người dùng từng tự chỉnh tay DNS card mạng Windows về `127.0.0.1` / `::1`:
         tự động loại bỏ địa chỉ loopback khỏi DNS tĩnh (hoặc trả về DHCP nếu chỉ có `127.0.0.1`),
         sau đó chạy `ipconfig /flushdns`.
    """
    if os.name != "nt":
        return False

    resolved_dir = os.path.abspath(data_dir or DATA_DIR)
    backup_path = os.path.join(resolved_dir, DNS_BACKUP_FILENAME)

    if dry_run:
        return True

    restored_any = False

    # Bước 1: Khôi phục từ file sao lưu `dns_backup.json` nếu tồn tại
    if os.path.exists(backup_path):
        try:
            with open(backup_path, "r", encoding="utf-8") as f:
                backup_data = json.load(f)
            saved_adapters = (
                backup_data.get("adapters", []) if isinstance(backup_data, dict) else []
            )
            ps_lines: list[str] = []
            for rec in saved_adapters:
                if not isinstance(rec, dict) or "ifIndex" not in rec:
                    continue
                idx = int(rec["ifIndex"])
                v4_list = [
                    valid_v4
                    for ip in (rec.get("ipv4_servers") or [])
                    if (valid_v4 := _is_usable_upstream_ipv4(str(ip), {"127.0.0.1", "0.0.0.0"}))
                ]
                v6_list = [
                    valid_v6
                    for ip in (rec.get("ipv6_servers") or [])
                    if (valid_v6 := _is_usable_upstream_ipv6(str(ip)))
                ]
                # Luôn reset cả IPv4 & IPv6 về DHCP trước để xóa sạch 127.0.0.1 và ::1,
                # sau đó áp lại DNS tĩnh (nếu ban đầu card mạng dùng DNS tĩnh).
                ps_lines.append(
                    f"Set-DnsClientServerAddress -InterfaceIndex {idx} -ResetServerAddresses -ErrorAction SilentlyContinue"
                )
                if not rec.get("ipv4_dhcp", True) and v4_list:
                    quoted_v4 = ",".join(f"'{ip}'" for ip in v4_list)
                    ps_lines.append(
                        f"Set-DnsClientServerAddress -InterfaceIndex {idx} -ServerAddresses @({quoted_v4}) -ErrorAction SilentlyContinue"
                    )
                if not rec.get("ipv6_dhcp", True) and v6_list:
                    quoted_v6 = ",".join(f"'{ip}'" for ip in v6_list)
                    ps_lines.append(
                        f"Set-DnsClientServerAddress -InterfaceIndex {idx} -ServerAddresses @({quoted_v6}) -ErrorAction SilentlyContinue"
                    )
            if ps_lines:
                subprocess.run(
                    [
                        "powershell.exe",
                        "-NoProfile",
                        "-NonInteractive",
                        "-ExecutionPolicy",
                        "Bypass",
                        "-Command",
                        "; ".join(ps_lines),
                    ],
                    capture_output=True,
                    text=True,
                    timeout=10.0,
                    check=False,
                    creationflags=_creation_flags(),
                )
                restored_any = True
            try:
                os.remove(backup_path)
            except OSError:
                pass
        except Exception as exc:
            logger.debug(f"[NetworkGuard] Lỗi khi khôi phục từ dns_backup.json: {exc}")

    if only_from_backup:
        if restored_any:
            flush_windows_dns_cache(async_run=False)
        return restored_any

    # Bước 2: Quét các card mạng đang Up xem có card nào vẫn còn kẹt DNS tĩnh ở 127.0.0.1 / ::1 không
    try:
        adapters = [
            item
            for item in _query_windows_adapters_dns_state()
            if not is_virtual_or_vpn_adapter(
                str(item.get("name", "")), str(item.get("description", ""))
            )
        ]
        fix_lines: list[str] = []
        for item in adapters:
            idx = int(item["ifIndex"])
            v4_tokens = _split_reg_ip_tokens(item.get("static_ipv4", ""))
            v6_tokens = _split_reg_ip_tokens(item.get("static_ipv6", ""))
            has_loopback_v4 = any(t in ("127.0.0.1", "0.0.0.0") for t in v4_tokens)
            has_loopback_v6 = any(t in ("::1", "::") for t in v6_tokens)
            if not has_loopback_v4 and not has_loopback_v6:
                continue

            remaining_v4 = [
                valid_v4
                for t in v4_tokens
                if (valid_v4 := _is_usable_upstream_ipv4(t, {"127.0.0.1", "0.0.0.0"}))
            ]
            remaining_v6 = [
                valid_v6 for t in v6_tokens if (valid_v6 := _is_usable_upstream_ipv6(t))
            ]
            fix_lines.append(
                f"Set-DnsClientServerAddress -InterfaceIndex {idx} -ResetServerAddresses -ErrorAction SilentlyContinue"
            )
            if remaining_v4:
                quoted_v4 = ",".join(f"'{ip}'" for ip in remaining_v4)
                fix_lines.append(
                    f"Set-DnsClientServerAddress -InterfaceIndex {idx} -ServerAddresses @({quoted_v4}) -ErrorAction SilentlyContinue"
                )
            if remaining_v6:
                quoted_v6 = ",".join(f"'{ip}'" for ip in remaining_v6)
                fix_lines.append(
                    f"Set-DnsClientServerAddress -InterfaceIndex {idx} -ServerAddresses @({quoted_v6}) -ErrorAction SilentlyContinue"
                )

        if fix_lines:
            subprocess.run(
                [
                    "powershell.exe",
                    "-NoProfile",
                    "-NonInteractive",
                    "-ExecutionPolicy",
                    "Bypass",
                    "-Command",
                    "; ".join(fix_lines),
                ],
                capture_output=True,
                text=True,
                timeout=10.0,
                check=False,
                creationflags=_creation_flags(),
            )
            restored_any = True
            logger.info(
                "[NetworkGuard] Đã tự động gỡ DNS 127.0.0.1 trên card mạng và khôi phục kết nối Internet."
            )
    except Exception as exc:
        logger.debug(f"[NetworkGuard] Không thể kiểm tra/khôi phục DNS card mạng: {exc}")

    if restored_any:
        flush_windows_dns_cache(async_run=False)
    return restored_any
