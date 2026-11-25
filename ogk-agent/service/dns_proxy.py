"""
FILE: ogk-agent/service/dns_proxy.py
PHỤ TRÁCH: Sinh viên 2 (Network Lead) - Tuần 2
MỤC TIÊU: Xây dựng máy chủ DNS Proxy cục bộ lắng nghe ở cổng UDP 127.0.0.1:53 để lọc tên miền.
"""
import json
import logging
import os
import socket
import sys
import threading
import time
from typing import List, Callable, Dict, Optional
from dnslib import DNSRecord, DNSHeader, RR, A, QTYPE, RCODE

# Đảm bảo import được gói `shared` bất kể chạy từ thư mục nào
_ROOT_DIR = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
if _ROOT_DIR not in sys.path:
    sys.path.insert(0, _ROOT_DIR)

_DEFAULT_PERMANENT_ALLOWLIST = [
    "tongdai111.vn",
    "baovetreem.gov.vn",
    "moet.gov.vn",
    "hcmus.edu.vn",
]
try:
    from shared.constants import PERMANENT_ALLOWLIST_DOMAINS
except ImportError:
    PERMANENT_ALLOWLIST_DOMAINS = list(_DEFAULT_PERMANENT_ALLOWLIST)

# Bảng ánh xạ cưỡng chế SafeSearch (F2 - Trang 7 PDF)
SAFESEARCH_RECORDS: Dict[str, str] = {
    "google.com": "216.239.38.120",
    "www.google.com": "216.239.38.120",
    "www.google.com.vn": "216.239.38.120",
    "bing.com": "204.79.197.220",
    "www.bing.com": "204.79.197.220",
}

# Tên miền Canary của trình duyệt/hệ điều hành dùng để dò xem mạng có cho phép bật DoH / Private Relay không:
# Trả mã `RCODE.NXDOMAIN` báo hiệu trình duyệt tự động tắt DoH và dùng DNS cục bộ (F2 - Trang 7 PDF).
DOH_CANARY_DOMAINS = (
    "use-application-dns.net",
    "mask.icloud.com",
    "mask-h2.icloud.com",
)

_FALLBACK_DOH_ENDPOINTS = [
    "dns.google",
    "dns.google.com",
    "dns64.dns.google",
    "cloudflare-dns.com",
    "mozilla.cloudflare-dns.com",
    "one.one.one.one",
    "1dot1dot1dot1.cloudflare-dns.com",
    "dns.quad9.net",
    "dns.adguard-dns.com",
    "doh.opendns.com",
    "dns.nextdns.io",
    "doh.cleanbrowsing.org",
    "doh.mullvad.net",
    "dns.controld.com",
]


def _load_default_doh_endpoints() -> List[str]:
    """Đọc danh sách điểm cuối DoH từ `shared/domain_categories_200.json` (hoặc danh sách mặc định)."""
    cat_path = os.path.join(_ROOT_DIR, "shared", "domain_categories_200.json")
    try:
        if os.path.exists(cat_path):
            with open(cat_path, "r", encoding="utf-8") as f:
                data = json.load(f)
            doh_list = (data.get("categories") or {}).get("doh_endpoints") or []
            cleaned = [str(d).strip().lower().strip(".") for d in doh_list if d]
            if cleaned:
                return cleaned
    except (OSError, json.JSONDecodeError):
        pass
    return list(_FALLBACK_DOH_ENDPOINTS)


DEFAULT_DOH_ENDPOINTS: List[str] = _load_default_doh_endpoints()

logger = logging.getLogger("OGKDNSProxy")


class LocalDNSProxy:
    """
    Kiến thức mạng cốt lõi cho Sinh viên 2:
      - Khi trình duyệt trên máy trẻ truy cập một trang web (ví dụ: `www.tiktok.com`), hệ điều hành
        sẽ gửi gói tin truy vấn DNS (UDP) tới địa chỉ DNS của máy (`127.0.0.1:53`).
      - `LocalDNSProxy` nhận gói tin UDP này, bóc tách tên miền trong phần Question (QNAME):
        + Nếu tên miền khớp với danh sách chặn (`dns_blacklist`), trả về ngay bản ghi A trỏ tới `0.0.0.0`
          (hoặc `127.0.0.1` nơi có trang thông báo chặn) và kích hoạt sự kiện báo cho Tray UI.
        + Nếu tên miền hợp lệ, chuyển tiếp (forward) nguyên gói tin UDP đó tới Upstream DNS (VD: `8.8.8.8:53`),
          nhận kết quả phân giải và trả lại cho trình duyệt của trẻ.
    """
    def __init__(
        self,
        listen_host: str = "127.0.0.1",
        listen_port: int = 53,
        upstream_dns: str = "8.8.8.8",
        upstream_port: int = 53,
        on_domain_blocked: Callable[[str, str], None] = None,
        safe_search_enabled: bool = True,
        block_doh_enabled: bool = True,
    ):
        self.listen_host = listen_host
        self.listen_port = listen_port
        self.upstream_dns = upstream_dns
        self.upstream_port = upstream_port
        self.on_domain_blocked = on_domain_blocked
        self.safe_search_enabled: bool = bool(safe_search_enabled)
        self.block_doh_enabled: bool = bool(block_doh_enabled)
        self.doh_endpoints: List[str] = list(DEFAULT_DOH_ENDPOINTS)
        self.blocked_domains: List[str] = []
        self._running = False
        self._last_blocked_time: Dict[str, float] = {}
        self._cooldown_seconds: float = 15.0
        self._lock = threading.Lock()
        self._sock: Optional[socket.socket] = None

    def update_blocklist(self, domains: List[str]):
        """Cập nhật danh sách tên miền bị chặn từ Policy mới nhất."""
        self.blocked_domains = [
            d.lower().strip().strip(".") for d in domains if d and d.strip().strip(".")
        ]

    def set_safe_search(self, enabled: bool):
        """Bật/tắt chế độ cưỡng chế SafeSearch cho công cụ tìm kiếm (Google, Bing)."""
        self.safe_search_enabled = bool(enabled)

    def set_block_doh(self, enabled: bool):
        """Bật/tắt chế độ đối phó DNS-over-HTTPS (chặn DoH endpoints & trả NXDOMAIN cho Canary)."""
        self.block_doh_enabled = bool(enabled)

    def _is_doh_canary_domain(self, domain: str) -> bool:
        """Kiểm tra tên miền có phải là Canary Domain dò DoH / Private Relay hay không."""
        clean = domain.strip().lower().rstrip(".")
        if not clean:
            return False
        for canary in DOH_CANARY_DOMAINS:
            if clean == canary or clean.endswith("." + canary):
                return True
        return False

    def _is_permanently_allowed(self, domain: str) -> bool:
        """
        Kiểm tra danh sách miễn chặn vĩnh viễn theo nguyên tắc NT6 (An toàn có ưu tiên tuyệt đối):
        - Luôn cho phép mọi tên miền `.edu.vn`, `.gov.vn` (cổng trường học, cơ quan nhà nước).
        - Luôn cho phép các tên miền trong `PERMANENT_ALLOWLIST_DOMAINS` (Tổng đài 111, v.v.).
        """
        clean = domain.strip().lower().rstrip(".")
        if not clean:
            return False
        if (
            clean == "edu.vn"
            or clean.endswith(".edu.vn")
            or clean == "gov.vn"
            or clean.endswith(".gov.vn")
        ):
            return True
        for allowed in PERMANENT_ALLOWLIST_DOMAINS:
            allowed_clean = allowed.strip().lower().strip(".")
            if not allowed_clean:
                continue
            if clean == allowed_clean or clean.endswith("." + allowed_clean):
                return True
        return False

    def _find_matched_blocked_domain(self, qname: str) -> Optional[str]:
        """Tìm tên miền gốc trong `self.blocked_domains` (hoặc `doh_endpoints`) khớp với `qname`."""
        domain = qname.strip().lower().rstrip(".")
        if not domain:
            return None
        # Nguyên tắc NT6: Tên miền miễn chặn vĩnh viễn không bao giờ bị chặn dù có trong blacklist
        if self._is_permanently_allowed(domain):
            return None
        for blocked in self.blocked_domains:
            if domain == blocked or domain.endswith("." + blocked):
                return blocked
        if self.block_doh_enabled:
            for doh_host in self.doh_endpoints:
                if domain == doh_host or domain.endswith("." + doh_host):
                    return doh_host
        return None

    def _is_domain_blocked(self, qname: str) -> bool:
        """
        TODO [SV2 - Tuần 2]: Kiểm tra tên miền truy vấn (`qname`) có nằm trong `self.blocked_domains` không.
        Lưu ý:
          - `qname` từ `dnslib` thường có dấu chấm ở cuối (ví dụ: `'www.facebook.com.'`), cần `.rstrip('.')`.
          - Nếu phụ huynh chặn `'facebook.com'`, phải chặn cả `'facebook.com'` lẫn mọi tên miền con
            như `'www.facebook.com'`, `'m.facebook.com'` (kiểm tra `domain == blocked` hoặc `domain.endswith('.' + blocked)`).
        """
        # --- VIẾT CODE CỦA BẠN Ở ĐÂY ---
        return self._find_matched_blocked_domain(qname) is not None

    def _should_trigger_callback(self, clean_domain: str) -> bool:
        """
        Bộ lọc Cooldown (15 giây) chống spam sự kiện trùng lặp khi trình duyệt gửi
        nhiều gói tin DNS liên tiếp cho cùng một trang web bị chặn.
        """
        matched_root = self._find_matched_blocked_domain(clean_domain)
        cooldown_key = matched_root or clean_domain.strip().lower().rstrip(".")
        now = time.monotonic()
        with self._lock:
            last_time = self._last_blocked_time.get(cooldown_key)
            if last_time is not None and (now - last_time) < self._cooldown_seconds:
                return False
            self._last_blocked_time[cooldown_key] = now
            return True

    def _handle_dns_Packet(self, data: bytes, client_addr: tuple, sock: socket.socket):
        """
        TODO [SV2 - Tuần 2]: Phân tích gói tin DNS, chặn hoặc chuyển tiếp lên Upstream DNS.
        Các bước thực hiện:
          1. Dùng `request = DNSRecord.parse(data)` để đọc gói tin DNS của client.
          2. Lấy tên miền được hỏi: `qname = str(request.q.qname)`.
          3. Gọi `self._is_domain_blocked(qname)`:
             - Nếu BỊ CHẶN:
               + Tạo gói tin trả lời `reply = request.reply()`.
               + Nếu truy vấn là bản ghi A (`request.q.qtype == QTYPE.A`), thêm câu trả lời:
                 `reply.add_answer(RR(request.q.qname, QTYPE.A, rdata=A("0.0.0.0"), ttl=60))`
               + Gửi trả client: `sock.sendto(reply.pack(), client_addr)`.
               + Gọi callback `self.on_domain_blocked(qname, "Trang web bị giới hạn theo chính sách của phụ huynh")`.
             - Nếu HỢP LỆ (Không bị chặn):
               + Mở một UDP socket mới (`socket.AF_INET`, `socket.SOCK_DGRAM`), đặt `settimeout(3.0)`.
               + Gửi `data` tới `(self.upstream_dns, self.upstream_port)`.
               + Nhận `upstream_response, _ = upstream_sock.recvfrom(4096)`.
               + Chuyển tiếp nguyên vẹn `upstream_response` về cho `client_addr` qua `sock.sendto(...)`.
        """
        # --- VIẾT CODE CỦA BẠN Ở ĐÂY ---
        try:
            request = DNSRecord.parse(data)
            qname = str(request.q.qname)
            clean_domain = qname.strip().lower().rstrip(".")

            # 1. Đối phó DNS-over-HTTPS (F2 - Trang 7): Trả NXDOMAIN cho tên miền Canary của trình duyệt
            if self.block_doh_enabled and self._is_doh_canary_domain(clean_domain):
                reply = request.reply()
                reply.header.rcode = RCODE.NXDOMAIN
                sock.sendto(reply.pack(), client_addr)
                return

            # 2. Kiểm tra danh sách chặn (bao gồm cả điểm cuối DoH phổ biến khi `block_doh_enabled=True`)
            if self._is_domain_blocked(qname):
                reply = request.reply()
                if request.q.qtype == QTYPE.A:
                    reply.add_answer(
                        RR(request.q.qname, QTYPE.A, rdata=A("0.0.0.0"), ttl=60)
                    )
                sock.sendto(reply.pack(), client_addr)

                # Không bật popup làm phiền trẻ đối với các truy vấn ngầm tới máy chủ DoH của trình duyệt
                is_doh_probe = self.block_doh_enabled and any(
                    clean_domain == d or clean_domain.endswith("." + d)
                    for d in self.doh_endpoints
                ) and not any(
                    clean_domain == b or clean_domain.endswith("." + b)
                    for b in self.blocked_domains
                )
                if not is_doh_probe and self.on_domain_blocked and self._should_trigger_callback(clean_domain):
                    self.on_domain_blocked(
                        clean_domain,
                        "Trang web bị giới hạn theo chính sách của phụ huynh",
                    )
                return

            # 3. Cưỡng chế SafeSearch cho công cụ tìm kiếm (F2 - Trang 7 PDF)
            if self.safe_search_enabled and clean_domain in SAFESEARCH_RECORDS:
                reply = request.reply()
                if request.q.qtype == QTYPE.A:
                    reply.add_answer(
                        RR(
                            request.q.qname,
                            QTYPE.A,
                            rdata=A(SAFESEARCH_RECORDS[clean_domain]),
                            ttl=60,
                        )
                    )
                    sock.sendto(reply.pack(), client_addr)
                    return
                if request.q.qtype == QTYPE.AAAA:
                    # Trả về phản hồi IPv6 rỗng để trình duyệt dùng IPv4 SafeSearch
                    sock.sendto(reply.pack(), client_addr)
                    return

            upstream_servers = [
                (self.upstream_dns, self.upstream_port),
            ]
            if (self.upstream_dns, self.upstream_port) != ("1.1.1.1", 53):
                upstream_servers.append(("1.1.1.1", 53))

            upstream_response = None
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as upstream_sock:
                upstream_sock.settimeout(3.0)
                for up_host, up_port in upstream_servers:
                    try:
                        upstream_sock.sendto(data, (up_host, up_port))
                        upstream_response, _ = upstream_sock.recvfrom(4096)
                        if upstream_response:
                            break
                    except (socket.timeout, OSError):
                        continue

            if upstream_response:
                sock.sendto(upstream_response, client_addr)
        except Exception as e:
            logger.debug(f"[DNSProxy] Lỗi khi xử lý gói tin DNS từ {client_addr}: {e}")

    def start_background(self):
        """Khởi chạy UDP Server lắng nghe tại 127.0.0.1:53 trên một luồng riêng."""
        self._running = True
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self._sock = sock
        try:
            sock.bind((self.listen_host, self.listen_port))
        except (PermissionError, OSError) as e:
            fallback_port = 5353
            logger.warning(
                f"[DNSProxy] Không thể mở cổng {self.listen_port} ({e}). "
                f"Tự động chuyển sang cổng dự phòng {fallback_port}."
            )
            print(
                f"[DNSProxy] Cảnh báo: Không thể mở cổng {self.listen_port} ({e}). "
                f"Chuyển sang cổng dự phòng {fallback_port}."
            )
            self.listen_port = fallback_port
            sock.bind((self.listen_host, self.listen_port))

        while self._running:
            try:
                data, addr = sock.recvfrom(4096)
            except OSError:
                if not self._running:
                    break
                continue
            threading.Thread(
                target=self._handle_dns_Packet, args=(data, addr, sock), daemon=True
            ).start()

    def stop(self):
        """Dừng máy chủ UDP DNS Proxy và giải phóng socket."""
        self._running = False
        if self._sock is not None:
            try:
                self._sock.close()
            except OSError:
                pass
            self._sock = None

