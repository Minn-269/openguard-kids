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
from collections.abc import Callable

from dnslib import QTYPE, RCODE, RR, A, DNSError, DNSRecord

# Đảm bảo import được gói `shared` bất kể chạy từ thư mục nào
_ROOT_DIR = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
if _ROOT_DIR not in sys.path:
    sys.path.insert(0, _ROOT_DIR)

from shared.web_policy import hostname

from .domain_classifier import classify
from .domain_feeds import SOURCES, DomainFeeds

FAMILY_SERVERS = (("1.1.1.3", 53), ("1.0.0.3", 53))
CATEGORY_NAMES = {
    "adult": "nội dung người lớn",
    "gambling": "cờ bạc",
    "threats": "lừa đảo hoặc mã độc",
}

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
SAFESEARCH_RECORDS: dict[str, str] = {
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


def _load_default_doh_endpoints() -> list[str]:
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


DEFAULT_DOH_ENDPOINTS: list[str] = _load_default_doh_endpoints()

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
        on_domain_blocked: Callable[[str, str], None] | None = None,
        safe_search_enabled: bool = True,
        block_doh_enabled: bool = True,
        feed_directory=None,
        on_domain_warning: Callable[[str, str], None] | None = None,
    ):
        self.listen_host = listen_host
        self.listen_port = listen_port
        self.upstream_dns = upstream_dns
        self.upstream_port = upstream_port
        self.on_domain_blocked = on_domain_blocked
        self.on_domain_warning = on_domain_warning
        self.feeds = DomainFeeds(feed_directory)
        self.web_filter = {}
        self.safe_search_enabled: bool = bool(safe_search_enabled)
        self.block_doh_enabled: bool = bool(block_doh_enabled)
        self.doh_endpoints: list[str] = list(DEFAULT_DOH_ENDPOINTS)
        self.blocked_domains: list[str] = []
        self._running = False
        self._last_blocked_time: dict[str, float] = {}
        self._cooldown_seconds: float = 15.0
        self._lock = threading.Lock()
        self._sock: socket.socket | None = None

    def update_blocklist(self, domains: list[str]):
        """Cập nhật danh sách tên miền bị chặn từ Policy mới nhất."""
        self.blocked_domains = [
            d.lower().strip().strip(".") for d in domains if d and d.strip().strip(".")
        ]

    def configure_web_filter(self, options):
        settings = dict(options or {})
        settings["allowlist"] = frozenset(settings.get("allowlist", ()))
        self.web_filter = settings
        self.feeds.configure(settings)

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
        if clean in ("edu.vn", "gov.vn") or clean.endswith((".edu.vn", ".gov.vn")):
            return True
        for allowed in PERMANENT_ALLOWLIST_DOMAINS:
            allowed_clean = allowed.strip().lower().strip(".")
            if not allowed_clean:
                continue
            if clean == allowed_clean or clean.endswith("." + allowed_clean):
                return True
        return False

    def _find_matched_blocked_domain(self, domain: str) -> str | None:
        """Match a manual rule after mandatory exemptions and the DoH check."""
        for blocked in self.blocked_domains:
            if domain == blocked or domain.endswith("." + blocked):
                return blocked
        return None

    def _decision(self, domain):
        """Return action, explanation and cooldown key. Bypass only for trusted names."""
        options = self.web_filter
        if self._is_permanently_allowed(domain):
            return "allow", "", domain
        if self.block_doh_enabled and any(
            domain == d or domain.endswith("." + d) for d in self.doh_endpoints
        ):
            return "doh", "", domain
        if domain in options.get("allowlist", ()):
            return "allow", "", domain
        matched = self._find_matched_blocked_domain(domain)
        if matched:
            return "block", "Trang web bị giới hạn theo chính sách của phụ huynh", matched
        if options.get("strict"):
            return "block", "Chế độ nghiêm ngặt · Tên miền chưa được phụ huynh duyệt", domain

        labels = domain.split(".")
        suffixes = [".".join(labels[i:]) for i in range(len(labels) - 1)]
        for key in SOURCES:
            if not options.get(key):
                continue
            names = self.feeds.domains.get(key, ())
            for suffix in suffixes:
                if suffix in names:
                    return "block", "Danh sách HaGeZi · " + CATEGORY_NAMES[key], suffix
        if options.get("ai"):
            result = classify(domain)
            if result and options.get(result[0]):
                category, action = result
                return (
                    action,
                    "AI cục bộ · Tên miền có dấu hiệu " + CATEGORY_NAMES[category],
                    domain,
                )
        return "forward", "", domain

    def _is_domain_blocked(self, qname: str) -> bool:
        return self._decision(qname.strip().lower().rstrip("."))[0] in ("block", "doh")

    def _notify(self, domain, reason, key, warning=False):
        callback = self.on_domain_warning if warning else self.on_domain_blocked
        if not callback:
            return
        try:
            name = hostname(domain)
        except ValueError:
            return
        if self._should_trigger_callback(("warning:" if warning else "block:") + key):
            callback(name, reason)

    def _should_trigger_callback(self, clean_domain: str) -> bool:
        """
        Bộ lọc Cooldown (15 giây) chống spam sự kiện trùng lặp khi trình duyệt gửi
        nhiều gói tin DNS liên tiếp cho cùng một trang web bị chặn.
        """
        cooldown_key = clean_domain.strip().lower().rstrip(".")
        now = time.monotonic()
        with self._lock:
            last_time = self._last_blocked_time.get(cooldown_key)
            if last_time is not None and (now - last_time) < self._cooldown_seconds:
                return False
            if len(self._last_blocked_time) >= 4096:
                self._last_blocked_time.pop(next(iter(self._last_blocked_time)))
            self._last_blocked_time[cooldown_key] = now
            return True

    def _handle_dns_Packet(self, data: bytes, client_addr: tuple, sock: socket.socket):
        """Apply the local decision before forwarding the single DNS question."""
        try:
            request = DNSRecord.parse(data)
            if request.header.qr or len(request.questions) != 1:
                return
            qname = str(request.q.qname)
            clean_domain = qname.strip().lower().rstrip(".")

            # 1. Đối phó DNS-over-HTTPS (F2 - Trang 7): Trả NXDOMAIN cho tên miền Canary của trình duyệt
            if self.block_doh_enabled and self._is_doh_canary_domain(clean_domain):
                reply = request.reply()
                reply.header.rcode = RCODE.NXDOMAIN
                sock.sendto(reply.pack(), client_addr)
                return

            action, reason, key = self._decision(clean_domain)
            if action in ("block", "doh"):
                reply = request.reply()
                if request.q.qtype == QTYPE.A:
                    reply.add_answer(RR(request.q.qname, QTYPE.A, rdata=A("0.0.0.0"), ttl=60))
                sock.sendto(reply.pack(), client_addr)
                if action == "block":
                    self._notify(clean_domain, reason, key)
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

            family = self.web_filter.get("family_dns") and action != "allow"
            servers = (
                FAMILY_SERVERS
                if family
                else ((self.upstream_dns, self.upstream_port), ("1.1.1.1", 53))
            )
            for server in dict.fromkeys(servers):
                try:
                    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as upstream:
                        upstream.settimeout(3.0)
                        upstream.connect(server)
                        upstream.send(data)
                        response = upstream.recv(65535)
                    answer = DNSRecord.parse(response)
                    if (
                        not answer.header.qr
                        or answer.header.id != request.header.id
                        or answer.q != request.q
                        or answer.header.rcode == RCODE.SERVFAIL
                    ):
                        continue
                except (OSError, DNSError):
                    continue
                sock.sendto(response, client_addr)
                if family and any(
                    rr.rtype in (QTYPE.A, QTYPE.AAAA) and str(rr.rdata) in ("0.0.0.0", "::")
                    for rr in answer.rr
                ):
                    self._notify(
                        clean_domain, "Cloudflare Families · Phản hồi chặn từ bộ lọc DNS", key
                    )
                elif action == "warn":
                    self._notify(clean_domain, reason, key, warning=True)
                return
            # Never bypass a failed Family resolver with unfiltered DNS.
            reply = request.reply()
            reply.header.rcode = RCODE.SERVFAIL
            sock.sendto(reply.pack(), client_addr)
        except Exception as e:
            logger.debug(f"[DNSProxy] Lỗi khi xử lý gói tin DNS từ {client_addr}: {e}")

    def start_background(self):
        """Khởi chạy UDP Server lắng nghe tại 127.0.0.1:53 trên một luồng riêng."""
        self.feeds.load_cache()
        self._running = True
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self._sock = sock
        try:
            sock.bind((self.listen_host, self.listen_port))
            self.listen_port = sock.getsockname()[1]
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

        threading.Thread(target=self.feeds.run, name="ogk-feeds", daemon=True).start()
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
        self.feeds.stop()
        if self._sock is not None:
            try:
                self._sock.close()
            except OSError:
                pass
            self._sock = None
