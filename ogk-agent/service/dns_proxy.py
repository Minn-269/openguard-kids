"""
FILE: ogk-agent/service/dns_proxy.py
PHỤ TRÁCH: Sinh viên 2 (Network Lead) - Tuần 2 & Giai đoạn 5
MỤC TIÊU: Máy chủ DNS Proxy cục bộ đa giao thức (UDP + TCP trên 127.0.0.1:53 & [::1]:53)
          kèm ThreadPool giới hạn luồng, tự động phát hiện DNS Router/Captive Portal,
          dự phòng DoH (RFC 8484) khi mạng chặn UDP/53, miễn chặn hạ tầng NCSI/OCSP,
          SafeSearch chống rò rỉ bản ghi HTTPS (type 65) và chế độ tạm nhả lọc khi Fail-Open / F5.
"""

from collections.abc import Callable
from concurrent.futures import ThreadPoolExecutor
import ipaddress
import json
import logging
import os
import socket
import struct
import sys
import threading
import time
from urllib.parse import urlparse

from dnslib import QTYPE, RCODE, RR, A, DNSError, DNSRecord
import httpx

# Đảm bảo import được gói `shared` bất kể chạy từ thư mục nào
_ROOT_DIR = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
if _ROOT_DIR not in sys.path:
    sys.path.insert(0, _ROOT_DIR)

from shared.web_policy import hostname

try:
    from .domain_classifier import classify
    from .domain_feeds import SOURCES, DomainFeeds
    from .network_guard import discover_active_router_dns_servers
except ImportError:
    from service.domain_classifier import classify
    from service.domain_feeds import SOURCES, DomainFeeds
    from service.network_guard import discover_active_router_dns_servers

FAMILY_SERVERS = (("1.1.1.3", 53), ("1.0.0.3", 53))
FAMILY_DOH_URLS = ("https://1.1.1.3/dns-query", "https://1.0.0.3/dns-query")
STANDARD_DOH_URLS = ("https://1.1.1.1/dns-query", "https://1.0.0.1/dns-query")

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

# Các tên miền hạ tầng thiết yếu của hệ điều hành & trình duyệt (Windows NCSI, Captive Portal,
# đồng bộ giờ NTP và kiểm tra thu hồi chứng chỉ TLS OCSP/CRL) để khi bật `strict=True`,
# Windows không báo nhầm "No Internet" và trình duyệt không bị treo kiểm tra chứng chỉ HTTPS.
INFRASTRUCTURE_ALLOWLIST_DOMAINS = (
    "msftconnecttest.com",
    "msftncsi.com",
    "connectivitycheck.gstatic.com",
    "detectportal.firefox.com",
    "captive.apple.com",
    "time.windows.com",
    "ctldl.windowsupdate.com",
    "ocsp.digicert.com",
    "crl3.digicert.com",
    "crl4.digicert.com",
    "ocsp.sectigo.com",
    "crl.sectigo.com",
    "ocsp.pki.goog",
    "crl.pki.goog",
    "lencr.org",
)

_CAPTIVE_PORTAL_PROBES = (
    "msftconnecttest.com",
    "msftncsi.com",
    "connectivitycheck.gstatic.com",
    "detectportal.firefox.com",
    "captive.apple.com",
)

_LAN_LOCAL_SUFFIXES = (
    ".local",
    ".lan",
    ".home",
    ".home.arpa",
    ".internal",
    ".intranet",
    ".corp",
    ".localdomain",
)

_COMMON_ROUTER_DOMAINS = (
    "tplinkwifi.net",
    "tplinkrepeater.net",
    "tplinklogin.net",
    "router.asus.com",
    "mywifiext.net",
    "routerlogin.net",
)

# Bảng ánh xạ cưỡng chế SafeSearch (F2 - Trang 7 PDF)
SAFESEARCH_RECORDS: dict[str, str] = {
    "google.com": "216.239.38.120",
    "www.google.com": "216.239.38.120",
    "google.com.vn": "216.239.38.120",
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

_BLOCKED_TTL_SECONDS = 10
_MAX_DNS_WORKERS = 64
_SYSTEM_DNS_REFRESH_SECONDS = 30.0
_UPSTREAM_PENALTY_SECONDS = 45.0
_UDP_BLOCKED_COOLDOWN_SECONDS = 60.0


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


def _recv_exact(conn: socket.socket, length: int) -> bytes | None:
    """Đọc đủ `length` byte từ kết nối TCP DNS; trả `None` nếu client đóng kết nối sớm."""
    buf = bytearray()
    while len(buf) < length:
        chunk = conn.recv(length - len(buf))
        if not chunk:
            return None
        buf.extend(chunk)
    return bytes(buf)


class LocalDNSProxy:
    """
    Máy chủ DNS Proxy cục bộ trên máy trẻ:
      - Lắng nghe đồng thời UDP & TCP trên `127.0.0.1:53` (và `[::1]:53` nếu hệ điều hành bật IPv6).
      - Chặn tên miền vi phạm bằng bản ghi `A 0.0.0.0` (TTL ngắn 10s để mở khóa tức thời),
        cưỡng chế SafeSearch (chặn rò rỉ cả bản ghi `HTTPS` type 65), và xử lý Canary DoH.
      - Tự động phát hiện DNS của Router/DHCP để phân giải tên miền LAN & Captive Portal Wi-Fi,
        kèm dự phòng DoH (RFC 8484) nếu mạng trường học/công cộng chặn cổng UDP/53 ra ngoài.
      - Tự động nhả lọc (`filtering_paused=True`) khi kích hoạt Fail-Open > 7 ngày hoặc Anti-Stalkerware F5.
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
        self.requested_port = listen_port
        self.using_fallback_port: bool = False
        self.ipv6_enabled: bool = False
        self.started_event = threading.Event()

        self.upstream_dns = upstream_dns
        self.upstream_port = upstream_port
        self.on_domain_blocked = on_domain_blocked
        self.on_domain_warning = on_domain_warning
        self.feeds = DomainFeeds(feed_directory)
        self.web_filter: dict = {}
        self.safe_search_enabled: bool = bool(safe_search_enabled)
        self.block_doh_enabled: bool = bool(block_doh_enabled)
        self.filtering_paused: bool = False
        self.doh_endpoints: list[str] = list(DEFAULT_DOH_ENDPOINTS)
        self.blocked_domains: list[str] = []

        self._running = False
        self._last_blocked_time: dict[str, float] = {}
        self._cooldown_seconds: float = 15.0
        self._lock = threading.Lock()
        self._sock: socket.socket | None = None
        self._extra_sockets: list[socket.socket] = []
        self._executor: ThreadPoolExecutor | None = None

        self._system_dns_servers: list[tuple[str, int]] = []
        self._system_dns_updated_mono: float = 0.0
        self._upstream_failures: dict[tuple[str, int], float] = {}
        self._server_hostname: str | None = None
        self._doh_client: httpx.Client | None = None
        self._udp_blocked_until: dict[str, float] = {}

    def set_server_url(self, server_url: str | None) -> None:
        """
        Ghi nhận tên miền của chính `OGK-Server` (nếu cấu hình bằng hostname thay vì IP)
        để luôn miễn chặn dưới chế độ `strict=True`, tránh Agent tự cắt đứt liên lạc với Server.
        """
        if not server_url:
            self._server_hostname = None
            return
        try:
            host = (urlparse(str(server_url).strip()).hostname or "").strip().lower().rstrip(".")
        except ValueError:
            host = ""
        if not host or host == "localhost":
            self._server_hostname = None
            return
        try:
            ipaddress.ip_address(host)
            self._server_hostname = None
        except ValueError:
            self._server_hostname = host

    def update_blocklist(self, domains: list[str]):
        """Cập nhật danh sách tên miền bị chặn từ Policy mới nhất."""
        self.blocked_domains = [
            d.lower().strip().strip(".") for d in domains if d and d.strip().strip(".")
        ]

    def configure_web_filter(self, options):
        settings = dict(options or {})
        settings["allowlist"] = frozenset(
            str(d).strip().lower().strip(".") for d in settings.get("allowlist", ()) if d
        )
        self.web_filter = settings
        self.feeds.configure(settings)

    def set_safe_search(self, enabled: bool):
        """Bật/tắt chế độ cưỡng chế SafeSearch cho công cụ tìm kiếm (Google, Bing)."""
        self.safe_search_enabled = bool(enabled)

    def set_block_doh(self, enabled: bool):
        """Bật/tắt chế độ đối phó DNS-over-HTTPS (chặn DoH endpoints & trả NXDOMAIN cho Canary)."""
        self.block_doh_enabled = bool(enabled)

    def set_filtering_paused(self, paused: bool):
        """
        Tạm nhả bộ lọc DNS (chỉ chuyển tiếp thuần túy) khi kích hoạt Anti-Stalkerware F5
        hoặc khi hết hạn chính sách ngoại tuyến quá 7 ngày (FAIL_OPEN_WITH_DEFAULT_QUOTA - F4).
        """
        self.filtering_paused = bool(paused)

    def _is_doh_canary_domain(self, domain: str) -> bool:
        """Kiểm tra tên miền có phải là Canary Domain dò DoH / Private Relay hay không."""
        clean = domain.strip().lower().rstrip(".")
        if not clean:
            return False
        if clean in self.web_filter.get("allowlist", ()):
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

    def _is_infrastructure_essential(self, domain: str) -> bool:
        """
        Miễn chặn các tên miền hạ tầng mạng thiết yếu của hệ điều hành (NCSI, Captive Portal,
        NTP time sync, TLS OCSP/CRL), tên miền chính `OGK-Server` và nguồn tải feed `cdn.jsdelivr.net`.
        """
        clean = domain.strip().lower().rstrip(".")
        if not clean:
            return False
        if self._server_hostname and (
            clean == self._server_hostname or clean.endswith("." + self._server_hostname)
        ):
            return True
        for infra in INFRASTRUCTURE_ALLOWLIST_DOMAINS:
            if clean == infra or clean.endswith("." + infra):
                return True
        if (
            clean == "cdn.jsdelivr.net"
            and self.web_filter.get("auto_update")
            and not self.web_filter.get("strict")
        ):
            return True
        return False

    @staticmethod
    def _is_private_reverse_dns(clean: str) -> bool:
        """Nhận diện truy vấn phân giải ngược (PTR) cho dải IP nội bộ RFC1918 / loopback / ULA."""
        if clean.endswith(".in-addr.arpa"):
            if clean.endswith(
                (".168.192.in-addr.arpa", ".10.in-addr.arpa", ".127.in-addr.arpa", ".254.169.in-addr.arpa")
            ):
                return True
            for second_octet in range(16, 32):
                if clean.endswith(f".{second_octet}.172.in-addr.arpa"):
                    return True
        if clean.endswith(".ip6.arpa"):
            if clean == (
                "1.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.ip6.arpa"
            ) or clean.endswith(
                (
                    ".8.e.f.ip6.arpa",
                    ".9.e.f.ip6.arpa",
                    ".a.e.f.ip6.arpa",
                    ".b.e.f.ip6.arpa",
                    ".c.f.ip6.arpa",
                    ".d.f.ip6.arpa",
                )
            ):
                return True
        return False

    @classmethod
    def _is_local_lan_or_ptr(cls, domain: str) -> bool:
        """Nhận diện tên miền nội bộ LAN (`localhost`, tên đơn nhãn, `.local`/`.lan`, PTR private)."""
        clean = domain.strip().lower().rstrip(".")
        if not clean:
            return False
        if clean == "localhost" or "." not in clean or clean.endswith(_LAN_LOCAL_SUFFIXES):
            return True
        return cls._is_private_reverse_dns(clean)

    @classmethod
    def _is_lan_or_portal_domain(cls, domain: str) -> bool:
        """Nhận diện tên miền nội bộ LAN, địa chỉ PTR private hoặc probe đăng nhập Captive Portal."""
        clean = domain.strip().lower().rstrip(".")
        if not clean:
            return False
        if cls._is_local_lan_or_ptr(clean):
            return True
        if clean in _COMMON_ROUTER_DOMAINS:
            return True
        for probe in _CAPTIVE_PORTAL_PROBES:
            if clean == probe or clean.endswith("." + probe):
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
        if self.filtering_paused:
            return "forward", "", domain

        options = self.web_filter
        if self._is_permanently_allowed(domain) or self._is_infrastructure_essential(domain):
            return "allow", "", domain
        if domain in options.get("allowlist", ()):
            return "allow", "", domain
        if self.block_doh_enabled and any(
            domain == d or domain.endswith("." + d) for d in self.doh_endpoints
        ):
            return "doh", "", domain
        matched = self._find_matched_blocked_domain(domain)
        if matched:
            return "block", "Trang web bị giới hạn theo chính sách của phụ huynh", matched
        if self._is_local_lan_or_ptr(domain):
            return "allow", "", domain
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

    def _get_system_dns_servers(self) -> list[tuple[str, int]]:
        """Lấy danh sách DNS Router/DHCP đang hoạt động (cache 30s, chỉ bật khi proxy đang chạy nền)."""
        if not self._running or self.upstream_dns in ("127.0.0.1", "::1", "localhost"):
            return []
        now = time.monotonic()
        if (
            self._system_dns_updated_mono == 0.0
            or (now - self._system_dns_updated_mono) >= _SYSTEM_DNS_REFRESH_SECONDS
        ):
            with self._lock:
                if (
                    self._system_dns_updated_mono == 0.0
                    or (now - self._system_dns_updated_mono) >= _SYSTEM_DNS_REFRESH_SECONDS
                ):
                    self._system_dns_servers = discover_active_router_dns_servers()
                    self._system_dns_updated_mono = now
        return list(self._system_dns_servers)

    def _mark_upstream_result(self, server: tuple[str, int], ok: bool) -> None:
        with self._lock:
            if ok:
                self._upstream_failures.pop(server, None)
            else:
                self._upstream_failures[server] = time.monotonic()

    def _order_by_health(self, servers: list[tuple[str, int]]) -> list[tuple[str, int]]:
        if not self._running or len(servers) <= 1:
            return servers
        now = time.monotonic()
        healthy: list[tuple[str, int]] = []
        penalized: list[tuple[str, int]] = []
        with self._lock:
            for srv in servers:
                failed_at = self._upstream_failures.get(srv)
                if failed_at is not None and (now - failed_at) < _UPSTREAM_PENALTY_SECONDS:
                    penalized.append(srv)
                else:
                    healthy.append(srv)
        return healthy + penalized

    def _select_upstream_servers(self, clean_domain: str, family: bool) -> list[tuple[str, int]]:
        """Xác định thứ tự máy chủ DNS đích tối ưu cho từng loại tên miền."""
        sys_dns = self._get_system_dns_servers()
        is_local = self._is_lan_or_portal_domain(clean_domain)

        if is_local and sys_dns:
            base = list(sys_dns)
            if not family:
                base.extend([(self.upstream_dns, self.upstream_port), ("1.1.1.1", 53)])
            return list(dict.fromkeys(base))

        if family:
            return list(dict.fromkeys(FAMILY_SERVERS))

        if self.upstream_dns in ("127.0.0.1", "::1", "localhost"):
            # Tôn trọng máy chủ phân giải cục bộ giả lập trong các bài kiểm thử / benchmark
            return [(self.upstream_dns, self.upstream_port)]

        candidates = list(
            dict.fromkeys([(self.upstream_dns, self.upstream_port), ("1.1.1.1", 53), *sys_dns])
        )
        return self._order_by_health(candidates)

    @staticmethod
    def _query_upstream_tcp(
        server: tuple[str, int], data: bytes, timeout: float = 3.0
    ) -> bytes | None:
        """Truy vấn DNS qua TCP (khung 2-byte big-endian length theo RFC 1035) khi gói UDP bị cờ TC."""
        try:
            with socket.create_connection(server, timeout=timeout) as tcp_sock:
                tcp_sock.settimeout(timeout)
                framed = struct.pack("!H", len(data)) + data
                tcp_sock.sendall(framed)
                hdr = _recv_exact(tcp_sock, 2)
                if not hdr:
                    return None
                resp_len = struct.unpack("!H", hdr)[0]
                if resp_len < 12 or resp_len > 65535:
                    return None
                return _recv_exact(tcp_sock, resp_len)
        except OSError:
            return None

    def _get_doh_client(self) -> httpx.Client:
        """Dùng chung một pool kết nối HTTPS keep-alive cho DoH RFC 8484 để giảm độ trễ bắt tay TLS."""
        client = self._doh_client
        if client is not None and not client.is_closed:
            return client
        with self._lock:
            if self._doh_client is None or self._doh_client.is_closed:
                self._doh_client = httpx.Client(
                    timeout=3.0,
                    follow_redirects=False,
                    trust_env=False,
                    limits=httpx.Limits(max_connections=32, max_keepalive_connections=16),
                )
            return self._doh_client

    def _query_upstream_doh_rfc8484(
        self, urls: tuple[str, ...], data: bytes, request: DNSRecord
    ) -> tuple[bytes, DNSRecord] | None:
        """
        Dự phòng DNS-over-HTTPS chuẩn RFC 8484 bằng IP trực tiếp (`https://1.1.1.3/dns-query` hoặc
        `https://1.1.1.1/dns-query`) khi mạng trường học / Wi-Fi công cộng chặn toàn bộ cổng UDP/53.
        """
        headers = {
            "Content-Type": "application/dns-message",
            "Accept": "application/dns-message",
        }
        client = self._get_doh_client()
        for url in urls:
            try:
                resp = client.post(url, content=data, headers=headers)
                if resp.status_code != 200 or not resp.content:
                    continue
                answer = DNSRecord.parse(resp.content)
                if (
                    not answer.header.qr
                    or answer.header.id != request.header.id
                    or answer.q != request.q
                    or answer.header.rcode == RCODE.SERVFAIL
                ):
                    continue
                return resp.content, answer
            except (httpx.HTTPError, OSError, DNSError):
                continue
        return None

    def _finalize_upstream_answer(
        self,
        response: bytes,
        answer: DNSRecord,
        clean_domain: str,
        family: bool,
        action: str,
        reason: str,
        key: str,
    ) -> bytes:
        if family and any(
            rr.rtype in (QTYPE.A, QTYPE.AAAA) and str(rr.rdata) in ("0.0.0.0", "::")
            for rr in answer.rr
        ):
            self._notify(
                clean_domain, "Cloudflare Families · Phản hồi chặn từ bộ lọc DNS", key
            )
        elif action == "warn":
            self._notify(clean_domain, reason, key, warning=True)
        return response

    def _build_dns_response(self, data: bytes, via_tcp: bool = False) -> bytes | None:
        """Xử lý gói truy vấn DNS và trả về mảng byte phản hồi (dùng chung cho cả UDP và TCP)."""
        request = DNSRecord.parse(data)
        if request.header.qr or len(request.questions) != 1:
            return None
        qname = str(request.q.qname)
        clean_domain = qname.strip().lower().rstrip(".")

        # 1. Đối phó DNS-over-HTTPS (F2 - Trang 7): Trả NXDOMAIN cho tên miền Canary của trình duyệt
        if (
            not self.filtering_paused
            and self.block_doh_enabled
            and self._is_doh_canary_domain(clean_domain)
        ):
            reply = request.reply()
            reply.header.rcode = RCODE.NXDOMAIN
            return reply.pack()

        # 2. Đánh giá chính sách lọc đa lớp
        action, reason, key = self._decision(clean_domain)
        if action in ("block", "doh"):
            reply = request.reply()
            if request.q.qtype == QTYPE.A:
                reply.add_answer(
                    RR(request.q.qname, QTYPE.A, rdata=A("0.0.0.0"), ttl=_BLOCKED_TTL_SECONDS)
                )
            packed = reply.pack()
            if action == "block":
                self._notify(clean_domain, reason, key)
            return packed

        # 3. Cưỡng chế SafeSearch cho công cụ tìm kiếm (F2 - Trang 7 PDF)
        #    Chặn rò rỉ cả bản ghi AAAA lẫn HTTPS/SVCB (type 65/64) để trình duyệt không kết nối
        #    theo ipv4hint/ipv6hint gốc từ upstream gây mất SafeSearch hoặc treo ECH.
        if (
            not self.filtering_paused
            and self.safe_search_enabled
            and clean_domain in SAFESEARCH_RECORDS
        ):
            reply = request.reply()
            if request.q.qtype in (QTYPE.A, QTYPE.ANY):
                reply.add_answer(
                    RR(
                        request.q.qname,
                        QTYPE.A,
                        rdata=A(SAFESEARCH_RECORDS[clean_domain]),
                        ttl=60,
                    )
                )
            return reply.pack()

        # 4. Chuyển tiếp truy vấn hợp lệ lên Upstream DNS (UDP -> TCP nếu Truncated -> DoH nếu UDP/53 bị chặn)
        family = (
            not self.filtering_paused
            and bool(self.web_filter.get("family_dns"))
            and action != "allow"
        )
        can_use_doh = self._running and self.upstream_dns not in ("127.0.0.1", "::1", "localhost")
        is_local = self._is_lan_or_portal_domain(clean_domain)
        mode_key = "family" if family else "standard"
        doh_urls = FAMILY_DOH_URLS if family else STANDARD_DOH_URLS

        # Circuit breaker: nếu mạng hiện tại vừa được xác nhận chặn UDP/53 ra ngoài,
        # chuyển thẳng sang DoH keep-alive (~25ms) trong 60s thay vì chờ timeout UDP 3-6s mỗi truy vấn.
        if can_use_doh and not is_local:
            with self._lock:
                udp_blocked_until = self._udp_blocked_until.get(mode_key, 0.0)
            if udp_blocked_until > time.monotonic():
                doh_fast = self._query_upstream_doh_rfc8484(doh_urls, data, request)
                if doh_fast is not None:
                    response, answer = doh_fast
                    return self._finalize_upstream_answer(
                        response, answer, clean_domain, family, action, reason, key
                    )
                with self._lock:
                    self._udp_blocked_until.pop(mode_key, None)

        servers = self._select_upstream_servers(clean_domain, family=family)
        timeout_sec = 1.5 if can_use_doh else 3.0

        for server in servers:
            try:
                with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as upstream:
                    upstream.settimeout(timeout_sec)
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
                    self._mark_upstream_result(server, ok=False)
                    continue

                # Nếu gói trả lời UDP bị cắt ngắn (cờ TC=1), tự động lấy bản đầy đủ qua TCP/53
                if getattr(answer.header, "tc", 0):
                    tcp_resp = self._query_upstream_tcp(server, data, timeout=timeout_sec)
                    if tcp_resp:
                        try:
                            tcp_ans = DNSRecord.parse(tcp_resp)
                            if (
                                tcp_ans.header.qr
                                and tcp_ans.header.id == request.header.id
                                and tcp_ans.q == request.q
                                and tcp_ans.header.rcode != RCODE.SERVFAIL
                            ):
                                if via_tcp or len(tcp_resp) <= 4096:
                                    response = tcp_resp
                                    answer = tcp_ans
                        except DNSError:
                            pass

                self._mark_upstream_result(server, ok=True)
                if can_use_doh and not is_local:
                    with self._lock:
                        self._udp_blocked_until.pop(mode_key, None)
            except (OSError, DNSError):
                self._mark_upstream_result(server, ok=False)
                continue

            return self._finalize_upstream_answer(
                response, answer, clean_domain, family, action, reason, key
            )

        # Dự phòng qua HTTPS (RFC 8484) khi chạy thực tế trên mạng trường học / Wi-Fi chặn cổng UDP/53
        # (Khi bật Family DNS chỉ dự phòng sang DoH của chính Cloudflare Families 1.1.1.3 để giữ bộ lọc).
        if can_use_doh:
            doh_hit = self._query_upstream_doh_rfc8484(doh_urls, data, request)
            if doh_hit is not None:
                if not is_local:
                    with self._lock:
                        self._udp_blocked_until[mode_key] = (
                            time.monotonic() + _UDP_BLOCKED_COOLDOWN_SECONDS
                        )
                response, answer = doh_hit
                return self._finalize_upstream_answer(
                    response, answer, clean_domain, family, action, reason, key
                )

        # Never bypass a failed Family resolver with unfiltered DNS.
        reply = request.reply()
        reply.header.rcode = RCODE.SERVFAIL
        return reply.pack()

    def _handle_dns_Packet(self, data: bytes, client_addr: tuple, sock: socket.socket):
        """Apply the local decision before forwarding the single DNS question (UDP)."""
        try:
            response = self._build_dns_response(data, via_tcp=False)
            if response:
                sock.sendto(response, client_addr)
        except Exception as e:
            logger.debug(f"[DNSProxy] Lỗi khi xử lý gói tin UDP DNS từ {client_addr}: {e}")

    def _handle_tcp_client(self, conn: socket.socket, client_addr: tuple):
        """Xử lý kết nối DNS qua TCP (hỗ trợ bản ghi lớn > 512 byte, DNSSEC và nhiều truy vấn trên 1 kết nối)."""
        try:
            conn.settimeout(3.0)
            while self._running:
                hdr = _recv_exact(conn, 2)
                if not hdr:
                    break
                msg_len = struct.unpack("!H", hdr)[0]
                if msg_len < 12 or msg_len > 65535:
                    break
                data = _recv_exact(conn, msg_len)
                if not data:
                    break
                response = self._build_dns_response(data, via_tcp=True)
                if response:
                    conn.sendall(struct.pack("!H", len(response)) + response)
        except Exception as e:
            logger.debug(f"[DNSProxy] Lỗi khi xử lý kết nối TCP DNS từ {client_addr}: {e}")
        finally:
            try:
                conn.close()
            except OSError:
                pass

    def _submit_worker(self, fn: Callable, *args):
        executor = self._executor
        if executor is not None and self._running:
            try:
                executor.submit(fn, *args)
                return
            except RuntimeError:
                pass
        fn(*args)

    def _udp_listener_loop(self, udp_sock: socket.socket):
        while self._running:
            try:
                data, addr = udp_sock.recvfrom(4096)
            except OSError:
                if not self._running:
                    break
                continue
            self._submit_worker(self._handle_dns_Packet, data, addr, udp_sock)

    def _tcp_listener_loop(self, tcp_sock: socket.socket):
        while self._running:
            try:
                conn, addr = tcp_sock.accept()
            except TimeoutError:
                continue
            except OSError:
                if not self._running:
                    break
                continue
            self._submit_worker(self._handle_tcp_client, conn, addr)

    def _start_optional_listeners(self):
        """Mở bổ sung TCP/53 (IPv4) và UDP+TCP trên IPv6 loopback `[::1]` nếu khả dụng."""
        # 1. TCP IPv4 trên cùng địa chỉ & cổng với UDP
        try:
            tcp4 = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            tcp4.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            tcp4.bind((self.listen_host, self.listen_port))
            tcp4.listen(32)
            tcp4.settimeout(1.0)
            self._extra_sockets.append(tcp4)
            threading.Thread(
                target=self._tcp_listener_loop,
                args=(tcp4,),
                name="ogk-dns-tcp4",
                daemon=True,
            ).start()
        except OSError as exc:
            logger.debug(f"[DNSProxy] Bỏ qua listener TCP IPv4 trên cổng {self.listen_port}: {exc}")

        # 2. UDP & TCP IPv6 trên `::1` khi lắng nghe loopback `127.0.0.1`
        if self.listen_host == "127.0.0.1" and getattr(socket, "has_ipv6", False):
            try:
                udp6 = socket.socket(socket.AF_INET6, socket.SOCK_DGRAM)
                udp6.bind(("::1", self.listen_port))
                self._extra_sockets.append(udp6)
                self.ipv6_enabled = True
                threading.Thread(
                    target=self._udp_listener_loop,
                    args=(udp6,),
                    name="ogk-dns-udp6",
                    daemon=True,
                ).start()
            except OSError as exc:
                self.ipv6_enabled = False
                logger.debug(
                    f"[DNSProxy] Bỏ qua listener UDP IPv6 [::1]:{self.listen_port}: {exc}"
                )

            if self.ipv6_enabled:
                try:
                    tcp6 = socket.socket(socket.AF_INET6, socket.SOCK_STREAM)
                    tcp6.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
                    tcp6.bind(("::1", self.listen_port))
                    tcp6.listen(32)
                    tcp6.settimeout(1.0)
                    self._extra_sockets.append(tcp6)
                    threading.Thread(
                        target=self._tcp_listener_loop,
                        args=(tcp6,),
                        name="ogk-dns-tcp6",
                        daemon=True,
                    ).start()
                except OSError as exc:
                    logger.debug(
                        f"[DNSProxy] Bỏ qua listener TCP IPv6 [::1]:{self.listen_port}: {exc}"
                    )

    def start_background(self):
        """Khởi chạy DNS Server (UDP + TCP, IPv4 + IPv6 loopback) kèm ThreadPool giới hạn luồng."""
        self.feeds.load_cache()
        self._running = True
        self.using_fallback_port = False
        self.ipv6_enabled = False
        self.requested_port = self.listen_port
        self._executor = ThreadPoolExecutor(
            max_workers=_MAX_DNS_WORKERS, thread_name_prefix="ogk-dns"
        )

        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self._sock = sock
        try:
            sock.bind((self.listen_host, self.listen_port))
            self.listen_port = sock.getsockname()[1]
        except (PermissionError, OSError) as e:
            fallback_port = 5353
            self.using_fallback_port = True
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

        self._get_system_dns_servers()
        self._start_optional_listeners()
        self.started_event.set()

        threading.Thread(target=self.feeds.run, name="ogk-feeds", daemon=True).start()
        self._udp_listener_loop(sock)

    def stop(self):
        """Dừng máy chủ DNS Proxy, đóng toàn bộ socket UDP/TCP và giải phóng ThreadPool."""
        self._running = False
        self.started_event.clear()
        self.feeds.stop()

        if self._sock is not None:
            try:
                self._sock.close()
            except OSError:
                pass
            self._sock = None

        for extra_sock in list(self._extra_sockets):
            try:
                extra_sock.close()
            except OSError:
                pass
        self._extra_sockets.clear()

        if self._doh_client is not None:
            try:
                self._doh_client.close()
            except Exception:
                pass
            self._doh_client = None

        if self._executor is not None:
            try:
                self._executor.shutdown(wait=False, cancel_futures=True)
            except Exception:
                pass
            self._executor = None
