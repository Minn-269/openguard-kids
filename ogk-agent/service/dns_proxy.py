"""
FILE: ogk-agent/service/dns_proxy.py
PHỤ TRÁCH: Sinh viên 2 (Network Lead) - Tuần 2
MỤC TIÊU: Xây dựng máy chủ DNS Proxy cục bộ lắng nghe ở cổng UDP 127.0.0.1:53 để lọc tên miền.
"""
import socket
import threading
from typing import List, Callable
from dnslib import DNSRecord, DNSHeader, RR, A, QTYPE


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
    ):
        self.listen_host = listen_host
        self.listen_port = listen_port
        self.upstream_dns = upstream_dns
        self.upstream_port = upstream_port
        self.on_domain_blocked = on_domain_blocked
        self.blocked_domains: List[str] = []
        self._running = False

    def update_blocklist(self, domains: List[str]):
        """Cập nhật danh sách tên miền bị chặn từ Policy mới nhất."""
        self.blocked_domains = [d.lower().strip().lstrip(".") for d in domains]

    def _is_domain_blocked(self, qname: str) -> bool:
        """
        TODO [SV2 - Tuần 2]: Kiểm tra tên miền truy vấn (`qname`) có nằm trong `self.blocked_domains` không.
        Lưu ý:
          - `qname` từ `dnslib` thường có dấu chấm ở cuối (ví dụ: `'www.facebook.com.'`), cần `.rstrip('.')`.
          - Nếu phụ huynh chặn `'facebook.com'`, phải chặn cả `'facebook.com'` lẫn mọi tên miền con
            như `'www.facebook.com'`, `'m.facebook.com'` (kiểm tra `domain == blocked` hoặc `domain.endswith('.' + blocked)`).
        """
        # --- VIẾT CODE CỦA BẠN Ở ĐÂY ---
        return False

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
        pass

    def start_background(self):
        """Khởi chạy UDP Server lắng nghe tại 127.0.0.1:53 trên một luồng riêng."""
        self._running = True
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        sock.bind((self.listen_host, self.listen_port))
        while self._running:
            data, addr = sock.recvfrom(4096)
            threading.Thread(
                target=self._handle_dns_Packet, args=(data, addr, sock), daemon=True
            ).start()
