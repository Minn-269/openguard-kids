# Báo Cáo Kỹ Thuật Mạng — Phụ Lục M1, M2 & M6 (OpenGuard Kids)

- **Học phần:** Đồ án Ứng dụng Quản lý Sử dụng Máy tính Trẻ em theo Hướng Minh bạch & Hai chiều
- **Phụ trách chuyên đề M1, M2, M6:** Minh Nhật (Network & Sync Lead)
- **Các mô-đun mã nguồn đối chiếu:**
  - `ogk-agent/service/dns_proxy.py` (`LocalDNSProxy`)
  - `ogk-agent/service/sync_client.py` (`AgentSyncClient`)
  - `ogk-agent/service/screentime_counter.py` (`ScreenTimeCounter`)
  - `ogk-server/api/enroll.py` & `ogk-server/api/events.py`

---

## M1. Phân Tích Luồng Gói Tin DNS & Thực Nghiệm Bắt Gói Tin (Wireshark)

### 1.1. Kiến trúc tổng thể và sơ đồ tuần tự luồng gói tin DNS

Trên máy tính Windows của trẻ, thay vì can thiệp sâu vào nhân hệ điều hành hoặc cài đặt chứng chỉ gốc giải mã lưu lượng HTTPS (vi phạm nguyên tắc tối thiểu dữ liệu **NT2**), OpenGuard Kids triển khai máy chủ phân giải cục bộ **`LocalDNSProxy`** lắng nghe trên giao thức **UDP tại địa chỉ vòng lặp `127.0.0.1:53`** (tự động chuyển dự phòng sang `127.0.0.1:5353` trong môi trường phát triển không có quyền Administrator).

```mermaid
sequenceDiagram
    autonumber
    participant Browser as Trình duyệt (Chrome/Edge/Firefox)
    participant Stub as OS DNS Stub Resolver
    participant Proxy as LocalDNSProxy (127.0.0.1:53)
    participant Upstream as Upstream DNS (8.8.8.8 / 1.1.1.1)
    participant Enforcer as PolicyEnforcer & Tray UI

    Browser->>Stub: Truy vấn tên miền (VD: use-application-dns.net / domain)
    Stub->>Proxy: Gói tin UDP DNS Query (QNAME, QTYPE=A/AAAA)

    alt Nhánh 1: Tên miền Canary dò DoH (use-application-dns.net, mask.icloud.com)
        Proxy-->>Stub: DNS Response (RCODE = 3 NXDOMAIN, ANCOUNT = 0)
        Stub-->>Browser: Báo hiệu mạng quản trị không dùng DoH -> Trình duyệt tự tắt DoH
    else Nhánh 2: Tên miền miễn chặn vĩnh viễn NT6 (.edu.vn, .gov.vn, tongdai111.vn)
        Proxy->>Upstream: Chuyển tiếp nguyên gói UDP DNS Query
        Upstream-->>Proxy: DNS Response (IP thật của cổng trường học / Tổng đài 111)
        Proxy-->>Stub: Chuyển tiếp nguyên vẹn DNS Response
        Stub-->>Browser: Kết nối bình thường (Ưu tiên an toàn tuyệt đối NT6)
    else Nhánh 3: Tên miền nằm trong Blacklist hoặc DoH Endpoint (dns.google, ...)
        Proxy-->>Stub: DNS Sinkhole Response (RCODE = 0 NOERROR, A = 0.0.0.0, TTL = 60s)
        Stub-->>Browser: Kết nối bị từ chối ngay ở bước phân giải tên miền
        opt Không phải truy vấn ngầm DoH & qua bộ lọc Cooldown 15s
            Proxy->>Enforcer: Callback on_domain_blocked(domain, reason)
            Enforcer->>Enforcer: Ghi hàng đợi SQLite + Hiển thị thông báo minh bạch & nút Khiếu nại (NT3)
        end
    else Nhánh 4: Công cụ tìm kiếm khi bật SafeSearch (google.com, bing.com)
        Proxy-->>Stub: DNS Response ép IP SafeSearch (216.239.38.120 / 204.79.197.220, TTL = 60s)
        Stub-->>Browser: Thiết lập kết nối TLS tới máy chủ SafeSearch chính chủ
    else Nhánh 5: Tên miền hợp lệ thông thường
        Proxy->>Upstream: UDP Forward tới 8.8.8.8:53 (timeout 3.0s, dự phòng 1.1.1.1:53)
        Upstream-->>Proxy: DNS Response chuẩn
        Proxy-->>Stub: Trả nguyên gói UDP phản hồi về Client
        Stub-->>Browser: Truy cập Internet bình thường
    end
```

### 1.2. Thứ tự ưu tiên xử lý gói tin trong `LocalDNSProxy._handle_dns_Packet()`

Mỗi gói tin UDP tối đa `4096 bytes` đi vào cổng `127.0.0.1:53` được phân tích bằng `dnslib.DNSRecord.parse(data)` trên một luồng xử lý riêng (`daemon=True`) theo **5 bước ưu tiên nghiêm ngặt**:

1. **Bước 1 — Đối phó DNS-over-HTTPS bằng Canary Domain (`RCODE.NXDOMAIN`):**
   - Các trình duyệt hiện đại (như Mozilla Firefox hay cơ chế iCloud Private Relay của Apple) tự động gửi truy vấn thăm dò tới tên miền báo hiệu (`use-application-dns.net`, `mask.icloud.com`, `mask-h2.icloud.com`).
   - Theo đặc tả kỹ thuật của Mozilla, nếu máy chủ DNS cục bộ trả về mã lỗi **`NXDOMAIN` (`RCODE = 3`)**, trình duyệt hiểu rằng mạng đang có chính sách kiểm soát nội dung hợp pháp của phụ huynh/quản trị viên và **tự động tắt chế độ DoH mặc định**, quay về sử dụng DNS hệ thống.
2. **Bước 2 — Bảo vệ Danh sách Miễn chặn Vĩnh viễn (**NT6**):**
   - Trước khi xét bất kỳ danh sách đen nào, hàm `_is_permanently_allowed()` kiểm tra hậu tố `.edu.vn`, `.gov.vn` và danh sách cứng `PERMANENT_ALLOWLIST_DOMAINS` (`tongdai111.vn`, `baovetreem.gov.vn`, `moet.gov.vn`, `hcmus.edu.vn`).
   - Ngay cả khi phụ huynh vô tình nhập `tongdai111.vn` vào ô chặn trên Dashboard, `LocalDNSProxy` vẫn bỏ qua luật chặn để bảo đảm quyền tiếp cận kênh trợ giúp trẻ em.
3. **Bước 3 — Chặn Tên miền Vi phạm & Máy chủ DoH Công cộng (DNS Sinkhole `0.0.0.0`):**
   - Hàm `_find_matched_blocked_domain()` chuẩn hóa tên miền về chữ thường, cắt dấu chấm cuối (`.rstrip(".")`) và kiểm tra cả khớp chính xác (`domain == blocked`) lẫn khớp tên miền con (`domain.endswith("." + blocked)`).
   - Đồng thời, khi `block_doh_enabled = True`, danh sách 20 máy chủ DoH phổ biến (`dns.google`, `cloudflare-dns.com`, `dns.quad9.net`, `dns.adguard-dns.com`, `dns.nextdns.io`, ...) từ `shared/domain_categories_200.json` cũng bị ánh xạ về `0.0.0.0` để ngăn trình duyệt bắt tay HTTPS tới máy chủ phân giải DoH bên ngoài.
   - **Chống bão sự kiện & chống báo giả:** Bộ lọc `_should_trigger_callback()` giữ thời gian nghỉ **15 giây** (`_cooldown_seconds = 15.0` đo bằng `time.monotonic()`) cho mỗi tên miền gốc; riêng các gói dò DoH chạy ngầm của trình duyệt (`is_doh_probe = True`) bị chặn âm thầm mà không bật cửa sổ thông báo làm phiền trẻ.
4. **Bước 4 — Cưỡng chế Tìm kiếm An toàn (SafeSearch VIP Mapping):**
   - Khi `safe_search_enabled = True` (bật mặc định cho lứa tuổi 6–11), truy vấn bản ghi `A` tới `google.com`, `www.google.com`, `www.google.com.vn` được trả về địa chỉ IP SafeSearch chính thức của Google (`216.239.38.120` — tương đương `forcesafesearch.google.com`), và `bing.com` / `www.bing.com` trả về `204.79.197.220` (`strict.bing.com`).
   - Với truy vấn `QTYPE.AAAA` (IPv6) của các máy tìm kiếm này, Proxy trả về gói `NOERROR` không kèm bản ghi (`ANCOUNT = 0`) để buộc trình duyệt sử dụng luồng IPv4 SafeSearch.
5. **Bước 5 — Chuyển tiếp Upstream có Dự phòng Tự động (Failover):**
   - Các truy vấn hợp lệ được chuyển tiếp nguyên vẹn qua UDP socket riêng với `timeout = 3.0s` tới `8.8.8.8:53`; nếu hết thời gian chờ hoặc lỗi mạng cục bộ, Proxy tự động thử lại ngay sang máy chủ dự phòng `1.1.1.1:53`.

### 1.3. Giải phẫu cấu trúc gói tin DNS (Khi chặn Sinkhole vs. Canary NXDOMAIN)

| Trường trong gói tin DNS (RFC 1035) | Truy vấn từ Client (Query) | Phản hồi Chặn Sinkhole (`0.0.0.0`) | Phản hồi Canary DoH (`NXDOMAIN`) |
| :--- | :--- | :--- | :--- |
| **Transaction ID (16-bit)** | Ngẫu nhiên (VD: `0x4a2f`) | Giữ nguyên `0x4a2f` để khớp phiên | Giữ nguyên `0x4a2f` để khớp phiên |
| **Flags: `QR` (1-bit)** | `0` (Query) | `1` (Response) | `1` (Response) |
| **Flags: `RD` / `RA`** | `RD = 1` | `RD = 1, RA = 1` | `RD = 1, RA = 1` |
| **Flags: `RCODE` (4-bit)** | `0` (`NOERROR`) | `0` (`NOERROR`) | **`3` (`NXDOMAIN` — Non-Existent Domain)** |
| **Question Count (`QDCOUNT`)** | `1` | `1` | `1` |
| **Answer Count (`ANCOUNT`)** | `0` | `1` (với `QTYPE = A`) | `0` |
| **Answer `RDATA` & `TTL`** | *(Không có)* | `A 0.0.0.0`, `TTL = 60` giây | *(Không có)* |

> [!TIP]
> **Vì sao chọn `TTL = 60` giây cho bản ghi chặn `0.0.0.0`?**
> Nếu đặt `TTL` quá dài (ví dụ `3600` giây), sau khi trẻ gửi yêu cầu *"Em nghĩ trang này bị chặn nhầm"* và được phụ huynh bấm **Duyệt mở khóa** qua WebSocket, bộ nhớ đệm DNS của Windows (`dnscache`) vẫn giữ địa chỉ `0.0.0.0` suốt 1 giờ khiến trẻ vẫn không vào được web. Ngược lại, `TTL = 60` giây vừa giảm tải truy vấn lặp lại trong ngắn hạn, vừa đảm bảo khi phụ huynh gỡ chặn thì trình duyệt truy cập lại được gần như ngay lập tức.

### 1.4. Hướng dẫn thực nghiệm bắt gói tin bằng Wireshark (Minh chứng chèn báo cáo PDF)

Để thu được ảnh chụp màn hình gói tin thực tế đưa vào `BaoCaoKyThuatMang.pdf`, thực hiện lần lượt 4 bước sau trên máy Windows chạy `OGK-Agent`:

1. **Mở Wireshark trên card mạng Loopback:**
   - Khởi động **Wireshark**, chọn giao diện **`Adapter for loopback traffic capture`** (do Npcap cài đặt trên Windows).
   - Nhập bộ lọc hiển thị (Display Filter):
     ```text
     dns && (udp.port == 53 || udp.port == 5353)
     ```
2. **Kích hoạt 4 kịch bản kiểm thử từ PowerShell trên máy trẻ:**
   ```powershell
   # Kịch bản A: Tên miền mô phỏng bị chặn -> Kỳ vọng trả về Address: 0.0.0.0
   nslookup adult-test-sim-01.example.com 127.0.0.1

   # Kịch bản B: Tên miền Canary của Firefox -> Kỳ vọng trả về Non-existent domain (NXDOMAIN)
   nslookup use-application-dns.net 127.0.0.1

   # Kịch bản C: Cưỡng chế SafeSearch -> Kỳ vọng trả về 216.239.38.120
   nslookup www.google.com 127.0.0.1

   # Kịch bản D: Miễn chặn vĩnh viễn NT6 -> Kỳ vọng phân giải ra IP thật dù có trong blacklist
   nslookup tongdai111.vn 127.0.0.1
   ```
3. **Điểm cần khoanh đỏ khi chụp màn hình Wireshark:**
   - Khung **Packet List** (phía trên): thấy rõ cặp gói tin `Standard query 0x... A adult-test-sim-01.example.com` từ `127.0.0.1` $\rightarrow$ `127.0.0.1` và gói phản hồi `Standard query response 0x... A 0.0.0.0` trong thời gian $< 1\text{ ms}$.
   - Khung **Packet Details** (ở giữa): bung nhánh `Domain Name System (response)` $\rightarrow$ `Answers` để thấy rõ `Time to live: 60` và `Address: 0.0.0.0` (hoặc `Flags: 0x8183 Standard query response, No such name` đối với `use-application-dns.net`).

---

## M2. Bảng So Sánh 4 Phương Án Chặn Truy Cập Web Theo 5 Tiêu Chí Kỹ Thuật

Để lựa chọn kiến trúc lọc nội dung phù hợp nhất cho bài toán quản lý trẻ em theo hướng **minh bạch, tôn trọng quyền riêng tư (NT2) và triển khai gọn nhẹ**, nhóm đã đối chiếu 4 phương án kỹ thuật phổ biến theo đúng **5 tiêu chí bắt buộc**:

| Tiêu chí đánh giá | 1. Tệp tĩnh `etc\hosts` của Hệ điều hành | 2. Local DNS Proxy (`127.0.0.1:53` + DoH Canary + SafeSearch) *(OpenGuard Kids chọn)* | 3. Local HTTP/HTTPS MITM Proxy (Giải mã TLS bằng Root CA) | 4. Windows Filtering Platform (WFP Kernel/User Callout) |
| :--- | :--- | :--- | :--- | :--- |
| **1. Độ chính xác & Khớp tên miền con** | **Thấp.** Không hỗ trợ ký tự đại diện (`*.example.com`); phải liệt kê cứng từng tên miền con dẫn tới bỏ sót hàng loạt subdomain (`m.`, `cdn.`, `app.`). | **Khá – Cao.** Chặn chính xác ở cấp tên miền gốc và tự động bao phủ mọi tên miền con bất kỳ (`domain.endswith("." + blocked)`), hỗ trợ ánh xạ IP SafeSearch linh hoạt. Không lọc theo đường dẫn con `/path`. | **Rất cao (nhưng xâm phạm riêng tư).** Đọc được toàn bộ URL đầy đủ (`https://domain/path?query=...`), tiêu đề HTTP và nội dung trang. | **Cao.** Kiểm soát ở tầng mạng/giao vận theo IP đích, cổng TCP/UDP, định danh tiến trình (`AppId`) và có thể đọc `TLS SNI` trong gói `ClientHello`. |
| **2. Khả năng làm việc với lưu lượng HTTPS / TLS 1.3** | **Có (trước khi bắt tay TLS).** Chặn ngay từ bước phân giải tên miền sang IP mà không cần đụng tới chứng chỉ số. | **Hoàn toàn tương thích HTTPS / TLS 1.3 & giữ trọn NT2.** Chặn/chuyển hướng SafeSearch ở bước phân giải DNS trước khi kết nối TCP/TLS bắt đầu; **không giải mã TLS**, không bao giờ nhìn thấy mật khẩu hay nội dung chat của trẻ. | **Xung đột nặng & Vi phạm Danh mục Cấm.** Bắt buộc cài Root CA tự ký vào kho chứng chỉ máy trẻ để giải mã HTTPS, gây lỗi với ứng dụng ghim chứng chỉ (Certificate Pinning) và **vi phạm trực tiếp yêu cầu không đọc nội dung riêng tư (NT2)**. | **Tốt.** Chặn gói TCP/UDP hoặc kiểm tra trường `SNI` (với TLS truyền thống) mà không cần cài Root CA, tuy nhiên gặp hạn chế nếu trình duyệt bật mã hóa `ECH` (Encrypted Client Hello). |
| **3. Chi phí cài đặt, triển khai & bảo trì** | **Rất thấp lúc đầu, khó bảo trì.** Phải ghi đè file hệ thống liên tục, không ghi nhận được sự kiện *"trẻ vừa bị chặn lúc nào"* để bật thông báo giải thích hay nút Khiếu nại (**NT1, NT3**). | **Thấp – Trung bình (Tối ưu cho đồ án & thực tế).** Viết hoàn toàn ở không gian người dùng (User-mode Python + `dnslib`), cập nhật nóng danh sách chặn trong RAM tức thì qua WebSocket mà không cần khởi động lại dịch vụ, bắt được chính xác thời điểm chặn để hiện lời giải thích cho trẻ. | **Cao.** Phải sinh chứng chỉ CA riêng trên từng máy, cấu hình Proxy hệ thống, xử lý lỗi cảnh báo bảo mật trình duyệt và nguy cơ lộ khóa riêng CA cực kỳ nguy hiểm. | **Rất cao.** Viết bằng C/C++ gọi Win32/Kernel WFP API; nếu viết Callout Driver ở Kernel-mode bắt buộc phải có chữ ký số **Microsoft EV Code Signing** trả phí đắt đỏ mới nạp được trên Windows 10/11 64-bit. |
| **4. Khả năng bị vượt qua (Bypassability)** | **Dễ vượt qua.** Trình duyệt bật sẵn DNS-over-HTTPS (DoH) sẽ bỏ qua `hosts` hoàn toàn; hoặc trẻ truy cập qua IP trực tiếp / đổi cấu hình mạng. | **Trung bình – Khó (với trẻ phổ thông khi đã gia cố).** Trẻ chuẩn Standard User không có quyền Admin để đổi DNS card mạng. Nguy cơ vượt qua bằng DoH mặc định của trình duyệt đã được **giảm thiểu hiệu quả** nhờ trả `NXDOMAIN` cho tên miền Canary (`use-application-dns.net`, `mask.icloud.com`) + chặn danh sách 20 điểm cuối DoH phổ biến. Vẫn có thể bị vượt nếu dùng VPN chuyên dụng hoặc gõ thẳng địa chỉ IP. | **Trung bình.** Ứng dụng không tuân thủ biến môi trường System Proxy sẽ đi thẳng ra Internet; hoặc gây lỗi kết nối hàng loạt ứng dụng ngân hàng/học tập. | **Rất khó vượt qua.** Chặn trực tiếp trên ngăn xếp mạng của nhân Windows cho mọi tiến trình, kể cả khi ứng dụng tự gửi gói tin DNS ra `8.8.8.8` hay dùng IP tĩnh. |
| **5. Tác động tới hiệu năng hệ thống (CPU, RAM, Độ trễ)** | **Rất nhỏ** khi danh sách ít, nhưng khi nạp hàng chục nghìn dòng vào `hosts`, dịch vụ `Dnscache` của Windows bị nghẽn CPU nghiêm trọng. | **Rất nhẹ.** Chỉ xử lý gói tin UDP kích thước vài chục byte ở bước mở trang đầu tiên; các gói dữ liệu video/học trực tuyến sau khi có IP đi thẳng qua card mạng không qua Proxy. Độ trễ tăng thêm cho truy vấn chặn cục bộ $< 2\text{ ms}$, CPU tăng $< 1\%$. | **Nặng.** Mọi luồng tải video, họp Zoom/Teams đều phải giải mã rồi mã hóa lại TLS hai lần trên CPU của máy trẻ, tăng mạnh RAM và độ trễ. | **Nhẹ** nếu lập trình C/C++ chuẩn xác, nhưng chỉ một lỗi con trỏ nhỏ trong Kernel Callout sẽ gây **Màn hình xanh chết chóc (BSOD)** toàn hệ thống. |

### Kết luận lựa chọn kiến trúc của OpenGuard Kids

Từ bảng đối chiếu trên, **Phương án 2 — `LocalDNSProxy` kết hợp DoH Canary (`NXDOMAIN`), chặn danh sách DoH Endpoints và SafeSearch** là điểm cân bằng tối ưu nhất cho hệ thống OpenGuard Kids vì 3 lý do cốt lõi:
1. **Tuân thủ tuyệt đối Đạo đức & Quyền riêng tư (NT2):** Chỉ nhìn thấy duy nhất tên miền truy vấn (`QNAME`), tuyệt đối không bóc tách đường dẫn URL, không giải mã lưu lượng HTTPS như MITM Proxy.
2. **Đáp ứng trọn vẹn tính Minh bạch & Hai chiều (NT1, NT3):** Không như file `hosts` "chặn câm", `LocalDNSProxy` bắt được chính xác sự kiện chặn theo thời gian thực để hiện thông báo giải thích thân thiện cho trẻ và cho phép bấm nút *"Em nghĩ trang này bị chặn nhầm"* ngay lập tức.
3. **Độ tin cậy cao & cài đặt dưới 15 phút:** Chạy hoàn toàn ở User-mode ổn định, không gây rủi ro BSOD hay đòi hỏi chứng chỉ EV Kernel Driver, đồng thời đã khóa được lỗ hổng vượt rào phổ biến nhất trên trình duyệt hiện đại là **DNS-over-HTTPS tự động**.

---

## M6. Đồng Bộ Thời Gian Hai Tầng & Phát Hiện Gian Lận Giờ Hệ Thống (Clock Tampering)

### 3.1. Bài toán tấn công thời gian trên máy tính của trẻ

Trong các phần mềm quản lý thời gian thế hệ cũ chỉ đọc giờ hệ thống (`datetime.now()` hoặc `time.time()`), trẻ có thể dễ dàng vô hiệu hóa hạn mức bằng **2 kịch bản gian lận thời gian**:
1. **Kịch bản 1 — Chỉnh giờ khi Windows đang chạy (Runtime OS Clock Manipulation):** Khi sắp hết 120 phút hạn mức trong ngày, trẻ mở cài đặt giờ hoặc dùng lệnh chỉnh lùi đồng hồ từ `20:55` về `18:00` để được cộng thêm gần 3 tiếng, hoặc chỉnh vọt qua `00:05` ngày hôm sau để xóa bộ đếm về `0`.
2. **Kịch bản 2 — Chỉnh giờ trong BIOS/UEFI trước khi bật Windows (Pre-boot BIOS Clock Manipulation):** Tài khoản Standard User trên Windows thường bị hạn chế đổi giờ trực tiếp, nhưng trẻ có thể khởi động lại máy, bấm `F2`/`Del` vào màn hình BIOS/UEFI chỉnh lùi đồng hồ phần cứng RTC về `14:00` chiều (trong khi thực tế đang là `23:00` đêm — khung giờ khóa đi ngủ `21:30–06:00`), sau đó mới khởi động vào Windows.

### 3.2. Kiến trúc phòng thủ hai tầng của OpenGuard Kids

Để triệt tiêu cả hai kịch bản trên, OpenGuard Kids thiết kế cơ chế **Kiểm chứng Thời gian Hai Tầng** kết hợp giữa `ScreenTimeCounter` (cục bộ) và `AgentSyncClient` (đối chiếu máy chủ):

```mermaid
flowchart TD
    subgraph T1["Tầng 1: Chống chỉnh giờ lúc máy đang chạy (ScreenTimeCounter)"]
        M1["Bộ đếm đơn điệu phần cứng\ntime.monotonic()"] --> M2["Cộng dồn used_seconds_today\nchỉ tiến về phía trước, không phụ thuộc giờ OS"]
        W1["So sánh bước nhảy mỗi chu kỳ 2 giây:\n|wall_delta - mono_delta| > 90s"] --> W2["Bắt nóng hành vi đổi giờ trực tiếp\n-> Phát sự kiện CLOCK_TAMPERED"]
    end

    subgraph T2["Tầng 2: Chống chỉnh giờ từ BIOS trước khi bật máy (AgentSyncClient - M6)"]
        S1["Nhịp POST /events/heartbeat mỗi 60s"] --> S2["OGK-Server trả về server_time (UTC chuẩn)"]
        S2 --> S3["Tính độ lệch tuyệt đối:\nskew = |datetime.utcnow() - server_time|"]
        S3 -->|"skew <= 120 giây"| S4["Đồng hồ hợp lệ\n(Dung sai trễ mạng & trôi nhịp NTP nhẹ)"]
        S3 -->|"skew > 120 giây"| S5["Phát hiện lệch giờ hệ thống / BIOS!\nGhi sự kiện CLOCK_TAMPERED (Cooldown 600s)\nđẩy cảnh báo lên Dashboard Phụ huynh"]
    end
```

#### Tầng 1: Đếm giờ đơn điệu `time.monotonic()` kết hợp dò bước nhảy cục bộ (`screentime_counter.py`)
- **Miễn nhiễm hoàn toàn ở bộ đếm Quota:** Hàm `ScreenTimeCounter.tick()` đo khoảng thời gian trôi qua giữa hai chu kỳ quét bằng `delta = now_mono - self._last_monotonic` (`time.monotonic()` lấy từ bộ đếm chu kỳ phần cứng của CPU tính từ lúc bật máy, luôn tăng đơn điệu và không bao giờ giảm dù giờ hệ thống bị chỉnh lùi bao nhiêu năm). Số giây tích lũy được ghi bền vững vào bảng `daily_usage_state` trong `agent_cache.db`.
- **Phát hiện đổi giờ nóng:** Song song với `now_mono`, `ScreenTimeCounter` lưu lại `now_wall = time.time()`. Ở mỗi nhịp quét, nếu hiệu số tuyệt đối `|(now_wall - last_wall) - (now_mono - last_mono)| > 90` giây (loại trừ trường hợp máy vừa thức dậy từ chế độ Sleep dài), Agent kết luận đồng hồ hệ thống vừa bị tác động khi đang chạy và gọi callback ghi nhận sự kiện `CLOCK_TAMPERED`.

#### Tầng 2: Đối chiếu `server_time` qua kênh Heartbeat HTTPS (`sync_client.py` — Chuẩn M6 Giai đoạn 5)
- **Giải quyết điểm mù BIOS:** Nếu trẻ chỉnh giờ ngay trong BIOS trước khi vào Windows, cả `time.monotonic()` lẫn `time.time()` đều bắt đầu chạy đều đặn từ lúc khởi động nên Tầng 1 không thấy "bước nhảy" đột ngột, nhưng giờ hệ thống của máy trẻ đang lệch hàng giờ so với giờ thực tế.
- **Thuật toán kiểm tra trong `AgentSyncClient._check_server_clock_skew()`:**
  1. Ở mỗi phản hồi `HTTP 200 OK` từ `POST /events/heartbeat`, máy chủ `OGK-Server` đính kèm trường `server_time` ở múi giờ chuẩn UTC (`datetime.utcnow()`).
  2. Hàm `_parse_utc_naive()` chuẩn hóa chuỗi ISO 8601 từ Server về đối tượng `datetime` UTC và tính độ lệch tuyệt đối:
     $$\Delta t = \left| t_{\text{agent\_utc}} - t_{\text{server\_utc}} \right| \text{ (giây)}$$
  3. **Ngưỡng dung sai 120 giây (`CLOCK_SKEW_THRESHOLD_SECONDS = 120.0`):** Cho phép sai số tự nhiên do độ trễ khứ hồi mạng (RTT) và độ trôi nhẹ của đồng hồ Windows khi chưa kịp đồng bộ NTP.
  4. **Cảnh báo & Cooldown chống ngập lụt sự kiện:** Khi $\Delta t > 120$ giây, Agent lập tức ghi nhận sự kiện bảo mật `CLOCK_TAMPERED` (`target_name = "SYSTEM_CLOCK"`) kèm số giây lệch chính xác gửi lên bảng `events` trên Server để hiển thị cho phụ huynh. Biến `_last_clock_tamper_reported_mono` áp dụng khoảng nghỉ **600 giây (10 phút)** đo bằng `time.monotonic()` nhằm tránh tạo ra hàng trăm bản ghi trùng lặp mỗi phút trong suốt thời gian đồng hồ máy trẻ chưa được chỉnh lại.

---

## Phụ Lục Phối Hợp Nhóm: Kịch Bản Quay `/demo/video.mp4` (5–7 Phút Chuẩn Rubric)

| Phân cảnh | Thời lượng | Người thao tác | Nội dung trình diễn trên màn hình | Điểm nhấn thuyết minh |
| :--- | :---: | :---: | :--- | :--- |
| **1. Mở đầu & Ghép đôi minh bạch** | `0:00 – 1:00` | Minh Nhật | Phụ huynh đăng nhập Dashboard điện thoại $\rightarrow$ tạo hồ sơ bé (6–11 tuổi), nhận **mã ghép đôi 8 ký tự (hạn 10 phút)**. Trên máy Windows của trẻ chạy `enroll_cli.py`, mở file `agent_config.json` cho thấy Token đã được mã hóa **`enc:aes256gcm:...`** (không lưu chữ rõ) và biểu tượng khiên xanh hiện rõ trên khay hệ thống (**NT1**). | Nhấn mạnh đây không phải phần mềm gián điệp ẩn: có sự đồng ý rõ ràng, mã hóa AES-256-GCM + DPAPI và nạp sẵn chính sách an toàn lứa tuổi 6–11. |
| **2. Minh bạch hai chiều trên máy trẻ (Tray UI)** | `1:00 – 2:00` | Quang Minh | Bấm mở cửa sổ *"OpenGuard Kids — Minh bạch cùng em"* trên máy trẻ, lướt qua 3 tab: Chính sách hiện hành, *"Hôm nay em đã dùng gì?"* và *"Nhật ký thay đổi luật của bố mẹ"* khớp 100% với Server (**NT5**). | Trẻ được biết mọi quy tắc đang áp dụng và mọi lần bố mẹ chỉnh sửa luật. |
| **3. Chặn Web DNS, DoH Canary, NT6 & Xin mở khóa** | `2:00 – 3:30` | Minh Nhật | 1) Thử `nslookup use-application-dns.net` nhận `NXDOMAIN` và thử vào trang mô phỏng bị chặn $\rightarrow$ bị trả về `0.0.0.0` kèm popup giải thích nhẹ nhàng.<br>2) Thử truy cập `tongdai111.vn` $\rightarrow$ vào bình thường nhờ danh sách miễn chặn vĩnh viễn **NT6**.<br>3) Trẻ bấm *"Em nghĩ trang này bị chặn nhầm"* $\rightarrow$ Điện thoại bố mẹ nhận tức thì qua WebSocket và bấm **Duyệt kèm lời nhắn** $\rightarrow$ Máy trẻ nhận thông báo duyệt trong $< 2$ giây (**NT3**). | Trình diễn luồng tương tác hai chiều thời gian thực qua WebSocket và ưu tiên an toàn tuyệt đối NT6. |
| **4. Đếm giờ, Cảnh báo 10/5/1p, Ân hạn 60s & Ngoại tuyến** | `3:30 – 5:00` | Quang Minh & Minh Nhật | Cho thấy mốc cảnh báo trước khi hết giờ, đếm ngược **60 giây ân hạn** để trẻ kịp lưu bài Word/Scratch trước khi khóa màn hình (**NT4**). Thử rút mạng trên máy trẻ $\rightarrow$ chính sách từ `LocalCacheDB` vẫn thực thi và tự động gửi bù sự kiện có `idempotency_key` khi có mạng lại; thử chỉnh lệch giờ để thấy cảnh báo `CLOCK_TAMPERED` (**M6**). | Chứng minh khả năng chịu lỗi mất mạng (Offline Resilience) và chống gian lận thời gian hai tầng. |
| **5. Báo cáo Biểu đồ, Audit Log, Xóa dữ liệu 2 đầu & Kết thúc** | `5:00 – 6:30` | Văn Quân | Mở trang Báo cáo tuần (Biểu đồ thời lượng 7 ngày, Top 10 ứng dụng, Top 10 tên miền, tải file `.csv`), mở trang Nhật ký kiểm toán, và bấm nút **"Xóa toàn bộ dữ liệu của con tôi"** $\rightarrow$ xóa sạch cả DB trên Server lẫn bộ đệm `agent_cache.db` dưới máy trẻ qua lệnh `PURGE_CACHE` (**F3**). | Khẳng định triết lý tôn trọng quyền riêng tư và trao quyền kiểm soát dữ liệu minh bạch cho gia đình. |
