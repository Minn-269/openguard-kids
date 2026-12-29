# Nhật Ký Sử Dụng Công Cụ AI Chi Tiết — Dự Án OpenGuard Kids (OGK)

> **Đề tài:** Xây dựng ứng dụng hỗ trợ quản lý việc sử dụng máy tính của trẻ em (*OpenGuard Kids*)  
> **Nhóm thực hiện (03 sinh viên):** Văn Quân · Quang Minh · Minh Nhật (Khoa CNTT — Trường ĐH Khoa học Tự nhiên, ĐHQG-HCM)  
> **Công cụ AI sử dụng:** Duy nhất **Google Gemini**  
> **Phạm vi ghi chép:** **44 phiên hỏi–đáp thuần kỹ thuật (`AI-01` → `AI-44`)**, mỗi phiên gắn với **đúng 01 thành viên phụ trách** và chỉ ghi nhận các câu hỏi **xin hướng dẫn nguyên lý, cách thiết kế, cách sử dụng công cụ/thư viện/API và cách gỡ lỗi** theo đúng tiến trình: **Giai đoạn 0 (Thiết kế sơ đồ hệ thống)** → **Giai đoạn 1 → 5** → **Phần Cải tiến kỹ thuật sau 5 giai đoạn** *(kết nối 2 máy trên 2 mạng khác nhau · bộ lọc web nhiều lớp & an toàn Internet · giao diện Máy Con V2 & kiểm chứng mạng Windows 11)*.

---

## Phần A. Tổng Quan Mục Đích Sử Dụng Google Gemini Theo Giai Đoạn

| Chặng | Mã phiên | Thành viên hỏi (tách riêng từng phiên) | Mục đích kỹ thuật khi hỏi Google Gemini |
| :--- | :---: | :--- | :--- |
| **GĐ 0 — Thiết kế sơ đồ hệ thống** | `AI-01` → `AI-06` | Văn Quân (2) · Minh Nhật (2) · Quang Minh (2) | Hỏi hướng dẫn thiết kế 6 sơ đồ kỹ thuật (Kiến trúc tổng thể tách Service/Tray UI, So sánh 4 cơ chế lọc web & Luồng gói DNS, ERD 6 bảng, Sequence 3 giao thức, State Machine `PolicyEnforcer`, Luồng bảo mật đa lớp). |
| **GĐ 1 — Hạ tầng, DB, Auth & Enroll** | `AI-07` → `AI-12` | Văn Quân (2) · Quang Minh (2) · Minh Nhật (2) | Hỏi cách sinh chứng chỉ TLS SAN, cấu hình SQLite WAL tránh khóa file Windows, thiết kế JWT/Cookie + chống IDOR, Sliding Window Rate Limiting, luồng ghép đôi thiết bị và xử lý form đăng nhập an toàn. |
| **GĐ 2 — Lõi Offline Agent** | `AI-13` → `AI-18` | Văn Quân (2) · Minh Nhật (2) · Quang Minh (2) | Hỏi cách dùng `time.monotonic()` chống lùi giờ, hàng đợi Store-and-Forward 2 pha, lập trình UDP DNS Proxy với `dnslib`, cơ chế Cooldown, quét tiến trình `psutil` và thuật toán khung giờ ngủ qua nửa đêm. |
| **GĐ 3 — Sync, HMAC, SHA-256 & IPC** | `AI-19` → `AI-25` | Văn Quân (2) · Quang Minh (3) · Minh Nhật (2) | Hỏi cách gọi Win32 `GetLastInputInfo`, thiết kế `AuditLog` JSON Diff, cache băm `SHA-256`, ký `HMAC-SHA256` Canonical JSON, Local IPC Token 192-bit + chống Stalkerware, chống trùng `idempotency_key` và SafeSearch/NT6. |
| **GĐ 4 — WebSocket `< 5s` & Giao diện** | `AI-26` → `AI-31` | Văn Quân (2) · Minh Nhật (2) · Quang Minh (2) | Hỏi cách xây dựng `WSManager` & sửa lỗi tương thích Starlette/`websockets` v14+, đo độ trễ 30 mẫu, nhúng `asyncio` + Exponential Backoff, CSS Mobile-First, mô hình đa luồng `pystray` + `tkinter` và đồng bộ dữ liệu NT5 qua IPC. |
| **GĐ 5 — Bảo mật F5, Báo cáo, Service & M4** | `AI-32` → `AI-37` | Quang Minh (2) · Minh Nhật (2) · Văn Quân (2) | Hỏi cách chuyển sang `hashlib.scrypt` + khóa 15p/CSRF/RBAC, lệnh `sc.exe failure` + `icacls` + phân tích STRIDE, Win32 DPAPI `CryptProtectData`, trả `NXDOMAIN` canary DoH + lệch giờ BIOS, truy vấn Top 10 + CSV UTF-8 BOM và benchmark M4 tách tiến trình. |
| **Cải tiến 1 — Chạy 2 máy 2 mạng khác nhau** | `AI-38` → `AI-39` | Văn Quân (2) | Hỏi giải pháp vượt NAT/AP Isolation để 2 máy ở 2 mạng khác nhau vẫn kết nối HTTPS/WSS và cách cấu hình FastAPI/Agent tương thích Reverse Proxy Cloud (`OGK_TRUST_PROXY`, `OGK_COOKIE_SECURE=auto`, CA hệ thống). |
| **Cải tiến 2 — Bộ lọc Web Nhiều Lớp & An toàn mạng** | `AI-40` → `AI-42` | Văn Quân (1) · Quang Minh (2) | Hỏi hướng dẫn nâng cấp lên bộ lọc web 4 lớp cục bộ, cách nạp danh sách HaGeZi bất đồng bộ + phân loại tên miền offline tránh dương tính giả, và thiết kế `WindowsDNSGuard` + dự phòng DoH RFC 8484. |
| **Cải tiến 3 — UI Máy Con V2 & Kiểm chứng mạng Win 11** | `AI-43` → `AI-44` | Văn Quân (1) · Minh Nhật (1) | Hỏi kỹ thuật nạp font `Inter` TTF + vẽ bo góc khử răng cưa 2x Pillow + polling chấm đỏ 2 chiều, và cách xử lý xung đột cổng UDP `5353` mDNS + bắt/phân tích gói tin DNS UDP/53 trên loopback Windows 11. |

> **Phân bổ đồng đều theo từng cá nhân:** Văn Quân (**16 phiên**) · Quang Minh (**15 phiên**) · Minh Nhật (**13 phiên**) — **tổng 44 phiên**, không phiên nào ghép chung 2 người.

---

## Phần B. Nhật Ký Hỏi – Đáp Chi Tiết Theo 5 Giai Đoạn (GĐ 0 → GĐ 5)

---

## GIAI ĐOẠN 0 — THIẾT KẾ SƠ ĐỒ XÂY DỰNG HỆ THỐNG

### Phiên AI-01 | Giai đoạn 0 | Văn Quân | Công cụ: Google Gemini
- **Mục đích sử dụng AI:** Tìm hiểu nguyên lý cách ly phiên trên Windows (*Session 0 Isolation*) và cách vẽ **Sơ đồ Kiến trúc tổng thể** tách tiến trình Service và giao diện người dùng.
- **Nội dung thắc mắc & bối cảnh:** Khi bắt đầu thiết kế hệ thống quản lý máy tính trẻ em trên Windows, mình thắc mắc nếu đặt toàn bộ `OGK-Agent` trong một tiến trình Windows Service quyền `LocalSystem` (để trẻ dùng tài khoản `Standard User` không tắt được bằng Task Manager) thì Service đó có mở trực tiếp cửa sổ `tkinter` lên màn hình của trẻ để giải thích lý do chặn (NT4) được không.
- **Câu hỏi gửi AI:**
  > *"Mình đang thiết kế kiến trúc hệ thống Client–Server cho đồ án quản lý sử dụng máy tính trẻ em trên Windows (Server dùng FastAPI, Agent dùng Python). Mình thắc mắc về cơ chế Session 0 Isolation của Windows: một Windows Service chạy quyền `LocalSystem` có hiển thị trực tiếp cửa sổ GUI `tkinter` sang phiên làm việc của tài khoản trẻ (`Standard User`) được không? Nếu không, bạn hướng dẫn mình nguyên lý tách kiến trúc thành 2 tiến trình riêng, cách chọn kênh giao tiếp cục bộ an toàn giữa chúng và cách biểu diễn kiến trúc tổng thể bằng sơ đồ Mermaid để mình làm khung triển khai."*
- **Tóm tắt câu trả lời & hướng dẫn từ AI:**
  1. **Nguyên lý Windows:** Windows cách ly hoàn toàn Session 0 (nơi chạy Service) khỏi Session 1 (desktop người dùng), nên Service không thể trực tiếp vẽ cửa sổ GUI lên màn hình trẻ.
  2. **Hướng dẫn mô hình tách đặc quyền (*Privilege Separation*):**
     - **`OGK-Service` (`LocalSystem`, Session 0):** Thực thi toàn bộ lõi cưỡng chế (`LocalDNSProxy`, `AppController`, `ScreenTimeCounter`, `PolicyEnforcer`, `SyncClient`, `LocalCacheDB` đặt tại `C:\ProgramData\OpenGuardKids`).
     - **`OGK-TrayUI` (`Standard User`, Session 1):** Chỉ đảm nhiệm giao diện minh bạch (`pystray` + `tkinter`: biểu tượng khay hệ thống, Góc Minh Bạch, Popup giải thích lý do chặn, Hộp thoại xin thêm giờ).
     - **Kênh kết nối giữa 2 phiên:** Dùng TCP Local IPC trên `127.0.0.1` xác thực bằng Token bí mật 192-bit để trao đổi thông điệp JSON hai chiều.
  3. **Sơ đồ kiến trúc hướng dẫn (Mermaid):**
  ```mermaid
  flowchart LR
      subgraph ParentSide["Phía Phụ huynh (Web / Mobile)"]
          PUI["Web Dashboard (Jinja2 + HTMX + Chart.js)"]
      end
      subgraph ServerSide["OGK-Server (FastAPI · HTTPS/WSS)"]
          API["REST API + Auth/RBAC + Policy HMAC"]
          WSM["WSManager (Push < 5s)"]
          DB[("SQLite WAL / PostgreSQL")]
          API <--> DB
          WSM <--> DB
      end
      subgraph ChildSide["Máy trẻ em (Windows 10/11)"]
          subgraph S0["Session 0 · LocalSystem Service"]
              SYNC["SyncClient (Heartbeat 60s + WSS)"]
              ENF["PolicyEnforcer + ScreenTime + AppCtrl"]
              DNS["LocalDNSProxy (UDP 127.0.0.1:53)"]
              IPC["LocalIPCServer (TCP 127.0.0.1 + Token)"]
              CACHE[("LocalCacheDB (ProgramData ACL)")]
              SYNC <--> CACHE
              ENF <--> CACHE
              ENF <--> DNS
              ENF <--> IPC
          end
          subgraph S1["Session 1 · Standard User"]
              TRAY["OGK-TrayUI (pystray + tkinter)"]
          end
          IPC <-->|"JSON + 192-bit Token"| TRAY
      end
      PUI <-->|"HTTPS (Cookie HttpOnly + CSRF)"| API
      SYNC <-->|"HTTPS + WSS (Access/Refresh Token)"| API
      SYNC <-->|"WSS Real-time"| WSM
  ```
- **Áp dụng & kiểm chứng của sinh viên:** Mình hoàn thiện sơ đồ kiến trúc vào [KIEN_TRUC.md](file:///D:/Dồ%20án%20học%20tập%202627%20HK1/openguard-kids/docs/KIEN_TRUC.md) và dùng làm chuẩn chia 2 thư mục độc lập `ogk-agent/service/` và `ogk-agent/tray_ui/`.

---

### Phiên AI-02 | Giai đoạn 0 | Minh Nhật | Công cụ: Google Gemini
- **Mục đích sử dụng AI:** Tham khảo tiêu chí so sánh kỹ thuật 4 cơ chế chặn web trên Windows và hướng dẫn vẽ **Sơ đồ luồng xử lý gói tin DNS**.
- **Nội dung thắc mắc & bối cảnh:** Trước khi lập trình phân hệ lọc web trên máy trẻ, mình phân vân giữa 4 hướng kỹ thuật: chỉnh sửa tệp `hosts`, dựng Local DNS Proxy UDP cổng 53, dựng HTTP(S) MITM Proxy, và viết driver nhân Windows Filtering Platform (WFP). Mình cần hiểu rõ sự đánh đổi kỹ thuật của từng phương án và luồng xử lý gói tin nếu chọn DNS Proxy.
- **Câu hỏi gửi AI:**
  > *"Mình đang chọn phương án kỹ thuật lọc truy cập web trên Windows bằng Python trong phạm vi đồ án Mạng máy tính. Mình thắc mắc giữa 4 cách: (1) Sửa tệp `hosts`, (2) Local DNS Proxy lắng nghe `127.0.0.1:53`, (3) HTTP(S) MITM Proxy và (4) WFP Kernel Driver thì từng phương án xử lý ra sao với tên miền con (subdomain), ép Google SafeSearch, bảo toàn kết nối HTTPS/HSTS (không giải mã nội dung riêng tư) và kích hoạt thông báo giải thích lý do chặn theo thời gian thực? Bạn hướng dẫn mình cách so sánh kỹ thuật và vẽ sơ đồ luồng xử lý một gói tin DNS chuẩn."*
- **Tóm tắt câu trả lời & hướng dẫn từ AI:**
  1. **So sánh kỹ thuật 4 phương án:**
     - `hosts`: Không hỗ trợ wildcard/subdomain, không bắt được thời điểm truy cập để kích hoạt thông báo NT4, không trả được `NXDOMAIN` cho canary DoH.
     - `HTTP(S) MITM Proxy`: Lọc được đến đường dẫn URL con nhưng phải cài chứng chỉ Root CA giải mã TLS, làm gãy certificate pinning và xâm phạm nội dung truyền tải.
     - `WFP Kernel Driver`: Kiểm soát sâu nhất nhưng đòi hỏi C/C++ WDK, chứng chỉ ký driver và rủi ro lỗi màn hình xanh (BSOD) cao.
     - **`Local DNS Proxy (UDP 127.0.0.1:53)`:** Hỗ trợ wildcard theo ranh giới nhãn, trả IP SafeSearch (`216.239.38.120`), trả `NXDOMAIN` hạ cấp DoH, phát sự kiện giải thích NT4 ngay khi chặn và giữ nguyên vẹn mã hóa TLS (đánh đổi là lọc ở cấp tên miền, không đọc URL con).
  2. **Sơ đồ luồng gói tin DNS hướng dẫn (Mermaid):**
  ```mermaid
  flowchart TD
      Q["Truy vấn DNS từ trình duyệt (UDP/53 → 127.0.0.1)"] --> C1{"Tên miền canary DoH?\n(use-application-dns.net)"}
      C1 -->|Có| R1["Trả RCODE.NXDOMAIN\n(Hạ cấp về DNS hệ thống)"]
      C1 -->|Không| C2{"Thuộc miễn chặn NT6?\n(tongdai111.vn, *.edu.vn, *.gov.vn)"}
      C2 -->|Có| FWD["Chuyển tiếp Upstream DNS\n(8.8.8.8 / 1.1.1.3 / DoH RFC 8484)"]
      C2 -->|Không| C3{"Bật SafeSearch &\nmiền Google/Bing?"}
      C3 -->|Có| R2["Trả IP SafeSearch (A)\n+ rỗng AAAA/HTTPS (TTL 60s)"]
      C3 -->|Không| C4{"Khớp luật chặn?\n(Blacklist / Nhóm / HaGeZi)"}
      C4 -->|Có| R3["Trả 0.0.0.0 (A) / :: (AAAA)\n+ Ghi LocalCacheDB + Báo IPC NT4"]
      C4 -->|Không| FWD
  ```
- **Áp dụng & kiểm chứng của sinh viên:** Mình chốt thiết kế Local DNS Proxy làm lõi cho `ogk-agent/service/dns_proxy.py` và hoàn thiện bảng so sánh 4 phương án tại mục M2 của báo cáo kỹ thuật mạng.

---

### Phiên AI-03 | Giai đoạn 0 | Văn Quân | Công cụ: Google Gemini
- **Mục đích sử dụng AI:** Tham khảo cách thiết kế **Sơ đồ Thực thể – Quan hệ (ERD)** cho CSDL quan hệ chuẩn hóa hỗ trợ mô hình `1 phụ huynh : n trẻ : m thiết bị` và truy vấn báo cáo nhanh.
- **Nội dung thắc mắc & bối cảnh:** Hệ thống cần quản lý nhiều tài khoản phụ huynh, mỗi phụ huynh có nhiều trẻ và mỗi trẻ có thể dùng nhiều máy tính; lưu chính sách theo số phiên bản kèm chữ ký toàn vẹn; nhận lô sự kiện ngoại tuyến không bị ghi trùng; lưu yêu cầu xin thêm giờ hai chiều và nhật ký kiểm toán có giá trị trước/sau. Mình cần hướng dẫn thiết kế khóa ngoại, ràng buộc duy nhất và chỉ mục hợp lý ngay từ đầu.
- **Câu hỏi gửi AI:**
  > *"Mình đang thiết kế lược đồ CSDL SQLAlchemy cho `ogk-server`. Yêu cầu dữ liệu gồm: mô hình `1 phụ huynh : n trẻ : m thiết bị`, bảng chính sách lưu JSON kèm `version` và `hmac_signature`, bảng sự kiện nhận theo lô khi máy con có mạng lại nên cần chống trùng bản ghi, bảng yêu cầu 2 chiều của trẻ và bảng nhật ký kiểm toán lưu `old_value`/`new_value`. Bạn hướng dẫn mình cách phân tách các bảng chuẩn hóa, cách chọn cột `UNIQUE` và chỉ mục ghép (composite index) tối ưu truy vấn Top 10 trong 7 ngày, kèm sơ đồ ERD bằng Mermaid."*
- **Tóm tắt câu trả lời & hướng dẫn từ AI:**
  1. Chia thành 6 bảng rõ ranh giới: `parents`, `devices`, `policies`, `events`, `access_requests`, `audit_logs`.
  2. Đặt ràng buộc `UNIQUE` trên `events.idempotency_key` để chống ghi trùng khi Agent gửi lại hàng đợi, và đặt chỉ mục ghép `(device_id, timestamp)` trên `events` phục vụ thống kê theo ngày/tuần.
  3. **Sơ đồ ERD hướng dẫn (Mermaid):**
  ```mermaid
  erDiagram
      PARENTS ||--o{ DEVICES : "quản lý (parent_id)"
      PARENTS ||--o{ AUDIT_LOGS : "thao tác (parent_id)"
      DEVICES ||--|| POLICIES : "áp dụng (device_id)"
      DEVICES ||--o{ EVENTS : "ghi nhận (device_id)"
      DEVICES ||--o{ ACCESS_REQUESTS : "gửi yêu cầu (device_id)"
      DEVICES ||--o{ AUDIT_LOGS : "đối tượng (device_id)"
      PARENTS {
          int id PK
          string username UK
          string password_hash
          string role
          int failed_login_attempts
          datetime locked_until
      }
      DEVICES {
          int id PK
          int parent_id FK
          string child_id
          string child_name
          string device_fingerprint
          string pairing_code
          datetime enrollment_expires_at
          string agent_token_hash
          string refresh_token_hash
      }
      POLICIES {
          int id PK
          int device_id FK
          int version
          text policy_json
          string hmac_signature
          datetime updated_at
      }
      EVENTS {
          int id PK
          int device_id FK
          string idempotency_key UK
          string event_type
          string target
          int duration_seconds
          datetime timestamp
      }
      ACCESS_REQUESTS {
          int id PK
          int device_id FK
          string request_type
          string target
          string reason
          string status
          string parent_reply
      }
      AUDIT_LOGS {
          int id PK
          int parent_id FK
          int device_id FK
          string actor
          string action
          text old_value
          text new_value
          string ip_address
          datetime created_at
      }
  ```
- **Áp dụng & kiểm chứng của sinh viên:** Mình đối chiếu sơ đồ để cài đặt toàn bộ 6 model trong `ogk-server/models/` và đồng bộ các kiểu dữ liệu tương ứng sang `shared/schemas.py`.

---

### Phiên AI-04 | Giai đoạn 0 | Minh Nhật | Công cụ: Google Gemini
- **Mục đích sử dụng AI:** Tham khảo cách mô hình hóa **Sơ đồ tuần tự (Sequence Diagram)** cho 3 giao thức mạng cốt lõi giữa Phụ huynh, Server và Agent.
- **Nội dung thắc mắc & bối cảnh:** Hệ thống kết hợp đồng thời 3 luồng truyền thông khác nhau: ghép đôi thiết bị (REST), đồng bộ định kỳ 60 giây kèm tải chính sách khi đổi phiên bản (REST), và đẩy lệnh khẩn / phản hồi xin thêm giờ dưới 5 giây (WebSocket). Mình cần chốt rõ thứ tự thông điệp và các trường bắt buộc trong từng bước trao đổi trước khi lập trình giao thức.
- **Câu hỏi gửi AI:**
  > *"Trong thiết kế giao thức mạng giữa Web Phụ huynh, `OGK-Server` và `OGK-Agent`, mình cần kết hợp 3 luồng: (1) Ghép đôi bằng mã 8 ký tự có hạn 10 phút để đổi lấy cặp Access/Refresh Token, (2) Heartbeat định kỳ 60 giây đẩy sự kiện offline và kiểm tra `latest_policy_version` để tải Policy ký HMAC, (3) Tương tác xin thêm giờ 2 chiều và đẩy lệnh khẩn qua WebSocket `< 5s`. Bạn hướng dẫn mình cách thiết kế thứ tự gói tin chặt chẽ và biểu diễn bằng Sơ đồ tuần tự Mermaid."*
- **Tóm tắt câu trả lời & hướng dẫn từ AI:**
  ```mermaid
  sequenceDiagram
      autonumber
      actor PH as Phụ huynh (Web)
      participant SV as OGK-Server (FastAPI)
      participant AG as OGK-Agent (Service)
      actor TR as Trẻ em (Tray UI)

      Note over PH,AG: Luồng 1 — Ghép đôi thiết bị (Enrollment)
      PH->>SV: POST /enroll/create-code (Cookie + CSRF)
      SV-->>PH: 200 OK {pairing_code (8 ký tự), expires_in: 600s}
      AG->>SV: POST /enroll/verify {code, device_fingerprint}
      SV-->>AG: 200 OK {device_id, access_token (15p), refresh_token}

      Note over SV,AG: Luồng 2 — Heartbeat 60s & Đồng bộ Policy HMAC
      loop Mỗi 60 giây
          AG->>SV: POST /events/heartbeat {batch_events + idempotency_key}
          SV-->>AG: 200 OK {server_time, policy_updated, latest_policy}
          opt policy_updated == true
              AG->>AG: Xác thực HMAC-SHA256 & lưu LocalCacheDB
          end
      end

      Note over PH,TR: Luồng 3 — Tương tác 2 chiều & Lệnh khẩn (< 5s)
      TR->>AG: IPC SUBMIT_REQUEST {Xin +15p, lý do}
      AG->>SV: POST /commands/{id}/request-access (Access Token)
      PH->>SV: POST /commands/{id}/requests/{req_id}/decide {APPROVED, +15p}
      SV->>AG: WSS Push {command: "ADD_TIME", minutes: 15}
      AG->>AG: Cộng quota ngay lập tức
      AG->>TR: IPC NOTIFY_PARENT_REPLY ("Bố mẹ thưởng thêm +15 phút!")
  ```
- **Áp dụng & kiểm chứng của sinh viên:** Mình dùng sơ đồ này để thống nhất endpoint và cấu trúc payload cho `ogk-server/api/enroll.py`, `api/events.py` và `ogk-agent/service/sync_client.py`.

---

### Phiên AI-05 | Giai đoạn 0 | Quang Minh | Công cụ: Google Gemini
- **Mục đích sử dụng AI:** Tham khảo cách thiết kế **Sơ đồ máy trạng thái (`PolicyEnforcer` State Machine)** cho 2 tình huống biên quan trọng: mất kết nối Server dài ngày và phòng ngừa biến tướng Stalkerware.
- **Nội dung thắc mắc & bối cảnh:** Khi thiết kế bộ thực thi `PolicyEnforcer`, mình đứng trước bài toán: nếu máy trẻ mất mạng quá lâu (ví dụ 7 ngày), chọn *fail-closed* sẽ khóa cứng máy học tập, còn chọn *fail-open* hoàn toàn thì mất hết bảo vệ. Đồng thời cần một cơ chế kỹ thuật bảo đảm Service không bao giờ âm thầm cưỡng chế nếu `Tray UI` bị tắt hoặc ẩn đi.
- **Câu hỏi gửi AI:**
  > *"Mình đang thiết kế máy trạng thái cho vòng lặp `PolicyEnforcer` chạy mỗi 2 giây trên máy trẻ. Mình thắc mắc cách cân bằng giữa `fail-closed` và `fail-open` khi mất kết nối Server quá 7 ngày, cũng như cách thiết kế trạng thái tạm dừng cưỡng chế khi mất nhịp tim từ `Tray UI` quá 60 giây để ngăn lạm dụng làm phần mềm theo dõi lén. Bạn hướng dẫn mình cơ chế chuyển trạng thái hợp lý và minh họa bằng Sơ đồ trạng thái Mermaid."*
- **Tóm tắt câu trả lời & hướng dẫn từ AI:**
  1. **Giải pháp dung hòa ngoại tuyến:** Áp dụng **`FAIL_OPEN_WITH_DEFAULT_QUOTA`** sau `N = 7 ngày` không đồng bộ được Server — nhả lệnh khóa khẩn và chặn mở rộng để trẻ vẫn học được, nhưng vẫn duy trì hạn mức lành mạnh mặc định (`120 phút` ngày thường, `180 phút` cuối tuần) và giữ miễn chặn `NT6`.
  2. **Trạng thái Anti-Stalkerware:** Giám sát mốc nhịp tim `TRAY_PING` từ `Tray UI`; nếu mất nhịp tim quá `60 giây`, tự động đặt `enforcement_paused = True` và `filtering_paused = True`.
  3. **Sơ đồ trạng thái hướng dẫn (Mermaid):**
  ```mermaid
  stateDiagram-v2
      [*] --> NORMAL_ENFORCEMENT : Khởi động & xác thực HMAC Policy OK
      NORMAL_ENFORCEMENT --> OFFLINE_CACHED : Mất kết nối Server (<= 7 ngày)
      OFFLINE_CACHED --> NORMAL_ENFORCEMENT : Có mạng lại & đồng bộ Heartbeat
      OFFLINE_CACHED --> FAIL_OPEN_DEFAULT_QUOTA : Mất kết nối > 7 ngày
      FAIL_OPEN_DEFAULT_QUOTA --> NORMAL_ENFORCEMENT : Đồng bộ lại Policy mới
      NORMAL_ENFORCEMENT --> ENFORCEMENT_PAUSED : Mất nhịp tim Tray UI > 60s (Anti-Stalkerware)
      ENFORCEMENT_PAUSED --> NORMAL_ENFORCEMENT : Tray UI kết nối lại qua IPC
      NORMAL_ENFORCEMENT --> LOCKED_EMERGENCY : Lệnh WSS LOCK_NOW / Hết quota / Giờ ngủ
      LOCKED_EMERGENCY --> NORMAL_ENFORCEMENT : Lệnh UNLOCK / +15 phút / Hết giờ ngủ
  ```
- **Áp dụng & kiểm chứng của sinh viên:** Mình cài đặt máy trạng thái này với các hằng số tường minh trong [policy_enforcer.py](file:///D:/Dồ%20án%20học%20tập%202627%20HK1/openguard-kids/ogk-agent/service/policy_enforcer.py) và kiểm chứng bằng các kịch bản chịu lỗi M5.

---

### Phiên AI-06 | Giai đoạn 0 | Quang Minh | Công cụ: Google Gemini
- **Mục đích sử dụng AI:** Tham khảo cách thiết kế **Sơ đồ kiến trúc phòng thủ đa lớp (Defense-in-Depth)** kết nối xuyên suốt từ lớp truyền tải mạng, xác thực Web, toàn vẹn chính sách đến quyền hệ điều hành Windows.
- **Nội dung thắc mắc & bối cảnh:** Hệ thống có nhiều lớp bảo vệ khác nhau (TLS/HTTPS, Cookie HttpOnly + CSRF, RBAC + chống IDOR, HMAC-SHA256 cho chính sách, NTFS ACL và IPC Token 192-bit). Mình muốn nắm rõ thứ tự kiểm tra bảo mật ở từng ranh giới tin cậy (*trust boundary*) để không bỏ sót điểm yếu nào khi cài đặt qua 5 giai đoạn.
- **Câu hỏi gửi AI:**
  > *"Trong kiến trúc OpenGuard Kids, có 4 ranh giới tin cậy chính: (1) Trình duyệt Phụ huynh → Server, (2) Agent → Server, (3) Chính sách lưu trong SQLite cục bộ trên máy trẻ, và (4) Giao tiếp giữa Tray UI (`Standard User`) → Windows Service (`LocalSystem`). Bạn hướng dẫn mình cách phân bố cơ chế bảo mật phù hợp cho từng ranh giới tin cậy này và cách biểu diễn thành sơ đồ phòng thủ đa lớp bằng Mermaid."*
- **Tóm tắt câu trả lời & hướng dẫn từ AI:**
  ```mermaid
  flowchart TB
      B1["Ranh giới 1: Web Phụ huynh → OGK-Server\nHTTPS/TLS · Cookie HttpOnly+SameSite · CSRF Header · scrypt + Lockout 15p · RBAC/IDOR"]
      B2["Ranh giới 2: OGK-Agent → OGK-Server\nHTTPS/WSS · Access Token (15p) + Refresh Token · Device Fingerprint · DPAPI/AES-GCM"]
      B3["Ranh giới 3: Lưu trữ cục bộ trên Máy Con\nNTFS ACL (SYSTEM/Admin) · Ký HMAC-SHA256 Canonical JSON · Chặn SHA-256 + Monotonic Clock"]
      B4["Ranh giới 4: Tray UI (Session 1) ↔ Service (Session 0)\nLocal TCP 127.0.0.1 · Token 192-bit (compare_digest) · Nhịp tim 60s Anti-Stalkerware"]
      B1 --> B2 --> B3 --> B4
  ```
- **Áp dụng & kiểm chứng của sinh viên:** Mình lấy sơ đồ 4 ranh giới này làm cơ sở đối chiếu khi triển khai bảo mật ở GĐ1, GĐ3 và GĐ5 cũng như đánh giá mối đe dọa STRIDE trong [THREATMODEL.md](file:///D:/Dồ%20án%20học%20tập%202627%20HK1/openguard-kids/docs/THREATMODEL.md).

---

## GIAI ĐOẠN 1 — HẠ TẦNG HTTPS, CSDL SQLITE WAL, XÁC THỰC & GHÉP NỐI

### Phiên AI-07 | Giai đoạn 1 | Văn Quân | Công cụ: Google Gemini
- **Mục đích sử dụng AI:** Tra cứu cú pháp OpenSSL sinh chứng chỉ TLS tự ký chuẩn X.509 v3 có phần mở rộng `SAN` và cách nạp TLS vào máy chủ Uvicorn.
- **Nội dung thắc mắc & bối cảnh:** Khi thử tạo chứng chỉ tự ký bằng lệnh OpenSSL cũ chỉ khai báo `CN=localhost`, thư viện `httpx` và trình duyệt mới báo lỗi xác thực hostname vì yêu cầu bắt buộc phải có `Subject Alternative Name (SAN)` cho cả `DNS:localhost`, `IP:127.0.0.1` và IP mạng LAN.
- **Câu hỏi gửi AI:**
  > *"Mình đang cấu hình HTTPS tự ký cho FastAPI + Uvicorn trong `certs/generate_certs.sh` và `ogk-server/main.py`. Khi tạo chứng chỉ chỉ có `CN=localhost` thì `httpx` báo lỗi không khớp SAN. Bạn hướng dẫn mình cú pháp OpenSSL thêm trường `subjectAltName` hỗ trợ đồng thời `localhost`, `127.0.0.1` và IP LAN, cùng cách cấu hình `uvicorn.run` nạp cặp file `.crt`/`.key` đúng chuẩn."*
- **Tóm tắt câu trả lời & hướng dẫn từ AI:**
  1. Dùng cờ `-addext "subjectAltName=DNS:localhost,IP:127.0.0.1,IP:<LAN_IP>"` kết hợp RSA 2048-bit (`-newkey rsa:2048 -x509 -nodes -days 365`).
  2. Phía client sử dụng `verify="certs/server.crt"` để ghim chứng chỉ công khai thay vì tắt xác thực TLS.
  3. Khởi chạy Uvicorn với tham số `ssl_certfile` và `ssl_keyfile` khi không đứng sau reverse proxy termination.
- **Áp dụng & kiểm chứng của sinh viên:** Mình hoàn thiện [generate_certs.sh](file:///D:/Dồ%20án%20học%20tập%202627%20HK1/openguard-kids/certs/generate_certs.sh) và [main.py](file:///D:/Dồ%20án%20học%20tập%202627%20HK1/openguard-kids/ogk-server/main.py), xác nhận gọi `https://127.0.0.1:8443/health` bằng `httpx` với `verify="certs/server.crt"` thành công `200 OK`.

---

### Phiên AI-08 | Giai đoạn 1 | Văn Quân | Công cụ: Google Gemini
- **Mục đích sử dụng AI:** Tìm hiểu nguyên nhân và cách xử lý lỗi khóa tệp SQLite (`database is locked`, `[WinError 32]`) khi truy cập đa luồng trên Windows.
- **Nội dung thắc mắc & bối cảnh:** Ở máy con, nhiều luồng (`DNS Proxy`, `PolicyEnforcer`, `ScreenTimeCounter`, `SyncClient`) cùng đọc/ghi tệp `agent_cache.db`. Khi kiểm thử trên Windows, hệ thống báo `sqlite3.OperationalError: database is locked` và khi dọn tệp DB tạm phát sinh `PermissionError: [WinError 32]`.
- **Câu hỏi gửi AI:**
  > *"Trên Windows, các luồng nền trong `local_cache.py` và các request đồng thời trong `database.py` (SQLAlchemy + SQLite) bị lỗi `database is locked` và `[WinError 32]` khi đóng/xóa file DB tạm. Bạn giải thích giúp mình cơ chế khóa file của SQLite trên Windows và hướng dẫn cách bật `WAL mode`, đặt `busy_timeout`, kết hợp khóa luồng và đóng connection handle đúng cách."*
- **Tóm tắt câu trả lời & hướng dẫn từ AI:**
  1. Chế độ mặc định `DELETE` journal khóa toàn tệp khi ghi; ngoài ra trong Python, `with sqlite3.connect(...) as conn:` chỉ tự `commit/rollback` chứ **không tự gọi `conn.close()`**, khiến Windows giữ chặt file handle.
  2. Trên SQLAlchemy (`database.py`): đăng ký event `"connect"` chạy `PRAGMA journal_mode=WAL; PRAGMA foreign_keys=ON; PRAGMA busy_timeout=5000;` kèm `check_same_thread=False`.
  3. Trên `LocalCacheDB` (`local_cache.py`): bảo vệ truy cập bằng `threading.RLock()` và bọc kết nối bằng `with contextlib.closing(sqlite3.connect(self.db_path, timeout=15.0)) as conn:`; gọi `engine.dispose()` trong teardown của bài test.
- **Áp dụng & kiểm chứng của sinh viên:** Mình cập nhật [database.py](file:///D:/Dồ%20án%20học%20tập%202627%20HK1/openguard-kids/ogk-server/core/database.py) và [local_cache.py](file:///D:/Dồ%20án%20học%20tập%202627%20HK1/openguard-kids/ogk-agent/service/local_cache.py); chạy kiểm thử đa luồng và xóa DB tạm trên Windows 11 không còn lỗi khóa tệp.

---

### Phiên AI-09 | Giai đoạn 1 | Quang Minh | Công cụ: Google Gemini
- **Mục đích sử dụng AI:** Tham khảo cách thiết kế xác thực JWT kết hợp `HttpOnly` Cookie và chuỗi dependency FastAPI kiểm tra quyền sở hữu chống IDOR.
- **Nội dung thắc mắc & bối cảnh:** Nếu lưu JWT vào `localStorage` sẽ có nguy cơ lộ token khi dính XSS, còn nếu các endpoint chứa `{device_id}` chỉ kiểm tra đăng nhập mà không đối chiếu `device.parent_id == current_parent.id` thì tài khoản phụ huynh khác có thể đọc/sửa trái phép thiết bị gia đình khác.
- **Câu hỏi gửi AI:**
  > *"Mình đang xây dựng tầng xác thực trong `ogk-server/core/security.py`, `api/auth.py` và `api/deps.py` trên FastAPI. Bạn hướng dẫn mình cách thiết kế luồng cấp JWT lưu trong `HttpOnly` Cookie (vẫn hỗ trợ Bearer header khi test API), và cách tổ chức chuỗi `Depends(...)` trong `deps.py` để bắt buộc kiểm tra quyền sở hữu thiết bị chống lỗ hổng IDOR một cách thống nhất."*
- **Tóm tắt câu trả lời & hướng dẫn từ AI:**
  1. Đóng gói `sub`, `role`, `jti`, `exp` vào JWT và gắn qua `response.set_cookie("ogk_access_token", token, httponly=True, samesite="lax", secure=...)`.
  2. Xây dựng 2 tầng dependency nối tiếp: `get_current_parent` (giải mã JWT từ Cookie/Bearer) → `get_owned_device(device_id, parent=Depends(get_current_parent))` kiểm tra đồng thời `Device.id == device_id` và `Device.parent_id == parent.id`, trả `HTTP 403`/`404` ngay nếu không khớp.
- **Áp dụng & kiểm chứng của sinh viên:** Mình cài đặt hoàn chỉnh trong [security.py](file:///D:/Dồ%20án%20học%20tập%202627%20HK1/openguard-kids/ogk-server/core/security.py), [auth.py](file:///D:/Dồ%20án%20học%20tập%202627%20HK1/openguard-kids/ogk-server/api/auth.py) và [deps.py](file:///D:/Dồ%20án%20học%20tập%202627%20HK1/openguard-kids/ogk-server/api/deps.py), kiểm thử xác nhận phụ huynh B gọi vào `device_id` của phụ huynh A bị từ chối.

---

### Phiên AI-10 | Giai đoạn 1 | Quang Minh | Công cụ: Google Gemini
- **Mục đích sử dụng AI:** Tham khảo thuật toán Sliding Window Rate Limiting chạy nội bộ trong bộ nhớ Python không phụ thuộc Redis.
- **Nội dung thắc mắc & bối cảnh:** Hệ thống cần triển khai gọn nhẹ trong 15 phút trên Windows sạch không cần cài thêm Redis, nhưng các endpoint nhạy cảm (`/auth/login`, `/enroll/verify`) vẫn bắt buộc phải giới hạn tần suất yêu cầu để chống tấn công dò mật khẩu và dò mã ghép đôi.
- **Câu hỏi gửi AI:**
  > *"Mình muốn cài đặt bộ giới hạn tần suất (Rate Limiter) chạy ngay trong tiến trình FastAPI ở `ogk-server/core/rate_limit.py` không cần cài Redis. Bạn hướng dẫn mình thuật toán Sliding Window dùng `collections.deque` kết hợp `threading.Lock`, cách phân tách hạn mức theo từng `scope` (login, enroll, refresh) và lưu ý tránh bị giả mạo IP nguồn qua header `X-Forwarded-For`."*
- **Tóm tắt câu trả lời & hướng dẫn từ AI:**
  1. Lưu bảng băm `{(scope, client_ip): deque[float]}` bảo vệ bằng `threading.Lock`; mỗi yêu cầu loại bỏ các mốc cũ hơn `now - window_seconds` ở đầu deque, nếu độ dài đạt ngưỡng thì ném `HTTP 429 Too Many Requests` kèm header `Retry-After`.
  2. Chỉ đọc `X-Forwarded-For` khi có cấu hình tin cậy reverse proxy; mặc định dùng `request.client.host`.
- **Áp dụng & kiểm chứng của sinh viên:** Mình triển khai [rate_limit.py](file:///D:/Dồ%20án%20học%20tập%202627%20HK1/openguard-kids/ogk-server/core/rate_limit.py) và kiểm thử gửi liên tiếp vượt ngưỡng xác nhận Server trả về đúng `HTTP 429`.

---

### Phiên AI-11 | Giai đoạn 1 | Minh Nhật | Công cụ: Google Gemini
- **Mục đích sử dụng AI:** Tham khảo quy trình kỹ thuật ghép đôi thiết bị đầu cuối an toàn bằng mã ngắn hạn dùng một lần mà không lưu mật khẩu phụ huynh trên máy trẻ.
- **Nội dung thắc mắc & bối cảnh:** Khi cài đặt `OGK-Agent` lên máy trẻ, nếu yêu cầu nhập và lưu mật khẩu tài khoản phụ huynh thì một khi máy trẻ bị xâm nhập sẽ lộ toàn bộ quyền quản trị gia đình. Mình cần cơ chế ghép đôi bằng mã ngắn hạn để đổi lấy token riêng cho từng thiết bị.
- **Câu hỏi gửi AI:**
  > *"Mình đang xây dựng luồng ghép đôi thiết bị giữa `ogk-server/api/enroll.py` và `ogk-agent/installer/enroll_cli.py`. Bạn hướng dẫn mình cách sinh mã ghép đôi an toàn bằng module `secrets` (tránh các ký tự dễ nhìn nhầm), cách xác thực dùng 1 lần và vô hiệu hóa mã sau khi ghép đôi thành công, cũng như lý do chỉ nên lưu mã băm của `agent_token` trong CSDL Server."*
- **Tóm tắt câu trả lời & hướng dẫn từ AI:**
  1. Dùng `secrets.choice` trên bảng chữ số/chữ hoa đã loại bỏ `0/O`, `1/I/L` để tạo mã dễ đọc và an toàn mật mã.
  2. Khi nhận yêu cầu ghép đôi: kiểm tra mã tồn tại, chưa dùng và còn hiệu lực; cấp `agent_token` ngẫu nhiên 256-bit, chỉ lưu bản băm vào cột `agent_token_hash` trong CSDL và đặt ngay `enrollment_code = None` để chống dùng lại.
  3. Phía `enroll_cli.py` lưu thông tin cấu hình thiết bị và kiểm tra kết nối xác nhận ghép đôi thành công.
- **Áp dụng & kiểm chứng của sinh viên:** Mình hoàn thiện luồng ghép đôi trong [enroll.py](file:///D:/Dồ%20án%20học%20tập%202627%20HK1/openguard-kids/ogk-server/api/enroll.py) và [enroll_cli.py](file:///D:/Dồ%20án%20học%20tập%202627%20HK1/openguard-kids/ogk-agent/installer/enroll_cli.py), kiểm thử dùng lại mã đã ghép bị từ chối ngay.

---

### Phiên AI-12 | Giai đoạn 1 | Minh Nhật | Công cụ: Google Gemini
- **Mục đích sử dụng AI:** Tìm hiểu các nguyên tắc bảo mật giao tiếp form đăng nhập phía trình duyệt (`login.html`) khi làm việc với `HttpOnly` Cookie và phản hồi lỗi xác thực.
- **Nội dung thắc mắc & bối cảnh:** Khi nối giao diện `ogk-server/web/templates/login.html` với API `POST /auth/login`, mình gặp hai vấn đề: trình duyệt đôi khi không gửi/nhận Cookie khi dùng `fetch()`, và nếu thông báo lỗi ghi rõ *"Sai mật khẩu"* vs *"Tài khoản không tồn tại"* thì kẻ tấn công có thể dò danh sách tài khoản (*username enumeration*).
- **Câu hỏi gửi AI:**
  > *"Mình đang hoàn thiện giao diện đăng nhập `ogk-server/web/templates/login.html` gọi API `/auth/login` bằng `fetch()`. Bạn hướng dẫn mình cách cấu hình `credentials` và header cần thiết để trình duyệt lưu `HttpOnly` Cookie đúng chuẩn, cách xử lý hiển thị thông báo lỗi thân thiện cho các mã `401` (không tiết lộ tài khoản tồn tại hay không), `423` (khóa tạm 15 phút) và `429` (vượt giới hạn tần suất)."*
- **Tóm tắt câu trả lời & hướng dẫn từ AI:**
  1. Truyền `credentials: "same-origin"` và `headers: {"Content-Type": "application/json", "X-Requested-With": "XMLHttpRequest"}` trong `fetch()` để bảo đảm gửi/nhận Cookie và vượt qua kiểm tra CSRF hợp lệ.
  2. Trả thông báo chung cho `401` (*"Tên đăng nhập hoặc mật khẩu không đúng"*), đồng thời hiển thị rõ thông báo thời gian chờ khi nhận `423 Locked` hoặc `429 Too Many Requests` từ trường `detail`.
- **Áp dụng & kiểm chứng của sinh viên:** Mình cập nhật [login.html](file:///D:/Dồ%20án%20học%20tập%202627%20HK1/openguard-kids/ogk-server/web/templates/login.html) và kiểm chứng đầy đủ các trạng thái đăng nhập thành công, sai mật khẩu và bị khóa tạm trên Chrome/Edge.

---

## GIAI ĐOẠN 2 — LÕI OFFLINE AGENT (ĐẾM GIỜ, DNS PROXY, APP CONTROLLER & ENFORCER)

### Phiên AI-13 | Giai đoạn 2 | Văn Quân | Công cụ: Google Gemini
- **Mục đích sử dụng AI:** Tìm hiểu cách dùng `time.monotonic()` chống gian lận chỉnh lùi đồng hồ Windows và xin ví dụ đoạn code mẫu cho vòng đếm giây an toàn.
- **Nội dung thắc mắc & bối cảnh:** Khi xây dựng `screentime_counter.py`, nếu lấy hiệu hai mốc `datetime.now()` thì trẻ chỉnh lùi đồng hồ Windows 3 tiếng sẽ làm sai lệch số phút đã dùng. Mình cần biết cách đo thời gian đơn điệu không bị ảnh hưởng bởi việc đổi giờ hệ thống và cách tránh cộng dồn thời gian khi máy ngủ đông (Sleep/Hibernate).
- **Câu hỏi gửi AI:**
  > *"Mình đang làm bộ đếm thời gian sử dụng máy tính trong `ogk-agent/service/screentime_counter.py`. Nếu dùng `time.time()` thì khi chỉnh lùi giờ Windows sẽ bị sai quota. Bạn hướng dẫn mình nguyên lý dùng `time.monotonic()`, cách phát hiện bước nhảy bất thường sau khi máy ngủ dậy hoặc bị tua đồng hồ, và cho mình **ví dụ ngắn cách viết hàm `tick()`** bằng Python."*
- **Tóm tắt câu trả lời & hướng dẫn từ AI:**
  1. Dùng `time.monotonic()` tính `delta` vì đồng hồ đơn điệu chỉ tăng tiến; chặn ngưỡng `max_step` (VD `15s`) để không cộng thời gian máy ngủ đông.
  2. So sánh song song `abs((now_wall - last_wall) - delta_mono) > 120` để nhận diện hành vi tua đồng hồ hệ thống (`CLOCK_TAMPERED`).
  3. **Ví dụ đoạn code minh họa cách viết `tick()`:**
  ```python
  def tick(self, max_step: float = 15.0) -> tuple[float, bool]:
      now_mono = time.monotonic()
      now_wall = time.time()
      delta_mono = max(0.0, now_mono - self._last_mono)
      delta_wall = now_wall - self._last_wall
      clock_tampered = abs(delta_wall - delta_mono) > 120.0
      self._last_mono, self._last_wall = now_mono, now_wall
      counted = delta_mono if delta_mono <= max_step else 0.0
      return counted, clock_tampered
  ```
- **Áp dụng & kiểm chứng của sinh viên:** Mình mở rộng mẫu này vào [screentime_counter.py](file:///D:/Dồ%20án%20học%20tập%202627%20HK1/openguard-kids/ogk-agent/service/screentime_counter.py) kèm cộng dồn xuống `daily_usage`, kiểm chứng kịch bản lùi đồng hồ 3 giờ trong `test_stage2_local.py` và `test_stage3_sync.py`.

---

### Phiên AI-14 | Giai đoạn 2 | Văn Quân | Công cụ: Google Gemini
- **Mục đích sử dụng AI:** Tham khảo mô hình hàng đợi ngoại tuyến Store-and-Forward 2 pha trong SQLite và cấu trúc kiểm thử cục bộ Agent trên Windows.
- **Nội dung thắc mắc & bối cảnh:** Khi máy con mất kết nối Internet nhiều giờ, các sự kiện chặn web/app và cảnh báo phải được lưu cục bộ theo thứ tự FIFO rồi đẩy dần lên Server khi có mạng lại mà không bị mất dữ liệu nếu quá trình gửi bị ngắt giữa chừng.
- **Câu hỏi gửi AI:**
  > *"Trong `ogk-agent/service/local_cache.py`, mình cần cài đặt hàng đợi ngoại tuyến Store-and-Forward lưu sự kiện khi máy mất mạng. Bạn hướng dẫn mình cách thiết kế bảng SQLite kèm khóa chống trùng `idempotency_key` (UUID) và quy trình đọc – gửi – xác nhận xóa theo lô (batch 50 bản ghi) sao cho không mất sự kiện nếu rớt mạng giữa chừng."*
- **Tóm tắt câu trả lời & hướng dẫn từ AI:**
  1. Bảng `event_queue(id INTEGER PRIMARY KEY AUTOINCREMENT, idempotency_key TEXT UNIQUE, event_type TEXT, payload_json TEXT, created_at TEXT)`.
  2. Tách quy trình 2 pha: `peek_events(limit=50)` đọc danh sách `id` chưa gửi → gửi HTTPS lên Server → chỉ gọi `delete_events_by_ids(sent_ids)` khi Server xác nhận `HTTP 200`.
  3. Không xóa sự kiện trước khi gọi mạng; giữ giới hạn dung lượng hàng đợi tối đa để tránh tràn đĩa khi mất mạng nhiều tuần.
- **Áp dụng & kiểm chứng của sinh viên:** Mình triển khai trong [local_cache.py](file:///D:/Dồ%20án%20học%20tập%202627%20HK1/openguard-kids/ogk-agent/service/local_cache.py) và viết bộ kiểm thử cục bộ [test_stage2_local.py](file:///D:/Dồ%20án%20học%20tập%202627%20HK1/openguard-kids/ogk-agent/test_stage2_local.py) vượt qua 4/4 bài test trên Windows 11.

---

### Phiên AI-15 | Giai đoạn 2 | Minh Nhật | Công cụ: Google Gemini
- **Mục đích sử dụng AI:** Tra cứu cách sử dụng thư viện `dnslib` với UDP socket cổng 53 và xin ví dụ đoạn code đối khớp tên miền con + trả gói sinkhole `0.0.0.0`.
- **Nội dung thắc mắc & bối cảnh:** Khi viết `ogk-agent/service/dns_proxy.py`, nếu dùng kiểm tra chuỗi `if rule in domain:` thì chặn `game.com` sẽ chặn nhầm cả `boardgame.com`. Mình cần biết cách chuẩn hóa tên miền, đối khớp chính xác theo ranh giới dấu chấm và dựng gói trả lời sinkhole cho cả IPv4 (`A`) và IPv6 (`AAAA`).
- **Câu hỏi gửi AI:**
  > *"Mình đang xây dựng Local DNS Proxy bằng Python `socket.SOCK_DGRAM` và `dnslib` trong `ogk-agent/service/dns_proxy.py`. Bạn hướng dẫn mình thuật toán đối khớp tên miền con độ phức tạp $O(\text{số nhãn})$ không bị chặn nhầm hậu tố giả và cho mình **ví dụ đoạn code Python dùng `dnslib`** để trả lời `0.0.0.0` (QTYPE.A) / `::` (QTYPE.AAAA) khi tên miền nằm trong danh sách chặn."*
- **Tóm tắt câu trả lời & hướng dẫn từ AI:**
  1. Chuẩn hóa `qname = str(req.q.qname).rstrip(".").lower()` và duyệt lần lượt từng hậu tố cắt theo dấu `.` trong một `set` (nhanh $O(\text{số nhãn})$).
  2. **Ví dụ đoạn code minh họa:**
  ```python
  from dnslib import DNSRecord, RR, QTYPE, A, AAAA

  def match_domain(domain: str, rules: set[str]) -> bool:
      parts = domain.rstrip(".").lower().split(".")
      return any(".".join(parts[i:]) in rules for i in range(len(parts)))

  def build_sinkhole_reply(req: DNSRecord) -> bytes:
      reply = req.reply()
      qtype = req.q.qtype
      if qtype == QTYPE.A:
          reply.add_answer(RR(req.q.qname, QTYPE.A, rdata=A("0.0.0.0"), ttl=60))
      elif qtype == QTYPE.AAAA:
          reply.add_answer(RR(req.q.qname, QTYPE.AAAA, rdata=AAAA("::"), ttl=60))
      return reply.pack()
  ```
- **Áp dụng & kiểm chứng của sinh viên:** Mình cài đặt hoàn chỉnh vào [dns_proxy.py](file:///D:/Dồ%20án%20học%20tập%202627%20HK1/openguard-kids/ogk-agent/service/dns_proxy.py), kiểm thử xác nhận `sub.example.com` bị sinkhole đúng còn `notexample.com` đi qua bình thường.

---

### Phiên AI-16 | Giai đoạn 2 | Minh Nhật | Công cụ: Google Gemini
- **Mục đích sử dụng AI:** Tham khảo cơ chế chống bão log và bão popup (Cooldown theo tên miền) ở tầng DNS Proxy.
- **Nội dung thắc mắc & bối cảnh:** Khi mở một trang web bị chặn trên trình duyệt Chrome, hệ điều hành gửi liên tiếp 15–30 truy vấn DNS (`A`, `AAAA`, `HTTPS`, retry) trong 2 giây. Nếu mỗi gói tin bị chặn đều ghi vào `LocalCacheDB` và bật 1 cửa sổ giải thích NT4 thì DB phình to và màn hình trẻ bị bật liên tục nhiều hộp thoại.
- **Câu hỏi gửi AI:**
  > *"Khi thử nghiệm `dns_proxy.py`, mỗi lần trình duyệt vào 1 trang bị chặn là phát sinh hàng chục gói DNS lặp lại trong vài giây, làm tràn bảng sự kiện và bật nhiều popup cùng lúc. Bạn hướng dẫn mình cách thiết kế cơ chế Cooldown trong bộ nhớ để mọi gói DNS vẫn bị chặn tuyệt đối nhưng chỉ ghi log và báo popup 1 lần trong khoảng 10–30 giây."*
- **Tóm tắt câu trả lời & hướng dẫn từ AI:**
  1. Tách riêng bước **chặn gói tin** (luôn trả `0.0.0.0`/`::` cho 100% truy vấn) khỏi bước **phát sự kiện/log**.
  2. Duy trì dictionary `_cooldown: dict[str, float]` lưu `time.monotonic()` lần báo gần nhất cho từng tên miền (khóa bằng `threading.Lock`); chỉ ghi DB và đẩy IPC khi `now - last_ts >= cooldown_seconds`, định kỳ dọn mục hết hạn để tránh rò bộ nhớ.
- **Áp dụng & kiểm chứng của sinh viên:** Mình tích hợp vào [dns_proxy.py](file:///D:/Dồ%20án%20học%20tập%202627%20HK1/openguard-kids/ogk-agent/service/dns_proxy.py), kiểm thử mở trang bị chặn xác nhận 100% gói bị chặn nhưng chỉ sinh đúng 1 dòng log và 1 popup NT4.

---

### Phiên AI-17 | Giai đoạn 2 | Quang Minh | Công cụ: Google Gemini
- **Mục đích sử dụng AI:** Tra cứu cách sử dụng thư viện `psutil` quét và dừng tiến trình Windows an toàn, nhẹ CPU và bảo vệ tiến trình cốt lõi của hệ điều hành.
- **Nội dung thắc mắc & bối cảnh:** Trong `ogk-agent/service/app_controller.py`, vòng lặp quét tiến trình chạy mỗi 2 giây. Khi gọi `proc.exe()` trên các tiến trình hệ thống quyền cao của Windows, chương trình dễ gặp `psutil.AccessDenied` hoặc `psutil.NoSuchProcess` làm gián đoạn vòng quét.
- **Câu hỏi gửi AI:**
  > *"Mình đang lập trình `ogk-agent/service/app_controller.py` dùng `psutil` quét tiến trình Windows mỗi 2 giây. Bạn hướng dẫn mình cách dùng `psutil.process_iter` ít tốn CPU nhất, danh sách ngoại lệ cần bắt trên Windows, danh sách tiến trình hệ thống tuyệt đối không được đóng và cách dừng tiến trình êm ái (`terminate` trước rồi mới `kill`)."*
- **Tóm tắt câu trả lời & hướng dẫn từ AI:**
  1. Dùng `psutil.process_iter(attrs=["pid", "name", "exe"])` để gom lời gọi hệ thống, bọc trong `try ... except (psutil.NoSuchProcess, psutil.AccessDenied, psutil.ZombieProcess)`.
  2. Khai báo tập bất biến `PROTECTED_PROCESSES` (`system`, `csrss.exe`, `wininit.exe`, `services.exe`, `lsass.exe`, `svchost.exe`, `explorer.exe`, `dwm.exe` và PID của chính Agent/Tray UI).
  3. Gọi `proc.terminate()`, chờ `proc.wait(timeout=1.5)`, nếu tiến trình vẫn sống mới gọi `proc.kill()`.
- **Áp dụng & kiểm chứng của sinh viên:** Mình triển khai trong [app_controller.py](file:///D:/Dồ%20án%20học%20tập%202627%20HK1/openguard-kids/ogk-agent/service/app_controller.py) và kiểm thử đóng `notepad.exe` thật trên Windows 11 với mức chiếm dụng CPU rất thấp.

---

### Phiên AI-18 | Giai đoạn 2 | Quang Minh | Công cụ: Google Gemini
- **Mục đích sử dụng AI:** Tham khảo thuật toán kiểm tra khung giờ ngủ vắt qua nửa đêm và xin ví dụ đoạn code xử lý điều kiện biên `23:59 → 00:00`.
- **Nội dung thắc mắc & bối cảnh:** Trong `ogk-agent/service/policy_enforcer.py`, giờ ngủ của trẻ thường trải qua hai ngày khác nhau (ví dụ `21:30` tối đến `06:30` sáng hôm sau). Phép so sánh tuyến tính `start <= now <= end` sẽ sai hoàn toàn khi `start > end`.
- **Câu hỏi gửi AI:**
  > *"Trong `policy_enforcer.py`, lịch giờ ngủ của trẻ thường vắt qua nửa đêm như `21:30 → 06:30` bên cạnh lịch nghỉ trưa trong ngày `12:00 → 13:30`. Bạn hướng dẫn mình thuật toán kiểm tra thời điểm hiện tại có nằm trong khoảng cấm không cho cả 2 trường hợp và cho mình **ví dụ đoạn code Python** xử lý gọn không lỗi mốc `00:00`."*
- **Tóm tắt câu trả lời & hướng dẫn từ AI:**
  1. Quy đổi thời gian `HH:MM` sang tổng số phút kể từ `00:00` (`h * 60 + m`) để tách rõ 2 nhánh `start <= end` (trong ngày) và `start > end` (qua nửa đêm).
  2. **Ví dụ đoạn code minh họa:**
  ```python
  def is_in_time_window(now_hhmm: str, start_hhmm: str, end_hhmm: str) -> bool:
      to_min = lambda s: int(s.split(":")[0]) * 60 + int(s.split(":")[1])
      now_m, start_m, end_m = to_min(now_hhmm), to_min(start_hhmm), to_min(end_hhmm)
      if start_m <= end_m:
          return start_m <= now_m < end_m
      return now_m >= start_m or now_m < end_m
  ```
- **Áp dụng & kiểm chứng của sinh viên:** Mình tích hợp vào [policy_enforcer.py](file:///D:/Dồ%20án%20học%20tập%202627%20HK1/openguard-kids/ogk-agent/service/policy_enforcer.py) cùng lưới lịch tuần `7×48` và kiểm thử các mốc biên `21:29`, `23:45`, `00:15`, `06:30`.

---

## GIAI ĐOẠN 3 — ĐỒNG BỘ HEARTBEAT 60S, KÝ HMAC, CHẶN SHA-256, IPC & MINH BẠCH NT1–NT6

### Phiên AI-19 | Giai đoạn 3 | Văn Quân | Công cụ: Google Gemini
- **Mục đích sử dụng AI:** Tra cứu cách gọi Win32 API `GetLastInputInfo` qua thư viện chuẩn `ctypes` để phát hiện máy rảnh (Idle > 5 phút) và xin ví dụ code xử lý tràn số 32-bit `DWORD`.
- **Nội dung thắc mắc & bối cảnh:** Nếu trẻ rời bàn hơn 5 phút (`300 giây`) mà quên khóa máy, `screentime_counter.py` cần tự dừng đếm giờ để không trừ oan quota. Mình muốn gọi trực tiếp Win32 API bằng `ctypes` mà không cài thêm thư viện ngoài.
- **Câu hỏi gửi AI:**
  > *"Mình muốn bổ sung tính năng dừng đếm giờ khi trẻ không chạm chuột/bàn phím quá 300 giây trong `screentime_counter.py`. Bạn hướng dẫn mình cách dùng `ctypes` gọi Win32 API `GetLastInputInfo` kết hợp `GetTickCount`, lưu ý xử lý tràn 32-bit `DWORD` nếu máy bật lâu ngày, và cho mình **ví dụ đoạn code minh họa**."*
- **Tóm tắt câu trả lời & hướng dẫn từ AI:**
  1. `LASTINPUTINFO.dwTime` trả về tick 32-bit (tự quay vòng sau ~49,7 ngày), do đó cần lấy hiệu có mặt nạ `& 0xFFFFFFFF` với `GetTickCount()`.
  2. **Ví dụ đoạn code minh họa:**
  ```python
  import ctypes

  class LASTINPUTINFO(ctypes.Structure):
      _fields_ = [("cbSize", ctypes.c_uint), ("dwTime", ctypes.c_uint)]

  def get_windows_idle_seconds() -> float:
      lii = LASTINPUTINFO(cbSize=ctypes.sizeof(LASTINPUTINFO))
      if not ctypes.windll.user32.GetLastInputInfo(ctypes.byref(lii)):
          return 0.0
      tick = ctypes.windll.kernel32.GetTickCount()
      elapsed_ms = (tick - lii.dwTime) & 0xFFFFFFFF
      return elapsed_ms / 1000.0
  ```
- **Áp dụng & kiểm chứng của sinh viên:** Mình bổ sung vào [screentime_counter.py](file:///D:/Dồ%20án%20học%20tập%202627%20HK1/openguard-kids/ogk-agent/service/screentime_counter.py) có fallback an toàn cho môi trường non-Windows và kiểm chứng ở `tests/test_stage3_sync.py`.

---

### Phiên AI-20 | Giai đoạn 3 | Văn Quân | Công cụ: Google Gemini
- **Mục đích sử dụng AI:** Tham khảo cách thiết kế dịch vụ Nhật ký Kiểm toán (`AuditLog`) lưu đối chiếu `old_value`/`new_value` dạng JSON Diff và kỹ thuật tổ chức dữ liệu kiểm thử tên miền chuẩn RFC 2606.
- **Nội dung thắc mắc & bối cảnh:** Nguyên tắc minh bạch NT5 đòi hỏi mọi thay đổi luật phải lưu lại giá trị trước và sau để so sánh rõ ràng. Ngoài ra, bộ dữ liệu 200+ tên miền phân loại phục vụ kiểm thử (`shared/domain_categories_200.json`) không được phép chứa tên miền độc hại/khiêu dâm thật.
- **Câu hỏi gửi AI:**
  > *"Mình đang triển khai `ogk-server/services/audit_service.py`, `shared/domain_categories_200.json` và bộ kiểm thử tích hợp `tests/test_stage3_sync.py`. Bạn hướng dẫn mình: (1) Cách viết hàm `record_audit_log(...)` tuần tự hóa `old_value`/`new_value` chuẩn tiếng Việt dễ so sánh diff mà không làm hỏng transaction chính nếu ghi log phụ bị lỗi; (2) Cách áp dụng chuẩn RFC 2606 (`*.example.com`) cho các nhóm tên miền nhạy cảm mô phỏng; và (3) Cách dùng FastAPI `TestClient` kết hợp SQLite DB cô lập để chạy integration test sạch."*
- **Tóm tắt câu trả lời & hướng dẫn từ AI:**
  1. Serialize JSON với `json.dumps(val, ensure_ascii=False, sort_keys=True)` và tách hàm phụ trợ ghi `AuditLog` có xử lý ngoại lệ an toàn.
  2. Dùng các miền giáo dục công khai cho nhóm học tập và dành riêng hậu tố `.example.com` (RFC 2606 dành riêng cho kiểm thử, không bao giờ phân giải ra web thật) cho nhóm `khong_phu_hop_mo_phong`.
  3. Trong `tests/test_stage3_sync.py`, ghi đè dependency `get_db` bằng `app.dependency_overrides` trỏ tới file SQLite tạm rồi `engine.dispose()` sau khi hoàn tất.
- **Áp dụng & kiểm chứng của sinh viên:** Mình hoàn thiện [audit_service.py](file:///D:/Dồ%20án%20học%20tập%202627%20HK1/openguard-kids/ogk-server/services/audit_service.py), [domain_categories_200.json](file:///D:/Dồ%20án%20học%20tập%202627%20HK1/openguard-kids/shared/domain_categories_200.json) (220 tên miền hợp lệ) và [test_stage3_sync.py](file:///D:/Dồ%20án%20học%20tập%202627%20HK1/openguard-kids/tests/test_stage3_sync.py) đạt 15/15 PASS.

---

### Phiên AI-21 | Giai đoạn 3 | Quang Minh | Công cụ: Google Gemini
- **Mục đích sử dụng AI:** Tham khảo kỹ thuật tính mã băm `SHA-256` theo khối (chunked hashing) kết hợp bộ nhớ đệm metadata để chặn ứng dụng đổi tên `.exe` mà không nghẽn ổ đĩa.
- **Nội dung thắc mắc & bối cảnh:** Nếu trẻ đổi tên `roblox.exe` thành `baitap_toan.exe`, kiểm tra theo tên tiến trình sẽ bị vượt qua. Tuy nhiên nếu cứ 2 giây lại đọc toàn bộ dung lượng của hàng chục file `.exe` để tính `SHA-256` thì I/O đĩa sẽ tăng vọt.
- **Câu hỏi gửi AI:**
  > *"Mình cần nâng cấp `ogk-agent/service/app_controller.py` để chặn tiến trình theo danh sách `blocked_app_hashes` (SHA-256). Bạn hướng dẫn mình cách tối ưu bộ đệm hash theo metadata tệp `(path, mtime, size)` để không phải đọc lại đĩa mỗi 2 giây và cho mình **ví dụ đoạn code Python** tính `SHA-256` theo từng khối 64 KB."*
- **Tóm tắt câu trả lời & hướng dẫn từ AI:**
  1. Chỉ gọi `os.stat(exe_path)` lấy `(st_mtime_ns, st_size)`; nếu khớp mục đã lưu trong cache RAM thì trả ngay mã hash mà không cần mở tệp.
  2. **Ví dụ đoạn code minh họa:**
  ```python
  import hashlib, os

  def compute_sha256_cached(exe_path: str, cache: dict) -> str | None:
      norm = os.path.normcase(os.path.abspath(exe_path))
      st = os.stat(norm)
      key = (norm, st.st_mtime_ns, st.st_size)
      if key in cache:
          return cache[key]
      h = hashlib.sha256()
      with open(norm, "rb") as f:
          for chunk in iter(lambda: f.read(65536), b""):
              h.update(chunk)
      digest = h.hexdigest().lower()
      cache[key] = digest
      return digest
  ```
- **Áp dụng & kiểm chứng của sinh viên:** Mình tích hợp vào [app_controller.py](file:///D:/Dồ%20án%20học%20tập%202627%20HK1/openguard-kids/ogk-agent/service/app_controller.py); kiểm chứng copy `notepad.exe` sang tên giả khác vẫn bị nhận diện đúng SHA-256 và đóng ngay trong 2 giây.

---

### Phiên AI-22 | Giai đoạn 3 | Quang Minh | Công cụ: Google Gemini
- **Mục đích sử dụng AI:** Tham khảo kỹ thuật Canonical JSON và ký xác thực toàn vẹn `HMAC-SHA256` dùng chung giữa Server và Agent chống sửa tệp chính sách cục bộ.
- **Nội dung thắc mắc & bối cảnh:** Nếu không có chữ ký toàn vẹn, dữ liệu chính sách lưu trong `agent_cache.db` có thể bị sửa đổi trái phép (ví dụ tăng hạn mức lên `9999` phút). Khi ký JSON giữa 2 thành phần khác nhau, chỉ cần khác thứ tự khóa hoặc dấu cách là chữ ký sẽ sai lệch.
- **Câu hỏi gửi AI:**
  > *"Mình muốn xây dựng module dùng chung `shared/policy_signing.py` để `ogk-server/api/policy.py` ký chính sách bằng `HMAC-SHA256` và `policy_enforcer.py` kiểm tra lại trước khi nạp. Bạn hướng dẫn mình cách chuẩn hóa Canonical JSON nhất quán 100% giữa hai đầu, cách ngăn tấn công phát lại bản cũ (rollback) và cho mình **ví dụ đoạn code ký và xác thực an toàn chống timing attack**."*
- **Tóm tắt câu trả lời & hướng dẫn từ AI:**
  1. Chuẩn hóa bằng `json.dumps(..., sort_keys=True, separators=(",", ":"), ensure_ascii=False)` và đưa cả `device_id`, `version` vào phần dữ liệu ký để chống tráo máy hoặc hạ phiên bản chính sách.
  2. Luôn so sánh chữ ký bằng `hmac.compare_digest` thay cho `==`.
  3. **Ví dụ đoạn code minh họa:**
  ```python
  import hashlib, hmac, json

  def sign_policy(policy_dict: dict, secret: str) -> str:
      unsigned = {k: v for k, v in policy_dict.items() if k != "hmac_signature"}
      canonical = json.dumps(unsigned, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
      return hmac.new(secret.encode("utf-8"), canonical.encode("utf-8"), hashlib.sha256).hexdigest()

  def verify_policy(policy_dict: dict, secret: str) -> bool:
      sig = str(policy_dict.get("hmac_signature") or "")
      return bool(sig) and hmac.compare_digest(sign_policy(policy_dict, secret), sig)
  ```
- **Áp dụng & kiểm chứng của sinh viên:** Mình triển khai [policy_signing.py](file:///D:/Dồ%20án%20học%20tập%202627%20HK1/openguard-kids/shared/policy_signing.py) và nối vào [policy.py](file:///D:/Dồ%20án%20học%20tập%202627%20HK1/openguard-kids/ogk-server/api/policy.py) + [policy_enforcer.py](file:///D:/Dồ%20án%20học%20tập%202627%20HK1/openguard-kids/ogk-agent/service/policy_enforcer.py); thử sửa 1 ký tự trong JSON bị từ chối ngay lập tức.

---

### Phiên AI-23 | Giai đoạn 3 | Quang Minh | Công cụ: Google Gemini
- **Mục đích sử dụng AI:** Tham khảo thiết kế giao thức Local IPC bảo mật bằng Token 192-bit và cơ chế theo dõi nhịp tim Tray UI chống biến tướng Stalkerware.
- **Nội dung thắc mắc & bối cảnh:** Cổng IPC TCP trên `127.0.0.1` cho phép `Tray UI` đọc trạng thái và gửi yêu cầu xin thêm giờ sang `OGK-Service`. Nếu không xác thực, tiến trình khác trên máy có thể giả mạo lệnh IPC; ngược lại nếu Tray UI bị tắt/xóa, Service cần tự tạm dừng cưỡng chế sau 60 giây để không hoạt động ẩn lén.
- **Câu hỏi gửi AI:**
  > *"Mình đang xây dựng `ogk-agent/service/ipc_server.py` và `ogk-agent/tray_ui/ipc_client.py` giao tiếp qua TCP `127.0.0.1`. Bạn hướng dẫn mình cấu trúc gói tin JSON-line gắn `ipc_token` 192-bit (`secrets.token_urlsafe(24)`), quy trình kiểm tra token chống brute-force cục bộ và cách thiết kế thông điệp `TRAY_PING` để `PolicyEnforcer` tự đặt `enforcement_paused = True` khi mất nhịp tim Tray UI quá 60 giây."*
- **Tóm tắt câu trả lời & hướng dẫn từ AI:**
  1. Quy ước mỗi yêu cầu/phản hồi là một dòng JSON kết thúc bằng `\n` (giới hạn kích thước bộ đệm đọc để tránh cạn bộ nhớ): `{"token": "...", "action": "TRAY_PING" | "GET_STATUS" | ..., "payload": {...}}`.
  2. Kiểm tra `hmac.compare_digest(req_token, server_token)` ngay trước khi xử lý; sai token trả `{"ok": false, "error": "UNAUTHORIZED"}` và đóng socket ngay.
  3. Tray UI gửi `TRAY_PING` mỗi 15 giây; Service cập nhật `last_tray_ping_mono = time.monotonic()`. Nếu khoảng thời gian từ lần ping cuối vượt `60 giây`, kích hoạt `enforcement_paused = True` và tạm nhả lọc DNS.
- **Áp dụng & kiểm chứng của sinh viên:** Mình hoàn thiện [ipc_server.py](file:///D:/Dồ%20án%20học%20tập%202627%20HK1/openguard-kids/ogk-agent/service/ipc_server.py) và [ipc_client.py](file:///D:/Dồ%20án%20học%20tập%202627%20HK1/openguard-kids/ogk-agent/tray_ui/ipc_client.py), kiểm thử từ chối sai token và tự tạm dừng khi mất Tray UI (bằng chứng `M3.8`).

---

### Phiên AI-24 | Giai đoạn 3 | Minh Nhật | Công cụ: Google Gemini
- **Mục đích sử dụng AI:** Tham khảo kỹ thuật chống ghi trùng sự kiện theo lô (`idempotency_key`) ở API Heartbeat 60s và cơ chế tự dọn dữ liệu quá 90 ngày.
- **Nội dung thắc mắc & bối cảnh:** Khi Agent đẩy lô 50 sự kiện qua `POST /events/heartbeat`, nếu Server đã commit vào CSDL nhưng rớt mạng trước khi Agent nhận phản hồi `200 OK`, chu kỳ sau Agent sẽ gửi lại đúng lô đó. Nếu không xử lý idempotency ở phía Server sẽ gây lỗi `IntegrityError` (500) hoặc nhân đôi số liệu báo cáo.
- **Câu hỏi gửi AI:**
  > *"Trong `ogk-server/api/events.py`, endpoint `POST /events/heartbeat` nhận mảng sự kiện kèm `idempotency_key` từ `sync_client.py`. Bạn hướng dẫn mình cách xử lý một lô sự kiện chứa lẫn bản ghi mới và bản ghi đã gửi trước đó sao cho chỉ chèn bản ghi mới, không bị lỗi 500, trả về chính xác số bản ghi đã lưu và tích hợp bước tự động xóa sự kiện cũ quá 90 ngày."*
- **Tóm tắt câu trả lời & hướng dẫn từ AI:**
  1. Rút tập `keys = {e.idempotency_key for e in batch}` rồi chạy 1 câu truy vấn `SELECT idempotency_key FROM events WHERE idempotency_key IN :keys` lấy ra tập `existing_keys` (tránh truy vấn N+1 trong vòng lặp).
  2. Chỉ `db.add(...)` các sự kiện có `key not in existing_keys` (đồng thời lọc trùng ngay trong chính `batch` bằng một `seen` set).
  3. Định kỳ chạy `DELETE FROM events WHERE timestamp < utcnow() - timedelta(days=90)` để đảm bảo chính sách lưu trữ tối đa 90 ngày.
- **Áp dụng & kiểm chứng của sinh viên:** Mình cài đặt vào [events.py](file:///D:/Dồ%20án%20học%20tập%202627%20HK1/openguard-kids/ogk-server/api/events.py) và [sync_client.py](file:///D:/Dồ%20án%20học%20tập%202627%20HK1/openguard-kids/ogk-agent/service/sync_client.py), kiểm thử gửi lặp cùng 1 lô sự kiện 2 lần xác nhận DB không tăng bản ghi trùng.

---

### Phiên AI-25 | Giai đoạn 3 | Minh Nhật | Công cụ: Google Gemini
- **Mục đích sử dụng AI:** Tìm hiểu cách cưỡng chế Google/Bing SafeSearch triệt để trên trình duyệt hiện đại (xử lý đồng thời `A`, `AAAA` và `HTTPS/SVCB` type 65) cùng quy tắc ưu tiên miễn chặn NT6, kèm ví dụ code `dnslib`.
- **Nội dung thắc mắc & bối cảnh:** Khi mình thử ép SafeSearch bằng cách chỉ trả IP `216.239.38.120` cho bản ghi `A` của `www.google.com`, trình duyệt Chrome mới vẫn lách được nhờ truy vấn bản ghi `AAAA` (IPv6) hoặc bản ghi `HTTPS` (type 65) trả về gợi ý IP gốc của Google.
- **Câu hỏi gửi AI:**
  > *"Khi mình cưỡng chế Google SafeSearch trong `dns_proxy.py` chỉ bằng cách sửa bản ghi `A` về `216.239.38.120`, Chrome vẫn kết nối ra IP gốc qua IPv6 hoặc bản ghi `HTTPS` (type 65). Bạn giải thích cơ chế này và cho mình **ví dụ đoạn code `dnslib`** xử lý đủ các loại truy vấn `A`, `AAAA`, `SVCB (64)`, `HTTPS (65)` cũng như đặt đúng thứ tự ưu tiên cho danh sách miễn chặn vĩnh viễn NT6 (`tongdai111.vn`, `*.edu.vn`, `*.gov.vn`)."*
- **Tóm tắt câu trả lời & hướng dẫn từ AI:**
  1. Kiểm tra tập miễn chặn vĩnh viễn NT6 (`tongdai111.vn`, `baovetreem.gov.vn`, `*.edu.vn`, `*.gov.vn`) **trước mọi luật chặn** để không thể vô tình chặn nhầm.
  2. Với các miền SafeSearch (`www.google.com`, `google.com`, `www.bing.com`): trả IP SafeSearch (`TTL=60`) cho `QTYPE.A` và **trả phản hồi rỗng (`NOERROR`, 0 answer)** cho `QTYPE.AAAA`, `type 64 (SVCB)` và `type 65 (HTTPS)` để buộc trình duyệt dùng đúng IPv4 SafeSearch.
  3. **Ví dụ đoạn code minh họa:**
  ```python
  SAFESEARCH_IP = {"www.google.com": "216.239.38.120", "www.bing.com": "204.79.197.220"}

  def build_safesearch_reply(req: DNSRecord, domain: str) -> bytes | None:
      ip = SAFESEARCH_IP.get(domain)
      if not ip:
          return None
      reply = req.reply()
      if req.q.qtype in (QTYPE.A, QTYPE.ANY):
          reply.add_answer(RR(req.q.qname, QTYPE.A, rdata=A(ip), ttl=60))
      # Với AAAA / SVCB (64) / HTTPS (65): giữ 0 answer (NOERROR) để không lách qua IP gốc
      return reply.pack()
  ```
- **Áp dụng & kiểm chứng của sinh viên:** Mình cập nhật vào [dns_proxy.py](file:///D:/Dồ%20án%20học%20tập%202627%20HK1/openguard-kids/ogk-agent/service/dns_proxy.py) và kiểm chứng bằng `tests/test_stage3_sync.py` (Test 14–15).

---

## GIAI ĐOẠN 4 — WEBSOCKET THỜI GIAN THỰC (`< 5S`), TƯƠNG TÁC 2 CHIỀU & GIAO DIỆN

### Phiên AI-26 | Giai đoạn 4 | Văn Quân | Công cụ: Google Gemini
- **Mục đích sử dụng AI:** Tìm hiểu cách thiết kế bộ quản lý kết nối WebSocket (`WSManager`) trong FastAPI và gỡ 2 lỗi tương thích API trên Starlette mới và `websockets >= 14`, kèm ví dụ code.
- **Nội dung thắc mắc & bối cảnh:** Để đẩy lệnh khẩn (`LOCK_NOW`, `ADD_TIME`, `RELOAD_POLICY`) xuống máy con dưới 5 giây, mình cần `ws_manager.py` giữ ánh xạ `device_id -> WebSocket` an toàn khi thiết bị kết nối lại. Ngoài ra trên Python 3.13, `TemplateResponse("dashboard.html", {"request": request})` và `websockets.connect(..., extra_headers=...)` đều báo lỗi phiên bản thư viện mới.
- **Câu hỏi gửi AI:**
  > *"Mình đang xây dựng `ogk-server/services/ws_manager.py`, `api/commands.py` và `web/routes.py`. Bạn hướng dẫn mình cách quản lý kết nối WebSocket theo `device_id` có xác thực token ngay khi bắt tay (đóng bằng mã `1008` nếu sai), cách sửa lỗi chữ ký `TemplateResponse` trên Starlette mới, và cho mình **ví dụ đoạn code** thích ứng tự động giữa `extra_headers` (`websockets < 14`) với `additional_headers` (`websockets >= 14`)."*
- **Tóm tắt câu trả lời & hướng dẫn từ AI:**
  1. Bảo vệ dict `active_connections` bằng `asyncio.Lock`; kiểm tra `X-Device-Id` + `X-Agent-Token` trước khi `await websocket.accept()`, nếu sai gọi `await websocket.close(code=1008)`.
  2. Trên Starlette mới, luôn truyền tham số từ khóa tường minh: `templates.TemplateResponse(request=request, name="dashboard.html", context={...})`.
  3. **Ví dụ đoạn code thích ứng phiên bản thư viện `websockets`:**
  ```python
  import inspect, websockets

  def build_ws_header_kwarg(headers: dict[str, str]) -> dict:
      params = inspect.signature(websockets.connect).parameters
      key = "additional_headers" if "additional_headers" in params else "extra_headers"
      return {key: headers}
  ```
- **Áp dụng & kiểm chứng của sinh viên:** Mình áp dụng vào [ws_manager.py](file:///D:/Dồ%20án%20học%20tập%202627%20HK1/openguard-kids/ogk-server/services/ws_manager.py), [commands.py](file:///D:/Dồ%20án%20học%20tập%202627%20HK1/openguard-kids/ogk-server/api/commands.py) và [routes.py](file:///D:/Dồ%20án%20học%20tập%202627%20HK1/openguard-kids/ogk-server/web/routes.py); kiểm thử bắt tay WSS chạy ổn định trên Python 3.13.

---

### Phiên AI-27 | Giai đoạn 4 | Văn Quân | Công cụ: Google Gemini
- **Mục đích sử dụng AI:** Tham khảo cách gọi API thao tác khẩn trên Dashboard kèm header chống CSRF và phương pháp đo chính xác độ trễ đẩy lệnh E2E 30 mẫu (`p50`/`p95`).
- **Nội dung thắc mắc & bối cảnh:** Trên trang `dashboard.html` và `requests.html`, phụ huynh bấm nút Khóa máy / Thưởng +15 phút / Duyệt yêu cầu qua `fetch()`. Đồng thời mình cần viết kịch bản đo độ trễ truyền lệnh thực tế 30 lần trong `tests/test_stage4_realtime.py` để xác minh chỉ tiêu `< 5000 ms`.
- **Câu hỏi gửi AI:**
  > *"Mình đang làm `dashboard.html`, `requests.html` và kịch bản đo độ trễ `tests/test_stage4_realtime.py`. Bạn hướng dẫn mình cách cấu trúc hàm `fetch()` gửi lệnh `POST` an toàn kèm header CSRF, và cách thiết kế phép đo độ trễ E2E `N = 30` mẫu từ lúc gọi REST API `POST /commands/{device_id}` đến lúc client WebSocket nhận được JSON bằng `time.perf_counter()` để tính `p50`, `p95`, `max`."*
- **Tóm tắt câu trả lời & hướng dẫn từ AI:**
  1. Gom hàm `ogkFetch(url, payload)` gắn sẵn `credentials: "same-origin"`, `Content-Type: application/json`, `X-Requested-With: XMLHttpRequest` và khóa nút bấm trong lúc đang gửi để tránh bấm đúp.
  2. Trong bài đo độ trễ: mở 1 kết nối WebSocket thật nhận lệnh trên vòng lặp `asyncio`, ngay trước khi gọi `POST /commands/{device_id}` ghi `t0 = time.perf_counter()`, khi `ws.recv()` trả đúng `command_id` ghi `(time.perf_counter() - t0) * 1000` (ms), lặp 30 lần rồi sắp xếp mảng tính phân vị `p50` và `p95`.
- **Áp dụng & kiểm chứng của sinh viên:** Mình hoàn thiện [dashboard.html](file:///D:/Dồ%20án%20học%20tập%202627%20HK1/openguard-kids/ogk-server/web/templates/dashboard.html), [requests.html](file:///D:/Dồ%20án%20học%20tập%202627%20HK1/openguard-kids/ogk-server/web/templates/requests.html) và [test_stage4_realtime.py](file:///D:/Dồ%20án%20học%20tập%202627%20HK1/openguard-kids/tests/test_stage4_realtime.py) đạt 6/6 PASS (độ trễ thực đo `p95` chỉ vài chục mili-giây).

---

### Phiên AI-28 | Giai đoạn 4 | Minh Nhật | Công cụ: Google Gemini
- **Mục đích sử dụng AI:** Tham khảo cách nhúng vòng lặp `asyncio` cho WebSocket Client trong dịch vụ đa luồng và xin ví dụ code thuật toán Exponential Backoff có jitter khi mất mạng.
- **Nội dung thắc mắc & bối cảnh:** `OGK-Agent` chủ yếu vận hành bằng các thread đồng bộ (`PolicyEnforcer`, `LocalDNSProxy`), còn WebSocket Client trong `sync_client.py` dùng `websockets` bất đồng bộ. Khi mạng chập chờn hoặc Server khởi động lại, client phải tự kết nối lại nhẹ nhàng và dừng sạch khi dịch vụ tắt.
- **Câu hỏi gửi AI:**
  > *"Trong `ogk-agent/service/sync_client.py` và `win_service.py`, mình cần chạy WebSocket Client `wss://` trong một luồng nền riêng mà không làm nghẽn các luồng khác. Bạn hướng dẫn mình cách khởi tạo event loop `asyncio` trong `threading.Thread` và cho mình **ví dụ đoạn code thuật toán Exponential Backoff có jitter** tự reset thời gian chờ khi kết nối thành công lại."*
- **Tóm tắt câu trả lời & hướng dẫn từ AI:**
  1. Tạo `loop = asyncio.new_event_loop()` ngay trong thân thread nền, dùng `ping_interval=20, ping_timeout=20` để phát hiện sớm kết nối treo (half-open TCP).
  2. **Ví dụ đoạn code minh họa Exponential Backoff có jitter:**
  ```python
  import asyncio, random

  async def ws_reconnect_loop(stop_event, connect_and_listen):
      attempt = 0
      while not stop_event.is_set():
          try:
              await connect_and_listen()
              attempt = 0  # Reset khi phiên kết nối đã thông suốt
          except Exception:
              delay = min(60.0, (2.0 ** min(attempt, 5)) + random.uniform(0.2, 1.2))
              attempt += 1
              for _ in range(int(delay * 2)):
                  if stop_event.is_set():
                      return
                  await asyncio.sleep(0.5)
  ```
- **Áp dụng & kiểm chứng của sinh viên:** Mình hoàn thiện [sync_client.py](file:///D:/Dồ%20án%20học%20tập%202627%20HK1/openguard-kids/ogk-agent/service/sync_client.py) và [win_service.py](file:///D:/Dồ%20án%20học%20tập%202627%20HK1/openguard-kids/ogk-agent/service/win_service.py); thử tắt rồi bật lại Server thấy Agent tự nối lại WSS ổn định.

---

### Phiên AI-29 | Giai đoạn 4 | Minh Nhật | Công cụ: Google Gemini
- **Mục đích sử dụng AI:** Tham khảo kỹ thuật CSS Mobile-First cho biểu mẫu cấu hình chính sách nhiều mục và lưới lịch biểu `7×48` trên màn hình điện thoại.
- **Nội dung thắc mắc & bối cảnh:** Trang `policy_editor.html` chứa nhiều thành phần (hạn mức ngày/cuối tuần, lưới lịch nghỉ 7 ngày × 48 khung nửa giờ, danh sách ứng dụng & tên miền). Trên màn hình điện thoại nhỏ (`375px`), bố cục nhiều cột bị vỡ và nút bấm nhỏ rất khó chạm.
- **Câu hỏi gửi AI:**
  > *"Mình đang xây dựng `ogk-server/web/templates/base.html`, `policy_editor.html` và `static/css/mobile.css` bằng HTML/CSS thuần. Bạn hướng dẫn mình kỹ thuật CSS Mobile-First để form tự xếp 1 cột trên điện thoại và mở 2 cột + Sidebar trên màn hình `>= 768px`, đảm bảo vùng chạm nút tối thiểu `44×44px` và xử lý thanh cuộn ngang mượt cho lưới lịch biểu `7×48`."*
- **Tóm tắt câu trả lời & hướng dẫn từ AI:**
  1. Thiết lập hệ biến CSS (`:root`) cho khoảng cách bội số `8px`, `min-height: 44px` cho toàn bộ nút/input cảm ứng, và thanh điều hướng đáy (`bottom-nav`) trên màn hình nhỏ.
  2. Bọc lưới lịch `7×48` trong container `overflow-x: auto; -webkit-overflow-scrolling: touch;` kết hợp cột nhãn thứ trong tuần `position: sticky; left: 0;` để phụ huynh kéo chọn khung giờ dễ dàng trên điện thoại.
- **Áp dụng & kiểm chứng của sinh viên:** Mình áp dụng vào [base.html](file:///D:/Dồ%20án%20học%20tập%202627%20HK1/openguard-kids/ogk-server/web/templates/base.html), [policy_editor.html](file:///D:/Dồ%20án%20học%20tập%202627%20HK1/openguard-kids/ogk-server/web/templates/policy_editor.html) và [mobile.css](file:///D:/Dồ%20án%20học%20tập%202627%20HK1/openguard-kids/ogk-server/web/static/css/mobile.css), kiểm thử giao diện ở cả kích thước `375px` và `1280px`.

---

### Phiên AI-30 | Giai đoạn 4 | Quang Minh | Công cụ: Google Gemini
- **Mục đích sử dụng AI:** Gỡ lỗi xung đột luồng GUI trên Windows khi kết hợp `pystray` với `tkinter`, kèm ví dụ code mô hình hàng đợi Main-Thread.
- **Nội dung thắc mắc & bối cảnh:** Khi mình gọi mở hộp thoại `block_popup.py` (NT4) hoặc `request_dialog.py` (NT3) trực tiếp từ callback menu của `pystray` hay luồng đọc sự kiện IPC, Python trên Windows ném lỗi `RuntimeError: main thread is not in main loop` hoặc làm treo cửa sổ.
- **Câu hỏi gửi AI:**
  > *"Trong `ogk-agent/tray_ui/main_tray.py`, mình dùng `pystray` tạo icon khay hệ thống và `tkinter` vẽ các cửa sổ minh bạch. Khi luồng `pystray` hoặc luồng IPC gọi mở cửa sổ `tkinter` thì bị lỗi thread GUI trên Windows. Bạn hướng dẫn mình kiến trúc luồng đúng chuẩn và cho mình **ví dụ đoạn code dùng `queue.Queue` + `root.after()`** để mọi thao tác UI chỉ chạy trên Main Thread."*
- **Tóm tắt câu trả lời & hướng dẫn từ AI:**
  1. Giữ duy nhất 1 cửa sổ gốc `root = tk.Tk()` ẩn (`root.withdraw()`) chạy `root.mainloop()` trên **Main Thread**; chạy `pystray` và luồng polling IPC trên các daemon thread riêng, chỉ đẩy thông điệp vào `ui_queue`.
  2. **Ví dụ đoạn code minh họa:**
  ```python
  import queue, tkinter as tk

  ui_queue: queue.Queue = queue.Queue()

  def pump_ui_queue(root: tk.Tk, handlers: dict) -> None:
      while True:
          try:
              action, payload = ui_queue.get_nowait()
          except queue.Empty:
              break
          if action in handlers:
              handlers[action](root, payload)
      root.after(100, pump_ui_queue, root, handlers)
  ```
- **Áp dụng & kiểm chứng của sinh viên:** Mình áp dụng kiến trúc hàng đợi này vào [main_tray.py](file:///D:/Dồ%20án%20học%20tập%202627%20HK1/openguard-kids/ogk-agent/tray_ui/main_tray.py), [block_popup.py](file:///D:/Dồ%20án%20học%20tập%202627%20HK1/openguard-kids/ogk-agent/tray_ui/views/block_popup.py) và [request_dialog.py](file:///D:/Dồ%20án%20học%20tập%202627%20HK1/openguard-kids/ogk-agent/tray_ui/views/request_dialog.py); mở/đóng liên tục các cửa sổ không còn lỗi thread.

---

### Phiên AI-31 | Giai đoạn 4 | Quang Minh | Công cụ: Google Gemini
- **Mục đích sử dụng AI:** Tham khảo cách tải dữ liệu báo cáo & lịch sử thay đổi luật (NT5) từ `OGK-Server` qua Local IPC sang cửa sổ Góc Minh Bạch mà không làm đơ giao diện `tkinter`.
- **Nội dung thắc mắc & bối cảnh:** Cửa sổ `transparency_window.py` cần hiển thị 3 tab (Quy tắc đang áp dụng, Hôm nay em đã dùng gì, Lịch sử thay đổi của bố mẹ — NT5). Nếu gọi IPC/HTTPS đồng bộ trực tiếp trong sự kiện bấm nút của `tkinter`, giao diện sẽ bị đơ (Not Responding) khi mạng chậm.
- **Câu hỏi gửi AI:**
  > *"Trong `ogk-agent/tray_ui/views/transparency_window.py`, mình cần nạp dữ liệu NT5 từ Server thông qua `LocalIPCClient` (lệnh `GET_NT5_SERVER_DATA`) vào 3 tab của cửa sổ `tkinter`. Bạn hướng dẫn mình cách thực hiện lời gọi mạng/IPC trong worker thread rồi đẩy kết quả về cập nhật widget trên Main Thread qua `window.after(0, ...)`, đồng thời xử lý hiển thị dữ liệu cache cục bộ khi máy đang offline."*
- **Tóm tắt câu trả lời & hướng dẫn từ AI:**
  1. Hiển thị ngay trạng thái cục bộ từ `LocalCacheDB` (không để màn hình trắng), đồng thời khởi chạy một daemon worker thread gọi `ipc_client.send("GET_NT5_SERVER_DATA")`.
  2. Trước khi cập nhật widget từ callback `win.after(0, ...)`, luôn kiểm tra `if win.winfo_exists():` để tránh `TclError` nếu trẻ đã đóng cửa sổ trước lúc dữ liệu kịp về.
  3. Nếu đang mất mạng, giữ dữ liệu cục bộ kèm nhãn trạng thái *"Đang ngoại tuyến — hiển thị dữ liệu gần nhất"*.
- **Áp dụng & kiểm chứng của sinh viên:** Mình hoàn thiện [transparency_window.py](file:///D:/Dồ%20án%20học%20tập%202627%20HK1/openguard-kids/ogk-agent/tray_ui/views/transparency_window.py) và kiểm thử ở cả 2 trạng thái online và mất mạng.

---

## GIAI ĐOẠN 5 — CHUẨN HÓA BẢO MẬT F5, BÁO CÁO, ĐÓNG GÓI WINDOWS SERVICE & BENCHMARK M4

### Phiên AI-32 | Giai đoạn 5 | Quang Minh | Công cụ: Google Gemini
- **Mục đích sử dụng AI:** Gỡ lỗi giới hạn 72 byte của `bcrypt >= 4.1` trên Python 3.13 bằng `hashlib.scrypt` (kèm ví dụ code), và hướng dẫn cài đặt khóa tài khoản 15 phút (`HTTP 423`), thu hồi phiên `revoked_jti`, chống CSRF và RBAC 3 vai trò.
- **Nội dung thắc mắc & bối cảnh:** Trên Python 3.13, `passlib` + `bcrypt >= 4.1` phát sinh `ValueError: password cannot be longer than 72 bytes`. Đồng thời mục F5 yêu cầu nâng cấp lên `Argon2id`/`scrypt`, kiểm tra mật khẩu $\ge 10$ ký tự, khóa tài khoản 15 phút sau 5 lần đăng nhập sai, hạn phiên 12 giờ có thu hồi phiên khi logout và bảo vệ chống CSRF.
- **Câu hỏi gửi AI:**
  > *"Mình gặp lỗi `ValueError: password cannot be longer than 72 bytes` của `bcrypt` trên Python 3.13 và cần nâng cấp cụm bảo mật F5 (`core/security.py`, `api/auth.py`, `api/deps.py`, `core/rate_limit.py`). Bạn hướng dẫn mình: (1) Cách dùng `hashlib.scrypt` tích hợp sẵn của Python kèm **ví dụ đoạn code băm & xác minh** theo chuỗi tự mô tả salt/tham số; (2) Quy trình khóa tài khoản 15 phút trả `HTTP 423`, thu hồi JWT theo `jti` khi `/auth/logout` và kiểm tra header chống CSRF cho request ghi dùng Cookie."*
- **Tóm tắt câu trả lời & hướng dẫn từ AI:**
  1. **Ví dụ đoạn code băm & kiểm chứng bằng `hashlib.scrypt`:**
  ```python
  import hashlib, hmac, secrets

  def hash_password_scrypt(password: str, n: int = 16384, r: int = 8, p: int = 1) -> str:
      salt = secrets.token_bytes(16)
      dk = hashlib.scrypt(password.encode("utf-8"), salt=salt, n=n, r=r, p=p, dklen=32)
      return f"scrypt${n}${r}${p}${salt.hex()}${dk.hex()}"

  def verify_password_scrypt(password: str, stored: str) -> bool:
      _, n, r, p, salt_hex, dk_hex = stored.split("$")
      dk = hashlib.scrypt(
          password.encode("utf-8"), salt=bytes.fromhex(salt_hex),
          n=int(n), r=int(r), p=int(p), dklen=32
      )
      return hmac.compare_digest(dk.hex(), dk_hex)
  ```
  2. Ghi nhận `failed_login_attempts` và `locked_until = utcnow() + 15 phút` khi sai đủ 5 lần (trả `HTTP 423`); thêm `jti` vào tập `revoked_jti` khi logout; yêu cầu header `X-Requested-With` hoặc `X-CSRF-Token` với mọi `POST`/`PUT`/`PATCH`/`DELETE` dùng Cookie và kiểm tra phân quyền 3 vai trò `parent`, `child-view`, `admin`.
- **Áp dụng & kiểm chứng của sinh viên:** Mình cập nhật đồng bộ cụm bảo mật trong `ogk-server/core/` & `ogk-server/api/`, kiểm chứng đạt 10/10 PASS trong [test_stage5_minh.py](file:///D:/Dồ%20án%20học%20tập%202627%20HK1/openguard-kids/tests/test_stage5_minh.py).

---

### Phiên AI-33 | Giai đoạn 5 | Quang Minh | Công cụ: Google Gemini
- **Mục đích sử dụng AI:** Tra cứu cú pháp đóng gói Windows Service tự phục hồi (`sc.exe failure`), khóa quyền NTFS ACL (`icacls`), quy trình gỡ cài đặt xác thực phụ huynh và phương pháp phân tích mối đe dọa `STRIDE`.
- **Nội dung thắc mắc & bối cảnh:** Cần đảm bảo tài khoản `Standard User` của trẻ không thể xóa/sửa tệp DB trong `C:\ProgramData\OpenGuardKids`, Windows Service tự khởi động lại nếu gặp sự cố, việc gỡ cài đặt phải có mật khẩu phụ huynh kèm ghi `AuditLog`, và cần rà soát kỹ thuật các lỗ hổng theo khung STRIDE.
- **Câu hỏi gửi AI:**
  > *"Mình đang hoàn thiện `ogk-agent/installer/install_service.bat`, `set_acl.ps1`, `uninstall_cli.py` và rà soát bảo mật theo mô hình STRIDE. Bạn hướng dẫn mình cú pháp chính xác của lệnh `sc.exe failure` (tự restart sau 5.000 ms), lệnh `icacls` tắt kế thừa quyền trên `C:\ProgramData\OpenGuardKids` chỉ giữ quyền cho `SYSTEM` và `Administrators`, luồng xác thực gỡ cài đặt trong `uninstall_cli.py`, và các nhóm rủi ro cốt lõi cần đánh giá theo 6 chữ cái STRIDE cho kiến trúc Agent–Server."*
- **Tóm tắt câu trả lời & hướng dẫn từ AI:**
  1. **Ví dụ lệnh đóng gói Service & khóa NTFS ACL:**
  ```bat
  sc.exe failure OGKAgentService reset= 60 actions= restart/5000/restart/5000/restart/5000
  sc.exe failureflag OGKAgentService 1
  icacls "C:\ProgramData\OpenGuardKids" /inheritance:r /grant:r "NT AUTHORITY\SYSTEM:(OI)(CI)F" "BUILTIN\Administrators:(OI)(CI)F"
  ```
  2. Trong `uninstall_cli.py`: yêu cầu nhập thông tin đăng nhập phụ huynh → gọi API xác thực với Server và ghi nhận `AGENT_UNINSTALLED` vào `AuditLog` → dừng Service, khôi phục DNS và gỡ đăng ký.
  3. Phân tích kỹ thuật đủ 6 nhóm STRIDE (*Spoofing, Tampering, Repudiation, Information Disclosure, Denial of Service, Elevation of Privilege*), bao gồm cả tình huống trẻ thao tác trực tiếp trên máy và nguy cơ biến tướng Stalkerware.
- **Áp dụng & kiểm chứng của sinh viên:** Mình triển khai [install_service.bat](file:///D:/Dồ%20án%20học%20tập%202627%20HK1/openguard-kids/ogk-agent/installer/install_service.bat), [set_acl.ps1](file:///D:/Dồ%20án%20học%20tập%202627%20HK1/openguard-kids/ogk-agent/installer/set_acl.ps1), [uninstall_cli.py](file:///D:/Dồ%20án%20học%20tập%202627%20HK1/openguard-kids/ogk-agent/installer/uninstall_cli.py) và hoàn thiện [THREATMODEL.md](file:///D:/Dồ%20án%20học%20tập%202627%20HK1/openguard-kids/docs/THREATMODEL.md).

---

### Phiên AI-34 | Giai đoạn 5 | Minh Nhật | Công cụ: Google Gemini
- **Mục đích sử dụng AI:** Tra cứu cách gọi Win32 DPAPI (`CryptProtectData` / `CryptUnprotectData`) qua `ctypes` kèm ví dụ code quản lý bộ nhớ `LocalFree` để mã hóa Access/Refresh Token thiết bị.
- **Nội dung thắc mắc & bối cảnh:** Ở GĐ5, mã ghép đôi nâng lên 8 ký tự (hạn 10 phút) cấp cặp Access Token (15 phút) + Refresh Token gắn `device_fingerprint`. Token lưu trên máy con trong `agent_config.json` không được lưu chữ rõ mà phải mã hóa bằng Windows DPAPI / AES-GCM sao cho cả `enroll_cli.py` lẫn Windows Service `LocalSystem` đều giải mã được.
- **Câu hỏi gửi AI:**
  > *"Trong `ogk-agent/installer/enroll_cli.py` và `sync_client.py`, mình muốn mã hóa `access_token`/`refresh_token` bằng Windows DPAPI thay vì lưu chữ rõ. Bạn giải thích giúp mình sự khác biệt giữa phạm vi người dùng và cờ `CRYPTPROTECT_LOCAL_MACHINE (0x04)` (để Windows Service `LocalSystem` đọc được cấu hình do trình cài đặt tạo ra), và cho mình **ví dụ đoạn code `ctypes` gọi `CryptProtectData` có giải phóng bộ nhớ `LocalFree`**."*
- **Tóm tắt câu trả lời & hướng dẫn từ AI:**
  1. Mặc định DPAPI gắn khóa với phiên user hiện tại nên `LocalSystem` sẽ không giải mã được file do tài khoản Admin tạo; dùng cờ `CRYPTPROTECT_LOCAL_MACHINE = 0x04` (kết hợp khóa thư mục NTFS ACL ở `ProgramData`) giúp chỉ `SYSTEM`/`Administrators` trên đúng máy đó giải mã được.
  2. **Ví dụ đoạn code minh họa:**
  ```python
  import ctypes
  from ctypes import wintypes

  class DATA_BLOB(ctypes.Structure):
      _fields_ = [("cbData", wintypes.DWORD), ("pbData", ctypes.POINTER(ctypes.c_char))]

  def dpapi_protect(raw: bytes) -> bytes:
      buf = ctypes.create_string_buffer(raw, len(raw))
      blob_in = DATA_BLOB(len(raw), buf)
      blob_out = DATA_BLOB()
      if not ctypes.windll.crypt32.CryptProtectData(
          ctypes.byref(blob_in), None, None, None, None, 0x04, ctypes.byref(blob_out)
      ):
          raise OSError("CryptProtectData failed")
      try:
          return ctypes.string_at(blob_out.pbData, blob_out.cbData)
      finally:
          ctypes.windll.kernel32.LocalFree(blob_out.pbData)
  ```
- **Áp dụng & kiểm chứng của sinh viên:** Mình triển khai mã hóa DPAPI + fallback AES-GCM cùng vòng đời tự làm mới Access Token 15 phút vào [enroll_cli.py](file:///D:/Dồ%20án%20học%20tập%202627%20HK1/openguard-kids/ogk-agent/installer/enroll_cli.py) và [sync_client.py](file:///D:/Dồ%20án%20học%20tập%202627%20HK1/openguard-kids/ogk-agent/service/sync_client.py).

---

### Phiên AI-35 | Giai đoạn 5 | Minh Nhật | Công cụ: Google Gemini
- **Mục đích sử dụng AI:** Tìm hiểu cơ chế tên miền canary vô hiệu hóa DNS-over-HTTPS (DoH) bằng `RCODE.NXDOMAIN`, đối chiếu `server_time` phát hiện chỉnh giờ BIOS và xóa đồng bộ bộ đệm 2 đầu (`CMD_PURGE_CACHE`), kèm ví dụ code.
- **Nội dung thắc mắc & bối cảnh:** Ba yêu cầu nâng cao ở GĐ5: (1) Trình duyệt hiện đại bật DoH có thể bỏ qua cổng UDP/53; (2) Nếu trẻ chỉnh lùi giờ trong BIOS trước khi vào Windows, `time.monotonic()` chưa ghi nhận bước nhảy nên cần đối chiếu với `server_time`; (3) Khi phụ huynh bấm xóa dữ liệu `/events/{id}/purge`, bộ đệm trên Agent cũng phải được dọn sạch.
- **Câu hỏi gửi AI:**
  > *"Mình đang hoàn thiện 3 cơ chế ở GĐ5 (`dns_proxy.py`, `sync_client.py`, `api/events.py`). Bạn hướng dẫn mình: (1) Nguyên lý các tên miền canary DoH (`use-application-dns.net`, `mask.icloud.com`) và **ví dụ code `dnslib` trả `RCODE.NXDOMAIN`**; (2) Cách tính độ lệch giữa `server_time` trong phản hồi Heartbeat với đồng hồ máy trẻ để phát hiện chỉnh giờ BIOS lệch quá 120 giây (`CLOCK_TAMPERED`); và (3) Luồng đẩy lệnh `CMD_PURGE_CACHE` qua WebSocket khi phụ huynh xóa dữ liệu."*
- **Tóm tắt câu trả lời & hướng dẫn từ AI:**
  1. Theo chuẩn nhận diện mạng nội bộ của trình duyệt (Firefox/Apple iCloud Private Relay), khi Local DNS trả `NXDOMAIN` cho tên miền canary thì trình duyệt tự hạ cấp về DNS hệ thống.
  2. **Ví dụ đoạn code trả `NXDOMAIN` trong `dns_proxy.py`:**
  ```python
  from dnslib import DNSRecord, RCODE

  DOH_CANARY = {"use-application-dns.net", "mask.icloud.com", "mask-h2.icloud.com"}

  def build_canary_nxdomain(req: DNSRecord, domain: str) -> bytes | None:
      if domain in DOH_CANARY:
          reply = req.reply()
          reply.header.rcode = RCODE.NXDOMAIN
          return reply.pack()
      return None
  ```
  3. Trong `sync_client.py`: phân tích `server_time` chuẩn ISO UTC, nếu `abs((server_utc - local_utc).total_seconds()) > 120` thì đẩy ngay sự kiện `CLOCK_TAMPERED` lên Server; đồng thời trong `DELETE /events/{id}/purge`, sau khi xóa bản ghi DB đẩy `CMD_PURGE_CACHE` để Agent xóa sạch hàng đợi trong `agent_cache.db`.
- **Áp dụng & kiểm chứng của sinh viên:** Mình hoàn thiện cả 3 cơ chế trong [dns_proxy.py](file:///D:/Dồ%20án%20học%20tập%202627%20HK1/openguard-kids/ogk-agent/service/dns_proxy.py), [sync_client.py](file:///D:/Dồ%20án%20học%20tập%202627%20HK1/openguard-kids/ogk-agent/service/sync_client.py) và [events.py](file:///D:/Dồ%20án%20học%20tập%202627%20HK1/openguard-kids/ogk-server/api/events.py), kiểm chứng bằng `M3.2` và `M3.6`.

---

### Phiên AI-36 | Giai đoạn 5 | Văn Quân | Công cụ: Google Gemini
- **Mục đích sử dụng AI:** Tham khảo truy vấn tổng hợp Top 10 bằng SQLAlchemy, cách xuất CSV tiếng Việt mở chuẩn trên Excel Windows (UTF-8 BOM) kèm ví dụ code, và cách viết `seed.py` chạy lặp an toàn (idempotent).
- **Nội dung thắc mắc & bối cảnh:** Khi xuất file `.csv` UTF-8 thông thường từ FastAPI `StreamingResponse`, mở bằng Microsoft Excel trên Windows bị lỗi hiển thị toàn bộ dấu tiếng Việt. Ngoài ra `api/reports.py` và `api/audit.py` cần cho phép cả phụ huynh và máy trẻ (`child-view`, chỉ đúng `device_id` của mình) xem cùng một bộ số liệu (NT5).
- **Câu hỏi gửi AI:**
  > *"Mình đang làm `ogk-server/api/reports.py`, `api/audit.py`, `charts.js` và `seed.py`. Bạn hướng dẫn mình: (1) Truy vấn SQLAlchemy gom nhóm thời lượng theo ngày và lấy Top 10 ứng dụng / Top 10 tên miền (`LIMIT 10`); (2) Lý do Excel Windows đọc CSV UTF-8 bị lỗi dấu tiếng Việt và **ví dụ đoạn code `StreamingResponse` gắn UTF-8 BOM**; (3) Cách viết `seed.py` có tính idempotent để chạy nhiều lần không tạo trùng dữ liệu mẫu."*
- **Tóm tắt câu trả lời & hướng dẫn từ AI:**
  1. Dùng `func.date(Event.timestamp)`, `func.sum(Event.duration_seconds)` và `func.count(Event.id)` kết hợp `.group_by(...).order_by(desc(...)).limit(10)`.
  2. Excel Windows chỉ nhận diện bảng mã UTF-8 khi tệp mở đầu bằng 3 byte BOM (`\ufeff` / `utf-8-sig`).
  3. **Ví dụ đoạn code xuất CSV tiếng Việt chuẩn Excel:**
  ```python
  import csv, io
  from fastapi.responses import StreamingResponse

  def make_vietnamese_csv_response(rows: list[list], filename: str) -> StreamingResponse:
      buf = io.StringIO()
      buf.write("\ufeff")  # UTF-8 BOM để Excel hiển thị đúng dấu tiếng Việt
      writer = csv.writer(buf)
      writer.writerows(rows)
      return StreamingResponse(
          iter([buf.getvalue().encode("utf-8")]),
          media_type="text/csv; charset=utf-8",
          headers={"Content-Disposition": f'attachment; filename="{filename}"'},
      )
  ```
  4. `seed.py` kiểm tra trước sự tồn tại của tài khoản mẫu và gắn `idempotency_key` cố định cho từng sự kiện mẫu để tránh nhân bản khi chạy lại.
- **Áp dụng & kiểm chứng của sinh viên:** Mình hoàn thiện [reports.py](file:///D:/Dồ%20án%20học%20tập%202627%20HK1/openguard-kids/ogk-server/api/reports.py), [audit.py](file:///D:/Dồ%20án%20học%20tập%202627%20HK1/openguard-kids/ogk-server/api/audit.py), [charts.js](file:///D:/Dồ%20án%20học%20tập%202627%20HK1/openguard-kids/ogk-server/web/static/js/charts.js), [seed.py](file:///D:/Dồ%20án%20học%20tập%202627%20HK1/openguard-kids/ogk-server/seed.py) và vượt qua 11/11 test trong [test_stage5_quan.py](file:///D:/Dồ%20án%20học%20tập%202627%20HK1/openguard-kids/tests/test_stage5_quan.py).

---

### Phiên AI-37 | Giai đoạn 5 | Văn Quân | Công cụ: Google Gemini
- **Mục đích sử dụng AI:** Tham khảo kỹ thuật đo hiệu năng thực nghiệm M4 tách biệt tiến trình con không nhiễu số liệu (`psutil.Process`) và gỡ lỗi proxy hệ thống khi benchmark trên loopback `127.0.0.1`.
- **Nội dung thắc mắc & bối cảnh:** Khi viết `tests/benchmark_m4_full.py` đo 30 mẫu CPU/RAM của `OGK-Agent` (lúc rảnh & lúc tải cao) và 30 mẫu độ trễ phân giải DNS (`p50`, `p95`), nếu chạy Agent chung tiến trình với script sinh tải thì số liệu RAM/CPU sẽ bị cộng gộp sai lệch; đồng thời khi máy Windows bật biến proxy môi trường thì `httpx` và `websockets` gọi vào `127.0.0.1` bị lỗi.
- **Câu hỏi gửi AI:**
  > *"Mình đang xây dựng kịch bản đo hiệu năng `tests/benchmark_m4_full.py` thu đủ `N = 30` mẫu CPU/RAM và `N = 30` mẫu độ trễ DNS. Bạn hướng dẫn mình: (1) Cách khởi chạy Agent trong một `subprocess.Popen` riêng rồi đo độc lập bằng `psutil.Process(pid)` (lưu ý mồi `cpu_percent` lần đầu để không ra `0.0%`); (2) Công thức tính chuẩn phân vị `p50` và `p95`; và (3) Cách vô hiệu hóa biến proxy môi trường cho riêng kết nối loopback `127.0.0.1` trong `httpx` và `websockets`."*
- **Tóm tắt câu trả lời & hướng dẫn từ AI:**
  1. Khởi chạy Agent bằng `subprocess.Popen`, gọi `proc.cpu_percent(interval=None)` mồi 1 lần rồi mới thu 30 mẫu `cpu_percent(interval=0.5)` và `memory_info().rss / (1024 * 1024)` (MB) ở hai trạng thái Idle và Active.
  2. Tính phân vị theo công thức tuyến tính chuẩn trên mảng đã sắp xếp `sorted_vals` và lưu mảng mẫu thô ra JSON (`docs/m4_benchmark_results.json`) để đối chiếu minh bạch.
  3. Với kết nối loopback cục bộ `127.0.0.1`, truyền `trust_env=False` cho `httpx.Client` / `httpx.AsyncClient` và `proxy=None` cho `websockets.connect`.
- **Áp dụng & kiểm chứng của sinh viên:** Mình hoàn thiện [benchmark_m4_full.py](file:///D:/Dồ%20án%20học%20tập%202627%20HK1/openguard-kids/tests/benchmark_m4_full.py), chạy thực nghiệm thành công trên Windows 11 và lưu đủ kết quả gốc vào `docs/m4_benchmark_results.json`.

---

## Phần C. Giai Đoạn Cải Tiến & Mở Rộng Kỹ Thuật (Sau Khi Hoàn Tất 5 Giai Đoạn)

---

### CẢI TIẾN 1 — NÂNG CẤP HOẠT ĐỘNG TRÊN 2 MÁY THUỘC 2 MẠNG KHÁC NHAU (CROSS-NETWORK HTTPS/WSS)

### Phiên AI-38 | Cải tiến 1 | Văn Quân | Công cụ: Google Gemini
- **Mục đích sử dụng AI:** Tìm hiểu nguyên lý mạng vượt NAT/AP Isolation và so sánh các hướng kỹ thuật để nâng cấp hệ thống chạy giữa 2 máy ở 2 mạng hoàn toàn khác nhau.
- **Nội dung thắc mắc & bối cảnh:** Sau GĐ5, hệ thống chạy ổn trong mạng nội bộ LAN (`https://192.168.x.x:8443`), nhưng khi Máy Cha dùng 4G/Wi-Fi ở nơi khác còn Máy Con dùng Wi-Fi thư viện trường hoặc ở nhà (nằm sau các router NAT riêng và Wi-Fi trường bật AP Isolation), hai máy không thể nối trực tiếp bằng IP cục bộ.
- **Câu hỏi gửi AI:**
  > *"Hệ thống OpenGuard Kids của mình sau 5 giai đoạn đang kết nối qua IP LAN `192.168.x.x:8443`. Có cách nào nâng cấp hệ thống mạng này để 2 máy ở 2 mạng hoàn toàn khác nhau (không cùng Wi-Fi) vẫn đồng bộ chính sách, chặn web và đẩy lệnh WebSocket `< 5s` được không? Bạn giải thích giúp mình nguyên lý vượt NAT và so sánh kỹ thuật giữa 3 phương án: (1) Reverse Tunnel, (2) Port Forwarding trên router, và (3) Triển khai trực tiếp `OGK-Server` lên nền tảng Cloud HTTPS/WSS công cộng (như Render), đồng thời chỉ rõ các thành phần cần sửa đổi ở Server và Agent."*
- **Tóm tắt câu trả lời & hướng dẫn từ AI:**
  1. **Nguyên lý mạng:** Cả trình duyệt Phụ huynh và `SyncClient` của Máy Con đều chủ động mở kết nối đi ra (*outbound*) qua cổng chuẩn `443` (`HTTPS`/`WSS`). Chỉ cần `OGK-Server` nằm tại một địa chỉ tên miền công cộng có chứng chỉ TLS chuẩn CA thì kết nối đi xuyên qua mọi lớp NAT và AP Isolation mà không cần mở cổng ở phía Máy Con.
  2. **So sánh kỹ thuật 3 phương án:**
     - *Reverse Tunnel:* Phải chạy thêm tiến trình tunnel bên thứ 3 trên máy cha, phụ thuộc kết nối và URL tạm hay đổi.
     - *Port Forwarding:* Bị chặn nếu nhà mạng cấp địa chỉ sau CGNAT và thiếu chứng chỉ CA tự động.
     - *Triển khai trực tiếp `OGK-Server` lên Cloud PaaS (Render):* Không cần phần mềm trung gian, có tên miền HTTPS/WSS cố định kèm chứng chỉ CA hợp lệ, toàn bộ giao thức ứng dụng vẫn là 100% mã nguồn FastAPI/WebSocket của hệ thống.
  3. **Các điểm kỹ thuật cần cập nhật:** Chuẩn hóa URL không ép cứng cổng `:8443`, tự đổi `https:// → wss://`, hỗ trợ `verify=True` (kho CA hệ thống) cho tên miền công cộng, hỗ trợ biến môi trường `$PORT` & Reverse Proxy headers trên Server, và đưa tên miền của `OGK-Server` vào danh sách miễn chặn hạ tầng của `dns_proxy.py`.
- **Áp dụng & kiểm chứng của sinh viên:** Mình chốt hướng triển khai trực tiếp `ogk-server` lên Render Cloud (`https://openguard-kids-server.onrender.com`) và vẫn giữ chế độ chạy LAN cổng `8443` song song.

---

### Phiên AI-39 | Cải tiến 1 | Văn Quân | Công cụ: Google Gemini
- **Mục đích sử dụng AI:** Tra cứu cách cấu hình FastAPI/Uvicorn chạy sau Reverse Proxy TLS Termination trên Render Cloud và cách nhận diện chứng chỉ CA hệ thống ở Agent, kèm ví dụ code.
- **Nội dung thắc mắc & bối cảnh:** Khi triển khai FastAPI lên Render Cloud, TLS được kết thúc ở lớp Reverse Proxy phía trước rồi chuyển HTTP nội bộ vào container theo biến `$PORT`. Điều này phát sinh 3 vấn đề kỹ thuật: lấy IP cho `rate_limit.py` bị dính IP của proxy, cờ `Secure` trên Cookie cần tự thích ứng giữa HTTPS Cloud và HTTP dev, và Agent cần phân biệt khi nào dùng CA hệ thống vs file `server.crt` LAN.
- **Câu hỏi gửi AI:**
  > *"Khi mình đưa `ogk-server` chạy sau Reverse Proxy của Render (`render.yaml`), bạn hướng dẫn mình: (1) Tham số Uvicorn đọc `X-Forwarded-Proto` / `X-Forwarded-For`; (2) **Ví dụ đoạn code** trong `core/rate_limit.py` chỉ tin `X-Forwarded-For` khi bật biến `OGK_TRUST_PROXY=true` (tránh giả mạo IP) và hàm bật Cookie `Secure` tự động (`OGK_COOKIE_SECURE=auto`); (3) Cách để `sync_client.py` tự chọn kho CA hệ thống khi `ca_cert_path == 'system'` và tự đổi `https:// → wss://`."*
- **Tóm tắt câu trả lời & hướng dẫn từ AI:**
  1. Khởi chạy Uvicorn với `--host 0.0.0.0 --port $PORT --proxy-headers --forwarded-allow-ips="*"` và cung cấp endpoint `/health`.
  2. **Ví dụ đoạn code kiểm soát IP sau Reverse Proxy & cờ Cookie `Secure` tự động:**
  ```python
  import os
  from fastapi import Request

  def get_client_ip(request: Request) -> str:
      trust_proxy = os.getenv("OGK_TRUST_PROXY", "").lower() == "true" or os.getenv("RENDER") == "true"
      if trust_proxy:
          xff = request.headers.get("x-forwarded-for", "")
          if xff:
              return xff.split(",")[0].strip()
      return request.client.host if request.client else "unknown"

  def is_https_request(request: Request) -> bool:
      proto = request.headers.get("x-forwarded-proto") or request.url.scheme
      return proto.split(",")[0].strip().lower() == "https"
  ```
  3. Phía Agent: khi `ca_cert_path == "system"`, truyền `verify=True` cho `httpx` và `ssl.create_default_context()` cho `websockets`; tự thêm `urlparse(server_url).hostname` vào danh sách miễn chặn DNS.
- **Áp dụng & kiểm chứng của sinh viên:** Mình cập nhật [render.yaml](file:///D:/Dồ%20án%20học%20tập%202627%20HK1/openguard-kids/render.yaml), `ogk-server/core/rate_limit.py`, `api/auth.py`, `ogk-agent/service/sync_client.py`, `enroll_cli.py`, `dns_proxy.py` và kiểm chứng kết nối HTTPS/WSS sống giữa 2 máy khác mạng trên `https://openguard-kids-server.onrender.com`.

---

### CẢI TIẾN 2 — CẢI TIẾN BỘ LỌC WEB NHIỀU LỚP & AN TOÀN KẾT NỐI INTERNET

### Phiên AI-40 | Cải tiến 2 | Văn Quân | Công cụ: Google Gemini
- **Mục đích sử dụng AI:** Tham khảo kiến trúc nâng cấp bộ lọc web từ danh sách tĩnh 220 tên miền lên mô hình lọc web 4 lớp cục bộ vừa mạnh vừa bảo toàn quyền riêng tư.
- **Nội dung thắc mắc & bối cảnh:** Danh sách 220 tên miền mẫu ở GĐ3 chỉ đáp ứng kiểm thử cơ bản; ngoài thực tế các trang cờ bạc/cá cược/người lớn có hàng chục nghìn tên miền thay đổi liên tục. Mình cần hướng thiết kế bộ lọc web mạnh hơn nhưng không được gửi lịch sử truy cập của trẻ lên API đám mây và phải giữ độ trễ DNS cực thấp.
- **Câu hỏi gửi AI:**
  > *"Bộ lọc web ban đầu trong `dns_proxy.py` mới kiểm tra danh sách phụ huynh tự nhập và 220 tên miền mẫu trong `shared/domain_categories_200.json`. Có cách nào cải tiến bộ lọc web của hệ thống để chặn hiệu quả hàng chục nghìn tên miền cờ bạc, độc hại, người lớn ngoài thực tế mà vẫn đảm bảo: (1) Không gửi lịch sử duyệt web hay danh tính trẻ lên dịch vụ AI đám mây, (2) Độ trễ tra cứu cục bộ ở mức mili-giây, và (3) Đồng bộ cấu hình bật/tắt gọn gàng giữa Web Dashboard và Agent?"*
- **Tóm tắt câu trả lời & hướng dẫn từ AI:**
  1. Đề xuất **kiến trúc lọc web 4 lớp theo thứ tự ưu tiên** ngay trên `OGK-Agent` (luôn chạy sau lớp miễn chặn vĩnh viễn `NT6`):
     - **Lớp 1:** Luật tùy chỉnh của phụ huynh (Allowlist / Blacklist / 6 nhóm cơ bản) + SafeSearch.
     - **Lớp 2 (`domain_feeds.py`):** Tải danh sách chặn cộng đồng mở **HaGeZi** (cờ bạc, người lớn, phần mềm độc hại) về lưu cache cục bộ dạng `frozenset` trên RAM.
     - **Lớp 3 (`domain_classifier.py`):** Bộ phân loại tên miền cục bộ (chạy 100% offline trên máy trẻ) phân tích mẫu đặc trưng tên miền chưa xuất hiện trong danh sách tĩnh.
     - **Lớp 4 (Tùy chọn):** Chuyển tiếp truy vấn hợp lệ qua Upstream DNS sạch **Cloudflare Family (`1.1.1.3` / `1.0.0.3`)** khi phụ huynh chủ động bật lọc mở rộng.
  2. Chuẩn hóa schema tùy chọn lọc vào `shared/web_policy.py` để cả Web UI (`web-filter.js`, `policy_editor.html`) và `LocalDNSProxy` đọc cùng một cấu trúc dữ liệu.
- **Áp dụng & kiểm chứng của sinh viên:** Mình xây dựng [web_policy.py](file:///D:/Dồ%20án%20học%20tập%202627%20HK1/openguard-kids/shared/web_policy.py) và giao diện điều khiển [web-filter.js](file:///D:/Dồ%20án%20học%20tập%202627%20HK1/openguard-kids/ogk-server/web/static/js/web-filter.js), kiểm chứng đồng bộ cấu hình qua [test_web_policy_sync.py](file:///D:/Dồ%20án%20học%20tập%202627%20HK1/openguard-kids/tests/test_web_policy_sync.py).

---

### Phiên AI-41 | Cải tiến 2 | Quang Minh | Công cụ: Google Gemini
- **Mục đích sử dụng AI:** Tham khảo kỹ thuật nạp danh sách HaGeZi hàng chục nghìn dòng không làm chậm khởi động Agent và cách viết bộ phân loại tên miền cục bộ tránh chặn nhầm, kèm ví dụ code.
- **Nội dung thắc mắc & bối cảnh:** Khi tích hợp danh sách chặn cộng đồng HaGeZi (`domain_feeds.py`) và bộ phân loại cục bộ (`domain_classifier.py`), mình gặp 2 thách thức kỹ thuật: tải feed trực tiếp lúc khởi động sẽ làm chậm mở Service (hoặc lỗi khi offline), và phân loại từ khóa theo chuỗi con dễ gây dương tính giả (chặn nhầm trang giáo dục/tin tức sạch).
- **Câu hỏi gửi AI:**
  > *"Mình đang lập trình `ogk-agent/service/domain_feeds.py` và `ogk-agent/service/domain_classifier.py`. Bạn hướng dẫn mình: (1) Cách nạp danh sách HaGeZi từ cache đĩa trước vào `frozenset` để khởi động tức thì rồi mới cập nhật nền theo TTL; (2) Cách tách nhãn tên miền và tính điểm rủi ro theo ranh giới token để hạn chế tối đa dương tính giả; và cho mình **ví dụ đoạn code Python** tra cứu nhanh hậu tố trên nhiều nhóm HaGeZi trả về đúng tên danh mục chặn (phục vụ popup NT4)."*
- **Tóm tắt câu trả lời & hướng dẫn từ AI:**
  1. Khi khởi động, đọc ngay tệp cache cục bộ vào `dict[category, frozenset[str]]` (vài chục ms); tác vụ làm mới chạy trong daemon thread riêng với timeout ngắn và ghi file nguyên tử (*atomic replace*) nên mất mạng vẫn dùng bộ cũ bình thường.
  2. Bộ phân loại cục bộ tách tên miền theo dấu `.` và `-`, chỉ khớp nguyên token hoặc cặp tín hiệu nguy cơ rõ ràng, luôn trừ tập miễn chặn giáo dục/hạ tầng.
  3. **Ví dụ đoạn code tra cứu hậu tố nhiều danh mục $O(\text{số nhãn})$:**
  ```python
  def match_feed_category(domain: str, feeds: dict[str, frozenset[str]]) -> str | None:
      parts = domain.rstrip(".").lower().split(".")
      suffixes = [".".join(parts[i:]) for i in range(len(parts))]
      for category, domain_set in feeds.items():
          if any(s in domain_set for s in suffixes):
              return category
      return None
  ```
- **Áp dụng & kiểm chứng của sinh viên:** Mình hoàn thiện [domain_feeds.py](file:///D:/Dồ%20án%20học%20tập%202627%20HK1/openguard-kids/ogk-agent/service/domain_feeds.py) và [domain_classifier.py](file:///D:/Dồ%20án%20học%20tập%202627%20HK1/openguard-kids/ogk-agent/service/domain_classifier.py), kiểm chứng vượt qua 8/8 bài test trong [test_web_filter.py](file:///D:/Dồ%20án%20học%20tập%202627%20HK1/openguard-kids/tests/test_web_filter.py).

---

### Phiên AI-42 | Cải tiến 2 | Quang Minh | Công cụ: Google Gemini
- **Mục đích sử dụng AI:** Tìm hiểu kỹ thuật tự động sao lưu/khôi phục DNS adapter Windows (`WindowsDNSGuard`) và chuyển tiếp dự phòng DNS-over-HTTPS chuẩn **RFC 8484** khi mạng chặn UDP/53, kèm ví dụ code.
- **Nội dung thắc mắc & bối cảnh:** Khi thử chạy Local DNS Proxy trên mạng thực tế, phát sinh 3 lỗi nguy hiểm gây mất mạng Internet: (1) Tắt Agent đột ngột khiến Windows kẹt DNS `127.0.0.1`; (2) Mạng công cộng/thư viện chặn cổng UDP/53 đi ra ngoài làm upstream `8.8.8.8:53` timeout; (3) Chặn nhầm các tên miền kiểm tra mạng của Windows (`msftconnecttest.com`, OCSP) gây báo "No Internet".
- **Câu hỏi gửi AI:**
  > *"Mình đang xây dựng `ogk-agent/service/network_guard.py` (`WindowsDNSGuard`) và cải tiến khả năng chịu lỗi cho `dns_proxy.py`. Bạn hướng dẫn mình: (1) Cơ chế lưu snapshot cấu hình DNS gốc của từng adapter Windows trước khi trỏ sang `127.0.0.1` và bảo đảm luôn khôi phục khi tắt Service hoặc khởi động lại sau crash; (2) Danh sách miền hạ tầng Windows cần miễn chặn; và (3) **Ví dụ đoạn code Python** chuyển tiếp gói DNS nhị phân sang DNS-over-HTTPS chuẩn **RFC 8484** qua cổng 443 làm phương án dự phòng khi UDP/53 bị tường lửa chặn."*
- **Tóm tắt câu trả lời & hướng dẫn từ AI:**
  1. Lưu trạng thái DHCP/Static DNS gốc của từng card mạng ra tệp snapshot trước khi thay đổi; đăng ký hàm `restore()` qua `atexit`, `signal` và kiểm tra tự phục hồi khi khởi động lại.
  2. Đưa `www.msftconnecttest.com`, `dns.msftncsi.com`, các miền OCSP/CRL kiểm tra chứng chỉ và hostname của `OGK-Server` vào tập `INFRASTRUCTURE_ALLOWLIST_DOMAINS`.
  3. **Ví dụ đoạn code chuyển tiếp dự phòng DoH chuẩn RFC 8484:**
  ```python
  import httpx

  def forward_dns_via_doh(raw_dns_query: bytes, endpoint: str = "https://1.1.1.1/dns-query") -> bytes:
      resp = httpx.post(
          endpoint,
          content=raw_dns_query,
          headers={"Content-Type": "application/dns-message", "Accept": "application/dns-message"},
          timeout=3.0,
      )
      resp.raise_for_status()
      return resp.content
  ```
- **Áp dụng & kiểm chứng của sinh viên:** Mình hoàn thiện [network_guard.py](file:///D:/Dồ%20án%20học%20tập%202627%20HK1/openguard-kids/ogk-agent/service/network_guard.py) và bổ sung fallback DoH vào `dns_proxy.py`, đạt 14/14 PASS trong [test_internet_safety.py](file:///D:/Dồ%20án%20học%20tập%202627%20HK1/openguard-kids/tests/test_internet_safety.py).

---

### CẢI TIẾN 3 — NÂNG CẤP GIAO DIỆN MÁY CON V2 & KIỂM CHỨNG MẠNG WINDOWS 11

### Phiên AI-43 | Cải tiến 3 | Văn Quân | Công cụ: Google Gemini
- **Mục đích sử dụng AI:** Tra cứu kỹ thuật xử lý Per-Monitor DPI Awareness, nạp font TTF cục bộ bằng Win32 API, vẽ bo góc khử răng cưa `2x supersampling` bằng Pillow trong `tkinter` (kèm ví dụ code) và vòng polling cập nhật cảnh báo chấm đỏ 2 chiều.
- **Nội dung thắc mắc & bối cảnh:** Giao diện desktop Máy Con viết bằng `tkinter` mặc định bị mờ chữ trên màn hình Windows 11 scaling `125%–150%`, nút bấm vuông góc thô cứng, và khi có yêu cầu mới giữa Máy Con ↔ Máy Cha chưa có dấu hiệu nhận biết đỏ nổi bật theo thời gian thực.
- **Câu hỏi gửi AI:**
  > *"Mình đang nâng cấp `ogk-agent/tray_ui/views/theme.py`, `home_window.py`, `main_tray.py` và `ogk-server/web/static/js/shell.js`. Bạn hướng dẫn mình: (1) Cách bật Per-Monitor DPI Awareness và nạp tệp font `Inter` `.ttf` riêng cho tiến trình Windows bằng `gdi32.AddFontResourceExW` (không cần cài font vào hệ thống); (2) **Ví dụ đoạn code Pillow vẽ nút bo góc khử răng cưa `2x supersampling`** nhúng vào `tk.Label`/`tk.Canvas`; và (3) Cách thiết kế vòng polling 4 giây trong `shell.js` chỉ bật Live Toast và cập nhật dấu chấm đỏ `#E11D48` khi phát hiện ID yêu cầu mới."*
- **Tóm tắt câu trả lời & hướng dẫn từ AI:**
  1. Gọi `ctypes.windll.shcore.SetProcessDpiAwareness(2)` trước khi tạo `tk.Tk()` và nạp font riêng với cờ `FR_PRIVATE = 0x10`.
  2. **Ví dụ đoạn code vẽ hình chữ nhật bo góc khử răng cưa 2x bằng Pillow:**
  ```python
  from PIL import Image, ImageDraw, ImageTk

  def render_rounded_rect(w: int, h: int, radius: int, fill: str, border: str | None = None) -> ImageTk.PhotoImage:
      s = 2  # Supersampling 2x khử răng cưa viền bo góc
      img = Image.new("RGBA", (w * s, h * s), (0, 0, 0, 0))
      draw = ImageDraw.Draw(img)
      draw.rounded_rectangle(
          (0, 0, w * s - 1, h * s - 1), radius=radius * s,
          fill=fill, outline=border, width=(s if border else 0),
      )
      return ImageTk.PhotoImage(img.resize((w, h), Image.Resampling.LANCZOS))
  ```
  3. Trong `shell.js`, lưu tập `seenPendingIds` để so sánh mỗi 4 giây: chỉ trượt Live Toast khi xuất hiện ID yêu cầu mới, đồng thời cập nhật đồng loạt số đếm chấm đỏ trên Sidebar, Mobile Nav và biểu tượng khay hệ thống Máy Con.
- **Áp dụng & kiểm chứng của sinh viên:** Mình triển khai [theme.py](file:///D:/Dồ%20án%20học%20tập%202627%20HK1/openguard-kids/ogk-agent/tray_ui/views/theme.py), [home_window.py](file:///D:/Dồ%20án%20học%20tập%202627%20HK1/openguard-kids/ogk-agent/tray_ui/views/home_window.py) và [shell.js](file:///D:/Dồ%20án%20học%20tập%202627%20HK1/openguard-kids/ogk-server/web/static/js/shell.js), kiểm thử trực quan trên Windows 11 và Chrome xác nhận hiển thị sắc nét và bật chấm đỏ `< 4 giây`.

---

### Phiên AI-44 | Cải tiến 3 | Minh Nhật | Công cụ: Google Gemini
- **Mục đích sử dụng AI:** Gỡ lỗi xung đột cổng UDP `5353` với dịch vụ Windows mDNS (`WinError 10013`) và hướng dẫn kỹ thuật bắt, giải mã gói tin DNS UDP/53 thực tế trên giao diện loopback Windows 11.
- **Nội dung thắc mắc & bối cảnh:** Khi chạy kiểm chứng thực tế tầng mạng trên Windows 11, mình gặp hai vấn đề: (1) Khi kiểm thử bind cổng dự phòng UDP `5353` bị hệ điều hành từ chối bằng `OSError: [WinError 10013]`; (2) Cần bắt và giải mã chi tiết gói tin DNS Query/Response trên `127.0.0.1:53` để xác minh trực tiếp các cờ `RCODE.NXDOMAIN`, sinkhole `0.0.0.0`, SafeSearch `216.239.38.120` và miễn chặn `NT6`.
- **Câu hỏi gửi AI:**
  > *"Trên Windows 11, khi mình chạy kiểm thử bind socket UDP cổng `5353` thì gặp `OSError: [WinError 10013]`, và mình cần kiểm chứng chi tiết gói tin DNS trên loopback `127.0.0.1:53`. Bạn giải thích nguyên nhân lỗi `WinError 10013` trên Windows 11 và hướng dẫn mình cách viết script kiểm tra gói tin DNS thô (gửi UDP Query và giải mã đầy đủ Transaction ID, Flags, RCODE, Answer IP, TTL, thời gian phản hồi ms) đối chiếu cho 4 trường hợp: chặn thường, canary DoH, SafeSearch và miễn chặn NT6."*
- **Tóm tắt câu trả lời & hướng dẫn từ AI:**
  1. Trên Windows 11, dịch vụ hệ thống `dnscache` chiếm độc quyền cổng UDP `5353` cho mDNS nên socket không có quyền đặc biệt sẽ nhận `WinError 10013`; trong các bài test độc lập nên bind cổng ephemeral (`0` hoặc `15353`), còn khi chạy dịch vụ thật dùng cổng chuẩn `53` với quyền Administrator (chạy vòng lặp `start_background()` trong daemon thread khi nhúng vào harness test).
  2. Gửi gói `DNSRecord.question(domain, qtype).pack()` trực tiếp qua UDP tới `127.0.0.1:53`, đo thời gian bằng `time.perf_counter()`, giải mã gói trả về bằng `DNSRecord.parse(resp)` để in rõ `header.id`, `RCODE[header.rcode]`, bản ghi `rr.rdata` và `rr.ttl` cho đủ 4 nhóm truy vấn.
- **Áp dụng & kiểm chứng của sinh viên:** Mình khắc phục cổng test trên Windows 11, xác minh toàn bộ **8 tệp kiểm thử đạt 69/69 PASS (0 SKIP, 0 FAIL)** và đối chiếu chính xác 4 luồng gói tin UDP/53 thực tế (`Hình M1.2`).

---

## Phần D. Tổng Kết Các Lỗi Kỹ Thuật Thực Tế Tự Phát Hiện Khi Kiểm Chứng

| STT | Lỗi kỹ thuật phát sinh khi chạy thực tế | Phiên liên quan | Cách xử lý & kết quả kiểm chứng |
| :-: | :--- | :-: | :--- |
| 1 | `passlib` + `bcrypt >= 4.1` báo `password cannot be longer than 72 bytes` trên Python 3.13 | `AI-32` | Chuyển hẳn sang `hashlib.scrypt` tự lưu salt/tham số; xác minh mật khẩu $> 72$ byte trong `test_stage5_minh.py`. |
| 2 | `sqlite3.Connection` trên Windows giữ file handle gây `PermissionError: [WinError 32]` | `AI-08` | Bọc `contextlib.closing(...)`, bật `WAL mode` + `engine.dispose()` khi kết thúc phiên. |
| 3 | Starlette phiên bản mới đổi chữ ký `TemplateResponse` | `AI-26` | Chuẩn hóa tham số từ khóa `TemplateResponse(request=request, name=..., context=...)`. |
| 4 | Thư viện `websockets >= 14` đổi tên tham số `extra_headers` → `additional_headers` | `AI-26` | Kiểm tra động bằng `inspect.signature(websockets.connect)` để chạy ổn trên mọi phiên bản. |
| 5 | Bật Cookie `Secure` + kiểm tra CSRF chặn lời gọi `fetch()` trên Web UI | `AI-12`, `AI-32`, `AI-39` | Đính kèm `X-Requested-With: XMLHttpRequest` và bật `OGK_COOKIE_SECURE=auto` đọc `X-Forwarded-Proto`. |
| 6 | Proxy hệ thống làm lỗi loopback `127.0.0.1` trong `benchmark_m4_full.py` & cổng UDP `5353` đụng Windows mDNS (`WinError 10013`) | `AI-37`, `AI-44` | Truyền `trust_env=False` / `proxy=None` cho loopback và dùng cổng ephemeral trong test độc lập; đạt **69/69 PASS**. |
