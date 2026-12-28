# Tài liệu Tóm tắt Hệ thống & Kỹ thuật Cài đặt — OpenGuard Kids (OGK)

> **Mục đích tài liệu:** Cung cấp bản đồ kỹ thuật đầy đủ, chính xác theo đúng mã nguồn thực tế trên nhánh `main` để thành viên phụ trách **viết báo cáo đồ án Mạng Máy Tính** (và chuẩn bị slide bảo vệ) có thể tra cứu thẳng từng tầng kiến trúc, giao thức mạng, cơ chế bảo mật, tên tệp mã nguồn và số liệu thực nghiệm đã đo đạc.

---

## 1. Tổng quan Đề tài & Triết lý Thiết kế

**OpenGuard Kids (OGK)** là hệ thống quản lý và đồng hành sử dụng máy tính Windows (Windows 10/11) dành cho trẻ em theo mô hình **Client–Server minh bạch**, được xây dựng để thay thế cách tiếp cận gián điệp (*stalkerware*) bằng sự đồng thuận giữa phụ huynh và trẻ em.

### 1.1. 6 Nguyên tắc Đạo đức & Minh bạch (NT1–NT6)
| Mã | Nguyên tắc | Cách hiện thực trong mã nguồn |
|---|---|---|
| **NT1** | **Minh bạch hiện diện (Không chạy ẩn)** | Biểu tượng khiên Calm Teal luôn hiển thị trên System Tray (`ogk-agent/tray_ui/main_tray.py`), phát lời chào khi khởi động; cơ chế chống stalkerware tạm dừng cưỡng chế nếu Tray UI mất nhịp tim quá ngưỡng (`ipc_server.py`). |
| **NT2** | **Tôn trọng quyền riêng tư** | Tuyệt đối không chụp màn hình, không quay video, không keylogger, không đọc tin nhắn/email/URL chi tiết; chỉ ghi tổng phút sử dụng và tên miền/ứng dụng gốc khi vi phạm (`docs/PRIVACY.md`). |
| **NT3** | **Đối thoại 2 chiều thời gian thực** | Trẻ có thể chủ động bấm **Xin thêm 15/30 phút** hoặc **Báo chặn nhầm** (`request_dialog.py`) kèm lý do; phụ huynh thấy dấu chấm đỏ + Toast nổi ngay trên Dashboard và duyệt/từ chối kèm lời nhắn đẩy ngược qua WebSocket `wss://` (`api/commands.py`). |
| **NT4** | **Giải thích rõ lý do khi chặn** | Mỗi khi ứng dụng hoặc web bị chặn, hộp thoại `block_popup.py` hiển thị tên mục bị chặn, lý do cụ thể (VD: danh sách HaGeZi cờ bạc / quy tắc bố mẹ) và nút báo chặn nhầm — nhấn mạnh *"không phải lỗi mạng"*. |
| **NT5** | **Minh bạch dữ liệu 2 chiều** | Màn hình **Góc minh bạch** (`transparency_window.py`) trên máy con gọi IPC `GET_NT5_SERVER_DATA` đồng bộ trực tiếp `/reports/{id}/summary` và `/audit` từ Server để trẻ và phụ huynh xem cùng một bộ số liệu và lịch sử thay đổi luật. |
| **NT6** | **Vùng an toàn học tập & bảo vệ trẻ em** | Miễn chặn vĩnh viễn ở tầng DNS đối với `tongdai111.vn`, `baovetreem.gov.vn`, `moet.gov.vn`, toàn bộ cổng trường học `*.edu.vn` và cổng nhà nước `*.gov.vn` (`dns_proxy.py`, `shared/web_policy.py`), kể cả khi bật chế độ lọc nghiêm ngặt. |

### 1.2. Ánh xạ Chức năng cốt lõi (F1–F6) & Chỉ tiêu đánh giá (M1–M6)
- **F1 (Thời gian & Ứng dụng):** Đếm thời lượng có phát hiện nhàn rỗi (`screentime_counter.py`), giới hạn ngày thường/cuối tuần, khung giờ nghỉ (`blocked_hours`), chặn ứng dụng theo tên `.exe` và **mã băm SHA-256** (`app_controller.py`), cảnh báo `[10, 5, 1]` phút + **60 giây ân hạn lưu bài** (`notifications.py`).
- **F2 (Lọc nội dung Web):** **Local DNS Proxy UDP cổng 53** (`dns_proxy.py`), phân loại 6 nhóm tên miền (`shared/domain_categories_200.json`, 220 tên miền chuẩn), tích hợp nguồn mở cộng đồng HaGeZi/OISD (`domain_feeds.py`), cưỡng chế SafeSearch (Google/Bing/YouTube), phân loại heuristic/AI nhẹ offline (`domain_classifier.py`) và tự cấu hình/khôi phục DNS Windows (`network_guard.py`).
- **F3 (Báo cáo & Quyền xóa dữ liệu):** Thống kê 7 ngày, 4 tuần, Top 10 ứng dụng/trang web, xuất CSV chuẩn UTF-8 BOM (`api/reports.py`), cơ chế tự xóa dữ liệu cũ sau 90 ngày và nút **"Xóa toàn bộ dữ liệu của con tôi"** (`DELETE /events/{device_id}/purge` kèm đẩy lệnh `CMD_PURGE_CACHE` qua WebSocket xóa sạch SQLite cục bộ trên máy con).
- **F4 (Quản trị, Audit Log & Fail-Open):** Ghi nhật ký kiểm toán đầy đủ `actor`, `ip_address`, `old_value`, `new_value` (`services/audit_service.py`, `api/audit.py`); cơ chế **Fail-Open sau 7 ngày ngoại tuyến** về hạn mức mặc định 120p/180p để tránh khóa chết máy học tập của trẻ (`policy_enforcer.py`).
- **F5 (Bảo mật đa lớp):** Xem chi tiết tại Mục 4.
- **F6 (Triển khai đa mạng & Giao diện thân thiện):** Web Mobile-first cho phụ huynh, Desktop Quiet Clarity V2 cho máy con, hỗ trợ chạy **LAN tự ký**, **Cloudflare Tunnel**, **VPS** và **Render Cloud (`https://openguard-kids-server.onrender.com`)**.

---

## 2. Kiến trúc Tổng thể Hệ thống

Hệ thống tuân theo mô hình **Client–Server 3 thành phần** tách biệt rõ ràng giữa **quyền thực thi hệ thống**, **giao diện người dùng** và **máy chủ trung tâm**:

```mermaid
flowchart LR
    subgraph ChildPC["Máy Con (Windows 10/11)"]
        direction TB
        Tray["OGK-TrayUI (User Session)\nTrang chủ · Góc minh bạch · Popup\n(Tkinter + Inter + Pillow 2x)"]
        Service["OGK-Agent Service (SYSTEM / Admin)\n• LocalDNSProxy (UDP:53)\n• AppController (psutil + SHA-256)\n• ScreenTimeCounter (monotonic)\n• PolicyEnforcer + SQLite WAL Cache\n• AgentSyncClient (HTTPS + WSS)"]
        Tray <-->|"Local IPC TCP 127.0.0.1:49152\n(192-bit Local Token)"| Service
    end

    subgraph CloudOrLAN["Máy Chủ Trung Tâm — OGK-Server (FastAPI + Uvicorn)"]
        direction TB
        API["REST API + WebSocket Manager\n• /auth, /enroll, /policy\n• /events, /commands/ws/{id}\n• /reports, /audit, /health"]
        DB[("SQLite WAL / Cloud DB\nParents · Devices · Policies\nEvents · AccessRequests · AuditLogs")]
        Web["Web Dashboard (Jinja2 + HTMX)\nQuiet Clarity · Calm Teal\nDấu đỏ + Live Toast 4s"]
        API <--> DB
        Web <--> API
    end

    subgraph ParentDevice["Máy Cha / Điện thoại Phụ huynh (Wi-Fi / 4G)"]
        Browser["Trình duyệt Web (Desktop / Mobile)\nhttps://openguard-kids-server.onrender.com"]
    end

    Service <-->|"HTTPS (TLS 1.2/1.3) + WSS Full-Duplex\n(System CA trên Cloud hoặc server.crt trên LAN)\nPolicy ký HMAC-SHA256"| API
    Browser <-->|"HTTPS (Cookie HttpOnly/Secure + CSRF)"| Web
```

### Luồng dữ liệu chính (End-to-End Flow)
1. **Ghép nối thiết bị (Enrollment):** Phụ huynh tạo mã 8 ký tự có hiệu lực 10 phút (`POST /enroll/create-code`) → Máy Con chạy `enroll_cli.py` (qua `scripts/chay_may_con.bat`) gửi mã + `device_fingerprint` (`MachineGuid` băm SHA-256) lên `POST /enroll/verify` → nhận `device_id`, `access_token` (15 phút) và `refresh_token`, mã hóa bằng **AES-256-GCM + Windows DPAPI** lưu vào `agent_config.json`.
2. **Thực thi chính sách Offline-First (mỗi 2 giây):** `PolicyEnforcer` đọc Policy đã kiểm tra chữ ký **HMAC-SHA256** từ `agent_cache.db`, đồng thời chạy `ScreenTimeCounter`, `AppController` và `LocalDNSProxy` ngay cả khi mất mạng.
3. **Đồng bộ định kỳ & Chống trùng (mỗi 60 giây):** `AgentSyncClient` gửi lô sự kiện từ `offline_events_queue` (mỗi sự kiện có `idempotency_key` UUID4) qua `POST /events/heartbeat`, nhận `server_time` để kiểm tra lệch giờ BIOS (M6) và cập nhật nóng Policy mới nếu `version` tăng.
4. **Điều khiển khẩn & Đối thoại 2 chiều (< 5 giây):** Kênh `wss://.../commands/ws/{device_id}` duy trì kết nối liên tục với `ping_interval=20s` và `exponential backoff` (`2s → 30s`). Khi phụ huynh bấm **Khóa máy / Thưởng giờ / Duyệt yêu cầu**, Server đẩy gói lệnh JSON xuống Agent ngay lập tức.

---

## 3. Chi tiết Các Kỹ thuật Mạng Máy Tính đã Xây dựng

### 3.1. Lọc Web tầng Ứng dụng — Local DNS Proxy (UDP Cổng 53)
- **Tệp nguồn:** `ogk-agent/service/dns_proxy.py`, `ogk-agent/service/network_guard.py`, `ogk-agent/service/domain_feeds.py`, `ogk-agent/service/domain_classifier.py`, `shared/web_policy.py`.
- **Cơ chế hoạt động:**
  1. `WindowsDNSGuard` (`network_guard.py`) sao lưu cấu hình DNS gốc của các card mạng Windows đang hoạt động, chuyển DNS hệ thống về `127.0.0.1` và đảm bảo **tự động khôi phục DNS gốc** khi dừng Agent (`scripts/tat_may_con.bat` hoặc xử lý tín hiệu tắt dịch vụ) để không làm mất mạng máy trẻ.
  2. `LocalDNSProxy` mở socket UDP tại `127.0.0.1:53` (fallback `5353` nếu cổng 53 bận trong môi trường test), dùng `dnslib` phân tích gói `DNSRecord` (truy vấn `A`, `AAAA`, `HTTPS/SVCB`).
  3. **Thứ tự quyết định 6 tầng (Priority Pipeline):**
     - *Tầng 1 — Hạ tầng & NT6:* Luôn cho qua `server_hostname` (và subdomain `*.server_hostname` để không tự chặn kết nối về Máy Cha/Render) cùng danh sách vĩnh viễn NT6 (`*.edu.vn`, `*.gov.vn`, `tongdai111.vn`, `baovetreem.gov.vn`, `moet.gov.vn`).
     - *Tầng 2 — Chống vượt rào DoH:* Chặn các máy chủ DNS-over-HTTPS phổ biến (`dns.google`, `cloudflare-dns.com`, `dns.quad9.net`...) và trả `NXDOMAIN` cho canary trình duyệt (`use-application-dns.net`, `mask.icloud.com`) để trình duyệt quay về DNS hệ thống.
     - *Tầng 3 — Cưỡng chế SafeSearch:* Trả trực tiếp bản ghi IP an toàn (`216.239.38.120` cho Google SafeSearch, `204.79.197.220` cho Bing Strict) khi bật SafeSearch.
     - *Tầng 4 — Danh sách chặn/mở thủ công & Chế độ nghiêm ngặt (Strict Mode):* Kiểm tra `allowlist` của phụ huynh, `dns_blacklist`, và chặn mặc định nếu bật `strict`.
     - *Tầng 5 — Nguồn danh sách cộng đồng & AI offline:* So khớp bảng băm `O(1)` trên các feed mở (HaGeZi Gambling/Adult/Threat) và bộ phân loại từ khóa/heuristic cục bộ (`domain_classifier.py`).
     - *Tầng 6 — Chuyển tiếp Upstream có Failover:* Chuyển tiếp truy vấn hợp lệ sang `1.1.1.3` (Cloudflare for Families) hoặc `8.8.8.8` / `1.1.1.1` khi upstream lỗi.
  4. **Hành động khi chặn:** Trả ngay gói DNS đáp ứng địa chỉ sinkhole `0.0.0.0` (`::` cho `AAAA`) với TTL thấp để trình duyệt dừng kết nối lập tức, đồng thời đẩy sự kiện `WEB_BLOCKED` sang Tray UI bật popup giải thích NT4.

### 3.2. Kênh WebSocket Song công (Full-Duplex `wss://`) & Keepalive Xuyên NAT
- **Tệp nguồn:** `ogk-server/api/commands.py`, `ogk-server/services/ws_manager.py`, `ogk-agent/service/sync_client.py`.
- **Kỹ thuật cài đặt:**
  - `ConnectionManager` (`ws_manager.py`) quản lý bảng ánh xạ `device_id → WebSocket` bất đồng bộ (asyncio) trên cùng cổng HTTP/HTTPS của Uvicorn (tương thích hoàn toàn với Reverse Proxy một cổng như Render / Cloudflare / Nginx).
  - Xác thực `X-Agent-Token` (hoặc `?token=...`) trước khi `accept()`, đóng mã `1008` (Policy Violation) nếu token sai hoặc hết hạn.
  - Phía Agent bật **WebSocket Keepalive** (`ping_interval=20`, `ping_timeout=20`, `close_timeout=10`) giúp gói tin Ping/Pong giữ mở bảng dịch địa chỉ NAT trên Router gia đình, mạng di động 4G và Reverse Proxy Cloud; khi đóng với mã `1008`, Agent tự gọi `refresh_access_token()` trước khi nối lại.
  - Phục hồi kết nối bằng **Exponential Backoff** (`2s → 4s → 8s → 16s → max 30s`) tránh bão kết nối (Thundering Herd) khi máy chủ khởi động lại.

### 3.3. Truyền tin Tin cậy Offline-First (Store-and-Forward & Idempotency)
- **Tệp nguồn:** `ogk-agent/service/local_cache.py`, `ogk-server/api/events.py`.
- **Kỹ thuật cài đặt:**
  - Khi mất mạng, mọi sự kiện vi phạm và thống kê sử dụng được xếp hàng trong bảng `offline_events_queue` (SQLite WAL) kèm khóa duy nhất `idempotency_key` (`UUID4`).
  - Giao thức xác nhận 2 bước: Agent đọc lô tối đa 50 bản ghi **không xóa trước**, gửi qua `POST /events/heartbeat`, chỉ xóa sau khi nhận `HTTP 200 OK`.
  - Phía Server đặt ràng buộc `UNIQUE(idempotency_key)` + nested transaction (`db.begin_nested()`) nên kể cả khi đứt mạng ngay sau khi Server đã ghi nhưng ACK chưa về tới Agent, lần gửi lại sau cũng **tuyệt đối không tạo dữ liệu trùng**.

### 3.4. Giao tiếp Liên tiến trình Cục bộ (Local IPC TCP `127.0.0.1:49152`)
- **Tệp nguồn:** `ogk-agent/service/ipc_server.py`, `ogk-agent/tray_ui/ipc_client.py`.
- **Lý do kiến trúc:** Trên Windows, Windows Service chạy ở **Session 0** (cách ly GUI), còn giao diện cho trẻ chạy ở **User Session 1+**. Hai tiến trình giao tiếp qua TCP loopback `127.0.0.1:49152` với giao thức JSON-lines (`GET_STATUS`, `GET_TRANSPARENCY_INFO`, `GET_NT5_SERVER_DATA`, `SUBMIT_ACCESS_REQUEST`), xác thực bằng `Local Token` ngẫu nhiên 192-bit lưu ở `ipc_token.txt` (chỉ đọc với `Users`, so sánh bằng `hmac.compare_digest`).

### 3.5. Triển khai Đa mạng: Giải bài toán NAT / CGNAT & Chứng chỉ TLS
- **Tệp nguồn:** `render.yaml`, `ogk-server/main.py`, `ogk-server/core/config.py`, `ogk-server/core/rate_limit.py`, `ogk-server/api/auth.py`, `ogk-agent/installer/enroll_cli.py`, `ogk-agent/service/sync_client.py`, `scripts/lib/chay_may_cha_internet.ps1`, `scripts/lib/chay_may_con.ps1`.
- **3 chế độ mạng được thiết kế thống nhất trên 1 bộ mã nguồn:**
  1. **LAN / Hotspot (Phòng Lab, 0% công cụ ngoài):** `ogk-server` tự chạy HTTPS TLS 1.2+ cổng `8443` với chứng chỉ tự ký `server.crt`; `scripts/lib/chay_may_con.ps1` tự tải chứng chỉ công khai từ Máy Cha để ghim TLS (Certificate Pinning).
  2. **Cloud Server / Render / VPS (Khác mạng thực tế, 0% `cloudflared`):** Đưa `ogk-server` lên Render (`render.yaml`, URL công khai `https://openguard-kids-server.onrender.com`). Reverse Proxy biên kết cuối TLS chuẩn CA; Uvicorn chạy với `--proxy-headers --forwarded-allow-ips="*"`, đọc IP thật từ `X-Forwarded-For` / `CF-Connecting-IP`, tự bật cờ Cookie `Secure` khi thấy `X-Forwarded-Proto: https`. Phía Agent tự nhận diện tên miền HTTPS công khai (`is_public_https_url`) và xác thực bằng kho chứng chỉ hệ thống (`--cert system`, `ssl.create_default_context()`).
  3. **Cloudflare Quick Tunnel (Test nhanh khác mạng trên 2 laptop không có VPS):** `scripts/chay_may_cha_internet.bat` mở đường hầm Reverse Proxy vượt CGNAT/Firewall trường học, cấp link `https://*.trycloudflare.com`.

---

## 4. Kiến trúc Bảo mật Đa lớp & Chống Vượt rào (F5 & M3)

| Lớp bảo vệ | Cơ chế kỹ thuật cụ thể | Tệp mã nguồn |
|---|---|---|
| **Mật khẩu & Token** | Băm bằng thuật toán memory-hard **`scrypt`** (`N=32768, r=8, p=1`, ~32MB RAM), yêu cầu mật khẩu tối thiểu 10 ký tự; không dùng mật khẩu hardcode trong Production (`_resolve_jwt_secret`). | `ogk-server/core/security.py`<br>`ogk-server/core/config.py` |
| **Phiên Web & RBAC** | JWT `HS256` thời hạn 12 giờ kèm `jti` + **Server-side Token Blacklist** khi `/auth/logout`; phân quyền 3 vai trò (`parent`, `child-view`, `admin`); kiểm tra `device.parent_id == parent.id` chống **IDOR** trên mọi endpoint. | `ogk-server/api/deps.py`<br>`ogk-server/api/auth.py` |
| **Chống CSRF** | Cookie `HttpOnly; Secure; SameSite=Lax` + Double-Submit Cookie (`ogk_csrf_token` ↔ `X-CSRF-Token`) + kiểm tra `X-Requested-With` và `Origin` Same-Origin cho mọi request ghi (`POST/PUT/DELETE`). | `ogk-server/api/deps.py`<br>`ogk-server/web/templates/base.html` |
| **Chống Brute-force** | **Sliding Window Rate Limiter** đa luồng theo IP nguồn thực (hỗ trợ `scope` tránh khóa chéo các máy cùng NAT) + **Account Lockout**: sai mật khẩu 5 lần liên tiếp → khóa tạm 15 phút (`HTTP 423 Locked`). | `ogk-server/core/rate_limit.py` |
| **Toàn vẹn Policy** | Ký gói Policy chuẩn hóa bằng **HMAC-SHA256** (`shared/policy_signing.py`); Agent xác minh chữ ký trước khi áp dụng để chống sửa cache SQLite cục bộ. | `shared/policy_signing.py`<br>`ogk-agent/service/policy_enforcer.py` |
| **Bảo vệ khóa máy con** | Mã hóa `agent_token` & `refresh_token` trong `agent_config.json` bằng **AES-256-GCM**, khóa chính được bọc bởi **Windows DPAPI** (`CryptProtectData` LocalMachine); gắn định danh `MachineGuid` chống chép cấu hình sang máy khác. | `ogk-agent/service/sync_client.py`<br>`ogk-agent/installer/set_acl.ps1` |
| **Chống vượt rào cục bộ** | Chạy Windows Service quyền `SYSTEM` + **SCM Auto-Restart sau 5 giây**; chặn app theo **SHA-256** chống đổi tên `.exe`; bộ đếm dùng **`time.monotonic()`** + đối chiếu `server_time` phát hiện chỉnh lùi giờ BIOS (`CLOCK_TAMPERED`); phân quyền NTFS ACL chặn `Users` sửa `agent_cache.db`. | `ogk-agent/service/app_controller.py`<br>`ogk-agent/service/screentime_counter.py`<br>`ogk-agent/installer/install_service.bat` |

*(Chi tiết phân tích trung thực 7 kỹ thuật vượt rào & 3 kịch bản chịu lỗi xem thêm tại `docs/BaoCaoKyThuatMang_M3_M5.md` và `docs/THREATMODEL.md`.)*

---

## 5. Thiết kế Giao diện Người dùng (UI/UX — Quiet Clarity · Calm Teal)

Cả giao diện Web Máy Cha và ứng dụng Desktop Máy Con được đồng bộ chung một hệ thống thiết kế tối giản **Quiet Clarity · Calm Teal** (nền `#F7F9F9`, bề mặt `#FFFFFF`, viền hairline `#E2E8EA`, màu nhấn chính `#0F766E`, cảnh báo/thông báo đỏ `#E11D48`, phông chữ **`Inter`** đầy đủ dấu tiếng Việt):

1. **Web Dashboard Máy Cha (`ogk-server/web/`):**
   - Bố cục Mobile-first đáp ứng cả Desktop (Sidebar trái) và điện thoại (Bottom Navigation), hỗ trợ giao diện Sáng/Tối (`Light/Dark`).
   - **Thông báo yêu cầu thời gian thực:** Cơ chế polling thông minh mỗi 4 giây trong `shell.js` cập nhật trực tiếp mà không cần tải lại trang: hiển thị **dấu chấm đỏ `#E11D48` kèm số lượng** trên mục *Yêu cầu từ con*, thẻ KPI *Yêu cầu chờ duyệt*, tab *Chờ duyệt*, tiêu đề tab trình duyệt `(N) ...`, và **Toast thông báo nổi** góc trên phải có nút *Xem & duyệt →*.
   - Biểu đồ Chart.js (7 ngày, 4 tuần, Top 10) trong `charts.js` + trang mô phỏng Máy Con trên trình duyệt (`/child-demo`).
2. **Ứng dụng Desktop Máy Con V2 (`ogk-agent/tray_ui/`):**
   - Không cần cài thêm framework nặng (giữ nguyên `requirements.txt` gọn nhẹ): xây dựng bộ thành phần bo góc 10–14px chống răng cưa 2x bằng Pillow FreeType + nạp riêng 4 trọng lượng font **`Inter` TTF** vào tiến trình Windows qua `AddFontResourceExW` (`FR_PRIVATE`) kết hợp **Per-Monitor DPI Awareness** (`theme.py`), giải quyết triệt để lỗi mờ chữ và cắt nút ở mức phóng đại 125%–175% Windows.
   - Gồm 5 màn hình tinh gọn: **Trang chủ Máy Con** (`home_window.py` / `scripts/lib/mo_giao_dien_may_con.py`), **Thông báo chặn NT4** (`block_popup.py`), **Gửi yêu cầu NT3** với 3 thẻ chọn radio bo góc & 3 chip gợi ý nhanh (`request_dialog.py`), **Góc minh bạch NT5** với thanh tab viên thuốc 3 mục (`transparency_window.py`), và **System Tray + Popup phản hồi Bố/Mẹ** tự bật chấm đỏ `#E11D48` khi có yêu cầu chờ duyệt hoặc phản hồi mới (`main_tray.py`).

---

## 6. Cấu trúc Thư mục & Bản đồ Mã nguồn (Tra cứu nhanh khi viết báo cáo)

| Thư mục / Tệp | Vai trò chính |
|---|---|
| `shared/constants.py`, `schemas.py`, `policy_signing.py`, `web_policy.py`, `domain_categories_200.json` | Hợp đồng dữ liệu dùng chung giữa Server & Agent: 9 loại sự kiện chuẩn, bộ ký HMAC-SHA256, danh sách 220 tên miền 6 nhóm và quy tắc miễn chặn NT6. |
| `ogk-server/main.py`, `seed.py`, `core/*` | Điểm khởi chạy FastAPI/Uvicorn, endpoint `/health`, tự khởi tạo dữ liệu demo `OGK_AUTO_SEED`, cấu hình DB (SQLite WAL / PostgreSQL), bảo mật `scrypt`/JWT và Rate Limiter / Lockout. |
| `ogk-server/models/*` | 6 bảng CSDL quan hệ (SQLAlchemy): `Parent`, `Device`, `Policy`, `Event`, `AccessRequest`, `AuditLog` (quan hệ `1:n:m`). |
| `ogk-server/api/*`, `services/*` | 7 nhóm API (`auth`, `enroll`, `policy`, `events`, `commands` + WebSocket, `reports` + CSV, `audit`) và `ws_manager` / `audit_service`. |
| `ogk-server/web/*` | Giao diện Web Máy Cha (`routes.py`, 8 template Jinja2, `mobile.css`, `shell.js`, `charts.js`, `web-filter.js`, phông `Inter` & minh họa WebP). |
| `ogk-agent/service/*` | Lõi dịch vụ nền Windows: `win_service.py`, `dns_proxy.py`, `network_guard.py`, `domain_feeds.py`, `domain_classifier.py`, `app_controller.py`, `screentime_counter.py`, `policy_enforcer.py`, `local_cache.py`, `sync_client.py`, `ipc_server.py`. |
| `ogk-agent/tray_ui/*` | Giao diện Desktop Máy Con V2 (`main_tray.py`, `ipc_client.py`, `notifications.py`, `views/theme.py`, `home_window.py`, `block_popup.py`, `request_dialog.py`, `transparency_window.py`, `assets/fonts/Inter-*.ttf`). |
| `ogk-agent/installer/*` | Trình ghép nối CLI (`enroll_cli.py`), gỡ cài đặt có xác thực phụ huynh (`uninstall_cli.py`), cài Windows Service (`install_service.bat`) và phân quyền NTFS (`set_acl.ps1`). |
| `render.yaml`, `scripts/*` (`scripts/lib/*`) | Cấu hình Blueprint triển khai Render Cloud và bộ kịch bản khởi chạy/dọn dẹp 1 chạm trên Windows. |
| `tests/*` | 7 bộ kiểm thử tự động & đo hiệu năng (`test_stage3_sync.py`, `test_stage4_realtime.py`, `test_stage5_quan.py`, `test_stage5_minh.py`, `test_internet_safety.py`, `test_web_filter.py`, `test_web_policy_sync.py`, `benchmark_m4_full.py`). |
| `docs/*` | Tài liệu nền sẵn có để trích dẫn trực tiếp: `KIEN_TRUC.md`, `THREATMODEL.md`, `PRIVACY.md`, `AI_USAGE.md`, `BaoCaoKyThuatMang_M3_M5.md`, `BaoCaoKyThuatMang_M4.md`, `guides/HUONG_DAN_2_MAY_KHAC_MANG.md`, `guides/HUONG_DAN_DEPLOY_RENDER.md`. |

---

## 7. Tổng hợp Số liệu Thực nghiệm & Kết quả Kiểm thử (Đưa vào Chương Đánh giá)

### 7.1. Chỉ tiêu Hiệu năng Mạng & Tài nguyên (M4 — `docs/m4_benchmark_results.json`, $n = 30$ mẫu trên Windows 11)
| Chỉ tiêu đo | Giá trị đo được (Median / p95 / Max) | Ngưỡng mục tiêu | Đánh giá |
|---|---|---|---|
| **CPU Agent khi nhàn rỗi** | Mean `0.05%` · p95 `0.00%` · Max `1.62%` | `< 5%` | **Đạt vượt mức** |
| **RAM Agent (nhàn rỗi / cao tải)** | `31.29 MB` / p95 `31.94 MB` (Max `31.96 MB`) | `< 150 MB` | **Rất nhẹ** |
| **Phụ trội độ trễ Local DNS Proxy** | $\Delta$ p50 `+0.287 ms` · $\Delta$ p95 `+0.550 ms` | `< 20 ms` | **Gần như không nhận thấy** |
| **Độ trễ chặn tên miền DNS (Intercept)** | Mean `0.308 ms` · p95 `0.417 ms` | `< 10 ms` | **Đạt vượt mức** |
| **Độ trễ đồng bộ Policy Dashboard → Agent** | Mean `108.29 ms` · p95 `127.16 ms` | `< 5000 ms` | **Đạt vượt mức** |
| **Độ trễ lệnh khẩn WebSocket (`test_stage4_realtime.py`, 30 mẫu)** | Min `3.27 ms` · Mean `4.30 ms` · p95 `5.60 ms` · Max `15.85 ms` | `< 5000 ms` | **Đạt vượt mức** |

### 7.2. Kết quả Kiểm thử Tự động & Triển khai Thực tế trên Internet (Render Cloud)
| Bộ kiểm thử | Nội dung kiểm chứng | Kết quả |
|---|---|---|
| `tests/test_stage4_realtime.py` | Bảo mật WebSocket, độ trễ 30 mẫu, đối thoại 2 chiều `MORE_TIME` / `UNLOCK_TARGET`, chống IDOR, Web Dashboard | **6/6 PASS** |
| `tests/test_stage5_quan.py` | 220 tên miền 6 nhóm, `seed.py`, báo cáo tuần/Top 10, xuất CSV UTF-8 BOM, Audit Log phân trang/diff, NT5 E2E, RBAC, CSRF | **11/11 PASS** |
| `tests/test_stage5_minh.py` | Password `scrypt`, Account Lockout 5 lần/15 phút, JWT Blacklist, SHA-256 app block, SCM recovery, Uninstall xác thực phụ huynh | **10/10 PASS** |
| `tests/test_internet_safety.py`, `test_web_filter.py`, `test_web_policy_sync.py` | Lọc DNS, DoH canary, SafeSearch, Strict mode, NT6 allowlist, feed HaGeZi, phân loại domain AI, khôi phục DNS | **100% PASS** |
| **Kiểm thử E2E trực tiếp trên Render Cloud** (`https://openguard-kids-server.onrender.com`) | HTTPS chuẩn CA (`--cert system`), đăng nhập Cookie `Secure`, tạo mã 8 ký tự, ghép nối Agent, kéo Policy HMAC-SHA256, Heartbeat, kênh `wss://` 2 chiều (`WS_OPEN` → gửi yêu cầu → dấu đỏ + Toast trên Dashboard → duyệt `+15 phút` → nhận `REQUEST_DECISION` và đồng bộ Policy v3), **0 lỗi console** | **100% PASS** |

---

## 8. Gợi ý Dàn ý Báo cáo Đồ án (6 Chương) & Câu hỏi Phản biện

### Dàn ý gợi ý (khớp chặt tiêu chí chấm đồ án Mạng Máy Tính)
1. **Chương 1 — Giới thiệu & Phân tích bài toán:** Bối cảnh bảo vệ trẻ em trên Internet, phê phán mô hình *stalkerware*, đề xuất 6 nguyên tắc NT1–NT6 và mục tiêu kỹ thuật F1–F6, M1–M6.
2. **Chương 2 — Cơ sở lý thuyết Mạng Máy Tính & Bảo mật:** Giao thức DNS (UDP 53) & DNS Sinkhole/DoH, HTTPS/TLS & Certificate Pinning vs System CA, WebSocket Full-Duplex (`RFC 6455`) & NAT/CGNAT Traversal, mật mã học ứng dụng (`scrypt`, `JWT`, `HMAC-SHA256`, `AES-256-GCM`, Windows DPAPI), phòng thủ web (CSRF, IDOR, Rate Limit).
3. **Chương 3 — Phân tích & Thiết kế Hệ thống:** Sơ đồ kiến trúc 3 thành phần (Mục 2), thiết kế CSDL 6 bảng (`models/*`), đặc tả REST API & gói tin WebSocket/IPC, thiết kế giao diện Quiet Clarity (Máy Cha & Máy Con).
4. **Chương 4 — Hiện thực Chi tiết Hệ thống:** Trình bày theo từng module kỹ thuật (Mục 3–5), đính kèm ảnh chụp giao diện thực tế (Trang chủ Máy Con, Popup chặn, Gửi yêu cầu, Góc minh bạch 3 tab, Dashboard Máy Cha có dấu đỏ & Live Toast) và trích đoạn mã tiêu biểu.
5. **Chương 5 — Kiểm thử, Phân tích Vượt rào & Chịu lỗi:** Ghép số liệu thực nghiệm Mục 7, phân tích 7 kỹ thuật vượt rào (M3) và 3 kịch bản chịu lỗi (M5) từ `docs/BaoCaoKyThuatMang_M3_M5.md`, cùng kết quả triển khai thực tế 2 máy khác mạng trên Render Cloud.
6. **Chương 6 — Kết luận & Hướng phát triển:** Đánh giá ưu điểm, giới hạn trung thực (User-space DNS so với kernel WFP driver, giới hạn gói Render Free ephemeral disk), hướng nâng cấp (PostgreSQL bền vững, hỗ trợ thêm Android/macOS, học máy phân loại nội dung nâng cao).

### Một số câu hỏi phản biện giảng viên hay hỏi & hướng trả lời
- **Hỏi:** *"Tại sao làm ứng dụng quản lý trẻ em lại không chạy ẩn hoàn toàn mà để hiện icon Tray UI?"*  
  **Đáp:** Theo triết lý chống *stalkerware* (NT1 & F5), ứng dụng giám sát ngầm gây mất lòng tin gia đình và dễ bị lạm dụng. Hệ thống chọn hướng minh bạch (trẻ biết rõ luật, thấy đồng hồ đếm ngược, có thể đối thoại NT3) nhưng vẫn bảo vệ tiến trình dịch vụ bằng quyền `SYSTEM`, Windows SCM tự khởi động lại sau 5 giây, NTFS ACL và chữ ký HMAC-SHA256.
- **Hỏi:** *"Nếu trẻ dùng DNS-over-HTTPS (DoH) hoặc đổi DNS tay thì hệ thống xử lý thế nào?"*  
  **Đáp:** `WindowsDNSGuard` kiểm soát DNS giao diện mạng về `127.0.0.1`, còn `LocalDNSProxy` chặn danh sách máy chủ DoH phổ biến và trả `NXDOMAIN` cho tên miền canary (`use-application-dns.net`, `mask.icloud.com`) để trình duyệt hạ cấp về DNS hệ thống. Nhóm cũng trình bày trung thực giới hạn ở tầng User-space nếu người dùng dùng VPN riêng hoặc IP DoH hardcode (Mục M3).
- **Hỏi:** *"Hai máy ở 2 mạng khác nhau (4G và Wi-Fi trường) kết nối với nhau bằng cách nào khi laptop không có IP Public?"*  
  **Đáp:** Do mạng Wi-Fi hộ gia đình/trường và 4G nằm sau NAT/CGNAT không nhận kết nối *inbound*, nhóm triển khai `ogk-server` lên Cloud Server (Render, có Public HTTPS + WSS cố định qua `render.yaml`) — đồng thời hệ thống vẫn chạy độc lập được ở chế độ LAN tự ký cổng `8443` hoặc Port Forwarding/VPS mà không lệ thuộc bất kỳ dịch vụ đóng nào.
- **Hỏi:** *"Nếu mạng chập chờn hoặc Server tắt tạm thời thì máy con có bị mất kiểm soát hay trùng dữ liệu không?"*  
  **Đáp:** Không. Agent chạy theo mô hình **Offline-First** (Policy ký HMAC lưu trong SQLite WAL), sự kiện vi phạm lưu hàng đợi `offline_events_queue` kèm `idempotency_key` (UUID4) đảm bảo đồng bộ bù không bao giờ trùng bản ghi, và tự động **Fail-Open có kiểm soát sau 7 ngày** về hạn mức mặc định 120p/180p (Mục M5).
