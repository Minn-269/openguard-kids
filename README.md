# OpenGuard Kids (OGK) — Starter Repository (Đồ án Môn học Khoa CNTT - HCMUS)

Ứng dụng quản lý thời gian sử dụng thiết bị (Windows 10/11) và kiểm soát truy cập website của trẻ em do phụ huynh quản lý từ xa qua Web/Điện thoại — **Đảm bảo tính minh bạch, công khai và tương tác hai chiều**.

---

## 1. Mục tiêu học tập cho nhóm 4 sinh viên (Nền tảng Mạng & Hệ thống)
Repository này đã dựng sẵn **khung kiến trúc (boilerplate), định nghĩa dữ liệu và giao diện cơ bản**, đồng thời để trống các vị trí cốt lõi kèm chú thích **`TODO`** chi tiết để 4 thành viên tự tay lập trình và nắm vững các khái niệm mạng/hệ điều hành:
1. **Giao thức HTTPS (TLS 1.2+) & Xác thực Token/JWT:** Tự sinh chứng chỉ số tự ký (Self-signed Certificate), cấu hình Uvicorn chạy TLS và bảo vệ REST API.
2. **Cơ chế Polling (Heartbeat 60s) vs. Push (WebSocket `< 2s`):** Hiểu sự khác biệt giữa đồng bộ định kỳ theo lô (batch sync) qua HTTP POST và đẩy lệnh thời gian thực hai chiều qua WebSocket.
3. **Giao thức DNS & Lập trình Socket UDP (`127.0.0.1:53`):** Tự viết DNS Proxy bắt gói tin truy vấn tên miền ở tầng Transport (UDP cổng 53), phân tích tên miền để chặn (`0.0.0.0`) hoặc chuyển tiếp (forward) lên DNS phía trên (Upstream DNS `8.8.8.8`/`1.1.1.1`).
4. **Giao tiếp liên tiến trình (IPC - Inter-Process Communication):** Giao tiếp bảo mật giữa tiến trình nền quyền `LocalSystem` (Windows Service) và giao diện người dùng quyền `Standard User` (Tray UI) qua Localhost Socket / Named Pipe có xác thực bằng `Local Token`.
5. **Hoạt động ngoại tuyến (Offline Resilience) & Đồng bộ bù:** Sử dụng SQLite cục bộ (Local Cache) và SQLite WAL (Write-Ahead Logging) trên Server để chịu lỗi đứt kết nối mạng.

---

## 2. Phân công công việc cho Nhóm 4 Người (Pipeline 4 Tuần)

### Vai trò của 4 thành viên:
- **Sinh viên 1 (SV1 — Backend Core, Auth & Database):** Phụ trách `ogk-server/core`, `ogk-server/models`, `ogk-server/api/auth.py`, `ogk-server/api/enroll.py`, `ogk-server/api/policy.py`, `ogk-server/api/audit.py`.
- **Sinh viên 2 (SV2 — Networking, WebSocket, Heartbeat & DNS Proxy):** Phụ trách các thành phần mạng cốt lõi gồm `certs/`, `ogk-server/services/ws_manager.py`, `ogk-server/api/commands.py`, `ogk-server/api/events.py`, `ogk-agent/service/sync_client.py` và `ogk-agent/service/dns_proxy.py`.
- **Sinh viên 3 (SV3 — Windows System Service, IPC & Offline Cache):** Phụ trách `ogk-agent/service/win_service.py`, `ogk-agent/service/local_cache.py`, `ogk-agent/service/policy_enforcer.py`, `ogk-agent/service/screentime_counter.py`, `ogk-agent/service/app_controller.py`, `ogk-agent/service/ipc_server.py` và `ogk-agent/installer/`.
- **Sinh viên 4 (SV4 — Web Dashboard Phụ huynh & Desktop Tray UI Trẻ em):** Phụ trách `ogk-server/web/`, `ogk-server/api/reports.py`, và toàn bộ `ogk-agent/tray_ui/`.

### Lộ trình 4 tuần chi tiết:

| Tuần | SV1 (Backend & DB) | SV2 (Network, WS & DNS) | SV3 (Windows Service & IPC) | SV4 (Web Dashboard & Tray UI) |
| :--- | :--- | :--- | :--- | :--- |
| **Tuần 1: Khởi tạo & Bảo mật kết nối** | Bật SQLite `WAL` trong `database.py`; hoàn thiện băm mật khẩu, JWT & Enrollment Token trong `security.py`, `auth.py`, `enroll.py`. | Sinh cert TLS 1.2+ trong `certs/generate_certs.sh`; cấu hình HTTPS cho `main.py` và viết `enroll_cli.py` gọi HTTPS đăng ký máy trẻ. | Dựng khung `win_service.py`; khởi tạo bảng SQLite cục bộ trong `local_cache.py`; viết `ipc_server.py` lắng nghe `127.0.0.1` kèm `Local Token`. | Thiết kế `login.html`, `base.html`, `mobile.css`; viết `ipc_client.py` và `main_tray.py` kết nối thử vào IPC Server. |
| **Tuần 2: Chính sách, Đếm giờ & Lọc DNS/App** | Hoàn thiện API đọc/ghi chính sách (`policy.py`) và tự động ghi Audit Log (`audit_service.py`). | Viết luồng **Heartbeat 60s** (`sync_client.py` & `events.py`) và lập trình **UDP DNS Proxy** tại `127.0.0.1:53` (`dns_proxy.py`). | Viết bộ đếm giờ `monotonic` (`screentime_counter.py`), quét/tắt `.exe` qua `psutil` (`app_controller.py`) và hợp nhất tại `policy_enforcer.py`. | Làm trang chỉnh sửa chính sách (`policy_editor.html`); làm đồng hồ đếm ngược, cảnh báo 15p/5p (`notifications.py`) & Màn hình minh bạch (`transparency_window.py`). |
| **Tuần 3: WebSocket Lệnh khẩn & Xin thêm giờ** | Hỗ trợ lưu & cập nhật trạng thái bảng `access_requests` khi trẻ gửi yêu cầu xin thêm giờ/mở khóa. | Viết **WebSocket Manager** (`ws_manager.py`, `commands.py`) và luồng nhận lệnh khẩn `< 2s` + tự động reconnect trong `sync_client.py`. | Xử lý hàng đợi ngoại tuyến (Offline Queue) trong `local_cache.py`; thực thi lệnh khóa khẩn / cộng thêm giờ tức thời trong `policy_enforcer.py`. | Làm hộp thoại báo chặn (`block_popup.py`), form xin thêm giờ (`request_dialog.py`) và trang duyệt yêu cầu trên điện thoại (`requests.html`, `dashboard.html`). |
| **Tuần 4: Báo cáo, Audit Log & Chống vượt rào** | Phân trang (Pagination) & Rate Limit cho `audit.py`, `events.py`, `rate_limit.py`. | Kiểm thử độ trễ WebSocket (`< 2s`), kiểm thử ngắt mạng LAN/Wi-Fi để xác nhận đồng bộ bù hoạt động đúng. | Viết script đăng ký Windows SCM tự khởi động lại (`install_service.bat`) và khóa quyền sửa file DB bằng ACL (`set_acl.ps1`). | Vẽ biểu đồ thống kê (`reports.py`, `charts.js`, `reports.html`, `audit_log.html`) và hoàn thiện giao diện Responsive trên điện thoại. |

---

## 3. Hướng dẫn chạy nhanh cho nhóm phát triển

### Bước 1: Tạo chứng chỉ TLS tự ký (Self-signed Certificate)
```bash
cd certs
bash generate_certs.sh
```

### Bước 2: Chạy OGK-Server (Máy chủ trung tâm)
```bash
cd ogk-server
pip install -r requirements.txt
python main.py
```

### Bước 3: Chạy OGK-Agent ở chế độ Debug (trên máy Windows của trẻ)
```bash
cd ogk-agent
pip install -r requirements.txt
# 1. Ghép nối thiết bị với Server
python installer/enroll_cli.py --server https://127.0.0.1:8443 --code <MA_ENROLL>
# 2. Chạy Service ở chế độ console để debug trước khi cài vào Windows SCM
python service/win_service.py debug
# 3. Mở terminal thứ 2 (quyền User) để chạy giao diện khay hệ thống
python tray_ui/main_tray.py
```
