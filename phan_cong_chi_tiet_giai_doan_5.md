# Báo Cáo Truy Xuất Điểm Lệch & Kế Hoạch Phân Công Chi Tiết Giai Đoạn 5 (Hoàn Tất Đồ Án 100%)

> [!NOTE]
> Tài liệu này đối chiếu trực tiếp lịch sử `git log` của kho code với **12 trang đề bài PDF chính thức (`DoAn_UD_QL_SD_PC_TreEm.pdf`)**, chỉ rõ từng điểm lệch nằm ở file của ai (hoặc do bộ code khung ban đầu để lại) và phân chia công việc **Giai đoạn 5 (Giai đoạn cuối)** cho **Văn Quân, Minh Nhật, Quang Minh** theo nguyên tắc **ai nắm file nào sửa file đó — không đụng file của nhau**.

---

## PHẦN 1: TRUY XUẤT NGUỒN GỐC CÁC ĐIỂM LỆCH & PHẦN CÒN THIẾU SO VỚI PDF

Qua kiểm tra lịch sử commit (`git log`), phần lớn các điểm lệch **không phải do các bạn code sai**, mà do ở Giai đoạn 1–2 cả nhóm làm theo comment hướng dẫn của **bộ code khung khởi tạo ban đầu (`435dd1b`)** (vốn đơn giản hóa một số yêu cầu bảo mật trong PDF). Cụ thể từng mục như sau:

| STT   | Hạng mục lệch / còn thiếu so với PDF                                                                                                                                                                                                                                                                                                                                   | File liên quan                                                                                                  | Nguồn gốc trong Git (`git log`)                                                                   | Mức độ trong PDF                                               |
| :---- | :--------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | :-------------------------------------------------------------------------------------------------------------- | :------------------------------------------------------------------------------------------------ | :------------------------------------------------------------- |
| **1** | **Băm mật khẩu & Khóa tài khoản:** Đang dùng `bcrypt` (thay vì **`Argon2id` hoặc `scrypt`**), chưa bắt buộc mật khẩu $\ge 10$ ký tự, và sai 5 lần mới chặn IP 60s chứ chưa **khóa tạm tài khoản 15 phút**.                                                                                                                                                             | `ogk-server/core/security.py`<br>`ogk-server/api/auth.py`<br>`ogk-server/core/rate_limit.py`                    | Khung ban đầu `435dd1b` đặt sẵn `bcrypt`; **Quang Minh** hoàn thiện ở GĐ1 (`d2407df`, `7b0baa1`). | **BẮT BUỘC** (F5 — Trang 8)                                    |
| **2** | **Bảo mật Phiên Web:** Hạn JWT đang là **24h** (PDF yêu cầu **12h**); Cookie thiếu `secure=True`; `/auth/logout` chưa hủy phiên phía máy chủ (token blacklist); chưa có chống **CSRF** cho thao tác ghi; còn chuỗi secret mặc định hardcode.                                                                                                                           | `ogk-server/core/config.py`<br>`ogk-server/api/auth.py`<br>`ogk-server/api/deps.py`                             | `config.py` từ khung ban đầu `435dd1b`; `auth.py` & `deps.py` do **Quang Minh** phụ trách ở GĐ1.  | **BẮT BUỘC** (F5 — Trang 8 & 9)                                |
| **3** | **Ghép đôi 8 ký tự (hạn 10 phút) & Cặp Token thiết bị (15p + Refresh) + Mã hóa lưu trữ:** Hiện mã ghép đôi là **6 ký tự** không có hạn 10 phút, chưa gửi `device_fingerprint`, dùng 1 `agent_token` cố định lưu chữ rõ trong `agent_config.json` (PDF yêu cầu **AES-GCM / DPAPI** + thu hồi khi gỡ thiết bị).                                                          | `ogk-server/api/enroll.py`<br>`ogk-server/models/device.py`<br>`ogk-agent/installer/enroll_cli.py`              | Khung ban đầu `435dd1b` đặt hàm 6 ký tự; **Minh Nhật** hoàn thiện luồng Enroll ở GĐ1 (`d86f176`). | **BẮT BUỘC** (Mục 4.3 Trang 4 & F5 Trang 9)                    |
| **4** | **Xóa dữ liệu đồng thời ở cả Agent & Đối chiếu giờ Server:** `DELETE /events/{id}/purge` mới xóa trên Server (chưa bắn lệnh xóa bộ đệm dưới Agent); Heartbeat chưa đối chiếu `server_time` với giờ máy trẻ (bắt lỗi chỉnh giờ BIOS trước khi bật máy); chưa có chính sách mặc định 6–11 tuổi khi mới enroll.                                                           | `ogk-server/api/events.py`<br>`ogk-agent/service/sync_client.py`<br>`ogk-agent/service/dns_proxy.py`            | Phần luồng Heartbeat & DNS của **Minh Nhật** ở GĐ3–4 (`01cb3a0`, `f6b13fe`).                      | **BẮT BUỘC** (F2 Trang 7, F3 Trang 8, M6 Trang 10)             |
| **5** | **Mô hình `1 phụ huynh : n trẻ : m thiết bị`, 3 vai trò (`parent`, `child-view`, `admin`), Lược đồ sự kiện chuẩn & Nhóm `chua_phan_loai`:** Bảng `devices` đang gộp `child_name` chưa có `child_id`; Agent chưa gửi sự kiện thời lượng dùng app hợp lệ để lên Top 10 ứng dụng; `domain_categories_200.json` cần đủ tên nhóm `chua_phan_loai` bên cạnh `doh_endpoints`. | `shared/schemas.py`<br>`shared/constants.py`<br>`shared/domain_categories_200.json`<br>`ogk-server/models/`     | Phần Schema/Data dùng chung của **Văn Quân** ở GĐ3 (`afad3b2`) + model khung `435dd1b`.           | **BẮT BUỘC** (F2, F3, F4, F5 — Trang 7, 8, 9)                  |
| **6** | **Báo cáo Biểu đồ (Ngày/Tuần, Top 10 App, Top 10 Web, Xuất CSV) & Trang Nhật ký Kiểm toán (NT5):** Các file báo cáo và xem Audit Log vẫn đang để trống `TODO`.                                                                                                                                                                                                         | `ogk-server/api/reports.py`<br>`ogk-server/api/audit.py`<br>`reports.html`, `audit_log.html`, `charts.js`       | Khung ban đầu `435dd1b` (dành cho Giai đoạn cuối).                                                | **BẮT BUỘC** + **NÊN CÓ** (NT5, F3, F4 — Trang 3 & 8)          |
| **7** | **Đóng gói Windows Service, SCM Recovery, Khóa ACL `ProgramData` & Gỡ cài đặt hợp pháp:** Hai script cài đặt Service và khóa quyền ghi SQLite cục bộ đang để trống `TODO`.                                                                                                                                                                                             | `ogk-agent/installer/install_service.bat`<br>`ogk-agent/installer/set_acl.ps1`<br>`ogk-agent/service/config.py` | Khung ban đầu `435dd1b` (dành cho Giai đoạn cuối).                                                | **BẮT BUỘC** + **NÊN CÓ** (Mục 4.2, F4, F5 — Trang 3, 4, 8, 9) |
| **8** | **Đo hiệu năng M4 còn thiếu (CPU/RAM + Độ trễ DNS 30 mẫu), Seed Data & Bộ tài liệu `/docs/` (Mục 8):** Chưa có `/docs/PRIVACY.md`, `THREATMODEL.md`, `AI_USAGE.md`, `BaoCaoKyThuatMang.pdf`, `seed.py` và `README.md` chuẩn 15 phút cài đặt.                                                                                                                           | `tests/`, `ogk-server/seed.py`, `README.md`, `docs/*`                                                           | Phần hoàn thiện nộp bài cuối kỳ (Trang 10 & 11 PDF).                                              | **BẮT BUỘC** (Mục 6 & Mục 8 — Trang 10, 11)                    |

---

## PHẦN 2: BẢNG TỔNG HỢP PHÂN CÔNG GIAI ĐOẠN 5 (CHỐT SỔ ĐỒ ÁN)

**Nguyên tắc phân công:**
1. **Không đụng file của nhau:** Ai từng viết module nào ở GĐ1–4 sẽ tự nâng cấp/vá chuẩn PDF ngay trên module đó để không xảy ra xung đột Git (`merge conflict`).
2. **Chia đều cả Code + Tài liệu bắt buộc `/docs/`:** Giúp cả 3 thành viên đều nắm chắc kiến trúc, bảo mật và số liệu đo đạc để trả lời **vấn đáp cá nhân**.

| Thành viên | Vai trò trong Giai đoạn 5 | Danh sách File Code phụ trách | Danh sách Tài liệu & Kiểm thử phụ trách |
| :--- | :--- | :--- | :--- |
| **Văn Quân** | **Báo cáo Thống kê (Top 10 + Biểu đồ + Xuất CSV), API/UI Audit Log (NT5), Seed Data & Đo hiệu năng M4** | 1. `ogk-server/api/reports.py` *(Top 10 app/web, ngày/tuần, xuất CSV)*<br>2. `ogk-server/api/audit.py` *(Phân trang + hỗ trợ `child-view` NT5)*<br>3. `ogk-server/web/templates/reports.html` & `audit_log.html`<br>4. `ogk-server/web/static/js/charts.js`<br>5. `shared/constants.py`, `shared/schemas.py`, `shared/domain_categories_200.json` *(chuẩn hóa 6 nhóm + `child_id`)*<br>6. `ogk-server/seed.py` *(tạo tài khoản demo & dữ liệu mẫu)* | • `tests/benchmark_m4_full.py` *(Đo đủ 30 mẫu CPU/RAM Agent + 30 mẫu DNS p50/p95 có & không có Agent)*<br>• `docs/PRIVACY.md` *(Bảng dữ liệu + bản cho học sinh cấp 1)*<br>• `docs/AI_USAGE.md` & cập nhật `README.md` chuẩn cài đặt 15 phút |
| **Quang Minh** | **Chuẩn hóa Bảo mật F5 (Argon2id/scrypt, Khóa 15p, Phiên 12h, CSRF, 3 Role), Đóng gói Windows Service + ACL & Đồng bộ NT5 trên Tray UI** | 1. `ogk-server/core/config.py` *(hạn 12h, biến môi trường secret)*<br>2. `ogk-server/core/security.py` *(chuyển sang `scrypt`/`argon2`, kiểm tra $\ge 10$ ký tự)*<br>3. `ogk-server/api/auth.py`, `api/deps.py`, `core/rate_limit.py` *(khóa tạm 15p sau 5 lần sai, hủy phiên khi logout, CSRF header, 3 role `parent`/`child-view`/`admin`)*<br>4. `ogk-agent/installer/install_service.bat`, `set_acl.ps1` & `uninstall_guard.py` *(gỡ cài đặt bằng mật khẩu phụ huynh)*<br>5. `ogk-agent/tray_ui/views/transparency_window.py` *(Tab 2 & 3 hiển thị báo cáo + Audit Log từ Server theo NT5)* | • `docs/THREATMODEL.md` *(Bảng STRIDE $\ge 8$ mối đe dọa: gồm kịch bản "chính trẻ tấn công" & "stalkerware" + checklist ASVS)*<br>• Phụ lục **M3 & M5** trong `BaoCaoKyThuatMang` *(7 kỹ thuật vượt rào + 3 kịch bản chịu lỗi)* |
| **Minh Nhật** | **Chuẩn hóa Ghép đôi 8 ký tự (10p) + Access/Refresh Token + AES-GCM/DPAPI, Xóa Cache 2 đầu, Đối phó DoH & Ghi thời lượng App** | 1. `ogk-server/models/device.py` & `ogk-server/api/enroll.py` *(mã 8 ký tự hạn 10p, `child_id`, `device_fingerprint`, cặp Access 15p + Refresh Token, Policy mặc định 6–11 tuổi)*<br>2. `ogk-agent/installer/enroll_cli.py` *(mã hóa token trong `agent_config.json` bằng **AES-GCM / Windows DPAPI**)*<br>3. `ogk-server/api/events.py` *(khi gọi `/purge` đẩy thêm lệnh `CMD_PURGE_CACHE` qua WebSocket xóa sạch bộ đệm Agent)*<br>4. `ogk-agent/service/sync_client.py` *(tự làm mới Access Token 15p, đối chiếu `server_time` M6, gửi thống kê thời lượng app dùng hợp lệ)*<br>5. `ogk-agent/service/dns_proxy.py` *(chặn danh sách DoH + trả `NXDOMAIN` cho tên miền canary `use-application-dns.net`)* | • Phụ lục **M1, M2 & M6** trong `BaoCaoKyThuatMang` *(Sơ đồ luồng gói tin DNS + ảnh chụp Wireshark, Bảng so sánh 4 phương án chặn theo 5 tiêu chí, Đồng bộ thời gian M6)*<br>• Quay & dựng `/demo/video.mp4` (5–7 phút) cùng cả nhóm |

---

## PHẦN 3: CHI TIẾT KỸ THUẬT TỪNG PHẦN VIỆC TRONG GIAI ĐOẠN 5

### 1. Phần việc chi tiết của Văn Quân

1. **API & Giao diện Báo cáo Thống kê (`api/reports.py`, `reports.html`, `charts.js`) — Đáp ứng F3 & NT5:**
   - Hoàn thiện `GET /reports/{device_id}/summary` (hỗ trợ xác thực cho cả **Phụ huynh** qua JWT/Cookie lẫn **Trẻ em (`child-view`)** qua `X-Device-Id` + `X-Agent-Token` để đảm bảo trẻ và bố mẹ xem cùng 1 bộ số liệu theo **NT5**):
     - Tổng thời lượng sử dụng theo từng ngày (7 ngày gần nhất) và tổng hợp theo tuần.
     - **Top 10 ứng dụng** sử dụng / bị giới hạn nhiều nhất (`LIMIT 10`).
     - **Top 10 tên miền** truy cập / bị chặn nhiều nhất (`LIMIT 10`).
     - Tổng số lần bị chặn trong ngày/tuần và danh sách yêu cầu gần đây của trẻ.
   - Thêm endpoint **NÊN CÓ** ăn điểm Giỏi: `GET /reports/{device_id}/export.csv` xuất báo cáo tuần ra file `.csv` (UTF-8 BOM mở thẳng bằng Excel tiếng Việt không lỗi font).
   - Hoàn thiện `reports.html` + `charts.js` (dùng Chart.js vẽ biểu đồ cột thời lượng 7 ngày, biểu đồ ngang Top 10 ứng dụng & Top 10 tên miền, nút **Tải báo cáo CSV** và nút dẫn sang **Nhật ký kiểm toán**).
2. **API & Giao diện Nhật ký Kiểm toán (`api/audit.py`, `audit_log.html`) — Đáp ứng F4 & NT5:**
   - Hoàn thiện `GET /audit`: phân trang (`page`, `page_size`), lọc theo `device_id`, trả đầy đủ `actor`, `action`, `details`, `ip_address`, `old_value`, `new_value`, `created_at`. Cho phép cả `parent` và `child-view` (chỉ đọc đúng `device_id` của máy trẻ) truy cập để thực thi **NT5**.
   - Hoàn thiện `audit_log.html`: hiển thị bảng lịch sử thay đổi luật trực quan trên điện thoại (ai sửa, lúc nào, từ IP nào, so sánh cấu hình cũ $\rightarrow$ mới) kèm nút chuyển trang.
3. **Chuẩn hóa `shared/`, Seed Data & Bộ đo hiệu năng M4 + Tài liệu:**
   - Thêm lệnh `CMD_PURGE_CACHE = "PURGE_CACHE"` vào `shared/constants.py`; bổ sung nhóm `chua_phan_loai` trong `shared/domain_categories_200.json`; thêm trường tùy chọn `child_id` / `policy_id` vào `shared/schemas.py`.
   - Viết `ogk-server/seed.py`: tạo sẵn tài khoản demo (`phuhuynh_demo` / `MatKhauAnToan123!`), 2 hồ sơ trẻ, 14 ngày dữ liệu mẫu để giảng viên mở lên có biểu đồ đẹp ngay lập tức.
   - Viết `tests/benchmark_m4_full.py`: đo tự động **30 mẫu CPU & RAM** của Agent (lúc rảnh & lúc quét cao điểm) và **30 mẫu độ trễ phân giải DNS (`p50`, `p95`)** khi có Agent vs. không có Agent.
   - Soạn `docs/PRIVACY.md` (có bảng ánh xạ từng trường dữ liệu + 1 phần riêng viết cho học sinh tiểu học), `docs/AI_USAGE.md` và cập nhật `README.md`.

---

### 2. Phần việc chi tiết của Quang Minh

1. **Nâng cấp Bảo mật Xác thực & Phiên làm việc chuẩn F5 (`config.py`, `security.py`, `auth.py`, `deps.py`, `rate_limit.py`):**
   - Trong `security.py`: chuyển `CryptContext` sang **`argon2`** (thư viện `argon2-cffi`) hoặc **`scrypt`** tích hợp sẵn của `passlib`/`hashlib` (vừa đúng chuẩn F5 trang 8, vừa loại bỏ triệt để lỗi giới hạn 72 byte của `bcrypt`!).
   - Trong `auth.py`: kiểm tra mật khẩu đăng ký **tối thiểu 10 ký tự**; nếu đăng nhập sai **5 lần liên tiếp**, khóa tạm tài khoản đó **15 phút** (`locked_until`); đặt `ACCESS_TOKEN_EXPIRE_MINUTES = 60 * 12` (**12 giờ**); đặt Cookie `httponly=True, secure=True, samesite="lax"`; lưu `jti` hoặc danh sách token đã đăng xuất để `/auth/logout` **hủy phiên thật sự phía máy chủ**.
   - Bổ sung kiểm tra chống **CSRF** cho các request ghi sử dụng Cookie (ví dụ kiểm tra Custom Header `X-Requested-With` / `X-CSRF-Token` kết hợp `SameSite=Lax`) và định nghĩa rõ 3 vai trò phân quyền `parent`, `child-view`, `admin` trong `deps.py`.
2. **Đóng gói Windows Service, SCM Recovery, ACL `ProgramData` & Gỡ cài đặt hợp pháp (`installer/`):**
   - Hoàn thiện `install_service.bat`: đăng ký `OGKAgentService` (`--startup auto`), cấu hình `sc.exe failure OGKAgentService reset= 60 actions= restart/5000/restart/5000/restart/5000`, gọi `set_acl.ps1` và `net start OGKAgentService`.
   - Hoàn thiện `set_acl.ps1`: tạo `C:\ProgramData\OpenGuardKids`, tắt kế thừa (`icacls ... /inheritance:r`), chỉ cấp quyền Ghi/Toàn quyền cho `NT AUTHORITY\SYSTEM` và `BUILTIN\Administrators`, tài khoản Standard User của trẻ không thể xóa/sửa `agent_cache.db`.
   - Viết thêm công cụ ngắn `ogk-agent/installer/uninstall_cli.py`: yêu cầu nhập mật khẩu phụ huynh (xác thực với Server), ghi sự kiện `AGENT_UNINSTALLED` vào Audit Log rồi mới dừng và gỡ Service (ăn điểm mục **NÊN CÓ** của F4 trang 8).
3. **Đồng bộ NT5 trên Tray UI (`transparency_window.py`) & Tài liệu Bảo mật:**
   - Nối Tab 2 (*"Hôm nay em đã dùng gì?"*) và Tab 3 (*"Nhật ký thay đổi luật của bố mẹ"*) đọc thêm dữ liệu từ `/reports/{device_id}/summary` và `/audit` qua IPC để trẻ xem được đúng bộ số liệu và lịch sử đổi luật giống hệt phụ huynh (**NT5**).
   - Soạn `docs/THREATMODEL.md` (Bảng STRIDE $\ge 8$ mối đe dọa + ASVS) và mục **M3, M5** của Báo cáo kỹ thuật.

---

### 3. Phần việc chi tiết của Minh Nhật

1. **Chuẩn hóa Ghép đôi 8 ký tự (hạn 10 phút), Cặp Access/Refresh Token & Mã hóa AES-GCM/DPAPI (`models/device.py`, `api/enroll.py`, `enroll_cli.py`):**
   - Nâng mã ghép đôi lên **8 ký tự** kèm cột `enrollment_expires_at = utcnow() + 10 phút` và lưu `device_fingerprint` + `child_id` (hỗ trợ mô hình `1 phụ huynh : n trẻ : m thiết bị`).
   - Khi tạo thiết bị mới, nạp sẵn **Chính sách mặc định cho trẻ 6–11 tuổi** (bật SafeSearch, chặn sẵn nhóm `khong_phu_hop_mo_phong` và `doh_endpoints`).
   - Cấp cặp **Access Token (hạn 15 phút) + Refresh Token dài hạn** gắn với `device_id` (có cơ chế thu hồi token khi gỡ thiết bị).
   - Trong `enroll_cli.py` & `sync_client.py`: mã hóa token lưu trên đĩa bằng **AES-GCM** (khóa bảo vệ qua **Windows DPAPI `CryptProtectData`** hoặc biến môi trường theo đúng yêu cầu F5 trang 9).
2. **Xóa bộ đệm Agent khi Purge (F3), Đối chiếu giờ Server (M6) & Ghi nhận thời lượng App:**
   - Trong `DELETE /events/{device_id}/purge`: sau khi xóa trên Server, gọi `await ws_manager.send_command(device_id, CMD_PURGE_CACHE, {})` để Agent xóa luôn hàng đợi sự kiện & lịch sử chặn cục bộ trong `agent_cache.db`.
   - Trong `sync_client.py::send_heartbeat_once()`: so sánh `server_time` trả về với `datetime.utcnow()` của máy trẻ — nếu lệch $> 120$ giây (trẻ chỉnh giờ trong BIOS trước khi vào Windows), đẩy sự kiện `CLOCK_TAMPERED` lên Server (**M6**); đồng thời gửi kèm thống kê thời lượng ứng dụng đang mở (`HEARTBEAT_USAGE`) để biểu đồ Top 10 ứng dụng của Văn Quân có dữ liệu thực tế.
3. **Đối phó DNS-over-HTTPS (Điểm Khá/Giỏi F2 trang 7) & Tài liệu Mạng:**
   - Trong `dns_proxy.py`: trả mã phản hồi **`NXDOMAIN` (`RCODE.NXDOMAIN`)** cho tên miền canary của trình duyệt (`use-application-dns.net`, `mask.icloud.com`) và chặn danh sách điểm cuối DoH phổ biến.
   - Phụ trách mục **M1** (vẽ sơ đồ gói tin + chụp Wireshark thật khi chặn DNS), **M2** (bảng so sánh 4 phương án chặn) và **M6** trong `BaoCaoKyThuatMang.pdf`.

---

## PHẦN 4: LỘ TRÌNH GHÉP CODE & NGHIỆM THU CUỐI CÙNG (TRƯỚC KHI NỘP BÀI)

```mermaid
flowchart LR
    A["Bước 1: Code song song GĐ5\n(Quân + Minh + Nhật\nkhông đụng file nhau)"] --> B["Bước 2: Chạy bộ Test tổng\n(>20 Unit Test + >5 E2E Test\n+ Benchmark M4 30 mẫu)"]
    B --> C["Bước 3: Chạy seed.py &\nThử cài trên Windows sạch\ntrong < 15 phút"]
    C --> D["Bước 4: Chụp ảnh kết quả test,\nhoàn tất /docs & quay\n/demo/video.mp4 (5-7p)"]
```

1. **Kiểm tra đủ 11 đầu mục nộp bài ở Mục 8 (Trang 11 PDF):** Mã nguồn Agent + Server + Dashboard, `/tests` ($\ge 15$ unit test + $\ge 5$ kịch bản tích hợp kèm ảnh chụp), `/docs/BaoCao.docx`, `/docs/BaoCaoKyThuatMang.pdf` (đủ M1–M6), `/docs/PRIVACY.md`, `/docs/THREATMODEL.md`, `/docs/AI_USAGE.md`, `/demo/video.mp4`, và `/README.md`.
2. **Kiểm tra Danh mục Cấm (Trang 3 PDF):** Xác nhận lần cuối không có bất kỳ hàm chụp màn hình, đọc phím gõ, đọc tin nhắn hay danh sách tên miền nhạy cảm thật nào trong toàn bộ kho code.
