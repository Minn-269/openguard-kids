# OpenGuard Kids (OGK) — Ứng Dụng Đồng Hành Quản Lý Thời Gian & Bảo Vệ Trẻ Em Trên Windows

> *"Công cụ đồng hành cùng con, không phải phần mềm theo dõi lén"* — Đồ án môn học Khoa Công nghệ Thông tin, Trường Đại học Khoa học Tự nhiên, ĐHQG-HCM.

---

## 1. Giới Thiệu & Nhóm Thực Hiện (03 Sinh Viên)

**OpenGuard Kids (OGK)** là hệ thống phân tán Client–Server hỗ trợ phụ huynh đồng hành cùng trẻ em (đặc biệt lứa tuổi 6–15) sử dụng máy tính **Windows 10/11 (x64)** lành mạnh, an toàn và minh bạch hai chiều:

| Họ và tên / Thành viên | Vai trò chính trong dự án | Phân hệ phụ trách tiêu biểu |
| :--- | :--- | :--- |
| **Văn Quân** | WebSocket Thời gian thực, Báo cáo Thống kê, Nhật ký Kiểm toán & Đo hiệu năng | `api/commands.py`, `api/reports.py`, `api/audit.py`, `web/templates/*`, `charts.js`, `seed.py`, `shared/*`, `tests/benchmark_m4_full.py`, `docs/PRIVACY.md`, `docs/AI_USAGE.md` |
| **Quang Minh** | Bảo mật Xác thực (`F5`), Chính sách HMAC, Windows Service/ACL & Giao diện Minh bạch | `core/security.py`, `api/auth.py`, `api/deps.py`, `api/policy.py`, `app_controller.py`, `policy_enforcer.py`, `ipc_server.py`, `tray_ui/*`, `installer/install_service.bat`, `set_acl.ps1`, `docs/THREATMODEL.md` |
| **Minh Nhật** | Ghép đôi Thiết bị, Đồng bộ Heartbeat/Offline, Mã hóa DPAPI/AES-GCM & DNS Proxy lọc DoH | `api/enroll.py`, `api/events.py`, `installer/enroll_cli.py`, `sync_client.py`, `dns_proxy.py`, `local_cache.py`, `screentime_counter.py`, Phụ lục Mạng `M1/M2/M6` |

### 6 Nguyên tắc Minh bạch Bắt buộc (`NT1` – `NT6`) được hiện thực xuyên suốt:
- **NT1 — Trẻ biết mình đang được hỗ trợ:** Biểu tượng khay hệ thống luôn hiển thị công khai; cửa sổ *"Ứng dụng này ghi nhận gì về em?"* viết bằng ngôn ngữ học sinh tiểu học; tự dừng cưỡng chế nếu mất giao diện minh bạch (Anti-Stalkerware).
- **NT2 — Tối thiểu dữ liệu:** Chỉ ghi nhận siêu dữ liệu (`tên .exe`, `tên miền cấp 2/3`, `thời lượng`, `dấu thời gian`). Tuyệt đối không chụp màn hình, không keylogger, không lưu URL đầy đủ, không đọc tin nhắn/tài liệu.
- **NT3 — Trẻ có tiếng nói:** Trẻ có nút *"Xin thêm giờ"* và *"Em nghĩ trang/ứng dụng này bị chặn nhầm"* gửi trực tiếp lên điện thoại phụ huynh và nhận lời nhắn phản hồi tức thời.
- **NT4 — Mọi hành động đều giải thích rõ:** Mọi cửa sổ tạm chặn đều nêu rõ lý do và người đặt quy tắc, không bao giờ giả vờ lỗi mạng.
- **NT5 — Minh bạch hai chiều:** Trẻ em (`child-view`) được xem cùng bộ số liệu báo cáo Ngày/Tuần/Top 10 và xem đầy đủ Nhật ký thay đổi luật của phụ huynh (`Audit Log`).
- **NT6 — An toàn có ưu tiên tuyệt đối:** Miễn chặn vĩnh viễn đối với Tổng đài Quốc gia Bảo vệ Trẻ em **`tongdai111.vn`**, `baovetreem.gov.vn`, `moet.gov.vn` và toàn bộ cổng trường học/cơ quan nhà nước (`*.edu.vn`, `*.gov.vn`).

---

## 2. Kiến Trúc Tổng Thể

```mermaid
flowchart LR
    subgraph ChildPC["Máy tính của Trẻ (Windows 10/11)"]
        SVC["OGK-Agent Service (SYSTEM)\n- PolicyEnforcer (HMAC)\n- ScreenTimeCounter (Monotonic)\n- AppController (SHA-256)\n- LocalDNSProxy (127.0.0.1:53)\n- LocalCacheDB (SQLite WAL)"]
        TRAY["OGK Tray UI (Standard User)\n- Đồng hồ đếm ngược & Cảnh báo 10/5/1p\n- Nút Xin thêm giờ / Báo chặn nhầm\n- Màn hình minh bạch NT1 & NT5"]
        TRAY <-->|"TCP 127.0.0.1:49152\n+ Local Token 192-bit"| SVC
    end

    subgraph CentralServer["Máy chủ điều phối OGK-Server"]
        API["FastAPI + Uvicorn TLS 1.2+\n(/auth /enroll /policy /events\n/commands /reports /audit)"]
        DB[("SQLite WAL\n(ogk_central.db)\nLưu tối đa 90 ngày")]
        API <--> DB
    end

    ParentPhone["Điện thoại / Trình duyệt Phụ huynh\n(Mobile-first Web Dashboard)"]

    SVC <-->|"HTTPS Heartbeat 60s\n+ WSS Lệnh khẩn (< 5s)"| API
    ParentPhone <-->|"HTTPS + Cookie HttpOnly/Secure\n+ CSRF Protection"| API
```

---

## 3. Hướng Dẫn Cài Đặt & Chạy Thử Trên Máy Windows Sạch Trong < 15 Phút

> **Yêu cầu môi trường:** Windows 10/11 (x64) đã cài đặt **Python 3.11+** (tích chọn `Add Python to PATH`). Không cần cài đặt DBMS rời (sử dụng SQLite tích hợp sẵn chế độ WAL).

### Bước 1 — Tải mã nguồn & Cài đặt thư viện (Khoảng 3 phút)
Mở **PowerShell** tại thư mục gốc `openguard-kids` và chạy:
```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -r ogk-server/requirements.txt
pip install -r ogk-agent/requirements.txt
```

### Bước 2 — Khởi tạo chứng chỉ số TLS 1.2+ tự ký cho phòng Lab (Khoảng 1 phút)
Nếu máy có Git Bash/OpenSSL có thể chạy `bash certs/generate_certs.sh`, hoặc chạy lệnh Python một dòng sau trên mọi máy Windows sạch (không cần cài thêm OpenSSL rời):
```powershell
python -c "import os, ipaddress, datetime as dt; from cryptography import x509; from cryptography.x509.oid import NameOID; from cryptography.hazmat.primitives import hashes, serialization; from cryptography.hazmat.primitives.asymmetric import rsa; os.makedirs('certs', exist_ok=True); k=rsa.generate_private_key(65537, 2048); n=x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, '127.0.0.1')]); now=dt.datetime.now(dt.timezone.utc); c=x509.CertificateBuilder().subject_name(n).issuer_name(n).public_key(k.public_key()).serial_number(x509.random_serial_number()).not_valid_before(now-dt.timedelta(minutes=5)).not_valid_after(now+dt.timedelta(days=365)).add_extension(x509.SubjectAlternativeName([x509.DNSName('localhost'), x509.IPAddress(ipaddress.IPv4Address('127.0.0.1'))]), False).sign(k, hashes.SHA256()); open('certs/server.key','wb').write(k.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.TraditionalOpenSSL, serialization.NoEncryption())); open('certs/server.crt','wb').write(c.public_bytes(serialization.Encoding.PEM)); print('Da tao certs/server.crt va certs/server.key thanh cong!')"
```

### Bước 3 — Nạp dữ liệu mẫu (`seed.py`) & Khởi chạy OGK-Server HTTPS (Khoảng 2 phút)
```powershell
$env:OGK_JWT_SECRET = "ogk_lab_demo_shared_hmac_secret_2026_secure_key_384bit"
cd ogk-server
python seed.py
python main.py
```
Máy chủ sẽ lắng nghe tại **`https://127.0.0.1:8443`** (chấp nhận cảnh báo chứng chỉ tự ký `Advanced -> Proceed to 127.0.0.1` trên trình duyệt khi mở lần đầu trong phòng Lab).

### 🔑 Tài Khoản Phụ Huynh Demo Tạo Sẵn (Dùng Ngay Khi Chấm Bài)
Sau khi chạy `python seed.py`, giảng viên có thể đăng nhập ngay tại **`https://127.0.0.1:8443/login`**:
- **Tên đăng nhập:** `phuhuynh_demo`
- **Mật khẩu:** `MatKhauAnToan123!`
- **Dữ liệu có sẵn:**
  - **Thiết bị #1 (`Bé Minh` — `Laptop-HocTap-Win11`):** Đã ghép nối, có sẵn **14 ngày lịch sử sử dụng an toàn**, biểu đồ Ngày/4 Tuần, Top 10 ứng dụng, Top 10 tên miền, nút **Xuất CSV tuần**, Nhật ký kiểm toán (`Audit Log`) và 1 yêu cầu *"Xin thêm 15 phút"* đang ở trạng thái `PENDING` để giảng viên bấm duyệt thử ngay.
  - **Thiết bị #2 (`Bé An` — `PC-PhongKhach`):** Minh họa mô hình `1 phụ huynh : n trẻ : m thiết bị`, kèm sẵn **mã ghép đôi 8 ký tự** (in trên màn hình khi chạy `seed.py`) để ghép nối thử ngay ở Bước 4.

### Bước 4 — Ghép nối & Chạy OGK-Agent + Tray UI trên máy Windows (Khoảng 5 phút)
Mở **cửa sổ PowerShell thứ 2** (kích hoạt `.venv`) tại thư mục gốc dự án:
```powershell
$env:OGK_JWT_SECRET = "ogk_lab_demo_shared_hmac_secret_2026_secure_key_384bit"
cd ogk-agent

# 1. Ghép nối máy trẻ bằng mã 8 ký tự lấy từ Dashboard hoặc từ kết quả chạy seed.py:
python installer/enroll_cli.py --server https://127.0.0.1:8443 --code <MA_8_KY_TU> --ca-cert ../certs/server.crt

# 2. Chạy tiến trình dịch vụ OGK-Agent ở chế độ Console trực quan để quan sát log:
python service/win_service.py debug
```
Mở **cửa sổ PowerShell thứ 3** (quyền người dùng thông thường) để bật Giao diện Khay hệ thống & Màn hình minh bạch của trẻ:
```powershell
cd ogk-agent
python tray_ui/main_tray.py
```

### Bước 5 — (Tùy chọn Production) Đăng ký Windows Service tự phục hồi & Khóa quyền NTFS ACL (Khoảng 2 phút)
Mở **PowerShell với quyền Administrator** tại `ogk-agent\installer`:
```powershell
# Cài đặt OGKAgentService (tự restart sau 5s nếu bị tắt) và khóa ACL thư mục C:\ProgramData\OpenGuardKids
.\install_service.bat

# Khi phụ huynh muốn gỡ cài đặt hợp pháp (yêu cầu mật khẩu phụ huynh & ghi sự kiện AGENT_UNINSTALLED):
python uninstall_cli.py --server https://127.0.0.1:8443 --ca-cert ..\..\certs\server.crt
```

---

## 4. Chạy Bộ Kiểm Thử Tự Động & Thực Nghiệm Hiệu Năng M4

Đứng tại thư mục gốc `openguard-kids`, chạy lần lượt các bộ kiểm thử độc lập (tự tạo CSDL tạm riêng, không ảnh hưởng dữ liệu thật):

```powershell
# 1. Kiểm thử cục bộ Agent (6 kịch bản: Đếm giờ Monotonic, Quét App, Cache SQLite WAL, DNS Proxy)
python ogk-agent/test_stage2_local.py

# 2. Kiểm thử đồng bộ & bảo vệ Giai đoạn 3 (15 kịch bản: 220 tên miền, Idle 5p, SHA-256 đổi tên .exe,
#    Ân hạn 60s, Fail-Open 7 ngày, IPC Token, Chống trùng idempotency_key, SafeSearch & Miễn chặn NT6)
python tests/test_stage3_sync.py

# 3. Kiểm thử thời gian thực Giai đoạn 4 (6 kịch bản E2E HTTPS/WSS: Khóa khẩn < 5s, Xin thêm giờ, Báo chặn nhầm)
python tests/test_stage4_realtime.py

# 4. Kiểm thử bảo mật F5 & hệ thống Giai đoạn 5 (scrypt, Khóa 15p, Phiên 12h, CSRF, RBAC 3 role, Gỡ hợp pháp)
python tests/test_stage5_minh.py

# 5. Kiểm thử Báo cáo Top 10, Xuất CSV, Nhật ký kiểm toán NT5, Seed Data & Đồng bộ IPC Giai đoạn 5
python tests/test_stage5_quan.py

# 6. Thực nghiệm đo hiệu năng Mục M4 (30 mẫu CPU/RAM Agent + 30 mẫu DNS p50/p95 + 30 mẫu áp dụng Policy)
python tests/benchmark_m4_full.py
```

---

## 5. Danh Mục Tài Liệu Kỹ Thuật & Pháp Lý Trong `/docs`

- [`docs/PRIVACY.md`](docs/PRIVACY.md): Bảng ánh xạ toàn bộ trường dữ liệu $\leftrightarrow$ mục đích $\leftrightarrow$ thời hạn lưu 90 ngày $\leftrightarrow$ phân quyền xem, kèm **Phiên bản dành riêng cho học sinh tiểu học**.
- [`docs/THREATMODEL.md`](docs/THREATMODEL.md): Phân tích mô hình mối đe dọa **STRIDE** ($\ge 8$ kịch bản, bao gồm *"chính trẻ là người tấn công"* và *"chống biến tướng thành stalkerware"*) kèm bảng đối chiếu **OWASP ASVS**.
- [`docs/AI_USAGE.md`](docs/AI_USAGE.md): Khai báo minh bạch công cụ AI sử dụng ở từng phân hệ, phạm vi con người thiết kế và phương pháp kiểm chứng thực nghiệm.
- [`docs/BaoCaoKyThuatMang_M3_M5.md`](docs/BaoCaoKyThuatMang_M3_M5.md) & [`docs/BaoCaoKyThuatMang_M4.md`](docs/BaoCaoKyThuatMang_M4.md): Các phụ lục kỹ thuật hệ thống và mạng (`M3`, `M4`, `M5`) kèm tệp số liệu đo thực tế `docs/m4_benchmark_results.json`.
