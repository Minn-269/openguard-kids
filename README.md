# OpenGuard Kids (OGK) — Ứng Dụng Đồng Hành Quản Lý Thời Gian & Bảo Vệ Trẻ Em Trên Windows

> *"Công cụ đồng hành cùng con, không phải phần mềm theo dõi lén"* — Đồ án môn học Khoa Công nghệ Thông tin, Trường Đại học Khoa học Tự nhiên, ĐHQG-HCM.

[Kiến trúc và luồng dữ liệu](docs/KIEN_TRUC.md) · [Tra cứu từng tệp](docs/DANH_MUC_TEP.md) · [Bảo vệ web](#bảo-vệ-web-thông-minh)

### Ánh xạ nhanh 11 sản phẩm nộp bài (Mục 8 đề bài PDF)

| Hạng mục theo Mục 8 PDF | Đường dẫn thực tế trong kho mã nguồn |
| :--- | :--- |
| `/agent` | [`ogk-agent/`](ogk-agent/) *(Windows Service, DNS Proxy, AppController, Tray UI, Installer)* |
| `/server` | [`ogk-server/`](ogk-server/) *(FastAPI, SQLite WAL, Auth/RBAC, Policy HMAC, WebSocket, `seed.py`)* |
| `/dashboard` | [`ogk-server/web/`](ogk-server/web/) *(Giao diện Web phụ huynh responsive & màn hình minh bạch)* |
| `/tests` | [`tests/`](tests/) và [`ogk-agent/test_stage2_local.py`](ogk-agent/test_stage2_local.py) *(9 bộ test, 100% PASS trên Windows 11)* |
| `/docs/BaoCao.docx` · `BaoCaoKyThuatMang.pdf` | [`docs/BaoCao.docx`](docs/BaoCao.docx) · [`docs/BaoCaoKyThuatMang.pdf`](docs/BaoCaoKyThuatMang.pdf) |
| `/docs/PRIVACY.md` · `THREATMODEL.md` · `AI_USAGE.md` | [`docs/PRIVACY.md`](docs/PRIVACY.md) · [`docs/THREATMODEL.md`](docs/THREATMODEL.md) · [`docs/AI_USAGE.md`](docs/AI_USAGE.md) *(+ [`Nhật-ký-sử-dụng-AI.pdf`](docs/Nhật-ký-sử-dụng-AI.pdf))* |
| `/demo/video.mp4` · `/README.md` | [`demo/video.mp4`](demo/) · [`README.md`](README.md) |

---

## 1. Giới Thiệu & Nhóm Thực Hiện (03 Sinh Viên)

**OpenGuard Kids (OGK)** là hệ thống phân tán Client–Server hỗ trợ phụ huynh đồng hành cùng trẻ em (đặc biệt lứa tuổi 6–15) sử dụng máy tính **Windows 10/11 (x64)** lành mạnh, an toàn và minh bạch hai chiều:

| Họ và tên / Thành viên | Vai trò chính trong dự án | Phân hệ phụ trách tiêu biểu |
| :--- | :--- | :--- |
| **Văn Quân** | WebSocket Thời gian thực, Báo cáo Thống kê, Nhật ký Kiểm toán & Đo hiệu năng | `api/commands.py`, `api/reports.py`, `api/audit.py`, `web/templates/*`, `charts.js`, `seed.py`, `shared/*`, `tests/benchmark_m4_full.py`, `docs/PRIVACY.md`, `docs/AI_USAGE.md` |
| **Quang Minh** | Bảo mật Xác thực (`F5`), Chính sách HMAC, Windows Service/ACL & Giao diện Minh bạch | `core/security.py`, `api/auth.py`, `api/deps.py`, `api/policy.py`, `app_controller.py`, `policy_enforcer.py`, `ipc_server.py`, `tray_ui/*`, `installer/install_service.bat`, `set_acl.ps1`, `docs/THREATMODEL.md` |
| **Minh Nhật** | Ghép đôi Thiết bị, Đồng bộ Heartbeat/Offline, Mã hóa DPAPI/AES-GCM & DNS Proxy lọc DoH | `api/enroll.py`, `api/events.py`, `installer/enroll_cli.py`, `sync_client.py`, `dns_proxy.py`, `local_cache.py`, `screentime_counter.py`, Phụ lục Mạng `M1/M2/M6` |

### Sáu nguyên tắc minh bạch

| Nguyên tắc | Cách áp dụng trong mã |
| --- | --- |
| NT1 · Trẻ biết Agent đang chạy | Biểu tượng khay mở cửa sổ giải thích dữ liệu được ghi. Khi mất kết nối với Tray, vòng kiểm tra giờ và ứng dụng tạm dừng cưỡng chế. DNS chạy ở luồng riêng. |
| NT2 · Thu thập tối thiểu | Agent ghi thông tin sự kiện như tên tệp chạy, tên miền rút gọn, thời lượng và thời điểm. Lời nhắn do người dùng chủ động nhập cũng được lưu. |
| NT3 · Trẻ có thể đề nghị | Trẻ xin thêm thời gian hoặc báo chặn nhầm từ Tray. Phụ huynh xử lý trên trang Yêu cầu. Agent nhận phản hồi nhanh khi đang kết nối WebSocket. |
| NT4 · Giải thích lý do | Tray hiển thị cảnh báo, đếm ngược và lý do chặn khi nhận thông báo từ Agent. Trình duyệt có thể chỉ hiển thị lỗi DNS. |
| NT5 · Minh bạch hai chiều | Trẻ xem báo cáo và lịch sử thay đổi của thiết bị mình qua quyền chỉ đọc `child-view`. |
| NT6 · Ưu tiên hỗ trợ | Bộ lọc của Agent miễn chặn `tongdai111.vn`, `baovetreem.gov.vn`, `moet.gov.vn` và các miền thuộc `.edu.vn`, `.gov.vn`. |

---

## 2. Kiến Trúc Tổng Thể

**Server lưu chính sách cho từng thiết bị. Agent trên Windows thực thi chính sách đó.** Dashboard và Tray là hai nơi người dùng tương tác với hệ thống. Chỉ chạy Server là đủ để xem giao diện và báo cáo mẫu. Muốn kiểm tra việc áp dụng quy tắc, cần ghép nối Agent trên máy thử nghiệm.

```mermaid
flowchart LR
    Parent["Trình duyệt phụ huynh"] <-->|"HTML và JSON qua HTTPS"| API
    subgraph Central["Máy chủ"]
        API["FastAPI · Uvicorn"] <--> DB[("SQLite trung tâm")]
    end
    subgraph Child["Máy Windows của trẻ"]
        Tray["Tray UI"] <-->|"IPC · TCP 49152"| Agent["OGK Agent"]
        Agent <--> Cache[("SQLite cục bộ")]
        Agent -->|"Cập nhật luật"| DNS["DNS Proxy"]
        Apps["Ứng dụng dùng DNS cục bộ"] -->|"UDP 53"| DNS
    end
    Agent <-->|"HTTPS · heartbeat 60 giây"| API
    API -->|"Lệnh qua WebSocket đã kết nối"| Agent
    DNS -->|"Truy vấn cần phân giải"| Upstream["DNS bên ngoài"]
```

| Bạn muốn tìm hiểu | Bắt đầu từ đâu |
| --- | --- |
| Khởi động Server và dựng Dashboard | [main.py](ogk-server/main.py) → [web/routes.py](ogk-server/web/routes.py) → [templates](ogk-server/web/templates/) |
| Thay đổi thời gian hoặc quy tắc chặn | [Trang chính sách](ogk-server/web/templates/policy_editor.html) → [API chính sách](ogk-server/api/policy.py) → [bộ thực thi](ogk-agent/service/policy_enforcer.py) |
| Xem hoạt động khi mất mạng | [Bộ nhớ cục bộ](ogk-agent/service/local_cache.py) → [đồng bộ](ogk-agent/service/sync_client.py) → [API sự kiện](ogk-server/api/events.py) |
| Hiểu bộ lọc tên miền | [Hướng dẫn bật và thử bộ lọc](#bảo-vệ-web-thông-minh) · [DNS Proxy](ogk-agent/service/dns_proxy.py) |
| Tra cứu các luồng, bảng dữ liệu, quyền và API | [Kiến trúc hệ thống](docs/KIEN_TRUC.md) · [Nhiệm vụ từng tệp](docs/DANH_MUC_TEP.md) |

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
Nếu đã có cặp `server.crt` và `server.key` phù hợp, giữ nguyên và chuyển sang bước 3. Các lệnh tạo mới có thể ghi đè cặp chứng chỉ hiện tại.

Nếu máy có Git Bash/OpenSSL có thể chạy `bash certs/generate_certs.sh`, hoặc chạy lệnh Python một dòng sau trên mọi máy Windows sạch (không cần cài thêm OpenSSL rời):
```powershell
python -c "import os, ipaddress, datetime as dt; from cryptography import x509; from cryptography.x509.oid import NameOID; from cryptography.hazmat.primitives import hashes, serialization; from cryptography.hazmat.primitives.asymmetric import rsa; os.makedirs('certs', exist_ok=True); k=rsa.generate_private_key(65537, 2048); n=x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, '127.0.0.1')]); now=dt.datetime.now(dt.timezone.utc); c=x509.CertificateBuilder().subject_name(n).issuer_name(n).public_key(k.public_key()).serial_number(x509.random_serial_number()).not_valid_before(now-dt.timedelta(minutes=5)).not_valid_after(now+dt.timedelta(days=365)).add_extension(x509.SubjectAlternativeName([x509.DNSName('localhost'), x509.IPAddress(ipaddress.IPv4Address('127.0.0.1'))]), False).sign(k, hashes.SHA256()); open('certs/server.key','wb').write(k.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.TraditionalOpenSSL, serialization.NoEncryption())); open('certs/server.crt','wb').write(c.public_bytes(serialization.Encoding.PEM)); print('Da tao certs/server.crt va certs/server.key thanh cong!')"
```

### Bước 3 — Nạp dữ liệu mẫu (`seed.py`) & Khởi chạy OGK-Server HTTPS (Khoảng 2 phút)
Để xem giao diện, chỉ cần chạy đến hết bước này. Mật khẩu và khóa công khai bên dưới chỉ dùng cho dữ liệu giả lập trên máy cá nhân. Server hiện dùng cùng một khóa cho phiên đăng nhập và chữ ký chính sách. Xem [giới hạn triển khai](docs/KIEN_TRUC.md#van-hanh) trước khi thử trên mạng khác.

```powershell
$env:OGK_HOST = "127.0.0.1"
$env:OGK_JWT_SECRET = "ogk_lab_demo_shared_hmac_secret_2026_secure_key_384bit"
Set-Location ogk-server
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
**Chỉ thử trên máy Windows dành cho kiểm thử.** `--dry-run` bỏ qua thao tác khóa màn hình. Agent vẫn có thể đóng ứng dụng theo quy tắc và mở cổng DNS. Ví dụ dưới đây chạy Server, Agent và Tray trên cùng một máy.

Mở **cửa sổ PowerShell thứ 2** tại thư mục gốc dự án.
```powershell
.\.venv\Scripts\Activate.ps1
$env:OGK_POLICY_HMAC_SECRET = "ogk_lab_demo_shared_hmac_secret_2026_secure_key_384bit"
Set-Location ogk-agent

# 1. Ghép nối máy trẻ bằng mã 8 ký tự lấy từ Dashboard hoặc từ kết quả chạy seed.py:
$maGhepNoi = Read-Host "Nhập mã ghép nối 8 ký tự"
python installer/enroll_cli.py --server https://127.0.0.1:8443 --code $maGhepNoi --cert ../certs/server.crt

# 2. Chạy tiến trình dịch vụ OGK-Agent ở chế độ Console trực quan để quan sát log:
python service/win_service.py debug --dry-run
```
Mở **cửa sổ PowerShell thứ 3** (quyền người dùng thông thường) để bật Giao diện Khay hệ thống & Màn hình minh bạch của trẻ:
```powershell
.\.venv\Scripts\Activate.ps1
Set-Location ogk-agent
python tray_ui/main_tray.py
```

### Bước 5 — Cài dịch vụ Windows trên máy thử nghiệm (tùy chọn)

Dừng bản chạy `debug` trước. Trình cài đặt dùng `C:\ProgramData\OpenGuardKids`. Dữ liệu đã ghép trong `ogk-agent\agent_data` không tự chuyển sang đây. Kiểm tra `OGK_AGENT_DATA_DIR`, đường dẫn chứng chỉ và khóa ký trong môi trường của dịch vụ. Dùng mã mới nếu cần ghép lại. Mở PowerShell với quyền Administrator trong `ogk-agent\installer` và chạy riêng thao tác cần thiết.

```powershell
# Cài đặt OGKAgentService (tự restart sau 5s nếu bị tắt) và khóa ACL thư mục C:\ProgramData\OpenGuardKids
.\install_service.bat

# Khi phụ huynh muốn gỡ cài đặt hợp pháp (yêu cầu mật khẩu phụ huynh & ghi sự kiện AGENT_UNINSTALLED):
python uninstall_cli.py --server https://127.0.0.1:8443 --cert ..\..\certs\server.crt
```

---

### Bảo vệ web thông minh

OpenGuard Kids có thể chặn tên miền chưa có trong danh sách của phụ huynh. Bộ lọc xử lý truy vấn tại [DNS Proxy của Agent](ogk-agent/service/dns_proxy.py). [Danh mục 220 tên miền](shared/domain_categories_200.json) vẫn dùng cho các nhóm có sẵn ở mục 04. Nhóm không phù hợp trong danh mục này chỉ chứa dữ liệu mô phỏng.

#### Bật cho từng thiết bị

1. Nâng cấp và khởi động lại cả Server, Agent và Tray UI. Lúc khởi động, Server tự thêm cột cấu hình và cột trạng thái vào SQLite hiện có. Các tùy chọn mới mặc định tắt.
2. Vào **Chính sách**, chọn đúng máy của con, cuộn tới **05 · Bảo vệ web thông minh**. Nhấn **Dùng gợi ý** để chọn Family DNS, ba nhóm lọc, tự cập nhật và AI cục bộ. Xem lại các lựa chọn rồi nhấn **Lưu chính sách**. Nút gợi ý chỉ thay đổi bản nháp.
3. Kiểm tra máy con đã nhận đúng phiên bản chính sách. Agent cần kết nối Internet để tải danh sách lần đầu. Sau nhịp đồng bộ tiếp theo, nhấn **Làm mới** để xem số tên miền và thời điểm tải của từng nhóm. “Chưa có dữ liệu đồng bộ” chưa xác nhận máy đang được bảo vệ.
4. Nếu chỉ muốn duyệt từng trang, nhập **Tên miền được phép** trước khi bật **Chế độ nghiêm ngặt**. Duyệt riêng từng tên miền, kể cả tên miền đăng nhập, hình ảnh, video hoặc máy chủ gia đình nếu dùng tên miền riêng. Thử các trang học tập cần thiết trước khi giao máy cho con.

**Điều kiện vận hành** — Truy vấn DNS của máy con phải đi qua Agent. Chạy Dashboard hoặc lưu chính sách không tự đổi DNS Windows. Kiểm tra địa chỉ mà Agent đang lắng nghe, mặc định là `127.0.0.1:53` qua UDP. Nếu cổng này bận và Agent dùng cổng dự phòng `5353`, DNS thông thường của hệ điều hành sẽ không tự chuyển sang đó. DNS riêng của ứng dụng, VPN, truy cập bằng IP hoặc kết quả đã lưu trong bộ nhớ đệm có thể làm giảm hiệu quả. Bản demo chỉ có Server và dữ liệu mẫu không lọc được lưu lượng của máy thật.

#### Bốn lớp bảo vệ

| Lớp | Cách hoạt động | Khi mất Internet |
| --- | --- | --- |
| [Cloudflare 1.1.1.1 for Families](https://developers.cloudflare.com/1.1.1.1/setup/) | Dùng `1.1.1.3` và `1.0.0.3` để lọc tên miền đã được nhận diện có nội dung người lớn, lừa đảo hoặc mã độc. Dịch vụ này có phân loại riêng, độc lập với ba công tắc nhóm trên máy. | Nếu cả hai máy chủ đều không trả lời, Agent trả lỗi DNS `SERVFAIL` cho truy vấn cần lọc, không chuyển sang DNS thường. |
| [Danh sách HaGeZi](https://github.com/hagezi/dns-blocklists) | Ba nhóm độc lập gồm nội dung người lớn (NSFW), cờ bạc (Gambling Mini) và lừa đảo hoặc mã độc (Threat Intelligence Feeds Mini). So khớp cả tên miền và miền con. | Dùng bản đã tải và kiểm tra thành công gần nhất. Nhóm chưa tải được chưa có dữ liệu để so khớp. |
| [AI cục bộ thử nghiệm](ogk-agent/service/domain_classifier.py) | Mô hình Naive Bayes học từ một tập nhỏ cụm từ mô phỏng, chỉ xét các từ trong tên miền và các nhóm đã chọn. Không gửi dữ liệu cho dịch vụ AI. | Chạy trên máy, kể cả khi chưa có danh sách. |
| Chế độ nghiêm ngặt | Chỉ cho phép đúng các tên miền đã duyệt và các miền miễn chặn NT6. Tạm dừng các lớp lọc tự động và tải danh sách. | Vẫn kiểm tra được chính sách đã lưu. |

Cập nhật danh sách chạy nền, tách khỏi từng truy vấn DNS. Agent tải tệp văn bản qua HTTPS từ `cdn.jsdelivr.net`, kiểm tra kích thước và định dạng, rồi thay bản cũ bằng thao tác đổi tên tệp. Agent kiểm tra mỗi giờ và tải lại các nhóm đã chọn khi bản lưu đủ 24 giờ. Khi tải lỗi, Agent giữ bản cũ và thử lại trong chu kỳ sau. Tắt tự cập nhật vẫn sử dụng bản lưu trong thư mục `web-feeds` cạnh cơ sở dữ liệu Agent. Các danh sách của bên thứ ba có thể thiếu hoặc phân loại sai.

**Giới hạn của AI** — Từ chưa gặp không cung cấp bằng chứng. Khi có tín hiệu đặc trưng và điểm mô hình từ 0,66, Agent có thể cảnh báo. Chặn tự động cần điểm từ 0,92 và ít nhất hai từ đặc trưng khác nhau. Đây là ngưỡng thử nghiệm, chưa được hiệu chuẩn trên tập dữ liệu thực tế. Điểm này không phải tỷ lệ chính xác. Ví dụ kiểm thử an toàn khi bật nhóm cờ bạc và AI gồm `casino.example` (cảnh báo) và `casino-jackpot.example` (chặn). Lọc DNS [không phân biệt từng đường dẫn](https://developers.cloudflare.com/cloudflare-one/traffic-controls/get-started/http/), bài viết hoặc video trong cùng một tên miền.

#### Thứ tự xử lý và chặn nhầm

1. Luôn ưu tiên các miền miễn chặn NT6, gồm Tổng đài 111, các miền `.edu.vn` và `.gov.vn`. Quy tắc DNS qua HTTPS (DoH) và SafeSearch vẫn áp dụng cho các đích tương ứng.
2. Cho phép đúng tên miền do phụ huynh duyệt, sau đó xét danh sách chặn thủ công và các miền con. Không thể lưu một tên miền giống hệt ở cả hai danh sách. Phê duyệt `hoc.example.org` không tự mở `video.hoc.example.org`.
3. Trong chế độ nghiêm ngặt, chặn các tên miền còn lại. Nếu dùng bộ lọc tự động, Agent lần lượt kiểm tra danh sách đã tải, AI rồi Family DNS nếu bật. Cảnh báo AI không tự cắt truy cập. Family DNS vẫn có thể chặn tên miền đó.
4. Xem **Hoạt động lọc gần đây** trong mục 05 để biết thời gian và lý do. Nhấn **Cho phép** rồi **Lưu chính sách** sau khi kiểm tra. Trẻ cũng có thể báo chặn nhầm qua Tray UI. Khi phụ huynh duyệt yêu cầu mở web, Server lưu ngoại lệ và tăng phiên bản chính sách. Muốn thu hồi, xóa dòng tương ứng khỏi danh sách cho phép rồi lưu lại. Nếu trước đó đã gỡ chặn thủ công, thêm lại quy tắc chặn khi cần.

**Quyền riêng tư** — Bản ghi chặn và cảnh báo từ Agent lưu tối đa ba nhãn cuối của tên miền, không ghi URL đầy đủ, nội dung trang hay tin nhắn. Tên đã rút gọn được đánh dấu và không có nút mở nhanh trong mục 05. Nhật ký DNS có thể bao gồm truy vấn nền. Một truy vấn không chứng minh trẻ đã xem nội dung. Dịch vụ DNS nhận tên miền để phân giải qua UDP, kể cả khi Family DNS tắt và dùng DNS thông thường. CDN cung cấp danh sách có thể thấy IP và tệp được yêu cầu. Agent không gửi lịch sử duyệt web cho CDN.

#### Kiểm tra với dữ liệu mô phỏng

Chạy từ thư mục gốc sau khi cài thư viện Server và Agent. Các bài kiểm thử dùng tên miền giả lập, DNS giả lập và SQLite tạm, không thay đổi cấu hình mạng của máy.

```powershell
python -B tests/test_web_filter.py
python -B tests/test_web_policy_sync.py
```

Để kiểm tra trực tiếp Agent đã chạy trên máy thử nghiệm, bật nhóm cờ bạc và AI, tắt chế độ nghiêm ngặt, lưu chính sách và chờ đồng bộ. Lệnh sau hỏi trực tiếp DNS Proxy cục bộ. Kết quả chặn mong đợi là `0.0.0.0`. Sau đó xem lý do trên Tray UI và Dashboard. Bước này chỉ xác minh Proxy, chưa xác minh mọi ứng dụng đều sử dụng nó.

```powershell
nslookup -type=A casino-jackpot.example 127.0.0.1
```

## 4. Chạy Bộ Kiểm Thử Tự Động & Thực Nghiệm Hiệu Năng M4

Đứng tại thư mục gốc `openguard-kids`, chạy lần lượt các bộ kiểm thử độc lập (tự tạo CSDL tạm riêng, không ảnh hưởng dữ liệu thật):

```powershell
# 1. Kiểm tra bộ đếm, lịch, DNS và SQLite. --no-gui bỏ qua bài mở và đóng Notepad thật.
python ogk-agent/test_stage2_local.py --no-gui

# 2. Kiểm thử đồng bộ & bảo vệ Giai đoạn 3 (15 kịch bản: 220 tên miền, Idle 5p, SHA-256 đổi tên .exe,
#    Ân hạn 60s, Fail-Open 7 ngày, IPC Token, Chống trùng idempotency_key, SafeSearch & Miễn chặn NT6)
python tests/test_stage3_sync.py

# 3. Kiểm thử thời gian thực Giai đoạn 4 (6 kịch bản E2E HTTPS/WSS: Khóa khẩn < 5s, Xin thêm giờ, Báo chặn nhầm)
python tests/test_stage4_realtime.py

# 4. Kiểm thử bảo mật F5 & hệ thống Giai đoạn 5 (scrypt, Khóa 15p, Phiên 12h, CSRF, RBAC 3 role, Gỡ hợp pháp)
python tests/test_stage5_minh.py

# 5. Kiểm thử Báo cáo Top 10, Xuất CSV, Nhật ký kiểm toán NT5, Seed Data & Đồng bộ IPC Giai đoạn 5
python tests/test_stage5_quan.py

# 6. Kiểm tra lọc web và đồng bộ chính sách có chữ ký
python tests/test_web_filter.py
python tests/test_web_policy_sync.py
```

Chạy riêng phép đo M4 trên máy thử nghiệm khi muốn cập nhật tệp số liệu. Kiểm tra thay đổi trong `docs/m4_benchmark_results.json` trước khi đưa kết quả mới vào báo cáo.

```powershell
python tests/benchmark_m4_full.py
```

---

## 5. Danh Mục Tài Liệu Kỹ Thuật & Pháp Lý Trong `/docs`

- [Kiến trúc hệ thống](docs/KIEN_TRUC.md) giải thích từng luồng chạy, quyền truy cập, API và nơi lưu dữ liệu.
- [Danh mục từng tệp](docs/DANH_MUC_TEP.md) liên kết tới mã, tài nguyên giao diện, tài liệu và kiểm thử.
- [`docs/PRIVACY.md`](docs/PRIVACY.md): Bảng ánh xạ toàn bộ trường dữ liệu $\leftrightarrow$ mục đích $\leftrightarrow$ thời hạn lưu 90 ngày $\leftrightarrow$ phân quyền xem, kèm **Phiên bản dành riêng cho học sinh tiểu học**.
- [`docs/THREATMODEL.md`](docs/THREATMODEL.md): Phân tích mô hình mối đe dọa **STRIDE** ($\ge 8$ kịch bản, bao gồm *"chính trẻ là người tấn công"* và *"chống biến tướng thành stalkerware"*) kèm bảng đối chiếu **OWASP ASVS**.
- [`docs/AI_USAGE.md`](docs/AI_USAGE.md): Khai báo minh bạch công cụ AI sử dụng ở từng phân hệ, phạm vi con người thiết kế và phương pháp kiểm chứng thực nghiệm.
- [`docs/BaoCaoKyThuatMang.pdf`](docs/BaoCaoKyThuatMang.pdf) & [`docs/BaoCaoKyThuatMang.docx`](docs/BaoCaoKyThuatMang.docx): Phụ lục kỹ thuật hệ thống và mạng đầy đủ 6 hạng mục (`M1`–`M6`) kèm tệp số liệu đo thực tế [`docs/m4_benchmark_results.json`](docs/m4_benchmark_results.json).

### Khởi chạy nhanh (Windows) & Hướng dẫn vận hành

| Nhóm | Đường dẫn | Nội dung |
| --- | --- | --- |
| Script `.bat` 1 chạm | [`scripts/`](scripts/README.md) | `chay_may_cha_internet.bat`, `chay_may_con.bat`, `mo_giao_dien_may_con.bat`, `tat_may_con.bat`, `mo_2_may_chrome.bat` (mã nền `.ps1`/`.py` nằm gọn trong `scripts/lib/`). |
| Hướng dẫn cài đặt & demo | [`docs/guides/`](docs/guides/) | Chạy 2 máy qua LAN/Hotspot, 2 máy khác mạng (Cloudflare Tunnel), triển khai Render (`render.yaml`) và kịch bản quay clip. |
| Hồ sơ phân công các giai đoạn | [`docs/phan_cong/`](docs/phan_cong/) | Phân công chi tiết GĐ1–GĐ5 và báo cáo rà soát lỗi GĐ1–GĐ2. |
