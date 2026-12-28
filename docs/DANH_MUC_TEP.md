# Danh mục tệp OpenGuard Kids

[README](../README.md) · [Kiến trúc và luồng dữ liệu](KIEN_TRUC.md)

Danh mục gồm **116 tệp** của dự án sau khi dọn dẹp. Chọn tên tệp để mở mã hoặc tài nguyên tương ứng. Các thư mục chứa dữ liệu lúc chạy, môi trường ảo và khóa cá nhân được mô tả riêng trong [phần lưu trữ](KIEN_TRUC.md#du-lieu).

Các tài liệu trong `docs/phan_cong/` và báo cáo thực nghiệm phản ánh từng giai đoạn. Khi cần xác định hành vi hiện tại, đối chiếu mã và kiểm thử của thành phần đó.

1. [Dự án, môi trường và hợp đồng chung](#du-an)
2. [Máy chủ điều phối](#server)
3. [Giao diện web của phụ huynh](#web)
4. [Agent Windows và Tray](#agent)
5. [Kiểm thử và phép đo](#kiem-thu)
6. [Tài liệu và lịch sử dự án](#tai-lieu)

<a id="du-an"></a>

## Dự án, môi trường và hợp đồng chung

### Thư mục gốc

| Tệp | Nhiệm vụ | Cách dùng và quan hệ với phần khác |
| --- | --- | --- |
| [`.gitignore`](../.gitignore) | Loại tệp sinh khi chạy và thông tin riêng khỏi danh sách Git tự phát hiện. | Áp dụng cho môi trường ảo, bộ nhớ đệm, SQLite, dữ liệu Agent, khóa và chứng chỉ cục bộ. |
| [`README.md`](../README.md) | Điểm bắt đầu để cài đặt, xem Dashboard mẫu và thử từng thành phần. | Liên kết đến hướng dẫn bộ lọc, lệnh kiểm thử và hai tài liệu kiến trúc. |
| [`pyproject.toml`](../pyproject.toml) | Khai báo phiên bản Python, phụ thuộc chung và cấu hình công cụ. | Dùng khi quản lý toàn dự án bằng uv hoặc kiểm tra mã bằng Ruff. |
| [`render.yaml`](../render.yaml) | Blueprint triển khai tự động `ogk-server` lên Render Cloud (HTTPS + WebSocket). | Render đọc trực tiếp tệp này từ thư mục gốc repository. |
| [`uv.lock`](../uv.lock) | Khóa phiên bản, nguồn và tính toàn vẹn của các gói đã giải quyết. | uv dùng cùng với `pyproject.toml` để dựng lại môi trường. Cập nhật bằng `uv lock` khi thay phụ thuộc. |

### `scripts/` & `scripts/lib/`

| Tệp | Nhiệm vụ | Cách dùng và quan hệ với phần khác |
| --- | --- | --- |
| [`scripts/README.md`](../scripts/README.md) | Bảng hướng dẫn chọn nhanh 5 tệp `.bat`. | Điểm bắt đầu khi chạy demo hoặc khởi động nhanh trên Windows. |
| [`scripts/chay_may_cha_internet.bat`](../scripts/chay_may_cha_internet.bat) | Khởi chạy Server kèm Cloudflare Quick Tunnel. | Gọi [`scripts/lib/chay_may_cha_internet.ps1`](../scripts/lib/chay_may_cha_internet.ps1). |
| [`scripts/chay_may_con.bat`](../scripts/chay_may_con.bat) | Tự nâng quyền Admin, ghép nối, mở Tray và chạy Agent. | Gọi [`scripts/lib/chay_may_con.ps1`](../scripts/lib/chay_may_con.ps1). |
| [`scripts/mo_giao_dien_may_con.bat`](../scripts/mo_giao_dien_may_con.bat) | Mở nhanh Trang chủ Máy Con qua IPC. | Ưu tiên `.venv\Scripts\pythonw.exe` và gọi [`scripts/lib/mo_giao_dien_may_con.py`](../scripts/lib/mo_giao_dien_may_con.py). |
| [`scripts/tat_may_con.bat`](../scripts/tat_may_con.bat) | Tắt sạch Agent/Tray và khôi phục DNS DHCP. | Gọi [`scripts/lib/tat_may_con.ps1`](../scripts/lib/tat_may_con.ps1). |
| [`scripts/mo_2_may_chrome.bat`](../scripts/mo_2_may_chrome.bat) | Mở song song 2 cửa sổ Chrome để demo trên 1 máy. | Mở `127.0.0.1:8080/login` và `/child-demo?autoconnect=minh`. |

### `.vscode/`

| Tệp | Nhiệm vụ | Cách dùng và quan hệ với phần khác |
| --- | --- | --- |
| [`settings.json`](../.vscode/settings.json) | Chọn Python trong `.venv` và đường dẫn phân tích mã cho VS Code. | Trình soạn thảo tìm được module trong Server, Agent và thư mục gốc. |

### `certs/`

| Tệp | Nhiệm vụ | Cách dùng và quan hệ với phần khác |
| --- | --- | --- |
| [`generate_certs.sh`](../certs/generate_certs.sh) | Tạo cặp chứng chỉ và khóa TLS tự ký bằng OpenSSL. | Nhận IP LAN tùy chọn, ghi `server.crt` và `server.key`. Server cần cả hai, Agent cần chứng chỉ. |

### `shared/`

| Tệp | Nhiệm vụ | Cách dùng và quan hệ với phần khác |
| --- | --- | --- |
| [`__init__.py`](../shared/__init__.py) | Đánh dấu gói Python dùng chung. | Cho phép hai phía nhập các module theo tên `shared.*`. |
| [`constants.py`](../shared/constants.py) | Đặt tên sự kiện, lệnh, cổng và khoảng thời gian dùng chung. | Giúp bên phát lệnh và bên nhận so khớp cùng giá trị. |
| [`schemas.py`](../shared/schemas.py) | Định nghĩa mô hình Pydantic cho chính sách, lịch, bộ lọc, sự kiện, heartbeat và yêu cầu. | Router kiểm tra đầu vào và chuẩn hóa phản hồi. Sửa cấu trúc truyền qua mạng bắt đầu ở đây. |
| [`policy_signing.py`](../shared/policy_signing.py) | Chuẩn hóa JSON và ký hoặc kiểm tra HMAC-SHA256. | Server gọi `sign_policy`. Agent gọi `verify_policy` trước khi dùng bản nhận từ Server. |
| [`web_policy.py`](../shared/web_policy.py) | Chuẩn hóa tên miền và kiểm tra đích được phép mở. | `hostname` xử lý tên miền. `approved_host` tránh biến tên tệp chạy thành ngoại lệ DNS. |
| [`domain_categories_200.json`](../shared/domain_categories_200.json) | Danh mục 220 tên miền mẫu theo nhóm, gồm dữ liệu mô phỏng. | Server lấy quy tắc ban đầu khi ghép và đưa nhóm vào trình sửa chính sách. Tên tệp giữ theo phiên bản ban đầu. |

<a id="server"></a>

## Máy chủ điều phối

### `ogk-server/`

| Tệp | Nhiệm vụ | Cách dùng và quan hệ với phần khác |
| --- | --- | --- |
| [`main.py`](../ogk-server/main.py) | Tạo ứng dụng FastAPI và khởi chạy Uvicorn. | Gắn router, tài nguyên tĩnh, khởi tạo DB qua `lifespan` và chọn HTTPS khi đủ chứng chỉ. |
| [`requirements.txt`](../ogk-server/requirements.txt) | Khai báo các thư viện cần cho riêng Server. | pip cài môi trường chạy API, SQLAlchemy, mã hóa và Jinja2. |
| [`seed.py`](../ogk-server/seed.py) | Tạo tài khoản mẫu, Bé Minh, Bé An và dữ liệu minh họa. | Chạy thủ công trên DB demo. In thông tin đăng nhập và mã ghép để thử các luồng. |

### `ogk-server/core/`

| Tệp | Nhiệm vụ | Cách dùng và quan hệ với phần khác |
| --- | --- | --- |
| [`__init__.py`](../ogk-server/core/__init__.py) | Đánh dấu gói hạ tầng Server. | Là điểm phân nhóm cấu hình, DB, bảo mật và giới hạn yêu cầu. |
| [`config.py`](../ogk-server/core/config.py) | Nạp biến môi trường và thiết lập `settings`. | Cung cấp cổng, đường dẫn, khóa, thông số phiên và tên quản trị cho các module Server. |
| [`database.py`](../ogk-server/core/database.py) | Tạo engine, phiên SQLAlchemy và lớp `Base`. | `init_db` tạo bảng và bổ sung cột, `get_db` cấp phiên rồi đóng sau mỗi yêu cầu. |
| [`security.py`](../ogk-server/core/security.py) | Băm và kiểm tra mật khẩu, xử lý token, sinh mã ghép. | API xác thực và ghép nối dùng các hàm này. Seed dùng chung cách sinh mã. |
| [`rate_limit.py`](../ogk-server/core/rate_limit.py) | Theo dõi lượt gọi và các lần xác thực sai trong bộ nhớ. | Chặn tạm theo ngưỡng, báo thời gian chờ và đặt lại bộ đếm sau xác thực thành công. |

### `ogk-server/models/`

| Tệp | Nhiệm vụ | Cách dùng và quan hệ với phần khác |
| --- | --- | --- |
| [`__init__.py`](../ogk-server/models/__init__.py) | Đánh dấu gói mô hình SQLAlchemy. | Các lớp bảng ở từng module bên dưới kế thừa `Base`. |
| [`parent.py`](../ogk-server/models/parent.py) | Ánh xạ bảng `parents`. | Xác thực tìm tài khoản theo tên đăng nhập. ID được tham chiếu từ thiết bị. |
| [`device.py`](../ogk-server/models/device.py) | Ánh xạ bảng `devices`. | Ghép nối ghi chủ sở hữu, thông tin trẻ và token đã băm. Heartbeat cập nhật thời lượng và trạng thái danh sách. |
| [`policy.py`](../ogk-server/models/policy.py) | Ánh xạ bảng `policies`. | Mỗi máy có tối đa một bản quy tắc hiện hành. Các API điều khiển sửa thông số và phiên bản. |
| [`event.py`](../ogk-server/models/event.py) | Ánh xạ bảng `events`. | Heartbeat ghi sự kiện kèm thời lượng và khóa chống trùng. Báo cáo đọc theo máy và khoảng ngày. |
| [`access_request.py`](../ogk-server/models/access_request.py) | Ánh xạ bảng `access_requests`. | Lưu yêu cầu, đích, số phút, lý do, phản hồi và trạng thái xử lý. |
| [`audit_log.py`](../ogk-server/models/audit_log.py) | Ánh xạ bảng `audit_logs`. | Lưu người thao tác, hành động, chi tiết và giá trị trước/sau nếu có. |

### `ogk-server/api/`

| Tệp | Nhiệm vụ | Cách dùng và quan hệ với phần khác |
| --- | --- | --- |
| [`__init__.py`](../ogk-server/api/__init__.py) | Đánh dấu gói API. | `main.py` nhập từng router trong gói rồi gắn tiền tố. |
| [`deps.py`](../ogk-server/api/deps.py) | Giải quyết phiên đăng nhập, danh tính thiết bị, vai trò và CSRF. | FastAPI gọi qua `Depends`. `ensure_device_access` kiểm tra phạm vi của người xem. |
| [`auth.py`](../ogk-server/api/auth.py) | Đăng ký, đăng nhập, đăng xuất, xem phiên, cấp token đọc và xác thực gỡ cài đặt. | Nhận dữ liệu tài khoản hoặc thiết bị rồi gọi các hàm bảo mật, giới hạn yêu cầu và ghi nhật ký. |
| [`enroll.py`](../ogk-server/api/enroll.py) | Quản lý vòng đời ghép nối. | Tạo mã cùng chính sách ban đầu, xác minh máy, làm mới và thu hồi token. |
| [`policy.py`](../ogk-server/api/policy.py) | Đọc và cập nhật chính sách của một máy. | Xác thực, kiểm tra trường thay đổi, ghi phiên bản, ký phản hồi và báo Agent tải lại. |
| [`events.py`](../ogk-server/api/events.py) | Nhận heartbeat, phục vụ danh sách sự kiện và thao tác xóa. | Bỏ dòng trùng, cập nhật thiết bị, dọn sự kiện cũ và trả bản chính sách nếu khác phiên bản. |
| [`commands.py`](../ogk-server/api/commands.py) | Quản lý WebSocket, khóa khẩn, cộng giờ và đề nghị từ trẻ. | Thay đổi trạng thái trong DB, ghi nhật ký và gửi lệnh tới máy có kết nối. |
| [`reports.py`](../ogk-server/api/reports.py) | Tính thống kê ngày, tuần, Top 10 và yêu cầu gần đây. | `_compute_report_data` dùng chung cho phản hồi JSON và CSV. |
| [`audit.py`](../ogk-server/api/audit.py) | Đọc lịch sử thao tác theo quyền. | Lọc theo phạm vi tài khoản hoặc thiết bị rồi phân trang cho Dashboard và Tray. |

### `ogk-server/services/`

| Tệp | Nhiệm vụ | Cách dùng và quan hệ với phần khác |
| --- | --- | --- |
| [`__init__.py`](../ogk-server/services/__init__.py) | Đánh dấu gói dịch vụ hỗ trợ router. | Tách phần quản lý kết nối và ghi nhật ký khỏi từng API. |
| [`audit_service.py`](../ogk-server/services/audit_service.py) | Cung cấp `record_audit_log` dùng chung. | Nhận thông tin hành động từ các router và ghi dòng `AuditLog` vào DB. |
| [`ws_manager.py`](../ogk-server/services/ws_manager.py) | Quản lý ánh xạ ID thiết bị sang WebSocket trong tiến trình. | Router đăng ký, gửi, gỡ kết nối. Dashboard gọi `is_online` để hiển thị trạng thái. |

<a id="web"></a>

## Giao diện web của phụ huynh

### `ogk-server/web/`

| Tệp | Nhiệm vụ | Cách dùng và quan hệ với phần khác |
| --- | --- | --- |
| [`__init__.py`](../ogk-server/web/__init__.py) | Đánh dấu gói giao diện Server. | Cho phép `main.py` nhập `web.routes`. |
| [`routes.py`](../ogk-server/web/routes.py) | Xử lý sáu trang HTML và chuẩn bị dữ liệu ban đầu. | Đọc phiên, truy vấn thiết bị, đếm yêu cầu chờ và truyền ngữ cảnh sang mẫu Jinja2. |

### `ogk-server/web/templates/`

| Tệp | Nhiệm vụ | Cách dùng và quan hệ với phần khác |
| --- | --- | --- |
| [`base.html`](../ogk-server/web/templates/base.html) | Khung HTML chung, thương hiệu, điều hướng và giao diện sáng/tối. | Các trang kế thừa khung, nạp CSS, script và hàm tạo header dùng cho API. |
| [`_icons.html`](../ogk-server/web/templates/_icons.html) | Thư viện biểu tượng SVG dưới dạng macro Jinja2. | Các mẫu gọi `icon` để vẽ biểu tượng thống nhất trong nút và menu. |
| [`_studio.html`](../ogk-server/web/templates/_studio.html) | Tạo chi tiết minh họa bằng macro Jinja2. | Khung chung nhập macro để dựng các hình trang trí tại chỗ. |
| [`_window.html`](../ogk-server/web/templates/_window.html) | Vẽ khung cảnh và vòng biểu diễn trạng thái máy. | Dashboard gọi `scenery`, `window` và `orbit` để thể hiện thời điểm và thời lượng. |
| [`login.html`](../ogk-server/web/templates/login.html) | Biểu mẫu đăng nhập và đăng ký. | Chuyển giữa hai chế độ, hỗ trợ điền thông tin demo và gửi dữ liệu đến API tài khoản. |
| [`dashboard.html`](../ogk-server/web/templates/dashboard.html) | Trang tổng quan thiết bị và hành động nhanh. | Nhận thẻ từ Server, tạo mã ghép, gửi lệnh khóa, cộng giờ và yêu cầu xóa sự kiện. |
| [`policy_editor.html`](../ogk-server/web/templates/policy_editor.html) | Biểu mẫu hạn mức, lịch dạng ô, ứng dụng và DNS. | Chuyển lưới giờ thành khoảng cấm, ghép bản nháp lọc web rồi gửi `PUT /policy/{device_id}`. |
| [`requests.html`](../ogk-server/web/templates/requests.html) | Hộp thư yêu cầu của trẻ. | Lấy danh sách qua API, cho phụ huynh chọn quyết định và nhập lời nhắn. |
| [`reports.html`](../ogk-server/web/templates/reports.html) | Khung báo cáo, bộ chọn thiết bị, biểu đồ và liên kết CSV. | Nạp Chart.js cùng `charts.js`, hiển thị thống kê và gợi ý nghỉ mắt. |
| [`audit_log.html`](../ogk-server/web/templates/audit_log.html) | Trang nhật ký cho phụ huynh. | Gọi `/audit` theo bộ lọc và hiển thị từng trang kết quả. |

### `ogk-server/web/static/css/`

| Tệp | Nhiệm vụ | Cách dùng và quan hệ với phần khác |
| --- | --- | --- |
| [`mobile.css`](../ogk-server/web/static/css/mobile.css) | Quy định màu, kiểu chữ, bố cục thích ứng và hiệu ứng giao diện. | Khung chung nạp một tệp cho điện thoại, máy tính và các chế độ sáng/tối. |

### `ogk-server/web/static/js/`

| Tệp | Nhiệm vụ | Cách dùng và quan hệ với phần khác |
| --- | --- | --- |
| [`shell.js`](../ogk-server/web/static/js/shell.js) | Hành vi dùng chung trên các màn hình. | Chuyển giao diện, đăng xuất, hiện thông báo, định dạng thời gian và thoát ký tự HTML. |
| [`charts.js`](../ogk-server/web/static/js/charts.js) | Tải số liệu, dựng biểu đồ ngày/tuần, Top 10 và yêu cầu gần đây. | Dùng Chart.js hoặc vẽ dự phòng bằng canvas, tận dụng dữ liệu đã nạp khi đổi giao diện. |
| [`web-filter.js`](../ogk-server/web/static/js/web-filter.js) | Quản lý bản nháp cho phần bảo vệ web. | Đọc công tắc, kiểm tra ngoại lệ, tải sự kiện gần đây và đưa tên miền đã chọn vào biểu mẫu. |

### `ogk-server/web/static/img/`

| Tệp | Nhiệm vụ | Cách dùng và quan hệ với phần khác |
| --- | --- | --- |
| [`mark.svg`](../ogk-server/web/static/img/mark.svg) | Biểu trưng OpenGuard Kids dạng vector. | Khung giao diện dùng để nhận diện sản phẩm. |
| [`login-hero.webp`](../ogk-server/web/static/img/login-hero.webp) | Minh họa chính của trang đăng nhập. | `login.html` tải từ thư mục ảnh cục bộ. |
| [`empty-devices.webp`](../ogk-server/web/static/img/empty-devices.webp) | Minh họa khi chưa có máy. | Dashboard hiển thị cạnh hướng dẫn ghép thiết bị. |
| [`empty-requests.webp`](../ogk-server/web/static/img/empty-requests.webp) | Minh họa hộp thư trống. | Trang yêu cầu hiển thị khi không có mục phù hợp. |
| [`eye-care-202020.webp`](../ogk-server/web/static/img/eye-care-202020.webp) | Ảnh minh họa nghỉ mắt. | Trang báo cáo đặt trong phần nhắc quy tắc 20–20–20. |

### `ogk-server/web/static/fonts/`

| Tệp | Nhiệm vụ | Cách dùng và quan hệ với phần khác |
| --- | --- | --- |
| [`inter-latin.woff2`](../ogk-server/web/static/fonts/inter-latin.woff2) | Phông Inter cho chữ Latin. | CSS dùng cho văn bản và nhãn giao diện. |
| [`inter-vietnamese.woff2`](../ogk-server/web/static/fonts/inter-vietnamese.woff2) | Bổ sung ký tự tiếng Việt của Inter. | Trình duyệt lấy các ký tự có dấu theo khai báo phông. |
| [`inter-LICENSE`](../ogk-server/web/static/fonts/inter-LICENSE) | Giấy phép Inter. | Giữ kèm cả hai tệp Inter khi phân phối Dashboard. |
| [`fira-code-latin.woff2`](../ogk-server/web/static/fonts/fira-code-latin.woff2) | Phông chữ đơn cách Fira Code. | CSS dùng cho nội dung cần căn đều ký tự. |
| [`fira-code-LICENSE`](../ogk-server/web/static/fonts/fira-code-LICENSE) | Giấy phép Fira Code. | Giữ kèm tệp phông khi phân phối. |

### `ogk-server/web/static/vendor/`

| Tệp | Nhiệm vụ | Cách dùng và quan hệ với phần khác |
| --- | --- | --- |
| [`chart-4.4.2.umd.js`](../ogk-server/web/static/vendor/chart-4.4.2.umd.js) | Bản phân phối Chart.js 4.4.2 lưu tại máy chủ. | `reports.html` nạp trước khi `charts.js` khởi tạo biểu đồ. |
| [`chart-LICENSE`](../ogk-server/web/static/vendor/chart-LICENSE) | Giấy phép Chart.js. | Đi kèm bản thư viện lưu trong dự án. |
| [`htmx-1.9.12.min.js`](../ogk-server/web/static/vendor/htmx-1.9.12.min.js) | Bản HTMX 1.9.12 đã thu gọn. | `base.html` nạp tại chỗ. Các thao tác API chính hiện dùng JavaScript và `fetch`. |
| [`htmx-LICENSE`](../ogk-server/web/static/vendor/htmx-LICENSE) | Giấy phép HTMX. | Đi kèm bản thư viện lưu trong dự án. |

<a id="agent"></a>

## Agent Windows và Tray

### `ogk-agent/`

| Tệp | Nhiệm vụ | Cách dùng và quan hệ với phần khác |
| --- | --- | --- |
| [`requirements.txt`](../ogk-agent/requirements.txt) | Khai báo thư viện cho dịch vụ, DNS, đồng bộ và giao diện khay. | pip cài riêng môi trường máy Windows khi triển khai Agent. |
| [`test_stage2_local.py`](../ogk-agent/test_stage2_local.py) | Kiểm tra bộ đếm, lịch, DNS, việc chặn ứng dụng và lưu thời gian. | Chạy với `--no-gui` để bỏ qua tình huống mở và đóng Notepad thật. |

### `ogk-agent/installer/`

| Tệp | Nhiệm vụ | Cách dùng và quan hệ với phần khác |
| --- | --- | --- |
| [`enroll_cli.py`](../ogk-agent/installer/enroll_cli.py) | Ghép nối máy từ dòng lệnh. | Nhận `--server`, `--code` và `--cert`, xác minh mã rồi lưu token đã mã hóa. |
| [`install_service.bat`](../ogk-agent/installer/install_service.bat) | Đăng ký dịch vụ Windows và cấu hình khởi động lại khi gặp lỗi. | Chạy với quyền quản trị, đặt thư mục dữ liệu, gọi script ACL và khởi động dịch vụ. |
| [`set_acl.ps1`](../ogk-agent/installer/set_acl.ps1) | Cấu hình quyền NTFS cho thư mục dữ liệu Agent. | Trình cài đặt truyền `DataDir` để giới hạn quyền truy cập theo tài khoản Windows. |
| [`uninstall_cli.py`](../ogk-agent/installer/uninstall_cli.py) | Điều phối việc gỡ dịch vụ có xác thực. | Yêu cầu Server kiểm tra tài khoản phụ huynh trước các bước dừng, gỡ dịch vụ và dọn dữ liệu cục bộ. |

### `ogk-agent/service/`

| Tệp | Nhiệm vụ | Cách dùng và quan hệ với phần khác |
| --- | --- | --- |
| [`__init__.py`](../ogk-agent/service/__init__.py) | Đánh dấu gói dịch vụ. | CLI và trình chạy nhập các module `service.*`. |
| [`config.py`](../ogk-agent/service/config.py) | Xác định nơi lưu dữ liệu và chứng chỉ. | Đọc biến môi trường, tạo thư mục dữ liệu nếu cần và cung cấp đường dẫn DB, cấu hình, token IPC. |
| [`win_service.py`](../ogk-agent/service/win_service.py) | Điều phối tiến trình Windows Service hoặc chế độ debug. | `OGKServiceRunner` khởi tạo, nối các thành phần, chạy luồng nền và lưu số giây đã dùng khi dừng. |
| [`screentime_counter.py`](../ogk-agent/service/screentime_counter.py) | Tính thời gian phiên sử dụng bằng đồng hồ đơn điệu. | Theo dõi trạng thái hoạt động, đổi ngày và cung cấp thao tác khóa máy cho bộ thực thi. |
| [`app_controller.py`](../ogk-agent/service/app_controller.py) | Tìm ứng dụng đang hoạt động và kiểm tra tiến trình. | So tên tệp, SHA-256, ngoại lệ hệ thống và danh sách học tập. Gọi lại Agent khi chặn ứng dụng. |
| [`policy_enforcer.py`](../ogk-agent/service/policy_enforcer.py) | Quản lý bản chính sách đang áp dụng. | Xác minh bản mới, cập nhật DNS, điều phối lịch, hạn mức, ân hạn, quét ứng dụng và xử lý lệnh khẩn. |
| [`dns_proxy.py`](../ogk-agent/service/dns_proxy.py) | Lắng nghe DNS qua UDP và TCP trên máy trẻ. | Xử lý ngoại lệ hạ tầng, danh sách, chế độ nghiêm ngặt, phân loại, SafeSearch và truy vấn DNS bên ngoài (kèm dự phòng DoH). |
| [`network_guard.py`](../ogk-agent/service/network_guard.py) | Bảo vệ cấu hình DNS card mạng Windows và phát hiện DNS Router. | Chống vòng lặp `127.0.0.1`, làm mới DNS cache khi mở chặn và tự động khôi phục DNS gốc khi tắt hoặc gỡ dịch vụ. |
| [`domain_feeds.py`](../ogk-agent/service/domain_feeds.py) | Quản lý danh sách tên miền tải về. | Phân tích dữ liệu, tải nhóm được chọn, thay bản lưu hợp lệ và cung cấp số mục cho heartbeat. |
| [`domain_classifier.py`](../ogk-agent/service/domain_classifier.py) | Phân loại tên miền bằng mô hình Naive Bayes cục bộ. | `classify` cung cấp tín hiệu cho quyết định cảnh báo hoặc chặn của DNS Proxy. |
| [`sync_client.py`](../ogk-agent/service/sync_client.py) | Kết nối máy trẻ với Server. | Xử lý dấu nhận dạng, token, heartbeat, gửi yêu cầu, mở lại WebSocket và chuyển lệnh đến bộ thực thi. |
| [`local_cache.py`](../ogk-agent/service/local_cache.py) | Quản lý SQLite tại máy trẻ qua `LocalCacheDB`. | Lưu phiên bản, số giây theo ngày và hàng đợi sự kiện. Chỉ xóa các ID đã được xác nhận khi đồng bộ. |
| [`ipc_server.py`](../ogk-agent/service/ipc_server.py) | Điểm giao tiếp cục bộ của dịch vụ. | Kiểm tra token, cung cấp trạng thái, ghi nhận sự hiện diện của Tray, chuyển yêu cầu và đọc báo cáo cho trẻ. |

### `ogk-agent/tray_ui/`

| Tệp | Nhiệm vụ | Cách dùng và quan hệ với phần khác |
| --- | --- | --- |
| [`__init__.py`](../ogk-agent/tray_ui/__init__.py) | Đánh dấu gói giao diện trẻ. | Nhóm chương trình khay, bộ gọi IPC và thông báo. |
| [`main_tray.py`](../ogk-agent/tray_ui/main_tray.py) | Điểm chạy ứng dụng khay trong phiên người dùng. | Dùng pystray, vòng lặp Tkinter và luồng hỏi trạng thái để cập nhật biểu tượng, menu và cửa sổ. |
| [`ipc_client.py`](../ogk-agent/tray_ui/ipc_client.py) | Gửi lệnh từ Tray qua TCP cục bộ. | Đóng gói dữ liệu kèm token, chờ phản hồi từ `ipc_server.py` và trả kết quả cho giao diện. |
| [`notifications.py`](../ogk-agent/tray_ui/notifications.py) | Quản lý nhắc thời gian còn lại. | `CountdownNotifier` theo dõi các mốc, tránh nhắc trùng và cho phép đặt lại trạng thái. |

### `ogk-agent/tray_ui/views/`

| Tệp | Nhiệm vụ | Cách dùng và quan hệ với phần khác |
| --- | --- | --- |
| [`__init__.py`](../ogk-agent/tray_ui/views/__init__.py) | Đánh dấu gói cửa sổ Tkinter. | Mỗi cửa sổ có module riêng để Tray gọi khi cần. |
| [`block_popup.py`](../ogk-agent/tray_ui/views/block_popup.py) | Hiển thị lời giải thích khi ứng dụng hoặc trang bị chặn. | Nút đề nghị mở lại gọi hàm xử lý mà Tray truyền vào. |
| [`request_dialog.py`](../ogk-agent/tray_ui/views/request_dialog.py) | Hộp thoại xin thêm giờ hoặc mở một đích. | `build_access_request_payload` chuẩn bị dữ liệu để gửi qua IPC. |
| [`transparency_window.py`](../ogk-agent/tray_ui/views/transparency_window.py) | Cửa sổ giải thích dữ liệu và quy tắc cho trẻ. | Trình bày thông tin Agent cùng báo cáo và lịch sử thay đổi lấy qua IPC. |

<a id="kiem-thu"></a>

## Kiểm thử và phép đo

### `tests/`

| Tệp | Nhiệm vụ | Cách dùng và quan hệ với phần khác |
| --- | --- | --- |
| [`test_stage3_sync.py`](../tests/test_stage3_sync.py) | Kiểm tra các quy tắc nền tảng và đồng bộ giữa Agent và Server. | Bao gồm chữ ký, hạn mức, nhận dạng ứng dụng, sự kiện trùng, IPC và DNS. |
| [`test_stage4_realtime.py`](../tests/test_stage4_realtime.py) | Kiểm tra tương tác thời gian thực qua HTTPS và WebSocket. | Chạy luồng khóa, cộng giờ và yêu cầu từ máy trẻ tới phụ huynh. |
| [`test_stage5_minh.py`](../tests/test_stage5_minh.py) | Kiểm tra xác thực, phân quyền và an toàn phiên. | Thử mật khẩu, khóa tạm, cookie, CSRF, vai trò và xác thực gỡ cài đặt. |
| [`test_stage5_quan.py`](../tests/test_stage5_quan.py) | Kiểm tra báo cáo, CSV, dữ liệu mẫu, nhật ký và giao diện minh bạch. | Kiểm tra đường đọc qua IPC, thông báo Tray khi cộng giờ từ 0 phút và tài liệu bắt buộc. |
| [`test_web_filter.py`](../tests/test_web_filter.py) | Kiểm tra quyết định DNS, ngoại lệ, phân loại và bản lưu danh sách. | Dùng tên miền mẫu và máy phân giải giả lập để thử cả trường hợp lỗi. |
| [`test_web_policy_sync.py`](../tests/test_web_policy_sync.py) | Kiểm tra chính sách web qua nhiều thành phần trong cùng kịch bản. | Tạo DB tạm, thử nâng cấp cột, truyền chính sách có chữ ký và kiểm tra kết quả tại Agent. |
| [`test_internet_safety.py`](../tests/test_internet_safety.py) | Kiểm tra hồi quy an toàn kết nối Internet, DNS TCP/DoH, Fail-Open, IPC và NAT. | Chạy ngoại tuyến với socket loopback và mock hệ điều hành, không tác động cấu hình mạng máy thật. |
| [`benchmark_m4_full.py`](../tests/benchmark_m4_full.py) | Đo tài nguyên Agent, thời gian xử lý DNS và áp dụng chính sách. | Chạy riêng để tạo số liệu M4. Kiểm tra tệp kết quả trước khi cập nhật báo cáo. |

<a id="tai-lieu"></a>

## Tài liệu và lịch sử dự án

### `docs/`

| Tệp | Nhiệm vụ | Cách dùng và quan hệ với phần khác |
| --- | --- | --- |
| [`KIEN_TRUC.md`](../docs/KIEN_TRUC.md) | Mô tả kiến trúc đang triển khai. | Dùng sơ đồ, danh sách API, quan hệ dữ liệu và chỉ dẫn tìm nguyên nhân khi có lỗi. |
| [`DANH_MUC_TEP.md`](../docs/DANH_MUC_TEP.md) | Danh mục đang đọc. | Tra theo thư mục để tìm tệp xử lý đầu vào, lưu dữ liệu hoặc hiển thị kết quả. |
| [`PRIVACY.md`](../docs/PRIVACY.md) | Trình bày phạm vi thu thập, quyền và mục đích sử dụng dữ liệu. | Đối chiếu với bảng sự kiện, báo cáo, nhật ký và phần giải thích dành cho trẻ. |
| [`THREATMODEL.md`](../docs/THREATMODEL.md) | Phân tích mối đe dọa và biện pháp giảm rủi ro. | Tham khảo khi thay đổi xác thực, quyền truy cập, lưu token hoặc vận hành dịch vụ. |
| [`AI_USAGE.md`](../docs/AI_USAGE.md) | Ghi nhận cách nhóm sử dụng công cụ AI trong dự án. | Dùng để truy xuất phạm vi hỗ trợ và phương pháp kiểm chứng của nhóm. |
| [`BaoCaoKyThuatMang_M3_M5.md`](../docs/BaoCaoKyThuatMang_M3_M5.md) | Báo cáo phân tích giới hạn của cơ chế bảo vệ và kịch bản chịu lỗi. | Dùng khi đối chiếu hành vi thực nghiệm và giới hạn hệ thống. |
| [`BaoCaoKyThuatMang_M4.md`](../docs/BaoCaoKyThuatMang_M4.md) | Báo cáo đo hiệu năng. | Trình bày cách đo và diễn giải kết quả từ thử nghiệm M4. |
| [`m4_benchmark_results.json`](../docs/m4_benchmark_results.json) | Số liệu M4 đã ghi nhận. | Đầu ra của phép đo, dùng đối chiếu với báo cáo và những lần đo tiếp theo. |
| [`TOM_TAT_HE_THONG_VIET_BAO_CAO.md`](../docs/TOM_TAT_HE_THONG_VIET_BAO_CAO.md) | Bản tóm tắt kỹ thuật hệ thống để viết báo cáo đồ án. | Tra cứu nhanh tầng kiến trúc, giao thức mạng, bảo mật và số liệu thực nghiệm. |

### `docs/guides/`

| Tệp | Nhiệm vụ | Cách dùng và quan hệ với phần khác |
| --- | --- | --- |
| [`HUONG_DAN_2_MAY_KHAC_MANG.md`](guides/HUONG_DAN_2_MAY_KHAC_MANG.md) | Hướng dẫn chạy 2 máy khác mạng (Cloudflare Tunnel, Tailscale, VPS/Render). | Dùng kèm `scripts/chay_may_cha_internet.bat` và `scripts/chay_may_con.bat`. |
| [`HUONG_DAN_CAI_DAT_MAY_CHA_VA_MAY_CON.md`](guides/HUONG_DAN_CAI_DAT_MAY_CHA_VA_MAY_CON.md) | Hướng dẫn cài đặt thủ công Máy Cha và Máy Con. | Tài liệu chi tiết cho môi trường Windows sạch. |
| [`HUONG_DAN_CHAY_2_MAY_LAN.md`](guides/HUONG_DAN_CHAY_2_MAY_LAN.md) | Hướng dẫn chạy demo 1 máy và 2 máy Windows qua LAN/Hotspot. | Dùng kèm `scripts/mo_2_may_chrome.bat` cho chế độ 1 máy. |
| [`HUONG_DAN_DEPLOY_RENDER.md`](guides/HUONG_DAN_DEPLOY_RENDER.md) | Hướng dẫn triển khai `ogk-server` lên Render.com qua `render.yaml`. | Tham chiếu các script trong `scripts/` để ghép nối Máy Con. |
| [`KICH_BAN_QUAY_CLIP_2_MAY.md`](guides/KICH_BAN_QUAY_CLIP_2_MAY.md) | Kịch bản quay video demo 2 máy thật (6–8 phút). | Bao phủ đầy đủ tiêu chí `F1`–`F5` và `NT1`–`NT6`. |

### `docs/phan_cong/`

| Tệp | Nhiệm vụ | Cách dùng và quan hệ với phần khác |
| --- | --- | --- |
| [`bao_cao_ra_soat_loi_gd1_gd2.md`](phan_cong/bao_cao_ra_soat_loi_gd1_gd2.md) | Biên bản rà soát giai đoạn 1 và 2. | Tra lại các vấn đề từng phát hiện ở hạ tầng và Agent cục bộ. |
| [`phan_cong_chi_tiet_giai_doan_1.md`](phan_cong/phan_cong_chi_tiet_giai_doan_1.md) | Kế hoạch hạ tầng ban đầu. | Ghi phân công HTTPS, DB, xác thực và ghép nối. |
| [`phan_cong_chi_tiet_giai_doan_2.md`](phan_cong/phan_cong_chi_tiet_giai_doan_2.md) | Kế hoạch xây dựng Agent cục bộ. | Ghi phân công DNS, kiểm tra ứng dụng, đếm giờ và thực thi quy tắc. |
| [`phan_cong_chi_tiet_giai_doan_3.md`](phan_cong/phan_cong_chi_tiet_giai_doan_3.md) | Đối chiếu yêu cầu và phân công giai đoạn đồng bộ. | Tra phạm vi công việc tích hợp và kiểm tra các cơ chế hoạt động khi mất kết nối. |
| [`phan_cong_chi_tiet_giai_doan_4.md`](phan_cong/phan_cong_chi_tiet_giai_doan_4.md) | Kế hoạch lệnh thời gian thực và giao diện hai chiều. | Ghi phân công WebSocket, Tray và Dashboard. |
| [`phan_cong_chi_tiet_giai_doan_5.md`](phan_cong/phan_cong_chi_tiet_giai_doan_5.md) | Kế hoạch hoàn thiện và rà soát chênh lệch với yêu cầu đồ án. | Bản lưu chung cho giai đoạn cuối, gồm kiểm thử và hoàn thiện tài liệu. |
