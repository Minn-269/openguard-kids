# Bản Phân Công Chi Tiết Giai Đoạn 1 : Khởi Tạo Hạ Tầng HTTPS, Database, Xác Thực & Ghép Nối Thiết Bị


**Mục tiêu chung sau Ngày 3:**
1. Khởi chạy được `ogk-server` trên giao thức HTTPS (`https://127.0.0.1:8443`) với cơ sở dữ liệu SQLite bật chế độ WAL.
2. Đăng ký, đăng nhập được tài khoản Phụ huynh và nhận về JWT Token.
3. Phụ huynh tạo được mã ghép nối 6 ký tự (`enrollment_code`) và chạy công cụ `enroll_cli.py` trên máy trẻ để nhận khóa xác thực riêng (`agent_token`), lưu vào cấu hình cục bộ.

**Quy tắc chạy lệnh bắt buộc cho cả 3 thành viên (Tránh lỗi `ModuleNotFoundError: No module named 'shared'`):**
* Khi mở Terminal để chạy `ogk-server` hoặc `ogk-agent`, luôn thiết lập biến môi trường `PYTHONPATH` trỏ về thư mục gốc của dự án (`openguard-kids`):
  * Trên **PowerShell (Windows)**: `$env:PYTHONPATH=".."` (nếu đang đứng trong thư mục `ogk-server` hoặc `ogk-agent`).
  * Trên **Git Bash / Linux / macOS**: `export PYTHONPATH=..`

## Bảng Tổng Hợp Phân Công Giai Đoạn 1 (Không Đụng File Của Nhau)

| Thành viên | Vai trò trong Giai đoạn 1 | Danh sách file phụ trách | Phân loại (Tự code / AI gen) |
| :--- | :--- | :--- | :--- |
| **Văn Quân** | Hạ tầng Mạng TLS, Server Startup & Cơ sở dữ liệu (Server + Agent) | 1. `certs/generate_certs.sh`<br>2. `ogk-server/main.py`<br>3. `ogk-server/core/database.py`<br>4. `ogk-agent/service/local_cache.py` | **Tự code 100%** (Code ngắn, tập trung vào câu lệnh OpenSSL, cấu hình Uvicorn SSL và SQLite WAL/Schema). |
| **Quang Minh** | Bảo mật, JWT, Phân quyền & Đăng nhập Phụ huynh | 1. `ogk-server/core/security.py`<br>2. `ogk-server/api/deps.py`<br>3. `ogk-server/api/auth.py`<br>4. `ogk-server/core/rate_limit.py` | **Tự code:** `security.py`, `deps.py`, `auth.py` (logic cốt lõi).<br>**AI gen:** `rate_limit.py`. |
| **Minh Nhật** | Luồng Ghép nối Thiết bị (Enrollment) & Giao diện Đăng nhập | 1. `ogk-server/api/enroll.py`<br>2. `ogk-agent/installer/enroll_cli.py`<br>3. `ogk-server/web/templates/login.html` | **Tự code:** `enroll.py`, `enroll_cli.py` (logic cốt lõi).<br>**AI gen 100%:** `login.html`(UI tạm thời để check sản phẩm chưa cần thiết kế). |

## Phần 1: Chi Tiết Công Việc Của Văn Quân (Hạ Tầng TLS & Cơ Sở Dữ Liệu)

### 1. File `certs/generate_certs.sh` — Sinh chứng chỉ số tự ký (Self-Signed Certificate)
* **Nội dung hiện có trong file:** Mới chỉ có khung script Bash, lệnh `echo` mở đầu/kết thúc và phần chú thích hướng dẫn `TODO`.
* **Công việc cần code (Logic cốt lõi — Tự làm):**
  1. Nhận địa chỉ IP LAN từ tham số dòng lệnh `LAN_IP=${1:-127.0.0.1}`.
  2. Gọi lệnh `openssl req` để sinh cặp khóa RSA 2048-bit không đặt mật khẩu (`-nodes`) và chứng chỉ X.509 (`server.key`, `server.crt`) có hạn 365 ngày:
     ```bash
     LAN_IP=${1:-127.0.0.1}
     openssl req -x509 -newkey rsa:2048 -nodes \
       -keyout server.key -out server.crt -days 365 \
       -subj "/C=VN/ST=HCM/L=HCM/O=OpenGuardKids/CN=localhost" \
       -addext "subjectAltName=DNS:localhost,IP:127.0.0.1,IP:${LAN_IP}"
     ```
* **Lưu ý kỹ thuật cốt lõi:**
  * Bắt buộc phải có cờ `-addext "subjectAltName=DNS:localhost,IP:127.0.0.1..."`. Thư viện `httpx` và `websockets` trong Python 3.10+ không còn đọc trường `CN` (Common Name) mà bắt buộc kiểm tra trường **SAN (Subject Alternative Name)**. Nếu thiếu cờ này, `enroll_cli.py` của Minh Nhật sẽ báo lỗi `SSL: CERTIFICATE_verify_failed (IP address mismatch)`.

### 2. File `ogk-server/main.py` — Khởi chạy FastAPI Server với HTTPS/TLS 1.2+
* **Nội dung hiện có trong file:**
  * Đã viết sẵn hàm `create_app()`, gắn thư mục `/static`, đăng ký đầy đủ 8 router (`auth`, `enroll`, `policy`, `events`, `commands`, `reports`, `audit`, `web_routes`) và sự kiện `on_startup` gọi `init_db()`.
  * Ở khối `if __name__ == "__main__":`, lệnh `uvicorn.run(...)` đang đóng comment 2 dòng `ssl_certfile` và `ssl_keyfile`.
* **Công việc cần code (Logic cốt lõi — Tự làm):**
  1. Kiểm tra sự tồn tại của file chứng chỉ `os.path.exists(settings.SSL_CERT_PATH)` và `os.path.exists(settings.SSL_KEY_PATH)`.
  2. Nếu đã có file chứng chỉ, truyền `ssl_certfile=settings.SSL_CERT_PATH`, `ssl_keyfile=settings.SSL_KEY_PATH`, và `ssl_version=ssl.PROTOCOL_TLS_SERVER` vào `uvicorn.run(...)`.
  3. Nếu chưa có file chứng chỉ, in thông báo nhắc chạy `bash certs/generate_certs.sh` và tạm chạy HTTP thường để đồng đội vẫn test được khi cần.

### 3. File `ogk-server/core/database.py` — Kết nối SQLAlchemy & Kích hoạt SQLite WAL
* **Nội dung hiện có trong file:**
  * Đã khởi tạo `engine = create_engine(...)`, `SessionLocal`, `Base`, hàm dependency `get_db()` và hàm `init_db()` import toàn bộ 6 bảng (`Parent`, `Device`, `Policy`, `Event`, `AccessRequest`, `AuditLog`).
* **Công việc cần code (Logic cốt lõi — Tự làm):**
  1. Ngay phía dưới lệnh tạo `engine`, viết hàm lắng nghe sự kiện kết nối của SQLAlchemy để bật chế độ **WAL (Write-Ahead Logging)** và kiểm tra khóa ngoại:
     ```python
     @event.listens_for(engine, "connect")
     def set_sqlite_pragma(dbapi_connection, connection_record):
         cursor = dbapi_connection.cursor()
         cursor.execute("PRAGMA journal_mode=WAL;")
         cursor.execute("PRAGMA synchronous=NORMAL;")
         cursor.execute("PRAGMA foreign_keys=ON;")
         cursor.close()
     ```
* **Lưu ý kỹ thuật cốt lõi:**
  * Khi đi bảo vệ đồ án, giảng viên sẽ hỏi tại sao cần `PRAGMA journal_mode=WAL;`. Câu trả lời là: SQLite mặc định khóa toàn bộ file DB khi ghi; bật WAL giúp nhiều máy trẻ gửi Heartbeat ghi dữ liệu cùng lúc với việc phụ huynh đọc báo cáo mà không bị văng lỗi `OperationalError: database is locked`.

### 4. File `ogk-agent/service/local_cache.py` — Cơ sở dữ liệu SQLite cục bộ trên máy trẻ
* **Nội dung hiện có trong file:** Khung class `LocalCacheDB` với 5 phương thức đang để `pass` (`_init_tables`, `save_policy`, `load_policy`, `enqueue_event`, `pop_pending_events`).
* **Công việc cần code trong Giai đoạn 1 (Tự làm `_init_tables`, `save_policy`, `load_policy`):**
  1. Trong `_init_tables(self)`: Dùng `with sqlite3.connect(self.db_path) as conn:` tạo 3 bảng:
     * `cached_policy (id INTEGER PRIMARY KEY CHECK (id = 1), version INTEGER, policy_json TEXT, updated_at TEXT)`
     * `offline_events_queue (id INTEGER PRIMARY KEY AUTOINCREMENT, event_json TEXT, created_at TEXT)`
     * `daily_usage_state (date_str TEXT PRIMARY KEY, used_seconds INTEGER)`
  2. Trong `save_policy(self, version: int, policy_dict: Dict[str, Any])`: Dùng `INSERT OR REPLACE INTO cached_policy (id, version, policy_json, updated_at) VALUES (1, ?, ?, datetime('now'))` với `json.dumps(policy_dict)`.
  3. Trong `load_policy(self) -> Optional[Dict[str, Any]]`: Truy vấn dòng `id = 1` từ `cached_policy`, nếu có thì trả về `json.loads(row[0])`, nếu chưa có trả về `None`.
* **Lưu ý kỹ thuật cốt lõi:**
  * Luôn mở kết nối `with sqlite3.connect(self.db_path) as conn:` bên trong từng hàm thay vì tạo 1 biến `self.conn` dùng chung ở `__init__`, vì ở Giai đoạn 2 và 3 sẽ có nhiều luồng (Thread) cùng gọi vào `LocalCacheDB`.

## Phần 2: Chi Tiết Công Việc Của Quang Minh (Bảo Mật, Xác Thực & Phân Quyền)

### 1. File `ogk-server/core/security.py` — Băm mật khẩu, JWT & Sinh mã Token
* **Nội dung hiện có trong file:**
  * Đã viết sẵn hoàn chỉnh 4 hàm: `hash_password()`, `verify_password()` (dùng `bcrypt`), `generate_enrollment_code()` (sinh 6 ký tự ngẫu nhiên), và `generate_agent_token()` (sinh chuỗi 256-bit).
  * Còn 2 hàm đang ném lỗi `NotImplementedError`: `create_parent_jwt()` và `decode_parent_jwt()`.
* **Công việc cần code (Logic cốt lõi — Tự làm):**
  1. Hàm `create_parent_jwt(parent_id: int, username: str) -> str`:
     * Tạo dictionary `payload` gồm `"sub": str(parent_id)`, `"username": username`, và `"exp": datetime.utcnow() + timedelta(minutes=settings.ACCESS_TOKEN_EXPIRE_MINUTES)`.
     * Gọi `return jwt.encode(payload, settings.JWT_SECRET_KEY, algorithm=settings.JWT_ALGORITHM)`.
  2. Hàm `decode_parent_jwt(token: str) -> Optional[dict]`:
     * Trong khối `try ... except JWTError:`, gọi `return jwt.decode(token, settings.JWT_SECRET_KEY, algorithms=[settings.JWT_ALGORITHM])`. Nếu bắt được `JWTError`, trả về `None`.
* **Lưu ý kỹ thuật cốt lõi:**
  * Thư viện `python-jose` bắt buộc trường `"sub"` trong JWT phải là kiểu chuỗi (`str`). Nếu truyền số nguyên `parent_id` trực tiếp không qua `str(parent_id)`, hàm `jwt.encode` hoặc `jwt.decode` sẽ báo lỗi.

### 2. File `ogk-server/api/deps.py` — Các hàm Dependency bảo vệ API
* **Nội dung hiện có trong file:** Có chữ ký của 2 hàm `get_current_parent` và `get_authenticated_device` đang ném `NotImplementedError`.
* **Công việc cần code (Logic cốt lõi — Tự làm):**
  1. Hàm `get_current_parent(authorization, access_token, db) -> Parent`:
     * Lấy chuỗi token: Nếu `authorization` bắt đầu bằng `"Bearer "`, cắt lấy phần sau (`authorization.split(" ", 1)[1]`). Nếu không có header `authorization`, lấy từ cookie `access_token`. Nếu cả hai đều rỗng, ném `HTTPException(status_code=401, detail="Chưa đăng nhập")`.
     * Gọi `payload = decode_parent_jwt(token)`. Nếu `payload is None`, ném lỗi `401`.
     * Lấy `parent_id = int(payload.get("sub"))`, truy vấn `db.query(Parent).filter(Parent.id == parent_id).first()`. Nếu không thấy, ném lỗi `401`. Trả về đối tượng `parent`.
  2. Hàm `get_authenticated_device(x_agent_token, x_device_id, db) -> Device`:
     * Truy vấn `device = db.query(Device).filter(Device.id == x_device_id).first()`.
     * Kiểm tra: nếu `not device` hoặc `not device.is_enrolled` hoặc `not device.agent_token_hash` hoặc `not verify_password(x_agent_token, device.agent_token_hash)` thì ném `HTTPException(status_code=403, detail="Token thiết bị không hợp lệ")`.
     * Nếu hợp lệ, trả về đối tượng `device`.

### 3. File `ogk-server/api/auth.py` — API Đăng ký, Đăng nhập & Đăng xuất Phụ huynh
* **Nội dung hiện có trong file:** Mới có schema `LoginRequest(username, password)` và khung hàm `@router.post("/login")`.
* **Công việc cần code (Logic cốt lõi — Tự làm):**
  1. **Viết thêm API `@router.post("/register")` (hoặc tự khởi tạo tài khoản mặc định):**
     * Nhận `username`, `password`, `full_name`. Kiểm tra trùng `username` trong bảng `Parent`.
     * Lưu `Parent(username=..., password_hash=hash_password(password), full_name=...)` vào DB để nhóm có tài khoản phụ huynh dùng ngay.
  2. **Hoàn thiện API `@router.post("/login")`:**
     * Gọi `check_rate_limit(request, max_requests=5, window_seconds=60)`.
     * Tìm `parent` theo `payload.username`. Nếu không tồn tại hoặc `not verify_password(payload.password, parent.password_hash)`, ném `HTTPException(status_code=401, detail="Sai tài khoản hoặc mật khẩu")`.
     * Tạo token bằng `token = create_parent_jwt(parent.id, parent.username)`.
     * Ghi nhận vào bảng AuditLog bằng `record_audit_log(db, actor=f"Parent:{parent.username}", action="LOGIN", details="Phụ huynh đăng nhập thành công")`.
     * Đính kèm token vào cả JSON trả về (`{"access_token": token, "token_type": "bearer"}`) lẫn Cookie (`response.set_cookie(key="access_token", value=token, httponly=True)`) để trình duyệt tự động gửi kèm khi chuyển trang trên Dashboard.

### 4. File `ogk-server/core/rate_limit.py` — Chống dò mật khẩu (Brute-force)
* **Nội dung hiện có trong file:** Đã khai báo biến toàn cục `_request_history = defaultdict(list)` và khung hàm `check_rate_limit`.
* **Công việc cần code (Có thể nhờ AI gen 100% theo hướng dẫn trong comment):**
  * Lấy `client_ip = request.client.host if request.client else "unknown"`, lọc bỏ các mốc thời gian cũ hơn `now - window_seconds`. Nếu `len(_request_history[client_ip]) >= max_requests` thì ném `HTTPException(status_code=429, ...)`, ngược lại `.append(now)`.

## Phần 3: Chi Tiết Công Việc Của Minh Nhật (Ghép Nối Thiết Bị & Giao Diện Login)

### 1. File `ogk-server/api/enroll.py` — API Sinh mã ghép nối & Xác thực máy trẻ
* **Nội dung hiện có trong file:** Đã có 2 Pydantic model `CreateEnrollCodeRequest(child_name, device_name)` và `VerifyEnrollRequest(enrollment_code, device_hostname)` cùng 2 endpoint `/create-code` và `/verify`.
* **Công việc cần code (Logic cốt lõi — Tự làm):**
  1. **Tại `@router.post("/create-code")`:**
     * Thêm tham số `parent: Parent = Depends(get_current_parent)` (import từ `api.deps`) để biết phụ huynh nào đang tạo máy.
     * Gọi `code = generate_enrollment_code()` (import từ `core.security`).
     * Tạo bản ghi `new_device = Device(parent_id=parent.id, child_name=payload.child_name, device_name=payload.device_name, enrollment_code=code, is_enrolled=False)`, gọi `db.add(new_device)`, `db.commit()`, `db.refresh(new_device)`.
     * **Cực kỳ quan trọng:** Tạo ngay bản ghi chính sách mặc định đi kèm thiết bị đó: `default_policy = Policy(device_id=new_device.id)`, `db.add(default_policy)`, `db.commit()`.
     * Ghi `record_audit_log(...)` và trả về `{"device_id": new_device.id, "enrollment_code": code}`.
  2. **Tại `@router.post("/verify")`:**
     * Chuẩn hóa mã nhập vào: `code = payload.enrollment_code.strip().upper()`.
     * Tìm thiết bị trong DB: `device = db.query(Device).filter(Device.enrollment_code == code, Device.is_enrolled == False).first()`. Nếu không thấy, ném `HTTPException(status_code=400, detail="Mã ghép nối không hợp lệ hoặc đã được sử dụng")`.
     * Sinh token riêng cho máy trẻ: `raw_token = generate_agent_token()`.
     * Cập nhật thiết bị:
       * `device.agent_token_hash = hash_password(raw_token)`
       * `device.device_name = payload.device_hostname`
       * `device.is_enrolled = True`
       * `device.enrollment_code = None` *(Xóa mã 6 số để đảm bảo cơ chế One-Time Enrollment).*
     * `db.commit()`, ghi `record_audit_log(...)` và trả về `{"device_id": device.id, "agent_token": raw_token, "child_name": device.child_name}`.

### 2. File `ogk-agent/installer/enroll_cli.py` — Công cụ dòng lệnh ghép nối trên máy trẻ
* **Nội dung hiện có trong file:** Đã viết sẵn bộ đọc tham số dòng lệnh `argparse` (`--server`, `--code`, `--cert`) và khung hàm `enroll_device(server_url, enrollment_code, ca_cert_path)`.
* **Công việc cần code (Logic cốt lõi — Tự làm):**
  1. Trong `enroll_device`:
     * Sử dụng `httpx.Client(verify=ca_cert_path if os.path.exists(ca_cert_path) else False, timeout=10.0)` gửi `POST` tới `f"{server_url.rstrip('/')}/enroll/verify"` với body `{"enrollment_code": enrollment_code, "device_hostname": hostname}`.
     * Kiểm tra `resp.status_code == 200`. Nếu lỗi, in thông báo lỗi từ Server và thoát (`sys.exit(1)`).
     * Đọc JSON trả về (`data = resp.json()`), lấy `device_id` và `agent_token`.
     * Lưu thông tin kết nối vào file `AGENT_CONFIG_FILE` (import từ `service.config`, đường dẫn mặc định là `./agent_data/agent_config.json`):
       ```python
       config_data = {
           "server_url": server_url.rstrip("/"),
           "device_id": data["device_id"],
           "agent_token": data["agent_token"],
           "ca_cert_path": os.path.abspath(ca_cert_path),
       }
       ```
     * In thông báo ghép nối thành công kèm `device_id`.

### 3. File `ogk-server/web/templates/login.html` — Trang đăng nhập Phụ huynh
* **Nội dung hiện có trong file:** Mới có thẻ `<div class="card"><h2>Đăng nhập Phụ huynh</h2></div>` kế thừa từ `base.html`.
* **Công việc cần code (Nhờ AI gen 100%):**
  * Yêu cầu AI tạo form gồm ô nhập `username`, `password`, nút `"Đăng nhập"` (gửi `fetch('/auth/login', {method: 'POST', ...})` nhận JWT lưu vào Cookie/`localStorage` rồi chuyển hướng sang `/`) và một form phụ hoặc tab `"Đăng ký tài khoản mới"` gọi vào `/auth/register`.

## Phần 4: Kịch Bản Kiểm Thử Cuối(họp discode lại tổng kết 01/11/2026)

Vào tối Ngày 3, sau khi cả 3 thành viên gộp code (`git merge`), hãy chạy đúng 5 bước sau để nghiệm thu Giai đoạn 1:

1. **Bước 1 (Chứng chỉ & Server):**
   * Chạy `cd certs && bash generate_certs.sh` -> Kiểm tra thấy xuất hiện `server.crt` và `server.key`.
   * Chạy `cd ../ogk-server && python main.py` -> Mở trình duyệt truy cập `https://127.0.0.1:8443/docs` (bấm *Advanced -> Proceed to 127.0.0.1* vì là chứng chỉ tự ký). Kiểm tra trong thư mục `ogk-server` thấy xuất hiện file `ogk_central.db-wal` (chứng tỏ chế độ WAL đã bật thành công).
2. **Bước 2 (Tạo tài khoản & Đăng nhập):**
   * Mở `https://127.0.0.1:8443/login` (hoặc dùng `/docs`), đăng ký tài khoản phụ huynh `admin` / `123456` rồi đăng nhập -> Nhận được `access_token` JWT.
3. **Bước 3 (Sinh mã ghép nối 6 ký tự ):**
   * Gọi API `POST /enroll/create-code` (với token của phụ huynh vừa đăng nhập) kèm `{"child_name": "Bé Minh", "device_name": "PC-PhongHoc"}` -> Nhận về mã 6 ký tự (ví dụ: `K9M2P4`).
4. **Bước 4 (Ghép nối từ máy trẻ ):**
   * Mở terminal tại thư mục `ogk-agent`, chạy lệnh:
     ```bash
     python installer/enroll_cli.py --server https://127.0.0.1:8443 --code K9M2P4 --cert ../certs/server.crt
     ```
   * Kết quả mong đợi: Terminal in báo ghép nối thành công, đồng thời xuất hiện file `ogk-agent/agent_data/agent_config.json` chứa `device_id` và `agent_token`.
5. **Bước 5 (Kiểm tra chống dùng lại mã 1 lần):**
   * Chạy lại đúng lệnh `enroll_cli.py` ở Bước 4 với mã `K9M2P4` một lần nữa -> Server phải trả về lỗi `400 Bad Request` (vì mã chỉ được dùng 1 lần duy nhất).
