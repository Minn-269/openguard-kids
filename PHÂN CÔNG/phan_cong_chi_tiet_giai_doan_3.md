# Bản Đối Chiếu Đặc Tả Đề Bài (`DoAn_UD_QL_SD_PC_TreEm.pdf`) & Phân Công Chi Tiết Giai Đoạn 3 (Ngày 7 – Ngày 9)

Tài liệu này gồm 2 phần:

1. **Phần A — Báo cáo rà soát & đối chiếu (Gap Analysis):** Chỉ ra những điểm mà bộ code khung AI sinh ban đầu (`openguard-kids.zip`) và 2 giai đoạn trước **chưa khớp hoặc còn thiếu** so với các yêu cầu **BẮT BUỘC** trong file đề bài chính thức `DoAn_UD_QL_SD_PC_TreEm.pdf`.

2. **Phần B — Phân công chi tiết Giai đoạn 3 (Ngày 7 – Ngày 9) cho Văn Quân, Minh Nhật, Quang Minh:** Vừa hoàn thiện luồng **Đồng bộ Heartbeat 60s + API Chính sách + Giao tiếp IPC**, vừa **bổ sung toàn bộ các tính năng BẮT BUỘC còn thiếu** từ đề bài.

## PHẦN A: RÀ SOÁT CÁC YÊU CẦU "BẮT BUỘC" TRONG FILE PDF ĐỀ BÀI CÒN THIẾU TRONG CODE KHUNG

Qua kiểm tra từng trang của file `DoAn_UD_QL_SD_PC_TreEm.pdf`, bộ code khung ban đầu mới đáp ứng khoảng **55% yêu cầu bắt buộc**. Dưới đây là **10 hạng mục BẮT BUỘC trong đề bài đang bị thiếu** cần được bổ sung ngay vào Giai đoạn 3 (và một phần giao diện/tài liệu ở Giai đoạn 4–5):

| Mã đề bài | Yêu cầu BẮT BUỘC trong `DoAn_UD_QL_SD_PC_TreEm.pdf` | Hiện trạng trong code khung & GĐ 1–2 | Giải pháp bổ sung ngay trong Giai đoạn 3 | 
| ----- | ----- | ----- | ----- | 
| **F1 (Trang 6)** | **1. Không tính giờ khi không thao tác quá 5 phút (Idle Detection)**.  **2. Cảnh báo mốc 10, 5, 1 phút + Ân hạn 60 giây** để trẻ lưu bài.  **3. Phát hiện lùi đồng hồ hệ thống** (ghi nhận sự kiện khi trẻ chỉnh lùi giờ). | Code khung chỉ có mốc `[15, 5]`, chưa kiểm tra Idle 5 phút, chưa có 60s ân hạn trước khi khóa, chưa bắt sự kiện chỉnh giờ Windows. | • Dùng hàm `GetLastInputInfo` (`ctypes.windll.user32`) trong `screentime_counter.py` để ngưng cộng giờ nếu chuột/phím đứng yên > 300s.  • Đổi mốc cảnh báo thành `[10, 5, 1]`, chờ 60s ân hạn trước khi gọi `lock_workstation`.  • So sánh độ lệch giữa `time.time()` và `time.monotonic()` (cộng đối chiếu `server_time` mỗi nhịp Heartbeat) để bắt hành vi chỉnh lùi giờ. | 
| **F2 - App (Trang 6)** | **Kiểm soát ứng dụng kèm mã băm SHA-256 của tệp thực thi** (*Tiêu chí chấm: Đổi tên `notepad.exe` thành `game.exe` vẫn bị chặn đúng*). | `app_controller.py` hiện tại chỉ so sánh tên chuỗi `proc.info['name']`, nếu trẻ đổi tên file `.exe` sẽ lách được. | • Trong `app_controller.py`, lấy đường dẫn file chạy `proc.exe()`, băm `hashlib.sha256()` (có cache theo đường dẫn + thời gian sửa file) để đối chiếu với danh sách `blocked_sha256` trong Policy. | 
| **F2 - DNS (Trang 3 & 7)** | **1. Danh sách miễn chặn vĩnh viễn (NT6)**: cổng trường học (`.edu.vn`), Tổng đài trẻ em `111` (`tongdai111.vn`), dịch vụ khẩn cấp.  **2. Cưỡng chế SafeSearch** bằng bản ghi DNS.  **3. Bảng phân loại 6 nhóm** (tối thiểu 200 tên miền an toàn). | `dns_proxy.py` mới chỉ chặn theo danh sách đen, chưa có danh sách miễn chặn vĩnh viễn (NT6), chưa ép IP SafeSearch, chưa có file 200 tên miền phân loại. | • Thêm hằng số `PERMANENT_ALLOWLIST` (luôn cho qua dù phụ huynh cấu hình chặn).  • Thêm ánh xạ `SAFESEARCH_RECORDS` trong `dns_proxy.py` (trả IP `216.239.38.120` của `forcesafesearch.google.com` khi truy vấn `google.com`/`www.google.com`, và `204.79.197.220` cho `bing.com`).  • Tạo file `shared/domain_categories_200.json` chứa 200 tên miền chia 6 nhóm. | 
| **F3 & mục 4.3 (Trang 4, 7, 8)** | **1. Khóa chống trùng (`idempotency_key`)** khi đồng bộ sự kiện ngoại tuyến.  **2. Lược đồ sự kiện chuẩn** (không lưu URL đầy đủ, chỉ lưu tên miền cấp 2 hoặc tên `.exe`).  **3. Tự động xóa sau 90 ngày** & Nút **"Xóa toàn bộ dữ liệu của con tôi"**. | Bảng `events` và `AgentEventItem` chưa có `idempotency_key` (nếu rớt mạng gửi lại dễ bị nhân đôi số lần vi phạm); chưa có API xóa dữ liệu của con. | • Thêm cột `idempotency_key` (UUID4 sinh từ lúc sự kiện xảy ra ở Agent) vào `AgentEventItem` và bảng `events`.  • Thêm hàm dọn sự kiện > 90 ngày và API `DELETE /events/{device_id}/purge` xóa sạch trên cả Server lẫn gửi lệnh xóa cache dưới Agent. | 
| **F4 (Trang 4, 5, 8)** | **1. Chính sách có chữ ký toàn vẹn (`HMAC-SHA256`)** để Agent từ chối chính sách bị sửa đổi.  **2. Audit Log ghi đủ:** Ai, lúc nào, **từ IP nào, giá trị cũ (`old_value`) và giá trị mới (`new_value`)**.  **3. Chính sách hết hạn (Fail-open / Fail-closed)** sau N ngày mất kết nối. | `PolicyPayload` chưa có chữ ký HMAC; bảng `audit_logs` mới chỉ có cột `details` chung chung; Agent chưa kiểm tra số ngày mất kết nối. | • Ký `HMAC-SHA256` lên JSON Policy tại `api/policy.py` và kiểm tra chữ ký tại `policy_enforcer.py` / `sync_client.py`.  • Bổ sung `ip_address`, `old_value`, `new_value` vào Audit Log.  • Cài đặt rõ cơ chế `FAIL_OPEN_WITH_DEFAULT_QUOTA` sau `N=7` ngày mất kết nối Server. | 
| **F5 & NT1 (Trang 2, 8, 9)** | **1. Chống lạm dụng (Anti-stalkerware)**: Nếu Tray UI không hiển thị được biểu tượng, Service phải **tự dừng việc chặn**.  **2. Ghép đôi 8 ký tự có hạn 10 phút**.  **3. Băm mật khẩu Argon2id/scrypt**, khóa tạm 15 phút sau 5 lần sai. | Chưa có cơ chế kiểm tra Tray UI còn sống hay không; mã ghép nối đang là 6 ký tự không có hạn 10 phút. | • Qua kênh IPC (`127.0.0.1:49152`), mỗi 5 giây Tray UI gửi `GET_STATUS` làm nhịp tim nội bộ; nếu quá 30s không thấy Tray UI (khi có phiên User đang mở), Service tạm ngưng chặn theo đúng yêu cầu Chống lạm dụng F5.  • Nâng mã ghép nối lên 8 ký tự kèm `expires_at` (10 phút). | 

## PHẦN B: BẢNG TỔNG HỢP PHÂN CÔNG GIAI ĐOẠN 3 CHO 3 THÀNH VIÊN

**Nguyên tắc phân chia trong Giai đoạn 3:**

* **Văn Quân** (cập nhật các trường dữ liệu thiếu trong `shared/`, nâng cấp `screentime_counter.py`, hoàn thiện `audit_service.py` và viết bộ **Unit Test 15 kịch bản** theo yêu cầu trang 11 của đề bài).

* **Minh Nhật** phụ trách toàn bộ luồng **Mạng Đồng bộ Heartbeat 60s** (`api/events.py`, `sync_client.py`) và nâng cấp **DNS Proxy chuẩn đề bài** (`dns_proxy.py`: SafeSearch, Miễn chặn NT6, danh mục 200 tên miền).

* **Quang Minh** phụ trách **API Chính sách có chữ ký HMAC** (`api/policy.py`), nâng cấp **Kiểm tra SHA-256 file `.exe`** (`app_controller.py`, `policy_enforcer.py`) và nối **Giao tiếp liên tiến trình IPC** (`ipc_server.py`, `ipc_client.py`, `win_service.py`).

| Thành viên | Vai trò trong Giai đoạn 3 | Danh sách file phụ trách | Phân loại (Tự code / AI gen) | 
| ----- | ----- | ----- | ----- | 
| **Văn Quân** *(Code nhẹ + Phụ trách Test & Dữ liệu chuẩn đề bài)* | Chuẩn hóa Schema, Nâng cấp Bộ đếm giờ (Idle 5p + Chống lùi giờ), Audit Log chi tiết & Bộ Test GĐ3 | 1\. `shared/constants.py` & `shared/schemas.py`  2\. `ogk-agent/service/screentime_counter.py` *(bổ sung Idle 5p & phát hiện lùi đồng hồ)*  3\. `ogk-server/models/audit_log.py` & `services/audit_service.py`  4\. `shared/domain_categories_200.json` & `tests/test_stage3_sync.py` | **Tự code:** Phần nâng cấp nhỏ trong `schemas.py`, `screentime_counter.py`, `audit_service.py`.  **AI gen 100%:** File JSON 200 tên miền an toàn (6 nhóm) và script test `test_stage3_sync.py`. | 
| **Minh Nhật** | Đồng bộ Heartbeat 60s (Server + Agent), Chống trùng (`idempotency_key`), Xóa dữ liệu 90 ngày & DNS SafeSearch/NT6 | 1\. `ogk-server/api/events.py` & `models/event.py`  2\. `ogk-agent/service/sync_client.py` *(hàm `send_heartbeat_once`)*  3\. `ogk-agent/service/dns_proxy.py` *(bổ sung SafeSearch & Miễn chặn NT6)* | **Tự code 100%** luồng Heartbeat 60s, xử lý `idempotency_key` chống trùng sự kiện và bản ghi DNS SafeSearch. | 
| **Quang Minh** | API Chính sách kèm chữ ký HMAC, Chặn `.exe` bằng SHA-256, Giao tiếp nội bộ IPC & Ghép luồng Service | 1\. `ogk-server/api/policy.py` & `models/policy.py`  2\. `ogk-agent/service/app_controller.py` & `policy_enforcer.py` *(bổ sung SHA-256 & kiểm tra HMAC)*  3\. `ogk-agent/service/ipc_server.py`, `tray_ui/ipc_client.py` & `service/win_service.py` | **Tự code 100%** ký/kiểm tra HMAC cho Policy, băm SHA-256 file `.exe` và socket TCP IPC `127.0.0.1:49152`. | 

## Chi Tiết Công Việc Của Văn Quân (Chuẩn Hóa Schema, Nâng Cấp Đếm Giờ & Viết Test)

### 1. File `shared/constants.py` & `shared/schemas.py` — Cập nhật hằng số và cấu trúc gói tin theo đúng PDF

* **Nội dung cần sửa trong `shared/constants.py`:**

  * Đổi `WARNING_THRESHOLDS_MINUTES = [10, 5, 1]` (trang 6 PDF yêu cầu cảnh báo trước 10, 5 và 1 phút).

  * Thêm hằng số `GRACE_PERIOD_SECONDS = 60` (60 giây ân hạn để trẻ lưu bài tập trước khi khóa màn hình).

  * Thêm hằng số `IDLE_TIMEOUT_SECONDS = 300` (5 phút không chạm chuột/bàn phím thì ngưng tính giờ).

  * Thêm danh sách miễn chặn vĩnh viễn theo nguyên tắc **NT6 (Trang 3 PDF)**:

    ```
    PERMANENT_ALLOWLIST_DOMAINS = [
        "tongdai111.vn",
        "baovetreem.gov.vn",
        "moet.gov.vn",
        "hcmus.edu.vn",
    ]
    
    ```

* **Nội dung cần bổ sung trong `shared/schemas.py`:**

  * Trong `PolicyPayload`: thêm trường `app_blacklist_sha256: List[str] = Field(default_factory=list, description="Danh sách mã băm SHA-256 của file .exe bị chặn")`, `safe_search_enabled: bool = Field(True)`, và `hmac_signature: Optional[str] = Field(None, description="Chữ ký toàn vẹn HMAC-SHA256 của Policy")`.

  * Trong `AgentEventItem`: thêm trường `idempotency_key: str = Field(..., description="UUID duy nhất chống trùng lặp khi gửi bù sự kiện offline")`.

### 2. File `ogk-agent/service/screentime_counter.py` — Bổ sung phát hiện Idle 5 phút & Chống chỉnh lùi đồng hồ (F1 & M6)

* **Công việc cần code (Tự làm, chỉ thêm \~25 dòng vào file đã viết ở GĐ2):**

  1. **Kiểm tra không thao tác chuột/phím quá 5 phút (`get_idle_seconds(self) -> float`):**

     * Trên Windows, dùng `ctypes.windll.user32.GetLastInputInfo` để lấy số mili-giây kể từ lần cuối trẻ gõ phím hoặc di chuột. Trong hàm `is_user_session_active(self)`: nếu `self.get_idle_seconds() > 300`, trả về `False` (tạm ngưng cộng thời gian sử dụng).

  2. **Phát hiện hành vi chỉnh lùi đồng hồ hệ thống (`check_clock_tampering(self) -> bool`):**

     * Khi khởi tạo, lưu độ lệch `self._initial_offset = time.time() - time.monotonic()`.

     * Mỗi lần gọi `tick()`, tính `current_offset = time.time() - time.monotonic()`. Nếu `abs(current_offset - self._initial_offset) > 120` (đồng hồ Windows bị chỉnh lệch quá 2 phút so với đồng hồ phần cứng monotonic), cập nhật lại `_initial_offset` và trả về cờ báo hiệu để `PolicyEnforcer` ghi ngay sự kiện `CLOCK_TAMPERED` gửi về phụ huynh!

### 3. File `ogk-server/models/audit_log.py` & `services/audit_service.py` — Nhật ký kiểm toán đủ IP, giá trị cũ & mới (F4 - Trang 8)

* **Công việc cần code (Tự làm, \~20 dòng):**

  * Trong `models/audit_log.py`: Thêm 3 cột vào bảng `audit_logs`: `ip_address = Column(String(64), nullable=True)`, `old_value = Column(String(1024), nullable=True)`, `new_value = Column(String(1024), nullable=True)`.

  * Trong `services/audit_service.py`: Cập nhật hàm `record_audit_log(...)` nhận thêm `ip_address=None, old_value=None, new_value=None` để khi phụ huynh đổi Policy thì lưu lại cả cấu hình trước và sau khi sửa.

### 4. File `shared/domain_categories_200.json` & `tests/test_stage3_sync.py` (Nhờ AI gen 100%)

* **File `shared/domain_categories_200.json`:** Nhờ AI sinh danh sách đúng **200 tên miền công khai, an toàn** chia vào 6 nhóm theo trang 7 & trang 12 của PDF (`giao_duc`, `giai_tri`, `mang_xa_hoi`, `tro_choi`, `khong_phu_hop_mo_phong`, `doh_endpoints`). *Lưu ý: Tuyệt đối chỉ dùng các tên miền giả lập như `adult-test-sim-01.example.com` cho nhóm chặn theo đúng cảnh báo trừ 10 điểm ở trang 7 PDF.*

* **File `tests/test_stage3_sync.py`:** Viết script tự động test luồng Heartbeat 60s, test chống trùng `idempotency_key`, test chữ ký HMAC Policy và test chặn `.exe` bằng SHA-256 khi đổi tên file.

## Chi Tiết Công Việc Của Minh Nhật (Đồng Bộ Heartbeat 60s, Chống Trùng Sự Kiện & DNS SafeSearch/NT6)

### 1. File `ogk-server/models/event.py` & `ogk-server/api/events.py` — Tiếp nhận Heartbeat 60s & Xóa dữ liệu (F3 & Mục 4.3)

* **Nội dung hiện có trong file:**

  * `models/event.py` đã có bảng `events`.

  * `api/events.py` có khung hàm `receive_agent_heartbeat` và `list_device_events`.

* **Công việc cần code (Logic cốt lõi — Tự làm 100%):**

  1. **Thêm cột chống trùng vào `models/event.py`:**

     * Thêm cột `idempotency_key = Column(String(64), unique=True, index=True, nullable=True)`.

  2. **Hoàn thiện `@router.post("/heartbeat")` trong `api/events.py`:**

     * Nhận `payload: HeartbeatRequest` và `device: Device = Depends(get_authenticated_device)`.

     * **Bước 1 (Cập nhật trạng thái thiết bị):** Gán `device.used_minutes_today = payload.used_minutes_today` và `device.last_heartbeat_at = datetime.utcnow()`.

     * **Bước 2 (Lưu lô sự kiện có kiểm tra `idempotency_key` chống trùng):**

       * Duyệt qua từng `item` trong `payload.events_batch`:

       * Kiểm tra xem `item.idempotency_key` đã tồn tại trong bảng `Event` chưa. Nếu đã tồn tại (do lần trước Agent gửi lên rồi nhưng rớt mạng chưa kịp nhận ACK nên gửi lại), **bỏ qua không chèn trùng lần 2**.

       * Đảm bảo nguyên tắc tối thiểu dữ liệu **NT2 (Trang 2 PDF)**: chỉ lấy tên miền cấp 2/3 hoặc tên file `.exe` (nếu `target_name` có chứa `http://`, `https://` hoặc đường dẫn `/path`, tự động cắt bỏ phần đường dẫn URL trước khi lưu).

     * **Bước 3 (Tự động dọn dữ liệu cũ quá 90 ngày theo F3 - Trang 8):**

       * Xóa các bản ghi `Event` có `occurred_at < datetime.utcnow() - timedelta(days=90)`.

     * **Bước 4 (Kiểm tra phiên bản Policy):**

       * Truy vấn bảng `Policy` theo `device.id`. Nếu `policy.version != payload.current_policy_version`, đóng gói `PolicyPayload` (kèm chữ ký `hmac_signature`) và trả về `HeartbeatResponse(server_time=datetime.utcnow(), policy_updated=True, latest_policy=policy_payload)`. Ngược lại trả về `policy_updated=False`.

  3. **Thêm API `@router.delete("/{device_id}/purge")` (Nút "Xóa toàn bộ dữ liệu của con tôi" — F3 Trang 8):**

     * Xác thực phụ huynh sở hữu `device_id`, xóa toàn bộ bản ghi `Event` của thiết bị đó trong DB, ghi vào `AuditLog` hành động `"PURGE_CHILD_DATA"`, và trả về kết quả để Dashboard hiển thị.

### 2. File `ogk-agent/service/sync_client.py` — Gửi Heartbeat định kỳ & Đồng bộ bù khi có mạng

* **Nội dung hiện có trong file:** Class `AgentSyncClient` với hàm `send_heartbeat_once(self)` đang để `pass`.

* **Công việc cần code (Logic cốt lõi — Tự làm 100%):**

  1. Lấy danh sách sự kiện đang chờ trong SQLite cục bộ: `pending_rows = self.local_cache.pop_pending_events(limit=50)`.

  2. Tạo gói tin `HeartbeatRequest` gồm `device_id`, `current_policy_version`, `used_minutes_today`, `active_app`, và `events_batch`.

  3. Dùng `httpx.Client(verify=self.ca_cert_path, timeout=10.0)` gửi `POST` lên `{self.server_url}/events/heartbeat` kèm 2 header xác thực `X-Device-Id: str(self.device_id)` và `X-Agent-Token: self.agent_token`.

  4. **Khi nhận `response.status_code == 200`:**

     * Gọi `self.local_cache.delete_events_by_ids(sent_ids)` để xóa các sự kiện đã gửi thành công khỏi hàng đợi cục bộ.

     * Lưu mốc thời gian đồng bộ thành công cuối cùng (`last_server_sync_at`) để phục vụ kiểm tra chính sách hết hạn sau `N=7` ngày.

     * Nếu `resp_data["policy_updated"] == True` và có `latest_policy`: gọi `self.policy_enforcer.reload_policy(resp_data["latest_policy"])`.

  5. **Khi gặp lỗi mạng (`httpx.RequestError`):**

     * Không xóa sự kiện trong `local_cache` (để chu kỳ 60s tiếp theo tự động gửi bù).

### 3. File `ogk-agent/service/dns_proxy.py` — Bổ sung Miễn chặn vĩnh viễn (NT6) & Cưỡng chế SafeSearch (F2)

* **Công việc cần code thêm vào file của Minh Nhật (\~25 dòng):**

  1. **Kiểm tra danh sách miễn chặn vĩnh viễn (NT6):** Trong `_is_domain_blocked(self, qname: str)`, trước khi kiểm tra `blocked_domains`, nếu `domain` khớp hoặc kết thúc bằng `.edu.vn`, `.gov.vn`, hoặc nằm trong `PERMANENT_ALLOWLIST_DOMAINS` (`tongdai111.vn`, v.v.) thì **luôn luôn trả về `False` (không bao giờ chặn)**.

  2. **Cưỡng chế SafeSearch (F2 - Trang 7 PDF):**

     * Trong `_handle_dns_Packet`, nếu `self.safe_search_enabled == True` và `request.q.qtype == QTYPE.A`:

       * Nếu `clean_domain in ("www.google.com", "google.com", "www.google.com.vn")`: trả về ngay bản ghi `A("216.239.38.120")` (IP của `forcesafesearch.google.com`).

       * Nếu `clean_domain in ("www.bing.com", "bing.com")`: trả về ngay bản ghi `A("204.79.197.220")` (IP của `strict.bing.com`).

     * Nhờ vậy, khi giảng viên gõ `nslookup www.google.com 127.0.0.1` trong lúc chấm bài, kết quả trả về đúng IP `216.239.38.120` của Google SafeSearch!

## Chi Tiết Công Việc Của Quang Minh (API Policy Kèm Chữ Ký HMAC, Chặn `.exe` Bằng SHA-256 & Giao Tiếp IPC)

### 1. File `ogk-server/api/policy.py` — Đọc/Cập nhật Chính sách & Ký toàn vẹn HMAC-SHA256 (F4 - Trang 8)

* **Nội dung hiện có trong file:** Hai endpoint `GET /policy/{device_id}` và `PUT /policy/{device_id}` đang trả về thông báo `TODO`.

* **Công việc cần code (Logic cốt lõi — Tự làm 100%):**

  1. **Viết hàm ký toàn vẹn Chính sách (`sign_policy_payload(policy_dict: dict) -> str`):**

     * Dùng `hmac.new(settings.JWT_SECRET_KEY.encode(), canonical_json_bytes, hashlib.sha256).hexdigest()` để tạo chữ ký cho nội dung Policy (bỏ qua trường `hmac_signature` khi băm).

  2. **Hoàn thiện `GET /policy/{device_id}`:**

     * Truy vấn bảng `Policy` theo `device_id`, chuyển sang `PolicyPayload`, đính kèm `hmac_signature = sign_policy_payload(...)` và trả về.

  3. **Hoàn thiện `PUT /policy/{device_id}`:**

     * Kiểm tra quyền sở hữu thiết bị của phụ huynh (`device.parent_id == current_parent.id` để chống lỗ hổng IDOR theo mục F5 trang 9).

     * Lưu lại chuỗi JSON cấu hình cũ vào biến `old_val_str`.

     * Tăng `policy.version += 1`, cập nhật các trường `weekday_quota_minutes`, `weekend_quota_minutes`, `blocked_hours_json`, `app_blacklist_json`, `app_whitelist_json`, `dns_blacklist_json`.

     * Ghi nhận vào bảng `AuditLog` qua `record_audit_log(...)` kèm đầy đủ: `actor`, `ip_address=request.client.host`, `old_value=old_val_str`, `new_value=new_val_str`.

### 2. File `ogk-agent/service/app_controller.py` & `policy_enforcer.py` — Bổ sung kiểm tra mã băm SHA-256 & Xác thực chữ ký HMAC

* **Công việc cần code (Logic cốt lõi — Tự làm 100%):**

  1. **Chặn ứng dụng bằng mã băm SHA-256 trong `app_controller.py` (Tiêu chí bắt buộc F2 - Trang 6):**

     * Viết hàm `_get_exe_sha256(self, exe_path: str) -> Optional[str]` có bộ nhớ đệm (cache theo `(exe_path, os.path.getmtime(exe_path))` để không phải đọc lại ổ cứng mỗi 2 giây).

     * Trong `scan_and_enforce`: với mỗi tiến trình, ngoài việc kiểm tra `exe_name in blacklist`, nếu danh sách `blacklist_sha256` không rỗng, lấy `proc.exe()` -> tính SHA-256 -> nếu mã băm nằm trong `blacklist_sha256` thì lập tức gọi `proc.terminate()` và báo lý do `"Phát hiện ứng dụng bị giới hạn qua chữ ký tệp thực thi (SHA-256)"`.

     * **Kết quả khi demo:** Dù trẻ copy file `notepad.exe` ra Desktop rồi đổi tên thành `hoc_tap.exe` hay `game.exe`, mã băm SHA-256 của file vẫn giữ nguyên nên vừa bật lên là bị tắt ngay!

  2. **Kiểm tra chữ ký HMAC và Ân hạn 60 giây trong `policy_enforcer.py`:**

     * Trong `reload_policy(self, new_policy)`: kiểm tra chữ ký `hmac_signature` trước khi áp dụng; nếu chữ ký sai (do ai đó sửa trộm file SQLite hoặc giả mạo gói tin), từ chối nạp chính sách đó.

     * Khi `get_remaining_minutes_today() <= 0`, bật cờ đếm ngược **60 giây ân hạn (`GRACE_PERIOD_SECONDS`)** và phát thông báo để trẻ kịp bấm `Ctrl + S` lưu bài tập, hết 60 giây mới gọi `lock_workstation()`.

### 3. File `ogk-agent/service/ipc_server.py`, `tray_ui/ipc_client.py` & `service/win_service.py` — Giao tiếp IPC & Chống lạm dụng

* **Công việc cần code (Logic cốt lõi — Tự làm 100%):**

  1. **Trong `ipc_server.py`:**

     * Viết hàm `start_background(self)` mở TCP socket tại `127.0.0.1:49152` (`socket.AF_INET`, `socket.SOCK_STREAM`), lắng nghe kết nối và gọi `handle_client_request()`.

     * Trong `handle_client_request(raw_message)`:

       * Kiểm tra `req.get("token") == self.local_token`. Nếu sai trả về `{"ok": False, "error": "Invalid IPC Token"}`.

       * Cập nhật mốc `self.last_tray_ping = time.monotonic()` (để Service biết biểu tượng Tray UI của trẻ vẫn đang hiển thị công khai — đáp ứng yêu cầu **Chống lạm dụng F5 trang 9**: nếu Tray UI bị tắt quá 60 giây trong khi màn hình đang mở, Service tạm dừng việc chặn chứ không chạy lén).

       * Xử lý 3 action: `"GET_STATUS"` (trả về số phút còn lại, cảnh báo mốc 10p/5p/1p, sự kiện chặn mới nhất), `"GET_TRANSPARENCY_INFO"` (trả về dữ liệu minh bạch cho trẻ), và `"SUBMIT_ACCESS_REQUEST"`.

  2. **Trong `tray_ui/ipc_client.py`:**

     * Hoàn thiện `send_ipc_command(self, action: str, payload: dict)` mở kết nối TCP tới `127.0.0.1:49152`, gửi JSON kèm `token` đọc từ `./agent_data/ipc_token.txt` và trả về JSON kết quả.

  3. **Trong `service/win_service.py`:**

     * Hoàn thiện `OGKServiceRunner.start()`: đọc `agent_config.json`, khởi tạo `LocalCacheDB`, `ScreenTimeCounter`, `AppController`, `LocalDNSProxy`, `PolicyEnforcer`, `LocalIPCServer`, `AgentSyncClient`, bật các luồng `daemon=True` cho IPC Server, DNS Proxy, vòng lặp Heartbeat 60s và chạy vòng lặp `policy_enforcer.enforce_cycle()` mỗi 2 giây.

## PHẦN C: CÁCH TỔNG KẾT & NGHIỆM THU GIAI ĐOẠN 3 

Vào tối Ngày 9, sau khi gộp code của **Văn Quân**, **Minh Nhật**, và **Quang Minh**, cả nhóm bật cả **2 cửa sổ Terminal** (Terminal 1 chạy `ogk-server/main.py`, Terminal 2 chạy `ogk-agent/service/win_service.py debug`) và nghiệm thu **5 kịch bản chuẩn đề bài** sau:

1. **Test 1 — Đồng bộ Chính sách qua Heartbeat 60s & Chữ ký toàn vẹn HMAC (Code của Quang Minh & Minh Nhật):**

   * Dùng Swagger UI (`https://127.0.0.1:8443/docs`) gọi `PUT /policy/{device_id}` đổi hạn mức ngày thường từ `120` phút xuống `45` phút và thêm `"notepad.exe"` + mã SHA-256 của Notepad vào danh sách chặn.

   * Quan sát Terminal của Agent: ở nhịp Heartbeat tiếp theo, Agent phát hiện `policy_updated = True`, kiểm tra chữ ký HMAC hợp lệ, tự động lưu Policy phiên bản 2 vào `agent_cache.db` và in log cập nhật thành công.

2. **Test 2 — Đổi tên `notepad.exe` thành `game.exe` vẫn bị chặn bằng SHA-256 (Code của Quang Minh — Tiêu chí bắt buộc F2 Trang 6):**

   * Copy file `C:\Windows\System32\notepad.exe` ra thư mục tạm và đổi tên thành `game_vui.exe`.

   * Bấm chạy `game_vui.exe` -> Trong vòng 2 giây, `AppController` tính mã băm SHA-256, phát hiện trùng với mã băm bị cấm và lập tức đóng `game_vui.exe`.

3. **Test 3 — Cưỡng chế SafeSearch & Miễn chặn Tổng đài 111 / Trường học (Code của Minh Nhật — Tiêu chí bắt buộc F2 & NT6):**

   * Gõ `nslookup -port=5353 www.google.com 127.0.0.1` -> Trả về đúng IP SafeSearch `216.239.38.120`.

   * Thử thêm `"tongdai111.vn"` và `"hcmus.edu.vn"` vào danh sách đen `dns_blacklist`, sau đó gõ `nslookup -port=5353 tongdai111.vn 127.0.0.1` -> Hệ thống vẫn phân giải ra IP thật chứ **không chặn**, đảm bảo đúng nguyên tắc **NT6 (An toàn có ưu tiên tuyệt đối)**.

4. **Test 4 — Chịu lỗi mất mạng & Chống trùng sự kiện `idempotency_key` (Code của Minh Nhật & Văn Quân):**

   * Tắt `ogk-server` (giả lập đứt mạng). Mở `notepad.exe` trên máy trẻ để bị chặn 2 lần (sinh 2 sự kiện kèm `idempotency_key` trong `offline_events_queue`).

   * Bật lại `ogk-server` -> Sau nhịp Heartbeat tiếp theo, kiểm tra `GET /events/{device_id}` trên Server thấy đúng 2 sự kiện vừa được đồng bộ bù lên mà không bị nhân đôi.

5. **Test 5 — Giao tiếp IPC có Token giữa Tray UI và Service (Code của Quang Minh & Văn Quân):**

   * Chạy thử `TrayIPCClient().send_ipc_command("GET_STATUS")` -> Nhận về JSON `{"ok": True, "remaining_minutes": 45, ...}`. Thử gửi kèm một `token` giả -> Nhận về `{"ok": False, "error": "Invalid IPC Token"}`.