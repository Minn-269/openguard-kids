# Bản Phân Công Chi Tiết Giai Đoạn 2 : Xây Dựng "Bộ Não" Lọc DNS, Quản Lý Tiến Trình, Đếm Giờ & Thực Thi Chính Sách Trên Máy Trẻ

Tài liệu này quy định chi tiết danh sách file, nội dung code hiện có, phần việc cần hoàn thiện (`TODO`), các lưu ý kỹ thuật cốt lõi, các công việc bổ sung để hoàn thiện tính năng và kịch bản tổng kết nghiệm thu cho **nhóm 3 thành viên (Văn Quân, Minh Nhật, Quang Minh)** trong **Giai đoạn 2 (Ngày 4 – Ngày 6)** của dự án **OpenGuard Kids (OGK)**.

> **Nguyên tắc phân bổ khối lượng công việc trong Giai đoạn 2:**
>
> * **Văn Quân** được giảm nhẹ khối lượng code phức tạp (chỉ phụ trách bộ đếm giờ `screentime_counter.py` và các hàm hàng đợi/lưu giờ trong `local_cache.py`) để dành thời gian **viết kịch bản kiểm thử tự động (`test_stage2_local.py`)**, tạo dữ liệu giả lập (Mock Policy) và **test ghép nối code của cả 3 người**.
>
> * **Minh Nhật** phụ trách phần lập trình mạng **UDP DNS Proxy (`dns_proxy.py`)** kèm bổ sung cơ chế chống spam thông báo (cooldown) và đọc file `hosts` / kiểm tra tên miền con.
>
> * **Quang Minh** phụ trách phần quản lý tiến trình **(`app_controller.py`)** và bộ não điều phối chính sách **(`policy_enforcer.py`)** kèm bổ sung cơ chế kiểm tra các mốc cảnh báo sớm (15 phút, 5 phút) và tự động sang ngày mới.

**Mục tiêu chung sau Ngày 6:**
Xây dựng hoàn chỉnh toàn bộ các mô-đun cốt lõi chạy nền trên máy tính của trẻ (`ogk-agent/service/`) để Agent có thể **hoạt động độc lập hoàn toàn (Offline Standalone)** trước khi nối mạng với Server ở Giai đoạn 3:

1. Bắt và lọc gói tin truy vấn tên miền qua giao thức **UDP DNS Proxy (`127.0.0.1:53`)**: chặn tên miền đen về `0.0.0.0` và chuyển tiếp tên miền hợp lệ lên `8.8.8.8`.

2. Đếm chính xác thời gian sử dụng máy bằng đồng hồ đơn điệu (**`time.monotonic()`** chống trẻ chỉnh lùi giờ Windows), lưu số giây vào SQLite để không bị mất khi khởi động lại máy, và tự động khóa màn hình khi hết giờ.

3. Quét danh sách tiến trình hệ điều hành qua **`psutil`**, tự động tắt các file thực thi (`.exe`) bị cấm và ghi nhận sự kiện vào hàng đợi SQLite cục bộ (`local_cache.py`).

4. Hợp nhất toàn bộ quy tắc kiểm tra hạn mức ngày (Quota), lịch cấm trong tuần (kể cả khung giờ vắt qua nửa đêm) tại `policy_enforcer.py`.

## Bảng Tổng Hợp Phân Công Giai Đoạn 2 (Không Đụng File Của Nhau)

| Thành viên | Vai trò trong Giai đoạn 2 | Danh sách file phụ trách | Phân loại (Tự code / AI gen) | 
| ----- | ----- | ----- | ----- | 
| **Văn Quân**  | Đếm giờ Monotonic, Lưu trạng thái SQLite & Kiểm thử Tích hợp Giai đoạn 2 | 1\. `ogk-agent/service/screentime_counter.py`  2\. `ogk-agent/service/local_cache.py` *(phần Queue & Daily Usage)*  3\. `ogk-agent/test_stage2_local.py` *(Thêm mới để test tự động cả nhóm)* | **Tự code:** `screentime_counter.py` (\~35 dòng logic đơn giản) và các hàm SQL ngắn trong `local_cache.py`.  **AI gen khung + Tự chạy test:** `test_stage2_local.py`. | 
| **Minh Nhật** | Lập trình Mạng UDP Socket & Bộ lọc Tên miền (DNS Proxy + Cooldown chống lặp) | 1\. `ogk-agent/service/dns_proxy.py` | **Tự code 100%** (Phần kiến thức lập trình Socket tầng Transport UDP, phân tích gói tin DNS và bộ lọc Cooldown chống spam). | 
| **Quang Minh** | Kiểm soát Tiến trình (`.exe`) & Bộ não Thực thi Chính sách (Policy Enforcer) | 1\. `ogk-agent/service/app_controller.py`  2\. `ogk-agent/service/policy_enforcer.py` | **Tự code 100%** (Quét/diệt tiến trình bằng `psutil`, kiểm tra khung giờ cấm qua đêm, tính phút còn lại, phát cảnh báo mốc 15p/5p và vòng lặp thực thi 2s). | 

## Phần 1: Chi Tiết Công Việc Của Văn Quân (Đếm Giờ Monotonic, Lưu Trạng Thái SQLite & Test Hệ Thống)

### 1. File `ogk-agent/service/screentime_counter.py` — Bộ đếm thời gian & Khóa máy

* **Nội dung hiện có trong file:**

  * Đã có class `ScreenTimeCounter` khởi tạo `self.used_seconds_today` và `self._last_tick = time.monotonic()`.

  * Ba phương thức đang để trống (`TODO`): `is_user_session_active()`, `tick()`, và `lock_workstation(reason)`.

* **Công việc cần code (Logic cốt lõi nhưng ngắn gọn — Tự làm 100%):**

  1. **Hoàn thiện hàm `is_user_session_active(self) -> bool`:**

     * Mục đích: Không tính giờ oan cho trẻ khi màn hình Windows đang ở chế độ khóa (Lock Screen / Sleep).

     * Cách cài đặt ổn định và dễ hiểu nhất bằng `psutil`: Khi Windows đang ở màn hình khóa, tiến trình hệ thống `LogonUI.exe` sẽ xuất hiện.

       ```
       for proc in psutil.process_iter(['name']):
           try:
               if proc.info['name'] and proc.info['name'].lower() == 'logonui.exe':
                   return False
           except (psutil.NoSuchProcess, psutil.AccessDenied):
               continue
       return True
       
       ```

  2. **Hoàn thiện hàm `tick(self) -> int`:**

     * Tính khoảng thời gian trôi qua từ lần gọi `tick()` trước:

       ```
       now = time.monotonic()
       delta = now - self._last_tick
       self._last_tick = now
       if self.is_user_session_active():
           self.used_seconds_today += int(round(delta))
       return int(self.used_seconds_today // 60)
       
       ```

  3. **Hoàn thiện hàm `lock_workstation(self, reason: str)`:**

     * In log rõ lý do khóa máy (`logger.warning(f"[LOCK] Khóa màn hình: {reason}")`).

     * Thêm cờ `self.dry_run: bool = False` trong `__init__`: khi Văn Quân đang chạy script test (`dry_run=True`), hàm chỉ in log báo `"Đã gọi lệnh khóa màn hình"` chứ không khóa màn hình máy tính thật gây gián đoạn việc test; khi chạy thật (`dry_run=False`) mới gọi `ctypes.windll.user32.LockWorkStation()` hoặc `win32ts.WTSDisconnectSession(...)`.

  4. **Công việc bổ sung thêm:** Viết thêm phương thức `reset_for_new_day(self)` đặt `self.used_seconds_today = 0` và cập nhật `self._last_tick = time.monotonic()` khi đồng hồ bước qua `00:00` ngày mới.

* **Lưu ý kỹ thuật cốt lõi Văn Quân cần nắm vững khi vấn đáp:**

  * **Vì sao dùng `time.monotonic()` thay vì `time.time()` hay `datetime.now()`?**

    * Nếu lấy giờ bắt đầu trừ đi giờ hiện tại theo đồng hồ hệ thống (`time.time()`), trẻ chỉ cần mở cài đặt ngày giờ của Windows và chỉnh lùi lại 2 tiếng là có thêm 2 tiếng chơi máy. Đồng hồ đơn điệu (`time.monotonic()`) đếm số nhịp xung phần cứng kể từ lúc khởi động hệ điều hành — không bị ảnh hưởng khi người dùng chỉnh giờ Windows.

### 2. File `ogk-agent/service/local_cache.py` — Hàng đợi sự kiện Offline & Lưu số giây trong ngày

* **Nội dung hiện có trong file (tiếp nối từ Giai đoạn 1):**

  * Ở Giai đoạn 1, Quang Minh đã viết `_init_tables()`, `save_policy()` và `load_policy()`.

  * Trong Giai đoạn 2, Văn Quân hoàn thiện nốt các hàm đọc/ghi hàng đợi sự kiện và lưu số giây sử dụng máy.

* **Công việc cần code (Tự làm + có thể nhờ AI hỗ trợ cú pháp SQLite):**

  1. **Hoàn thiện `enqueue_event(self, event_dict: Dict[str, Any])`:**

     * Lưu `json.dumps(event_dict)` vào bảng `offline_events_queue (event_json, created_at)`.

  2. **Hoàn thiện `pop_pending_events(self, limit: int = 50) -> List[Dict[str, Any]]` và thêm hàm `delete_events_by_ids(self, ids: List[int])`:**

     * Lưu ý quan trọng: `pop_pending_events` chỉ đọc ra tối đa `limit` dòng kèm `id` của dòng đó chứ **chưa xóa ngay**. Chỉ khi nào ở Giai đoạn 3 gửi lên Server nhận được `HTTP 200 OK` thì mới gọi `delete_events_by_ids(ids)` để xóa.

  3. **Thêm mới 2 hàm lưu và đọc số giây đã sử dụng trong ngày (bảng `daily_usage_state`):**

     * `save_daily_usage(self, date_str: str, used_seconds: int)`: Dùng `INSERT OR REPLACE INTO daily_usage_state (date_str, used_seconds) VALUES (?, ?)` để lưu số giây đã dùng của ngày hôm nay (`YYYY-MM-DD`) xuống ổ cứng. Nhờ đó, nếu trẻ bấm nút Restart máy tính, khi bật lại máy bộ đếm không bị quay về 0!

     * `load_daily_usage(self, date_str: str) -> int`: Đọc `used_seconds` của ngày `date_str`, nếu chưa có (sang ngày mới) thì trả về `0`.

### 3. Công việc bổ sung thêm cho Văn Quân: Tạo file `ogk-agent/test_stage2_local.py`

* **Mục đích:** Trong lúc Minh Nhật và Quang Minh đang code các thuật toán phức tạp ở `dns_proxy.py` và `policy_enforcer.py`, Văn Quân chuẩn bị sẵn bộ script kiểm thử tự động `test_stage2_local.py` để khi 2 bạn code xong là cắm vào test ngay.

* **Nội dung script kiểm thử (AI gen khung + Văn Quân chỉnh sửa):**

  * Tự động khởi tạo file SQLite tạm (`test_cache.db`), nạp dữ liệu mẫu `sample_policy`, và chạy 4 bài kiểm thử tự động (Chi tiết ở Phần 4 bên dưới).

## Phần 2: Chi Tiết Công Việc Của Minh Nhật (Lập Trình Mạng UDP & Bộ Lọc DNS Proxy)

### File `ogk-agent/service/dns_proxy.py` — Máy chủ DNS Proxy cục bộ (`127.0.0.1:53`)

* **Nội dung hiện có trong file:**

  * Đã có sẵn hàm khởi tạo `__init__` (nhận `listen_host="127.0.0.1"`, `listen_port=53`, `upstream_dns="8.8.8.8"`, `upstream_port=53`, callback `on_domain_blocked`), hàm `update_blocklist(domains)` chuẩn hóa danh sách tên miền đen, và hàm `start_background()` mở UDP socket (`socket.SOCK_DGRAM`) tạo luồng xử lý cho từng gói tin.

  * Hai phương thức cốt lõi đang để trống (`TODO`): `_is_domain_blocked(self, qname: str) -> bool` và `_handle_dns_Packet(self, data: bytes, client_addr: tuple, sock: socket.socket)`.

* **Công việc cần code (Logic cốt lõi — Bắt buộc tự làm 100%):**

  1. **Hoàn thiện hàm `_is_domain_blocked(self, qname: str) -> bool`:**

     * Chuẩn hóa chuỗi `qname`: xóa dấu chấm ở cuối (`.rstrip(".")`), chuyển về chữ thường (`.lower()`), cắt khoảng trắng (`.strip()`).

     * Duyệt qua từng tên miền `blocked` trong `self.blocked_domains`:

       * Nếu `domain == blocked` (khớp chính xác, ví dụ `tiktok.com`) **HOẶC** `domain.endswith("." + blocked)` (khớp tên miền con, ví dụ `www.tiktok.com`, `m.tiktok.com`, `api.v1.tiktok.com`), trả về `True`.

     * Nếu duyệt hết không khớp, trả về `False`.

  2. **Hoàn thiện hàm `_handle_dns_Packet(self, data: bytes, client_addr: tuple, sock: socket.socket)`:**

     * Bọc toàn bộ thân hàm trong `try ... except Exception as e:` để một gói tin UDP rác hoặc đứt mạng tạm thời không làm sập luồng DNS.

     * Phân tích gói tin bằng thư viện `dnslib`: `request = DNSRecord.parse(data)` và lấy tên miền truy vấn `qname = str(request.q.qname)`.

     * **Trường hợp 1 — Tên miền BỊ CHẶN (`self._is_domain_blocked(qname) == True`):**

       * Tạo bản tin phản hồi DNS từ gói tin gốc: `reply = request.reply()`.

       * Nếu loại bản ghi được hỏi là IPv4 (`request.q.qtype == QTYPE.A`):

         ```
         reply.add_answer(RR(request.q.qname, QTYPE.A, rdata=A("0.0.0.0"), ttl=60))
         
         ```

       * Đóng gói và gửi trả ngay cho trình duyệt của trẻ: `sock.sendto(reply.pack(), client_addr)`.

       * Kích hoạt callback báo cho hệ thống (có áp dụng bộ lọc Cooldown chống lặp ở mục 3 bên dưới).

     * **Trường hợp 2 — Tên miền HỢP LỆ (`self._is_domain_blocked(qname) == False`):**

       * Mở một socket UDP mới đóng vai trò Client hỏi máy chủ DNS của Google (`8.8.8.8:53`), nếu quá 3 giây không phản hồi thì tự động thử sang Cloudflare (`1.1.1.1:53`):

         ```
         with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as upstream_sock:
             upstream_sock.settimeout(3.0)
             upstream_sock.sendto(data, (self.upstream_dns, self.upstream_port))
             upstream_response, _ = upstream_sock.recvfrom(4096)
             sock.sendto(upstream_response, client_addr)
         
         ```

  3. **Công việc bổ sung thêm cho Minh Nhật (Nâng cấp chất lượng DNS Proxy):**

     * **Thêm cơ chế Cooldown chống spam sự kiện (`_should_trigger_callback(self, clean_domain: str) -> bool`):** Khi trình duyệt mở `facebook.com`, nó gửi tới 10 gói tin DNS liên tiếp trong 1 giây (`www.facebook.com`, `static.xx.fbcdn.net`, gói `A`, gói `AAAA`, gói `HTTPS`). Minh Nhật tạo một dictionary `self._last_blocked_time = {}` lưu thời điểm vừa báo chặn của từng tên miền gốc: nếu chưa quá **15 giây** kể từ lần báo trước thì vẫn trả `0.0.0.0` để chặn mạng nhưng **không gọi lặp lại `self.on_domain_blocked`** (tránh làm ngập bảng `events` trên Server và tránh bật 10 popup đè lên nhau trên màn hình của trẻ).

     * **Thêm phương thức `stop(self)` và xử lý ngoại lệ cổng 53:** Nếu khi chạy thử ở chế độ thường (chưa có quyền Admin) mà cổng `53` bị từ chối (`PermissionError` hoặc `OSError`), tự động in cảnh báo rõ ràng và chuyển sang lắng nghe ở cổng dự phòng `5353` để chương trình không bị crash.

* **Lưu ý kỹ thuật cốt lõi Minh Nhật cần nắm vững:**

  * **Tại sao phải kiểm tra `domain.endswith("." + blocked)` mà không dùng toán tử `in`?**

    * Nếu dùng `if blocked in domain:`, khi phụ huynh chặn `"ads.com"`, hệ thống sẽ chặn nhầm luôn cả trang học tập `"mathreads.com"`.

  * **Xử lý truy vấn IPv6 (`QTYPE.AAAA`) đối với tên miền bị chặn:**

    * Khi `_is_domain_blocked(qname)` là `True`, mọi truy vấn không phải `QTYPE.A` (như `AAAA`, `HTTPS`) đều chỉ nhận về `reply = request.reply()` (phản hồi rỗng không có IP), tuyệt đối không được chuyển tiếp lên `8.8.8.8`.

## Phần 3: Chi Tiết Công Việc Của Quang Minh (Kiểm Soát Tiến Trình `.exe` & Bộ Não Thực Thi Chính Sách)

### 1. File `ogk-agent/service/app_controller.py` — Quét và đóng các ứng dụng vi phạm

* **Nội dung hiện có trong file:**

  * Đã có class `AppController` nhận callback `self.on_app_blocked(exe_name, reason)`.

  * Phương thức `scan_and_enforce(self, blacklist_exes: List[str], whitelist_exes: List[str], is_study_hour: bool = False)` đang để `pass`.

* **Công việc cần code (Logic cốt lõi — Bắt buộc tự làm 100%):**

  1. Khai báo tập hợp các tiến trình hệ thống bất khả xâm phạm (`SAFE_SYSTEM_EXES = {"system", "registry", "smss.exe", "csrss.exe", "wininit.exe", "services.exe", "lsass.exe", "svchost.exe", "winlogon.exe", "explorer.exe", "dwm.exe", "taskhostw.exe", "conhost.exe", "python.exe", "pythonw.exe", "cmd.exe", "powershell.exe"}`) để tránh trường hợp phụ huynh nhập nhầm làm sập Windows hoặc tự tắt chính OGK-Agent.

  2. Chuẩn hóa danh sách truyền vào về tập hợp chữ thường (`blacklist` và `whitelist`).

  3. Duyệt qua toàn bộ tiến trình đang chạy bằng `psutil.process_iter(['pid', 'name'])`:

     * Trong khối `try ... except (psutil.NoSuchProcess, psutil.AccessDenied, psutil.ZombieProcess):`, lấy `exe_name = (proc.info['name'] or "").lower()`.

     * Nếu `not exe_name` hoặc `exe_name in SAFE_SYSTEM_EXES` hoặc `proc.pid == os.getpid()`: `continue`.

     * Kiểm tra vi phạm:

       * Nếu `exe_name in blacklist`: gọi `proc.terminate()`, sau đó gọi `self.on_app_blocked(exe_name, "Ứng dụng nằm trong danh sách giới hạn của phụ huynh")`.

       * Nếu `is_study_hour and whitelist and (exe_name not in whitelist)`: xử lý tương tự với lý do `"Chỉ cho phép ứng dụng học tập trong khung giờ học"`.

  4. **Công việc bổ sung thêm cho Quang Minh trong `app_controller.py`:**

     * Viết thêm hàm `get_active_foreground_app(self) -> Optional[str]` (lấy tên ứng dụng đang mở hoặc tiến trình người dùng đang chạy) để điền vào trường `active_app` của gói tin `HeartbeatRequest` ở Giai đoạn 3.

### 2. File `ogk-agent/service/policy_enforcer.py` — Bộ não trung tâm trên máy trẻ

* **Nội dung hiện có trong file:**

  * Đã có hàm `__init__` kết nối `local_cache`, `screentime_counter`, `app_controller`, `dns_proxy`, `ipc_server` và nạp `self.current_policy = self.local_cache.load_policy() or {}`.

  * Ba phương thức cốt lõi đang để trống (`TODO`): `is_within_blocked_schedule(self, now: datetime) -> bool`, `get_remaining_minutes_today(self) -> int`, và `enforce_cycle(self)`.

* **Công việc cần code (Logic cốt lõi — Bắt buộc tự làm 100%):**

  1. **Hoàn thiện `is_within_blocked_schedule(self, now: datetime) -> bool`:**

     * Ánh xạ thứ hiện tại (`now.weekday()`) sang mã thứ trong `PolicyPayload`:
       `day_keys = ["mon", "tue", "wed", "thu", "fri", "sat", "sun"]`
       `today_key = day_keys[now.weekday()]`

     * Lấy danh sách khung giờ cấm của ngày hôm nay từ `self.current_policy.get("blocked_hours", {}).get(today_key, [])`.

     * Đổi giờ phút hiện tại thành chuỗi `"HH:MM"`: `current_hm = now.strftime("%H:%M")`.

     * Với mỗi `slot` (có `"start"` và `"end"`):

       * Nếu `start <= end` (khung giờ trong cùng 1 ngày, ví dụ `"12:00"` đến `"13:30"`): nếu `start <= current_hm <= end` thì trả về `True`.

       * Nếu `start > end` (**khung giờ vắt qua nửa đêm**, ví dụ `"21:30"` tối đến `"06:00"` sáng): nếu `current_hm >= start` **HOẶC (`or`)** `current_hm <= end` thì trả về `True`.

     * Nếu không rơi vào khung nào, trả về `False`.

  2. **Hoàn thiện `get_remaining_minutes_today(self) -> int`:**

     * Kiểm tra hôm nay là ngày thường (`weekday() < 5` -> `weekday_quota_minutes`) hay cuối tuần (`weekend_quota_minutes`).

     * Cộng thêm số phút thưởng: `bonus = self.current_policy.get("bonus_minutes_today", 0)`.

     * Số phút đã dùng: `used_minutes = int(self.counter.used_seconds_today // 60)`.

     * Trả về `max(0, (base_quota + bonus) - used_minutes)`.

  3. **Hoàn thiện `enforce_cycle(self)`:**

     * Kiểm tra nếu ngày hiện tại (`datetime.now().strftime("%Y-%m-%d")`) khác với ngày đang lưu trong bộ nhớ (`self._current_date_str`), gọi `self.counter.reset_for_new_day()` để sang ngày mới tự động reset giờ về 0.

     * Gọi `used_minutes = self.counter.tick()` và lưu ngay vào SQLite cục bộ: `self.local_cache.save_daily_usage(self._current_date_str, self.counter.used_seconds_today)`.

     * Kiểm tra lần lượt 3 điều kiện khóa máy:

       1. `if self.current_policy.get("is_emergency_locked", False):` -> Khóa máy với lý do `"Phụ huynh đã kích hoạt khóa khẩn cấp"`.

       2. `elif self.is_within_blocked_schedule(datetime.now()):` -> Ghi sự kiện `EVENT_SCHEDULE_LOCKED` vào `local_cache.enqueue_event(...)` và gọi `self.counter.lock_workstation("Đang trong khung giờ giới hạn theo lịch biểu")`.

       3. `elif self.get_remaining_minutes_today() <= 0:` -> Ghi sự kiện `EVENT_QUOTA_EXCEEDED` vào `local_cache.enqueue_event(...)` và gọi `self.counter.lock_workstation("Đã hết thời gian sử dụng máy trong ngày")`.

     * Nếu cả 3 điều kiện trên đều không vi phạm (trẻ đang còn giờ dùng máy hợp lệ):

       * Gọi `self.app_controller.scan_and_enforce(blacklist_exes=self.current_policy.get("app_blacklist", []), whitelist_exes=self.current_policy.get("app_whitelist", []))`.

  4. **Công việc bổ sung thêm cho Quang Minh trong `policy_enforcer.py`:**

     * **Hàm `reload_policy(self, new_policy: Dict[str, Any])`:** Cập nhật `self.current_policy = new_policy`, lưu vào `self.local_cache.save_policy(...)`, và gọi `self.dns_proxy.update_blocklist(new_policy.get("dns_blacklist", []))`.

     * **Hàm xử lý callback ghi nhận sự kiện vi phạm (`record_violation_event(self, event_type, target_name, reason)`):** Khi `AppController` chặn 1 file `.exe` hoặc `LocalDNSProxy` chặn 1 tên miền, hàm này tự động đẩy sự kiện chuẩn cấu trúc `AgentEventItem` vào `self.local_cache.enqueue_event(...)` và lưu vào danh sách `self.recent_blocked_events` (tối đa 20 sự kiện gần nhất) để Tray UI ở Giai đoạn 3 lấy ra hiển thị popup cho trẻ.

## Phần 4: Cách Tổng Kết & Nghiệm Thu Giai Đoạn 2 

Ở cuối Ngày 6, nhóm chưa cần bật `ogk-server`. **Văn Quân** sử dụng file `ogk-agent/test_stage2_local.py` đã chuẩn bị để chạy **4 bài kiểm thử nghiệm thu** cùng **Minh Nhật** và **Quang Minh**:

### Bài Test 1: Kiểm tra Lưu trữ Chính sách & Khung giờ qua đêm (Code của Quang Minh & Văn Quân)

1. Nạp `sample_policy` vào `LocalCacheDB`:

   ```
   sample_policy = {
       "version": 1,
       "weekday_quota_minutes": 120,
       "weekend_quota_minutes": 180,
       "bonus_minutes_today": 15,
       "is_emergency_locked": False,
       "blocked_hours": {
           "mon": [{"start": "21:30", "end": "06:00"}],
           "tue": [{"start": "12:00", "end": "13:30"}]
       },
       "app_blacklist": ["notepad.exe"],
       "app_whitelist": [],
       "dns_blacklist": ["tiktok.com", "facebook.com"]
   }
   
   ```

2. Khởi tạo `PolicyEnforcer` và kiểm tra:

   * Giả lập `now = datetime(2026, 11, 2, 22, 15)` (22:15 tối Thứ Hai) -> Hàm `is_within_blocked_schedule(now)` trả về `True`.

   * Giả lập `now = datetime(2026, 11, 2, 5, 30)` (05:30 sáng Thứ Hai) -> Hàm `is_within_blocked_schedule(now)` trả về `True`.

   * Giả lập `now = datetime(2026, 11, 2, 15, 0)` (15:00 chiều Thứ Hai) -> Hàm `is_within_blocked_schedule(now)` trả về `False`.

### Bài Test 2: Kiểm tra Bộ lọc UDP DNS Proxy & Chống Spam Cooldown (Code của Minh Nhật)

1. Khởi chạy `LocalDNSProxy(listen_host="127.0.0.1", listen_port=5353, ...)` với danh sách chặn `["tiktok.com", "facebook.com"]`.

2. Mở cửa sổ Command Prompt / PowerShell thứ hai và chạy 3 lệnh `nslookup`:

   * **Lệnh 1 (Chặn tên miền gốc):** `nslookup -port=5353 tiktok.com 127.0.0.1` -> Trả về IP `0.0.0.0` và ghi 1 bản ghi `WEB_BLOCKED` vào `offline_events_queue`.

   * **Lệnh 2 (Kiểm tra Cooldown chống spam):** Chạy lại lệnh `nslookup -port=5353 www.tiktok.com 127.0.0.1` ngay lập tức (trong vòng 5 giây) -> Vẫn trả về IP `0.0.0.0` nhưng không sinh thêm bản ghi trùng lặp thứ 2 trong `offline_events_queue`.

   * **Lệnh 3 (Chuyển tiếp tên miền hợp lệ lên 8.8.8.8):** `nslookup -port=5353 google.com 127.0.0.1` -> Trả về địa chỉ IP thật của Google.

### Bài Test 3: Kiểm tra Tự động tắt App bị cấm & Ghi hàng đợi SQLite (Code của Quang Minh & Văn Quân)

1. Cho vòng lặp `enforcer.enforce_cycle()` chạy 2 giây/lần với `"app_blacklist": ["notepad.exe"]`.

2. Bấm mở ứng dụng **Notepad** trên Windows.

3. *Kết quả đạt:*

   * Trong vòng chưa đầy 2 giây, cửa sổ Notepad tự động biến mất.

   * Gọi `local_cache.pop_pending_events()`, thấy xuất hiện bản ghi JSON có `"event_type": "APP_BLOCKED"` và `"target_name": "notepad.exe"`.

### Bài Test 4: Kiểm tra Chống ăn gian giờ & Không mất số phút khi tắt đi bật lại (Code của Văn Quân)

1. Cho Agent chạy đếm giờ trong khoảng 10 giây, sau đó bấm `Ctrl + C` tắt chương trình.

2. Mở lại chương trình: kiểm tra thấy `screentime_counter.used_seconds_today` đọc từ `local_cache.load_daily_usage(...)` tiếp tục đếm từ giây thứ 10 chứ không bị quay về `0`.

**Tiêu chí hoàn thành Giai đoạn 2:** Khi cả 4 bài test trên đều chạy xanh mượt trên máy của nhóm, toàn bộ phần "cơ bắp" của Agent đã sẵn sàng để bước sang **Giai đoạn 3 (Ngày 7 – Ngày 9): Nối dây mạng Heartbeat 60s giữa Agent với Server và IPC giữa Service với Tray UI**.