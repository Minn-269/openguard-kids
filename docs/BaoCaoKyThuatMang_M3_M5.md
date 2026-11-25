# Phụ Lục Báo Cáo Kỹ Thuật Mạng — Mục M3 & Mục M5

> **Phụ trách:** Quang Minh (Giai đoạn 5 — Bảo mật Hệ thống, Chống vượt rào & Khả năng chịu lỗi)  
> **Ghi chú ghép tài liệu:** Tài liệu này trình bày hoàn chỉnh **Mục M3** (7 kỹ thuật vượt rào & phòng thủ) và **Mục M5** (3 kịch bản chịu lỗi) để ghép trực tiếp vào `docs/BaoCaoKyThuatMang.pdf` cùng M1, M2, M6 (Minh Nhật) và M4 (Văn Quân).

---

## MỤC M3: PHÂN TÍCH 7 KỸ THUẬT VƯỢT RÀO (BYPASS TECHNIQUES), CƠ CHẾ PHÒNG THỦ & GIỚI HẠN TRUNG THỰC

Trong bối cảnh ứng dụng quản lý thời gian sử dụng máy tính cho trẻ em chạy ngay trên thiết bị mà trẻ trực tiếp thao tác, mô hình an ninh phải đối mặt với **kẻ thử vượt rào cục bộ (Local User Bypass)**. Nhóm đã phân tích, cài đặt phòng thủ và đánh giá trung thực giới hạn kỹ thuật của **7 kỹ thuật vượt rào phổ biến nhất**:

### Bảng tổng hợp 7 kỹ thuật vượt rào

| STT | Kỹ thuật vượt rào trẻ có thể thử | Tầng hệ thống bị nhắm tới | Cơ chế phòng thủ đã cài đặt trong OpenGuard Kids | File thực thi | Mức độ phòng thủ & Giới hạn trung thực |
| :---: | :--- | :--- | :--- | :--- | :--- |
| **1** | **Tắt tiến trình Agent bằng Task Manager / `taskkill`** | Process / Windows Service | Chạy `OGKAgentService` dưới quyền `NT AUTHORITY\SYSTEM` tách biệt hoàn toàn khỏi tài khoản `Standard User` của trẻ; đồng thời cấu hình **Windows SCM Recovery** (`sc.exe failure OGKAgentService reset= 60 actions= restart/5000/restart/5000/restart/5000`) tự khởi động lại sau 5 giây nếu dịch vụ dừng đột ngột. | `ogk-agent/service/win_service.py`<br>`ogk-agent/installer/install_service.bat` | **Chặn hiệu quả 100%** với tài khoản Standard User.<br>*Giới hạn:* Nếu phụ huynh giao tài khoản **Administrator** cho trẻ thì trẻ vẫn có quyền dừng dịch vụ qua `sc stop` (đây là giới hạn bản chất của Windows; hệ thống khuyến nghị bắt buộc tạo tài khoản Standard User cho trẻ). |
| **2** | **Chỉnh lùi đồng hồ Windows hoặc chỉnh giờ BIOS** | Hệ điều hành / Thời gian hệ thống | • Bộ đếm giờ `ScreenTimeCounter` sử dụng **`time.monotonic()`** (đồng hồ đơn điệu phần cứng không đổi khi chỉnh giờ Windows).<br>• Theo dõi độ lệch `abs((time.time() - time.monotonic()) - _initial_offset) > 120s` để phát hiện lùi giờ và gửi sự kiện **`CLOCK_TAMPERED`** về Server.<br>• Đối chiếu `server_time` mỗi chu kỳ Heartbeat 60s để bắt cả trường hợp chỉnh giờ trong BIOS trước khi vào Windows. | `ogk-agent/service/screentime_counter.py`<br>`ogk-agent/service/policy_enforcer.py`<br>`ogk-agent/service/sync_client.py` | **Chặn hiệu quả** việc ăn gian quota ngày và phát hiện ngay hành vi đổi giờ.<br>*Giới hạn:* Nếu máy mất mạng hoàn toàn và bị chỉnh giờ BIOS trước khi khởi động, khung giờ cấm theo lịch (`blocked_hours`) chỉ phát hiện sai lệch ngay khi kết nối lại với `server_time`. |
| **3** | **Sao chép và đổi tên tệp thực thi `.exe`** *(VD: `notepad.exe` $\rightarrow$ `game_vui.exe`)* | File System / Application Layer | `AppController` không chỉ so khớp tên tiến trình (`app_blacklist`) mà còn lấy đường dẫn thực thi `proc.exe()`, tính **mã băm SHA-256** (`_get_exe_sha256` kèm cache `(norm_path, mtime)` tránh tốn CPU/IO) và đối chiếu `app_blacklist_sha256`. Nếu khớp -> đóng tiến trình và báo rõ lý do SHA-256. | `ogk-agent/service/app_controller.py`<br>`ogk-server/api/policy.py` | **Chặn hiệu quả 100%** đối với hành vi sao chép/đổi tên tệp (đã kiểm chứng tự động ở Test 11).<br>*Giới hạn:* Nếu tệp bị biên dịch lại hoặc chèn thêm byte rác (padding) làm đổi mã SHA-256, hoặc chạy ứng dụng nền web trong trình duyệt, bộ lọc hash tệp sẽ không nhận diện được. |
| **4** | **Sửa hoặc xóa tệp SQLite cục bộ `agent_cache.db` / `agent_config.json`** | Storage / NTFS Permission & Integrity | Phòng thủ **2 lớp độc lập**:<br>1. **NTFS ACL (`set_acl.ps1`):** Tắt kế thừa trên `C:\ProgramData\OpenGuardKids`, chỉ cấp FullControl cho `SYSTEM` và `Administrators`, chặn hoàn toàn quyền Modify/Write/Delete của nhóm `Users` đối với `agent_cache.db` và `agent_config.json`.<br>2. **Toàn vẹn mật mã (HMAC-SHA256):** Mọi gói Policy đều đính kèm chữ ký `hmac_signature`; nếu tệp cache bị chỉnh sửa trái phép, `PolicyEnforcer.verify_policy_signature()` lập tức phát hiện và từ chối nạp. | `ogk-agent/installer/set_acl.ps1`<br>`ogk-agent/service/policy_enforcer.py`<br>`ogk-server/api/policy.py` | **Chặn hiệu quả 100%** đối với Standard User và chống sửa nội dung gói tin.<br>*Giới hạn:* Nếu trẻ có quyền Administrator cục bộ và xóa toàn bộ thư mục dữ liệu rồi ngắt mạng, Agent chỉ nạp lại được chính sách sau khi kết nối lại Server. |
| **5** | **Ngắt kết nối mạng (rút cáp LAN / tắt Wi-Fi)** để né đồng bộ & né lệnh khóa | Network Layer | Agent thiết kế theo mô hình **Offline-First**: toàn bộ Policy (hạn mức, lịch cấm, blacklist app/SHA-256) được lưu trong `agent_cache.db` và thực thi liên tục mỗi 2 giây ngay cả khi không có Internet; sự kiện vi phạm dồn vào `offline_events_queue` kèm `idempotency_key` (UUID4) và tự đồng bộ bù ngay khi có mạng trở lại. | `ogk-agent/service/local_cache.py`<br>`ogk-agent/service/policy_enforcer.py`<br>`ogk-agent/service/sync_client.py` | **Chặn hiệu quả** hành vi ngắt mạng để câu giờ sử dụng máy offline.<br>*Giới hạn:* Lệnh khóa khẩn cấp tức thời (`LOCK_NOW` qua WebSocket) chỉ thực thi được khi máy có kết nối mạng tới OGK-Server; tuy nhiên hạn mức ngày và lịch cấm đã tải trước vẫn hoạt động bình thường. |
| **6** | **Bật DNS-over-HTTPS (DoH), đổi DNS tĩnh hoặc dùng VPN ngoài** để vượt `LocalDNSProxy` | Application / Network Layer (UDP/53 vs. TCP/443) | • Chặn toàn bộ danh sách máy chủ DoH phổ biến trong nhóm `doh_endpoints` (`dns.google`, `cloudflare-dns.com`, `mozilla.cloudflare-dns.com`, `dns.quad9.net`, ...).<br>• Trả mã `NXDOMAIN` cho tên miền canary trình duyệt (`use-application-dns.net`, `mask.icloud.com`) để trình duyệt tự hạ cấp về DNS hệ thống.<br>• Cưỡng chế SafeSearch bằng bản ghi IP chuẩn (`216.239.38.120` cho Google, `204.79.197.220` cho Bing). | `ogk-agent/service/dns_proxy.py`<br>`shared/domain_categories_200.json` | **Chặn tốt** cấu hình DoH mặc định của trình duyệt phổ thông.<br>*Giới hạn trung thực:* Do Agent chạy ở tầng User-space (không cài WFP kernel driver hay firewall chặn toàn bộ IP cổng 443/853), nếu người dùng truy cập trực tiếp bằng địa chỉ IP DoH hardcode hoặc cài VPN mã hóa riêng, gói tin sẽ không đi qua `127.0.0.1:53`. Cần kết hợp chính sách Group Policy/Router gia đình ở môi trường triển khai nâng cao. |
| **7** | **Tắt biểu tượng Tray UI hoặc gửi gói tin giả tới cổng IPC `127.0.0.1:49152`** | Inter-Process Communication (IPC) | • Mọi yêu cầu IPC tới `127.0.0.1:49152` bắt buộc đính kèm **`Local Token` ngẫu nhiên 192-bit** được so sánh bằng hàm hằng thời gian `hmac.compare_digest` (từ chối ngay bằng `"Invalid IPC Token"` nếu sai).<br>• `set_acl.ps1` đặt `ipc_token.txt` chỉ đọc (`Users:R`), không thể ghi đè.<br>• **Cơ chế Anti-Stalkerware (F5):** Nếu Tray UI mất nhịp tim quá ngưỡng cho phép, Service tạm ngừng cưỡng chế thay vì âm thầm chạy ẩn, đồng thời ghi log cảnh báo minh bạch. | `ogk-agent/service/ipc_server.py`<br>`ogk-agent/tray_ui/main_tray.py`<br>`ogk-agent/installer/set_acl.ps1` | **Ngăn hoàn toàn** gói tin IPC giả mạo thiếu token và đảm bảo triệt để chống biến tướng thành stalkerware.<br>*Giới hạn trung thực:* Đây là đánh đổi thiết kế có chủ đích (Security vs. Anti-Stalkerware): nếu trẻ cố tình tắt Tray UI bằng Task Manager thì Service sẽ tạm dừng chặn để tuân thủ F5, nhưng hành vi mất kết nối Tray UI sẽ bị ghi nhận để phụ huynh và trẻ trao đổi trực tiếp thay vì giấu ngầm tiến trình. |

---

## MỤC M5: THIẾT KẾ & KIỂM CHỨNG 3 KỊCH BẢN CHỊU LỖI (FAULT TOLERANCE & RESILIENCE)

Một hệ thống quản lý gia đình triển khai trên máy tính cá nhân và mạng Wi-Fi hộ gia đình thường xuyên gặp tình trạng mất mạng đột ngột, khởi động lại máy, tiến trình bị dừng hoặc máy chủ tạm ngừng bảo trì. OpenGuard Kids được thiết kế để chịu lỗi an toàn trong **3 kịch bản trọng yếu**:

```mermaid
flowchart TD
    S1["Kịch bản 1: Mất mạng / Server sập tạm thời"] --> R1["Agent chạy bằng SQLite Cache\n+ Store-and-Forward (idempotency_key)\n+ WS Exponential Backoff (2s -> 30s)"]
    S2["Kịch bản 2: Service bị tắt đột ngột / Crash"] --> R2["Windows SCM tự restart sau 5 giây\n+ Khôi phục daily_usage_state & Policy HMAC\n(Không reset giờ đã dùng về 0)"]
    S3["Kịch bản 3: Mất Server > 7 ngày hoặc DNS lỗi"] --> R3["Fail-Open hạn mức mặc định 120p/180p\n+ Giữ miễn chặn NT6\n+ DNS Failover 8.8.8.8 -> 1.1.1.1 & cổng 5353"]
```

### Kịch bản 1: Đứt kết nối mạng LAN/Wi-Fi hoặc OGK-Server tạm thời ngừng hoạt động (Offline Resilience)

1. **Nguyên nhân sự cố:** Wi-Fi gia đình mất tín hiệu, router khởi động lại, trẻ rút cáp mạng hoặc máy chủ phụ huynh tắt tạm thời.
2. **Hành vi chịu lỗi của hệ thống:**
   - **Thực thi chính sách không gián đoạn:** `PolicyEnforcer` đọc bản sao chính sách đã ký HMAC từ bảng `cached_policy` trong `agent_cache.db`, tiếp tục đếm giờ, khóa màn hình khi hết quota (sau 60 giây ân hạn), chặn ứng dụng và lọc DNS cục bộ bình thường.
   - **Hàng đợi lưu tạm & đồng bộ bù chống trùng (Store-and-Forward + Idempotency):**
     - Mọi sự kiện vi phạm (`APP_BLOCKED`, `WEB_BLOCKED`, `QUOTA_EXCEEDED`, `CLOCK_TAMPERED`) đều được gắn `idempotency_key = str(uuid.uuid4())` và lưu vào bảng `offline_events_queue` (`local_cache.py`).
     - Trong `sync_client.py::send_heartbeat_once()`, Agent đọc lô tối đa 50 sự kiện bằng `pop_pending_events(limit=50)` (chưa xóa ngay). Nếu gặp `httpx.RequestError` hoặc HTTP khác `200`, các sự kiện được **giữ nguyên trong SQLite** để thử lại ở chu kỳ 60 giây tiếp theo.
     - Chỉ khi Server trả về `HTTP 200 OK`, Agent mới gọi `delete_events_by_ids(sent_ids)`. Ở phía Server (`api/events.py`), cột `events.idempotency_key` có ràng buộc `UNIQUE` và kiểm tra chống trùng trước khi chèn (`with db.begin_nested()`), đảm bảo dù mạng đứt ngay lúc nhận phản hồi và Agent gửi lại cùng lô sự kiện, DB trung tâm **không bao giờ lưu trùng bản ghi**.
   - **Tự kết nối lại WebSocket có Exponential Backoff:** Trong `sync_client.py::listen_websocket_commands()`, khi kết nối `wss://` bị ngắt, vòng lặp tự động chờ theo cấp số nhân (`2s -> 4s -> 8s -> 16s -> tối đa 30s`) rồi kết nối lại mà không làm bão kết nối (connection storm) khi Server khởi động lại; ngay khi nối thành công, `backoff` được đặt lại về `2s`.
3. **Bằng chứng kiểm chứng:** Đã kiểm thử tự động tại `tests/test_stage3_sync.py` (**Test 14**: gửi trùng gói Heartbeat có cùng `idempotency_key` hai lần liên tiếp $\rightarrow$ Server chỉ lưu đúng 1 bản ghi) và `ogk-agent/test_stage2_local.py` (**Test 4**: kiểm tra `pop_pending_events` không xóa cho đến khi gọi `delete_events_by_ids`).

---

### Kịch bản 2: Tiến trình OGK-Agent Service bị dừng đột ngột, Crash hoặc Máy tính khởi động lại

1. **Nguyên nhân sự cố:** Lỗi ngoại lệ bất ngờ, tắt nóng nguồn điện, khởi động lại Windows giữa ngày học, hoặc tiến trình bị kết thúc đột ngột.
2. **Hành vi chịu lỗi của hệ thống:**
   - **Tự phục hồi dịch vụ trong 5 giây (Windows SCM Self-Healing):** Script `ogk-agent/installer/install_service.bat` cấu hình Service Control Manager:
     ```bat
     sc.exe failure OGKAgentService reset= 60 actions= restart/5000/restart/5000/restart/5000
     sc.exe failureflag OGKAgentService 1
     ```
     Khi tiến trình dịch vụ dừng bất thường ở bất kỳ lần lỗi nào (lần 1, 2, 3 trong cửa sổ 60 giây), Windows tự động khởi động lại `OGKAgentService` sau đúng **5.000 ms (5 giây)**; cờ `failureflag = 1` đảm bảo kích hoạt phục hồi ngay cả khi dịch vụ thoát bằng mã lỗi khác 0.
   - **Bảo toàn trạng thái thời gian sử dụng (Crash-Safe Persistence):**
     - `LocalCacheDB` bật chế độ **`PRAGMA journal_mode=WAL;`** giúp ghi giao dịch SQLite an toàn, tránh hỏng tệp DB khi mất điện đột ngột.
     - Trong mỗi chu kỳ 2 giây của `PolicyEnforcer.enforce_cycle()` và trong hàm `OGKServiceRunner.stop()`, tổng số giây đã dùng của ngày hôm nay được lưu bền vững vào bảng `daily_usage_state(date_str, used_seconds)`.
     - Khi Service khởi động lại (`win_service.py::initialize_components()`), `ScreenTimeCounter` nạp lại chính xác `used_seconds_initial = local_cache.load_daily_usage(today_str)`, ngăn chặn hoàn toàn việc bộ đếm bị reset về 0.
     - Song song đó, `PolicyEnforcer._load_initial_policy()` đọc lại `cached_policy` và kiểm tra lại chữ ký toàn vẹn HMAC-SHA256 trước khi tiếp tục thực thi.
3. **Bằng chứng kiểm chứng:** Đã kiểm thử tự động tại `ogk-agent/test_stage2_local.py` (**Test 4**: giả lập tắt/bật lại tiến trình sau 10 giây sử dụng $\rightarrow$ nạp lại đúng 10 giây và tiếp tục cộng lên 15 giây) và `tests/test_stage5_minh.py` (kiểm tra cấu trúc lệnh SCM recovery trong `install_service.bat` và quy trình tắt SCM trước khi gỡ hợp pháp trong `uninstall_cli.py`).

---

### Kịch bản 3: Mất liên lạc Server kéo dài > 7 ngày (Fail-Open an toàn) & Sự cố DNS Upstream / Cổng 53

1. **Nguyên nhân sự cố:**
   - **(3a)** Phụ huynh đổi điện thoại/hỏng máy chủ/quên mật khẩu khiến máy trẻ mất kết nối với OGK-Server nhiều ngày liên tiếp trong khi máy đang ở trạng thái khóa khẩn cấp hoặc lịch cấm khắt khe.
   - **(3b)** Máy chủ DNS gốc `8.8.8.8` gặp sự cố mạng hoặc cổng `UDP 53` trên máy Windows đang bị tiến trình khác chiếm dụng.
2. **Hành vi chịu lỗi của hệ thống:**
   - **Chế độ an toàn `FAIL_OPEN_WITH_DEFAULT_QUOTA` sau $N = 7$ ngày (F4):**
     - `PolicyEnforcer.is_policy_expired()` so sánh thời điểm hiện tại với mốc đồng bộ cuối cùng `last_server_sync_at`.
     - Nếu khoảng thời gian ngoại tuyến vượt quá **7 ngày** ($> 7 \times 86400$ giây), hệ thống chủ động kích hoạt **Fail-Open có kiểm soát**:
       - Gỡ bỏ lệnh khóa khẩn cấp (`is_emergency_locked`), lịch cấm cũ và danh sách chặn ứng dụng cũ để **trẻ không bao giờ bị "giam chết" máy tính học tập vĩnh viễn**.
       - Vẫn duy trì hạn mức sử dụng lành mạnh mặc định (**120 phút ngày thường / 180 phút cuối tuần**) và giữ nguyên danh sách miễn chặn vĩnh viễn **NT6** (`tongdai111.vn`, `*.edu.vn`, `*.gov.vn`).
       - Ngay khi Server hoạt động trở lại và đồng bộ thành công Heartbeat, cờ fail-open tự động tắt và chính sách mới từ phụ huynh có hiệu lực trở lại.
   - **Dự phòng DNS Upstream & Dự phòng cổng lắng nghe (`LocalDNSProxy`):**
     - Khi chuyển tiếp truy vấn hợp lệ, `dns_proxy.py` gửi tới Upstream chính (`8.8.8.8:53`, timeout 3 giây); nếu timeout hoặc lỗi socket, tự động chuyển dự phòng sang **`1.1.1.1:53`** (Cloudflare DNS) để không làm gián đoạn việc học trực tuyến của trẻ.
     - Nếu tiến trình chạy không đủ quyền bind cổng đặc quyền `UDP 53` (hoặc cổng 53 đã bị chiếm), `LocalDNSProxy.start_background()` tự động hạ cấp an toàn sang cổng dự phòng **`UDP 5353`** kèm cảnh báo rõ ràng trong log thay vì làm sập toàn bộ Service.
3. **Bằng chứng kiểm chứng:** Đã kiểm thử tự động tại `tests/test_stage3_sync.py` (**Test 10**: giả lập mất kết nối 8 ngày trên chính sách đang bị `is_emergency_locked=True` và hạn mức 15 phút $\rightarrow$ `is_policy_expired() == True`, tự chuyển về hạn mức mặc định 120p/180p; **Test 15**: xác nhận NT6 allowlist luôn mở `tongdai111.vn`, `hcmus.edu.vn`, `moet.gov.vn`).
