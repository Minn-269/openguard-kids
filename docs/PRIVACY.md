# Chính Sách Quyền Riêng Tư & Minh Bạch Dữ Liệu — OpenGuard Kids (OGK)

> **Triết lý cốt lõi:** *"Công cụ đồng hành cùng con, không phải phần mềm theo dõi lén"*  
> **Phụ trách biên soạn:** Văn Quân — Nhóm Đồ án OpenGuard Kids (Văn Quân, Quang Minh, Minh Nhật)  
> **Đối chiếu đề bài:** Mục 2 (`NT1`–`NT6`), Mục 5 (`F3`, `F5`) và Mục 8 (`docs/PRIVACY.md` — Trang 8 & Trang 11 PDF)

---

## 1. Căn Cứ Pháp Lý & Nguyên Tắc Tối Thiểu Hóa Dữ Liệu (Data Minimisation)

OpenGuard Kids được thiết kế tuân thủ nghiêm ngặt khung pháp lý Việt Nam về bảo vệ trẻ em và bảo vệ dữ liệu cá nhân trên không gian mạng:

1. **Luật Trẻ em năm 2016 (Luật số 102/2016/QH13):**
   - **Điều 21 (Quyền bí mật đời sống riêng tư):** Trẻ em có quyền bất khả xâm phạm về đời sống riêng tư, bí mật cá nhân và bí mật gia đình vì lợi ích tốt nhất của trẻ em.
   - **Điều 54 (Trách nhiệm bảo vệ trẻ em trên môi trường mạng):** Cha mẹ, giáo viên và nhà phát triển phần mềm có trách nhiệm hướng dẫn, bảo vệ trẻ khỏi nội dung độc hại đồng thời tôn trọng tiếng nói của trẻ.
2. **Nghị định 13/2023/NĐ-CP về Bảo vệ dữ liệu cá nhân (Điều 20 — Xử lý dữ liệu cá nhân của trẻ em):**
   - Mọi hoạt động xử lý dữ liệu của trẻ từ 7 tuổi trở lên đều phải hướng tới lợi ích tốt nhất của trẻ, minh bạch với trẻ và có sự đồng ý rõ ràng của cha mẹ/người giám hộ hợp pháp.
   - Trong OpenGuard Kids, bước **Phụ huynh chủ động sinh mã ghép đôi 8 ký tự (hạn 10 phút) và ghép nối trực tiếp trên máy tính của trẻ** chính là mốc kỹ thuật ghi nhận sự đồng ý hợp pháp của cha mẹ (lưu vết không thể chối bỏ trong `audit_logs`).
3. **Nguyên tắc loại bỏ trường dữ liệu thừa (F3 — Trang 8 PDF):**
   - Mọi trường dữ liệu xuất hiện trong cơ sở dữ liệu trung tâm (`ogk_central.db`), bộ đệm cục bộ (`agent_cache.db`) và giao thức truyền tin đều được kiểm tra mục đích sử dụng cụ thể tại Bảng 2 dưới đây. **Bất kỳ trường nào không giải thích được mục đích bảo vệ/đồng hành đều bị loại bỏ hoàn toàn khỏi lược đồ.**

---

## 2. Bảng Ánh Xạ Toàn Bộ Trường Dữ Liệu Hệ Thống

Bảng dưới đây liệt kê đầy đủ từng trường dữ liệu được lưu trữ trong OpenGuard Kids, mục đích sử dụng, thời hạn lưu trữ và phân quyền người được xem (`parent`, `child-view`, `admin`):

| Nhóm / Bảng lưu trữ | Trường dữ liệu | Mô tả giá trị lưu trữ | Mục đích sử dụng cụ thể | Thời hạn lưu trữ | Ai xem được |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **`parents`**<br>*(Tài khoản phụ huynh)* | `id`, `username`, `full_name`, `created_at` | Định danh và tên hiển thị của phụ huynh | Xác thực chủ sở hữu hợp pháp của hồ sơ gia đình; hiển thị tên người đặt luật cho trẻ biết (`NT4`). | Đến khi phụ huynh xóa tài khoản | Chính `parent` đó, `admin` |
| **`parents`** | `password_hash` | Chuỗi băm mật khẩu một chiều bằng thuật toán **`scrypt`** kèm salt ngẫu nhiên | Xác thực đăng nhập Web Dashboard và xác nhận mật khẩu khi gỡ cài đặt Agent hợp pháp (`F4`, `F5`). Không ai (kể cả `admin`) đọc được mật khẩu gốc. | Đến khi đổi mật khẩu hoặc xóa tài khoản | **Không ai xem được bản rõ** (chỉ so khớp băm nội bộ) |
| **`devices`**<br>*(Hồ sơ trẻ & Thiết bị)* | `id`, `parent_id`, `child_id`, `child_name`, `age_group` | Mã thiết bị, mã hồ sơ trẻ (`1:n:m`), tên gọi ở nhà của trẻ, nhóm tuổi (`6-11`, `12-15`) | Hỗ trợ mô hình `1 phụ huynh : n trẻ : m thiết bị`; áp dụng chính sách mặc định phù hợp độ tuổi (`F2`, `F4`). | Đến khi phụ huynh gỡ thiết bị | Chính `parent` sở hữu, `child-view` (máy đó), `admin` |
| **`devices`** | `device_name`, `device_fingerprint` | Tên máy tính (VD: `Laptop-HocTap`) và mã băm định danh phần cứng một chiều | Phân biệt nhiều máy tính trong gia đình; ràng buộc cặp token thiết bị chống sao chép trái phép sang máy khác (`F5`). | Đến khi gỡ thiết bị | Chính `parent` sở hữu, `child-view` (máy đó) |
| **`devices`** | `enrollment_code`, `enrollment_expires_at`, `is_enrolled` | Mã ghép đôi 8 ký tự tự hết hạn sau **10 phút** | Ghép nối an toàn lần đầu và ghi nhận sự đồng ý của phụ huynh; mã tự xóa sau khi ghép nối thành công (`Mục 4.3`). | Tối đa **10 phút** (xóa ngay khi ghép đôi xong) | Chính `parent` sở hữu |
| **`devices`** | `agent_token_hash`, `refresh_token_hash`, `access_token_expires_at` | Mã băm của Access Token (hạn 15 phút) và Refresh Token thiết bị; trên máy trẻ lưu mã hóa **AES-GCM / Windows DPAPI** | Xác thực kênh Heartbeat HTTPS và kênh lệnh khẩn WebSocket giữa Agent và Server; thu hồi ngay lập tức khi gỡ thiết bị (`F5`). | Hết hạn sau **15 phút** (Access) hoặc thu hồi ngay khi gỡ thiết bị | **Không ai xem được bản rõ** |
| **`devices`** | `used_minutes_today`, `last_heartbeat_at` | Tổng số phút sử dụng thực tế trong ngày hiện tại và dấu thời gian nhịp tim gần nhất | Đồng bộ đồng hồ đếm ngược giữa máy trẻ và điện thoại phụ huynh; hiển thị trạng thái kết nối trực tuyến/ngoại tuyến. | Reset bộ đếm mỗi ngày mới (`00:00`) | Chính `parent` sở hữu, `child-view` (máy đó) |
| **`policies`**<br>*(Chính sách quản lý)* | `version`, `weekday_quota_minutes`, `weekend_quota_minutes`, `bonus_minutes_today`, `is_emergency_locked` | Phiên bản chính sách, hạn mức phút ngày thường/cuối tuần, phút thưởng cộng thêm, cờ khóa khẩn cấp | Thực thi quản lý thời gian sử dụng (`F1`), thưởng giờ học tập và khóa/mở khóa từ xa (`F4`). | Lưu bản hiện hành đến khi cập nhật mới | Chính `parent` sở hữu, `child-view` (cùng xem trên màn hình minh bạch `NT1`/`NT5`) |
| **`policies`** | `blocked_hours_json`, `app_blacklist_json`, `app_whitelist_json`, `app_blacklist_sha256_json`, `dns_blacklist_json`, `web_filter_json`, `safe_search_enabled` | Khung giờ nghỉ ngơi, danh sách tên `.exe` + mã băm SHA-256, danh sách tên miền giới hạn và cờ bật SafeSearch | Kiểm soát khung giờ học/ngủ (`F1`), chặn ứng dụng đổi tên qua SHA-256 và lọc tên miền không phù hợp độ tuổi (`F2`). | Lưu bản hiện hành đến khi cập nhật mới | Chính `parent` sở hữu, `child-view` (xem công khai theo `NT1`/`NT4`) |
| **`events`**<br>*(Siêu dữ liệu hoạt động — `NT2`, `F3`)* | `idempotency_key`, `device_id`, `child_id`, `policy_id`, `event_type`, `target_name`, `duration_seconds`, `reason`, `occurred_at` | Loại sự kiện (`app_start`, `app_stop`, `domain_query`, `blocked_app`, `blocked_domain`, `HEARTBEAT_USAGE`, `APP_BLOCKED`, `WEB_BLOCKED`, `WEB_WARNING`, `CLOCK_TAMPERED`, ...), **chỉ lưu tên `.exe` hoặc tên miền cấp 2/3** (không lưu URL đầy đủ), số giây và lý do | Tổng hợp biểu đồ thời lượng theo ngày/tuần, Top 10 ứng dụng, Top 10 tên miền và giải thích minh bạch lý do chặn cho cả cha mẹ và con (`NT2`, `NT4`, `NT5`, `F3`). | **Tối đa 90 ngày** (tự động dọn sạch trong luồng `POST /events/heartbeat` + xóa tức thời trên cả Server & Agent khi bấm nút *"Xóa toàn bộ dữ liệu của con tôi"*) | Chính `parent` sở hữu và **`child-view` của đúng thiết bị đó (`NT5`)** |
| **`access_requests`**<br>*(Tiếng nói của trẻ — `NT3`)* | `device_id`, `request_type`, `requested_minutes`, `target_name`, `child_reason`, `status`, `parent_note`, `created_at`, `resolved_at` | Yêu cầu *"Xin thêm giờ"* hoặc *"Em nghĩ trang/ứng dụng này bị chặn nhầm"*, lý do của trẻ và lời nhắn phản hồi của bố mẹ | Đảm bảo đối thoại hai chiều tôn trọng trẻ (`NT3`): trẻ trình bày lý do chính đáng, bố mẹ phê duyệt hoặc giải thích rõ ràng. | **Tối đa 90 ngày** (xóa ngay khi phụ huynh bấm nút Xóa dữ liệu hoặc gỡ thiết bị) | Chính `parent` sở hữu và **`child-view` của đúng thiết bị đó** |
| **`audit_logs`**<br>*(Nhật ký kiểm toán — `F4`, `NT5`)* | `device_id`, `actor`, `action`, `details`, `ip_address`, `old_value`, `new_value`, `created_at` | Ai thao tác, hành động gì, từ địa chỉ IP nào, giá trị cấu hình trước và sau khi sửa | Chống lạm quyền, truy vết bảo mật và thực thi **Minh bạch hai chiều (`NT5`)**: trẻ xem được đầy đủ lịch sử bố mẹ thay đổi quy tắc lúc nào. | **90 ngày** theo vòng đời kiểm toán hệ thống | Chính `parent` sở hữu, **`child-view` của đúng thiết bị đó (`NT5`)**, `admin` |
| **SQLite cục bộ (`agent_cache.db`)** | `cached_policy`, `offline_events_queue`, `daily_usage_state` | Bản sao chính sách có chữ ký HMAC-SHA256, hàng đợi sự kiện khi mất mạng và số giây đã dùng hôm nay | Duy trì hoạt động khi đứt mạng Wi-Fi/LAN và đồng bộ bù không trùng lặp. Bảo vệ bằng NTFS ACL chỉ `SYSTEM` và `Administrators` được ghi. | Hàng đợi sự kiện **xóa ngay sau khi gửi thành công lên Server** hoặc khi nhận lệnh `PURGE_CACHE` | Tiến trình Agent & giao diện minh bạch trên máy trẻ |

---

## 3. Cam Kết Tuyệt Đối: Những Dữ Liệu OpenGuard Kids KHÔNG BAO GIỜ Thu Thập

Theo **Nguyên tắc NT2 (Tối thiểu dữ liệu)** và **Danh mục Cấm bắt buộc (Trang 3 PDF)**, OpenGuard Kids cam kết ở cấp độ kiến trúc mã nguồn **TUYỆT ĐỐI KHÔNG** hiện thực và không lưu trữ các thông tin sau:

- ❌ **Không chụp ảnh màn hình (No Screenshots) / Không quay video màn hình / Không bật Webcam hoặc Micro.**
- ❌ **Không ghi nhận phím gõ (No Keylogger) / Không đọc bộ nhớ tạm (Clipboard).**
- ❌ **Không lưu đường dẫn URL đầy đủ hoặc từ khóa tìm kiếm** *(Ví dụ: nếu trẻ xem bài giảng `https://vi.wikipedia.org/wiki/Hệ_Mặt_Trời`, hệ thống chỉ biết tên miền `wikipedia.org`, tuyệt đối không lưu đường dẫn phía sau dấu `/`)*.
- ❌ **Không đọc tiêu đề cửa sổ (Window Title), không đọc nội dung tin nhắn, email, tài liệu học tập hay tệp cá nhân trên máy.**
- ❌ **Không có chế độ chạy ẩn (No Stealth Mode / Anti-Stalkerware):** Biểu tượng khiên xanh luôn hiển thị công khai ở khay hệ thống; nếu giao diện minh bạch không thể hiển thị quá ngưỡng thời gian quy định, dịch vụ tự động tạm dừng cưỡng chế thay vì âm thầm theo dõi ngầm (`F5`).
- **Phân giải DNS và tải danh sách** — Máy chủ DNS nhận tên miền cần phân giải qua UDP. Khi bật bộ lọc gia đình, các truy vấn cần lọc được chuyển đến Cloudflare Families. Các ngoại lệ dùng DNS thông thường. Khi bật tự cập nhật, Agent tải danh sách HaGeZi từ jsDelivr qua HTTPS. CDN có thể thấy địa chỉ IP và tên tệp được yêu cầu. Agent không gửi lịch sử, danh tính trẻ hoặc nội dung trang cho CDN hay dịch vụ AI. Mô hình phân loại chạy trên máy. Xem [Bảo vệ web thông minh](../README.md#bảo-vệ-web-thông-minh).

---

## 4. Cơ Chế Tự Động Xóa Sau 90 Ngày & Quyền Xóa Tức Thời 2 Đầu

1. **Tác vụ tự động dọn dẹp 90 ngày (`ogk-server/api/events.py`):** Trong mỗi chu kỳ nhận nhịp tim định kỳ `POST /events/heartbeat` (60 giây/lần), máy chủ tự động tính mốc cắt `EVENT_RETENTION_DAYS = 90` và xóa vĩnh viễn mọi bản ghi trong bảng `events` có `occurred_at` cũ hơn **90 ngày**.
2. **Nút *"Xóa toàn bộ dữ liệu của con tôi"* (`DELETE /events/{device_id}/purge`):** Khi phụ huynh kích hoạt chức năng này trên Dashboard:
   - Máy chủ xóa sạch toàn bộ lịch sử sự kiện của thiết bị trong `ogk_central.db`.
   - Đồng thời máy chủ đẩy lệnh tức thời **`PURGE_CACHE`** qua WebSocket xuống máy tính của trẻ để xóa sạch luôn hàng đợi sự kiện và lịch sử chặn tạm trong `agent_cache.db`.
   - Hành động xóa được ghi nhận minh bạch vào Nhật ký kiểm toán (`PURGE_EVENTS`).

---

## 5. Phiên Bản Dành Riêng Cho Các Em Đọc (Dành Cho Học Sinh Tiểu Học) 🌟

> **Chào em! 👋 Đây là lời hứa của ứng dụng Khiên Xanh OpenGuard Kids dành cho riêng em:**
>
> ### 🛡️ 1. Ứng dụng này làm gì trên máy tính của em?
> Khiên Xanh giống như một chiếc **đồng hồ báo thức học tập** giúp bố mẹ và em cùng giữ gìn đôi mắt khỏe mạnh và tránh xa các trang web xấu trên mạng. Khi ứng dụng đang chạy, em sẽ **luôn nhìn thấy biểu tượng chiếc khiên nhỏ ở góc dưới bên phải màn hình** — ứng dụng không bao giờ trốn hay chạy lén sau lưng em đâu!
>
> ### 📋 2. Ứng dụng biết những gì về em?
> Ứng dụng **chỉ ghi lại 3 điều rất nhỏ** để báo cáo cho cả em và bố mẹ cùng xem:
> - ⏱️ **Hôm nay em đã ngồi máy tính bao nhiêu phút** *(nếu em đứng dậy nghỉ ngơi quá 5 phút thì đồng hồ sẽ tự dừng, không tính nhầm giờ của em đâu nhé!)*.
> - 💻 **Tên phần mềm em mở** *(ví dụ: `scratch.exe`, `chrome.exe`)* hoặc **tên trang web chính** *(ví dụ: `khanacademy.org`, `tiktok.com`)*.
> - 🚫 **Số lần một trò chơi hay trang web bị tạm khóa** kèm theo lý do rõ ràng do bố hoặc mẹ đặt ra.
>
> ### 🤫 3. Những bí mật của em được tôn trọng 100%!
> Khiên Xanh **KHÔNG BAO GIỜ** làm những việc sau:
> - ❌ **Không chụp ảnh màn hình** máy tính của em.
> - ❌ **Không đọc tin nhắn, nhật ký, bài văn** hay những chữ em gõ trên bàn phím.
> - ❌ **Không biết em đang xem video cụ thể nào hay tìm câu hỏi gì**, chỉ biết tên trang web lớn bên ngoài mà thôi.
> - ❌ **Không bao giờ chặn đường dây trợ giúp trẻ em (`tongdai111.vn` — Tổng đài 111 miễn phí)** và các trang web trường học (`.edu.vn`).
>
> ### 🙋 4. Quyền của em khi dùng máy tính
> - **Em được xem giống hệt bố mẹ:** Bất cứ lúc nào em cũng có thể bấm vào biểu tượng Khiên Xanh rồi chọn **"Hôm nay em đã dùng gì?"** để xem biểu đồ của mình và xem bố mẹ đã thay đổi quy tắc giờ chơi lúc nào.
> - **Em có quyền lên tiếng:** Nếu em đang làm dở bài tập mà sắp hết giờ, hoặc nếu em thấy một trang học tập bị chặn nhầm, em hãy bấm nút **"Xin thêm 15 phút"** hoặc **"Em nghĩ trang này bị chặn nhầm"** để nhắn trực tiếp cho bố mẹ nhé!
> - **Dữ liệu không giữ mãi mãi:** Mọi lịch sử cũ quá 3 tháng (90 ngày) sẽ tự động biến mất, và bố mẹ cũng có nút xóa sạch toàn bộ lịch sử bất cứ khi nào gia đình mình muốn.
