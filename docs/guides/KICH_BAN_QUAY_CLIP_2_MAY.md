# Kịch Bản Quay Clip Demo 2 Máy Thật — OpenGuard Kids (Nộp Giảng Viên)

> **Phiên bản mã nguồn:** Commit `79bb266` (`origin/main`, đã tích hợp `WindowsDNSGuard --manage-dns`, Bộ lọc web 4 lớp thông minh, WebSocket `< 5s`, Minh bạch NT1–NT6).
> **Thời lượng chuẩn khuyến nghị:** **6 – 8 phút** (đủ 100% tiêu chí `F1`–`F5` và `NT1`–`NT6`, mạch lạc, không dư thừa).

---

## PHẦN 0 — CHUẨN BỊ TRƯỚC KHI BẤM QUAY (5 PHÚT, KHÔNG CẦN QUAY PHẦN NÀY)

### 1. Cách bố trí 2 máy & quay hình đẹp nhất
- **Đặt 2 laptop cạnh nhau** (Trái: **Máy 1 — Phụ huynh / Server**, Phải: **Máy 2 — Máy tính Windows của trẻ**).
- **Cách quay rõ nét nhất để thầy đọc được chữ:**
  - *Cách A (Khuyến nghị — Chuyên nghiệp nhất):* Quay màn hình từng máy bằng **OBS Studio** (hoặc `Win + Alt + R`), sau đó ghép **chia đôi màn hình (Split-Screen)** bằng CapCut/OBS lúc dựng — hoặc đặt thêm 1 góc nhỏ camera điện thoại quay đồng thời cả 2 máy để chứng minh 2 máy thật chạy song song thời gian thực.
  - *Cách B (Nhanh, 1 shot không cần dựng):* Dùng điện thoại đặt cố định trên giá đỡ quay ngang `1080p 60fps` thấy rõ đồng thời cả 2 màn hình, chỉnh độ phóng trình duyệt (`Ctrl +`) lên `110–125%` để chữ và biểu đồ cực dễ đọc.
- **Mạng kết nối:** Cả 2 máy bắt chung **1 mạng Hotspot** (không dùng Wi-Fi thư viện để tránh Client Isolation). Giả sử IP Máy 1 trên Hotspot là `172.20.10.3` *(kiểm tra lại bằng `ipconfig` nếu đổi mạng)*.

### 2. Đồng bộ code mới nhất trên cả 2 máy
- **Trên Máy 1 (đã kéo sẵn `79bb266`):**
  ```powershell
  cd "D:\Dồ án học tập 2627 HK1\openguard-kids"
  git pull origin main
  ```
  Mở Firewall cổng `8443` (PowerShell **Administrator**, chỉ cần chạy 1 lần):
  ```powershell
  New-NetFirewallRule -DisplayName "OpenGuard Kids Server 8443" -Direction Inbound -Protocol TCP -LocalPort 8443 -Profile Any -Action Allow -ErrorAction SilentlyContinue
  ```
  Khởi chạy `OGK-Server` HTTPS trên `0.0.0.0:8443`:
  ```powershell
  cd "D:\Dồ án học tập 2627 HK1\openguard-kids\ogk-server"
  $env:OGK_HOST = "0.0.0.0"
  $env:OGK_PORT = "8443"
  $env:OGK_JWT_SECRET = "ogk_lab_demo_shared_hmac_secret_2026_secure_key_384bit"
  python seed.py
  python main.py
  ```
- **Trên Máy 2 (Máy Con Windows):**
  ```powershell
  # Tải code mới nhất từ GitHub
  git clone https://github.com/Minn-269/openguard-kids.git
  cd openguard-kids
  # (Nếu đã clone từ trước thì chỉ cần: git pull origin main)

  # Cài thư viện cho OGK-Agent (chỉ cần chạy 1 lần đầu)
  python -m venv .venv
  .\.venv\Scripts\Activate.ps1
  pip install -r ogk-agent/requirements.txt
  ```
  - **Copy file `certs/server.crt`** từ Máy 1 sang `openguard-kids\certs\server.crt` trên Máy 2.
  - Kiểm tra mạng thông sang Máy 1:
    ```powershell
    Test-NetConnection 172.20.10.3 -Port 8443
    ```
    *(Bắt buộc thấy `TcpTestSucceeded : True` mới bắt đầu quay!)*
  - Trên Chrome của Máy 2: vào `chrome://settings/security` → **tắt tạm "Use secure DNS"** để Chrome dùng DNS hệ thống `127.0.0.1` khi quay cảnh chặn web.

---

## PHẦN 1 — KỊCH BẢN QUAY CHI TIẾT TỪNG CẢNH (8 CẢNH · ~7 PHÚT)

### CẢNH 1 — Giới thiệu & Đăng nhập Phụ huynh (`0:00 – 0:45`)
- **Màn hình hiển thị:** Máy 1 mở `https://127.0.0.1:8443/login` (hoặc `https://172.20.10.3:8443/login`).
- **Thao tác:**
  1. Chỉ nhanh sang cột trái trang `/login` có 4 cam kết minh bạch `NT1`, `NT2`, `NT3`, `NT6`.
  2. Bấm **Đăng nhập nhanh Demo** (`phuhuynh_demo`).
  3. Lướt nhanh màn hình **Tổng quan gia đình** (cho thấy mô hình `1 phụ huynh : n trẻ` với `Bé Minh` và `Bé An`).
- **Lời thuyết minh gợi ý:**
  > *"Chào thầy, đây là video demo thực tế trên 2 máy Windows của đồ án **OpenGuard Kids** — công cụ đồng hành quản lý thời gian và lọc web an toàn, tuân thủ 6 nguyên tắc minh bạch NT1–NT6, không theo dõi lén. Bên trái là Máy 1 đóng vai trò Server HTTPS và Web Dashboard Phụ huynh; bên phải là Máy 2 đóng vai trò máy tính Windows của trẻ."*

---

### CẢNH 2 — Ghép đôi thiết bị mới bằng mã 8 ký tự & Khởi chạy Agent + Tray (`0:45 – 1:45`)
- **Thao tác song song 2 máy:**
  1. **Máy 1 (Dashboard):** Bấm **Thêm thiết bị** → nhập tên con (VD: `Bé Nam`) & tên máy (`May-Con-Win11`) → bấm **Sinh mã 8 ký tự** → hiện mã 8 ký tự (hạn 10 phút).
  2. **Máy 2 (PowerShell Admin):** Chạy ghép đôi và bật `OGK-Agent` với cờ `--manage-dns`:
     ```powershell
     cd ogk-agent
     python installer/enroll_cli.py --server https://172.20.10.3:8443 --code <MA_8_KY_TU> --cert ../certs/server.crt
     $env:OGK_POLICY_HMAC_SECRET = "ogk_lab_demo_shared_hmac_secret_2026_secure_key_384bit"
     python service/win_service.py debug --manage-dns
     ```
     *(Mẹo an toàn khi quay thử trước: thêm `--dry-run` để khỏi bị khóa màn hình thật giữa chừng; lúc quay chính thức cảnh Khóa máy thì bỏ `--dry-run` để khóa Windows thật!)*
  3. **Máy 2 (PowerShell thường thứ 2):** Bật giao diện Khay hệ thống:
     ```powershell
     .\.venv\Scripts\Activate.ps1
     cd ogk-agent
     python tray_ui/main_tray.py
     ```
  4. **Máy 1:** Bấm `F5` → cho thầy thấy thiết bị `Bé Nam` vừa chuyển sang **Trực tuyến (chấm xanh)**; dưới góc phải Máy 2 hiện biểu tượng khiên OpenGuard Kids (chứng minh **NT1**).
- **Lời thuyết minh gợi ý:**
  > *"Quá trình ghép đôi dùng mã 8 ký tự dùng một lần có hạn 10 phút, cấp cặp Access/Refresh Token mã hóa AES-256-GCM + DPAPI. Khi chạy Agent kèm cờ `--manage-dns`, module `WindowsDNSGuard` tự động sao lưu DNS gốc và trỏ DNS sang Local DNS Proxy `127.0.0.1:53`. Đồng thời Tray UI hiển thị công khai trên khay hệ thống đúng nguyên tắc NT1."*

---

### CẢNH 3 — Thiết lập Chính sách & Chặn Website thật + Miễn chặn NT6 (`1:45 – 3:00`)
- **Thao tác:**
  1. **Máy 1:** Vào mục **Chính sách** → chọn thiết bị `Bé Nam` → lướt nhanh 5 phần:
     - `01` Hạn mức ngày thường / cuối tuần.
     - `02` Lưới lịch nghỉ ngơi `7×48` (bấm thử preset *Giờ ngủ*).
     - `03` Kiểm soát ứng dụng `.exe` + SHA-256: nhập `notepad.exe` vào ô *Ứng dụng bị giới hạn*.
     - `04` & `05` Chặn web (`tiktok.com`, `facebook.com`) và **Bảo vệ web thông minh** (bấm *Dùng gợi ý* nếu muốn giới thiệu 4 lớp lọc Family DNS / HaGeZi / AI cục bộ).
     - Bấm **Lưu chính sách** → phiên bản tăng `v1 → v2` (ký HMAC-SHA256).
  2. **Máy 2 (sau 1–3 giây, log báo nhận Policy v2 qua WebSocket):**
     - Mở Chrome vào **`https://tiktok.com`** → **BỊ CHẶN THẬT** (không thể truy cập), đồng thời Tray UI hiện thông báo lý do minh bạch (**NT4**).
     - (Tuỳ chọn cho điểm cộng kỹ thuật) Gõ nhanh `nslookup tiktok.com 127.0.0.1` → hiện `0.0.0.0`.
     - Mở tab mới vào **`https://hcmus.edu.vn`** hoặc **`https://tongdai111.vn`** → **VÀO BÌNH THƯỜNG** dù có bật lọc (chứng minh **NT6 — Miễn chặn vĩnh viễn cổng trường học & Tổng đài 111**).
- **Lời thuyết minh gợi ý:**
  > *"Chính sách được ký HMAC-SHA256 và đẩy ngay xuống Máy 2 dưới 5 giây. Trang `tiktok.com` bị DNS Proxy chặn thật ở mức hệ thống, trong khi cổng trường `hcmus.edu.vn` và Tổng đài trẻ em `tongdai111.vn` luôn được miễn chặn vĩnh viễn theo nguyên tắc NT6."*

---

### CẢNH 4 — Chặn Ứng dụng `.exe` thật (`3:00 – 3:45`)
- **Thao tác:**
  1. **Máy 2:** Mở ứng dụng **Notepad** (`notepad.exe`) từ Start Menu.
  2. Trong vòng `2 giây`, `OGK-Agent` tự động đóng Notepad và bật thông báo trên Tray UI giải thích rõ lý do ứng dụng bị giới hạn (**NT4**).
  3. Mở ứng dụng học tập không bị cấm (VD: Calculator hoặc VS Code) → chạy bình thường.
- **Lời thuyết minh gợi ý:**
  > *"Với kiểm soát ứng dụng F1, Agent quét tiến trình theo cả tên tệp `.exe` lẫn mã băm SHA-256 để chống đổi tên tệp. Khi trẻ mở `notepad.exe` nằm trong danh sách giới hạn, tiến trình tự đóng trong 2 giây kèm thông báo minh bạch lý do."*

---

### CẢNH 5 — Lệnh thời gian thực WebSocket (`< 5s`): Thưởng +15 phút & Khóa máy khẩn cấp (`3:45 – 4:45`)
- **Thao tác song song 2 máy (Cảnh ăn điểm nhất!):**
  1. **Máy 1 (Dashboard):** Bấm **Thưởng +15 phút** trên thẻ `Bé Nam` → chỉ ngay sang **Máy 2**, trong `< 2 giây` Tray UI bật thông báo *"Bố/Mẹ thưởng thêm +15 phút cho con!"* và thời gian còn lại tăng ngay.
  2. **Máy 1 (Dashboard):** Bấm **Khóa máy ngay** → trong `< 2 giây`, **Máy 2 bị khóa màn hình Windows thật (`LockWorkStation`)**!
  3. Đăng nhập lại màn hình Windows Máy 2, sau đó bấm **Mở khóa máy** trên Máy 1 để tiếp tục cảnh 6.
- **Lời thuyết minh gợi ý:**
  > *"Nhờ kênh WebSocket hai chiều, các lệnh khẩn cấp từ phụ huynh như Thưởng +15 phút hay Khóa máy ngay được thực thi trên Máy 2 gần như tức thời, đáp ứng chỉ tiêu độ trễ dưới 5 giây."*

---

### CẢNH 6 — Đối thoại hai chiều NT3 (Trẻ xin thêm giờ / Báo chặn nhầm → Bố mẹ duyệt) (`4:45 – 5:45`)
- **Thao tác song song 2 máy:**
  1. **Máy 2:** Bấm chuột phải biểu tượng khiên OpenGuard Kids dưới khay hệ thống → chọn **Xin thêm giờ / Báo chặn nhầm** → nhập lý do: *"Con xin thêm 15 phút để làm nốt bài tập Toán ạ"* → bấm **Gửi**.
  2. **Máy 1:** Mở mục **Yêu cầu từ con** → thấy ngay yêu cầu của `Bé Nam` ở trạng thái *Chờ duyệt* → nhập lời nhắn phản hồi *"Đồng ý, con học xong nhớ nghỉ mắt nhé!"* → bấm **Đồng ý**.
  3. **Máy 2:** Ngay lập tức (< 5 giây) bật hộp thoại/thông báo hiển thị đúng lời nhắn của bố mẹ và cộng thêm `+15 phút`!
- **Lời thuyết minh gợi ý:**
  > *"Điểm nhân văn của OpenGuard Kids là nguyên tắc đối thoại NT3: thay vì chỉ cấm đoán một chiều, trẻ có thể chủ động xin thêm giờ hoặc báo trang bị chặn nhầm, và nhận lại lời nhắn trực tiếp từ phụ huynh."*

---

### CẢNH 7 — Báo cáo Minh bạch hai chiều (NT5), Xuất CSV & Nhật ký Kiểm toán F4 (`5:45 – 6:45`)
- **Thao tác:**
  1. **Máy 1:** Mở **Báo cáo sử dụng** (xem thiết bị `Bé Minh` có sẵn 14 ngày dữ liệu mẫu hoặc `Bé Nam` vừa test):
     - Chuyển thử bộ lọc `7 ngày / 14 ngày / 30 ngày` → biểu đồ Ngày, 4 Tuần, Top 10 App & Top 10 Tên miền tự cập nhật.
     - Cho thấy góc nhắc **Quy tắc nghỉ mắt 20-20-20**.
     - Bấm nút **Xuất CSV** (tải về file `.csv` chuẩn UTF-8 BOM).
  2. **Máy 1:** Mở **Nhật ký kiểm toán** → bấm mở 1 dòng `UPDATE_POLICY` cho thầy thấy rõ JSON Diff *Trước / Sau thay đổi* cùng tác nhân & IP (**F4**).
  3. **Máy 2:** Bấm vào biểu tượng khay hệ thống → mở **Cửa sổ Minh bạch (NT5)** → chứng minh trẻ nhìn thấy **cùng một bộ số liệu thời lượng và lịch sử thay đổi quy tắc của bố mẹ** (quyền chỉ đọc `child-view`, không ẩn giấu).
- **Lời thuyết minh gợi ý:**
  > *"Theo nguyên tắc NT2 & NT5, hệ thống không chụp màn hình, không đọc tin nhắn, không lưu URL chi tiết — chỉ tổng hợp tên miền rút gọn và thời lượng, lưu tối đa 90 ngày, đồng thời cả phụ huynh và trẻ em đều xem được chung số liệu và nhật ký thay đổi quy tắc."*

---

### CẢNH 8 — Dừng Agent an toàn & Kết thúc (`6:45 – 7:15`)
- **Thao tác:**
  1. **Máy 2:** Chuyển sang cửa sổ PowerShell đang chạy `win_service.py` → nhấn **`Ctrl + C`** để dừng Agent.
  2. Chỉ nhanh dòng log `WindowsDNSGuard` tự động **khôi phục DNS gốc** → mở lại một trang web bình thường trên Chrome Máy 2 để chứng minh tắt Agent xong máy vẫn vào Internet an toàn, không bị đứt mạng.
- **Lời kết gợi ý:**
  > *"Khi dừng dịch vụ, `WindowsDNSGuard` tự động khôi phục DNS gốc cho máy con để đảm bảo không bao giờ gây mất Internet. Cảm ơn thầy đã theo dõi phần trình bày của nhóm OpenGuard Kids!"*

---

## PHỤ LỤC — CHECKLIST 30 GIÂY TRƯỚC KHI BẤM RECORD

- [ ] Máy 1 đã mở Firewall cổng `8443` và `OGK-Server` đang chạy trên `https://0.0.0.0:8443`.
- [ ] Máy 2 đã bắt chung Hotspot, `Test-NetConnection <IP_MAY_1> -Port 8443` trả `True`.
- [ ] Đã copy `certs/server.crt` mới nhất từ Máy 1 sang Máy 2.
- [ ] Khóa `OGK_JWT_SECRET` (Máy 1) và `OGK_POLICY_HMAC_SECRET` (Máy 2) giống nhau 100%.
- [ ] Trên Chrome Máy 2 đã tạm tắt *Use secure DNS* và đã xóa DNS cache (`ipconfig /flushdns`).
- [ ] Đã đóng sẵn các tab riêng tư, bật chế độ *Do Not Disturb* để không bị tin nhắn nhảy vào lúc quay.
