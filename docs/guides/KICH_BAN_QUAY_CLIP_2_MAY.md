# Kịch Bản Quay Clip Demo Chi Tiết (2 Máy Khác Mạng) — OpenGuard Kids

> **Mục tiêu đầu ra:** Tệp video `/demo/video.mp4` nộp đồ án (chuẩn **Mục 8 — Trang 11 đề bài PDF**).  
> **Thời lượng tiêu chuẩn:** **~6 phút 15 giây** (nằm trọn trong khung yêu cầu **5–7 phút**).  
> **Định dạng khuyến nghị:** Full HD `1920×1080`, `30` hoặc `60fps`, `MP4 (H.264 + AAC)`, âm lượng thoại rõ nét (`-6dB` đến `-3dB`).  
> **Phiên bản trình diễn:** Hỗ trợ **2 máy trên 2 mạng hoàn toàn khác nhau** qua Server HTTPS/WSS công cộng (`https://openguard-kids-server.onrender.com`), giao diện Máy Con V2 (`Quiet Clarity · Inter TTF`), **Cảnh báo Chấm Đỏ `#E11D48` & Live Toast 2 chiều**, Bộ lọc Web 4 lớp (**HaGeZi** + Phân loại cục bộ + SafeSearch + `WindowsDNSGuard`) và kết quả kiểm thử **69/69 PASS**.

---

## PHẦN 0 — CHUẨN BỊ & CHẠY THỬ TRƯỚC KHI BẤM QUAY (5 PHÚT)

### 1. Chọn chế độ mạng để quay
- **Chế độ A — Khuyến nghị (Ấn tượng nhất — 2 máy thuộc 2 mạng khác nhau):**
  - **Máy Cha (Laptop 1 hoặc Điện thoại):** Dùng **4G / Wi-Fi A**, mở trình duyệt vào `https://openguard-kids-server.onrender.com/login`.
  - **Máy Con (Laptop Windows 11):** Dùng **Wi-Fi B** (khác hoàn toàn mạng của Máy Cha), chạy `scripts\chay_may_con.bat` trỏ tới `https://openguard-kids-server.onrender.com`.
  - **Lưu ý cực quan trọng với Render Free trước khi quay 1 phút:**
    1. Mở trước link `https://openguard-kids-server.onrender.com/health` để đánh thức Server (tránh ngủ đông 30s lúc đang quay).
    2. Khóa ký chính sách `HMAC-SHA256` đã được Server dẫn xuất tách biệt và **tự động gửi mã hóa DPAPI** về Máy Con ngay lúc ghép đôi 8 ký tự — không cần chỉnh tay biến môi trường trên Render!
- **Chế độ B — Dự phòng (Không có Internet / Mạng phòng quay yếu):**
  - Cả 2 máy bắt chung 1 Hotspot điện thoại; Máy Cha mở `ogk-server` cổng `8443`, Máy Con chạy `scripts\chay_may_con.bat` nhập IP LAN (ví dụ `172.20.10.2`).

### 2. Bố trí góc quay & công cụ ghi hình đẹp nhất
- **Cách 1 — Chuyên nghiệp nhất (Split-Screen + Camera chứng minh 2 máy thật):**
  - Cả Máy Cha và Máy Con cùng bật **OBS Studio** (hoặc `Win + Alt + R`) quay màn hình `1080p` sắc nét để giảng viên đọc rõ từng con chữ, biểu đồ, chấm đỏ và log.
  - Ở các cảnh tương tác thời gian thực (**Cảnh 5 & Cảnh 6**), ghép 2 màn hình song song trái–phải (**Split-Screen**) trong CapCut/Premiere (có thể chèn thêm 1 khung nhỏ góc trên quay 2 máy đặt cạnh nhau bằng điện thoại để chứng minh thời gian thực 100%).
- **Cách 2 — Nhanh, quay 1 lượt không cần dựng phức tạp:**
  - Đặt 2 laptop cạnh nhau trên bàn đủ sáng, điện thoại gắn giá đỡ quay ngang `1080p 60fps`, chỉnh zoom trình duyệt (`Ctrl +`) trên Máy Cha lên **`115–125%`** để chữ và nút bấm rõ nét.

### 3. Checklist 60 giây trước khi bấm Record
- [ ] Kéo code mới nhất trên Máy Con (`git pull origin main`).
- [ ] Chuẩn bị sẵn **1 file giả lập chống đổi tên SHA-256** trên Desktop Máy Con: copy `C:\Windows\System32\notepad.exe` ra Desktop rồi đổi tên thành **`baitap_toan.exe`** (dùng cho Cảnh 4).
- [ ] Trên Chrome Máy Con: vào `chrome://settings/security` → **tắt tạm "Use secure DNS"** để Chrome đi qua Local DNS Proxy `127.0.0.1:53`, và chạy `ipconfig /flushdns`.
- [ ] Đóng toàn bộ tab cá nhân, tắt thông báo Zalo/Messenger (*Do Not Disturb* / *Focus Assist*).
- [ ] Mở sẵn một cửa sổ PowerShell ở thư mục gốc `openguard-kids` (để Cảnh 8 chiếu kết quả 69/69 PASS nếu quay trực tiếp, hoặc chụp/ghi sẵn 1 clip terminal 10 giây ghép vào).

---

## PHẦN 1 — BẢNG PHÂN CẢNH TỔNG QUÁT (STORYBOARD · 06:20)

| Cảnh | Mốc thời gian | Thời lượng | Bố cục khung hình | Tiêu chí đề bài chứng minh |
| :---: | :---: | :---: | :--- | :--- |
| **1** | `00:00 – 00:35` | 35s | Toàn cảnh 2 máy / Màn hình Máy Cha | Giới thiệu đề tài, kiến trúc & chứng minh **2 máy khác mạng** (Render HTTPS/WSS) |
| **2** | `00:35 – 01:25` | 50s | Split-Screen (Cha Trái · Con Phải) | Đăng nhập F5, **Ghép đôi 8 ký tự (10p)**, DPAPI, `WindowsDNSGuard` & **NT1** (Tray UI) |
| **3** | `01:25 – 02:25` | 60s | Máy Cha → Máy Con | Chính sách ký **HMAC-SHA256**, **Bộ lọc Web 4 lớp (HaGeZi)**, **NT4** V2 & **NT6** (`tongdai111.vn`) |
| **4** | `02:25 – 03:00` | 35s | Toàn màn hình Máy Con | Chặn ứng dụng `.exe` + **Chặn theo mã băm SHA-256 chống đổi tên** (`baitap_toan.exe`, F1 + M3.3) |
| **5** | `03:00 – 04:05` | 65s | **Split-Screen 2 máy song song** | **Đối thoại 2 chiều NT3** + **Chấm đỏ `#E11D48` & Live Toast** + duyệt **+15 phút `< 5s`** |
| **6** | `04:05 – 04:40` | 35s | **Split-Screen 2 máy song song** | Lệnh khẩn WebSocket `wss://`: **Khóa máy Windows thật** & **Mở khóa `< 5s`** |
| **7** | `04:40 – 05:30` | 50s | Máy Cha → Máy Con | **Báo cáo Top 10 + Xuất CSV UTF-8 BOM**, **Audit Log JSON Diff (F4)** & **Góc Minh Bạch NT5** |
| **8** | `05:30 – 06:00` | 30s | Máy Con → Terminal | **`WindowsDNSGuard` tự khôi phục DNS** không mất mạng + **69/69 PASS** & Benchmark M4 |
| **9** | `06:00 – 06:20` | 20s | Slide kết / Màn hình tổng quan | Tổng kết giá trị nhân văn *"Đồng hành minh bạch"* & lời cảm ơn |

---

## PHẦN 2 — KỊCH BẢN QUAY CHI TIẾT TỪNG CẢNH (THAO TÁC + LỜI THOẠI)

---

### CẢNH 1 — Mở đầu & Chứng minh kiến trúc 2 máy khác mạng (`00:00 – 00:35`)
- **Khung hình:** Quay nhanh 5 giây 2 máy đặt cạnh nhau (hoặc màn hình Máy Cha mở `https://openguard-kids-server.onrender.com/login`, hiện rõ ổ khóa HTTPS trên thanh địa chỉ).
- **Chữ chú thích (Callout) chèn màn hình:** `OpenGuard Kids · Nhóm: Văn Quân – Quang Minh – Minh Nhật (HCMUS)` · `HTTPS/WSS Đa Mạng (Render Cloud)`.
- **Thao tác:**
  1. Chỉ vào thanh địa chỉ `https://openguard-kids-server.onrender.com/login` (nói rõ Máy Cha dùng mạng 4G/Wi-Fi A, Máy Con dùng Wi-Fi B hoàn toàn khác nhau).
  2. Lướt mắt 2 giây qua cột cam kết minh bạch `NT1`, `NT2`, `NT3`, `NT6` trên trang đăng nhập.
- **Lời thoại đọc mẫu (Voice-over):**
  > *"Kính chào thầy cô, chúng em là nhóm thực hiện đồ án **OpenGuard Kids** — hệ thống hỗ trợ quản lý việc sử dụng máy tính của trẻ em theo triết lý **đồng hành minh bạch, không theo dõi lén**. Trong video demo hôm nay, hệ thống chạy thực tế trên **hai máy tính ở hai mạng hoàn toàn khác nhau**, giao tiếp hai chiều qua giao thức HTTPS và WebSocket bảo mật trên máy chủ OpenGuard Kids triển khai trực tiếp từ mã nguồn của nhóm."*

---

### CẢNH 2 — Đăng nhập, Ghép đôi mã 8 ký tự (10p) & Hiện diện minh bạch NT1 (`00:35 – 01:25`)
- **Khung hình:** **Split-Screen** (Trái: Web Máy Cha · Phải: Máy Con Windows 11).
- **Chữ chú thích:** `Ghép đôi mã 8 ký tự (hạn 10p) · Mã hóa DPAPI · Tray UI Minh Bạch (NT1)`.
- **Thao tác:**
  1. **Máy Cha:** Bấm **Đăng nhập nhanh Demo** (`phuhuynh_demo`) → vào **Tổng quan gia đình** (cho thấy sẵn `Bé Minh`, `Bé An` — mô hình `1 phụ huynh : n trẻ`).
  2. **Máy Cha:** Bấm **Thêm thiết bị** → gõ tên trẻ **`Bé Nam`** → bấm **Tạo mã ghép đôi** → hiện **mã 8 ký tự** (có đếm ngược hiệu lực 10 phút).
  3. **Máy Con:** Nhấp đúp **`scripts\chay_may_con.bat`** (cấp quyền Admin) → dán link `https://openguard-kids-server.onrender.com` → nhập **mã 8 ký tự** → chọn chế độ thực thi thật (nhấn `Enter`).
  4. **Máy Con:** Chỉ rõ 3 chi tiết vừa xuất hiện:
     - Log `WindowsDNSGuard` sao lưu DNS gốc và bật Local DNS Proxy `127.0.0.1:53`.
     - Biểu tượng **chiếc khiên Calm Teal** xuất hiện rõ ràng ở khay hệ thống (góc dưới phải — **NT1**).
     - Nhấp đúp **`scripts\mo_giao_dien_may_con.bat`** (hoặc bấm vào biểu tượng khiên) mở **Trang chủ Máy Con V2** gọn gàng, hiển thị thời gian còn lại và trạng thái bảo vệ.
  5. **Máy Cha:** Thiết bị `Bé Nam` hiện chấm xanh **Trực tuyến**.
- **Lời thoại đọc mẫu:**
  > *"Để ghép nối mà không cần nhập mật khẩu phụ huynh trên máy trẻ, phụ huynh tạo một **mã ghép đôi 8 ký tự** dùng một lần có hạn 10 phút. Trên Máy Con, script tự kết nối HTTPS chuẩn CA, nhận cặp Access và Refresh Token mã hóa bằng Windows DPAPI, đồng thời kích hoạt Local DNS Proxy cổng 53 và mở biểu tượng chiếc khiên công khai trên khay hệ thống — đảm bảo nguyên tắc **NT1: trẻ luôn biết mình đang được bảo vệ**."*

---

### CẢNH 3 — Chính sách ký HMAC, Bộ lọc Web 4 lớp, Popup NT4 V2 & Miễn chặn NT6 (`01:25 – 02:25`)
- **Khung hình:** Toàn màn hình Máy Cha (`20s`) → Chuyển sang toàn màn hình Máy Con (`40s`).
- **Chữ chú thích:** `Chính sách HMAC-SHA256 · Bộ lọc Web 4 lớp (HaGeZi) · Giải thích minh bạch NT4 · Miễn chặn NT6`.
- **Thao tác:**
  1. **Máy Cha:** Vào mục **Chính sách** → chọn **`Bé Nam`**:
     - Lướt nhanh hạn mức ngày thường/cuối tuần và lưới lịch nghỉ `7×48`.
     - Mục *Ứng dụng giới hạn*: thêm **`notepad.exe`** (và giữ mã băm SHA-256 của Notepad nếu đã bật).
     - Mục *Chặn tên miền & Bảo vệ web thông minh*: thêm **`tiktok.com`**, bật **Bộ lọc web nhiều lớp** (danh sách **HaGeZi** cờ bạc/độc hại + bộ phân loại cục bộ + **SafeSearch**).
     - Bấm **Lưu chính sách** → phiên bản tăng `v1 → v2`, đẩy thẳng qua `wss://`.
  2. **Máy Con (sau 1–2 giây thấy log nhận Policy v2 & xác thực chữ ký HMAC hợp lệ):**
     - Mở Chrome truy cập **`https://tiktok.com`** (hoặc một tên miền cờ bạc trong danh sách HaGeZi) → **TRANG BỊ CHẶN TỨC THÌ** ở tầng DNS (`0.0.0.0`).
     - Chỉ thẳng vào **Hộp thoại Thông báo giới hạn minh bạch V2 (NT4)** vừa bật lên màn hình: phông `Inter` sắc nét, bo góc mượt, hiện rõ **tên miền vừa chặn**, **người đặt quy tắc (Bố/Mẹ)**, **lý do cụ thể** (VD: *Danh sách chặn phụ huynh* hoặc *Danh sách HaGeZi · cờ bạc*) và hai nút rõ ràng **Đồng thuận (Đã hiểu)** / **Báo chặn nhầm / Xin thêm giờ →**.
     - Mở tab mới truy cập **`https://tongdai111.vn`** và **`https://hcmus.edu.vn`** → **VÀO MƯỢT BÌNH THƯỜNG** (chứng minh **NT6** miễn chặn vĩnh viễn đường dây nóng bảo vệ trẻ em và cổng giáo dục `.edu.vn`).
- **Lời thoại đọc mẫu:**
  > *"Mỗi thay đổi chính sách được máy chủ ký toàn vẹn bằng **HMAC-SHA256** và đẩy xuống Máy Con trong vài giây. Nhờ **bộ lọc web 4 lớp** kết hợp danh sách cộng đồng **HaGeZi**, bộ phân loại cục bộ không gửi dữ liệu lên đám mây và SafeSearch, các trang giải trí bị giới hạn hay cờ bạc bị chặn ngay ở tầng DNS UDP/53. Thay vì hiện lỗi mạng khó hiểu, Máy Con bật hộp thoại giải thích minh bạch **NT4** nêu rõ ai đặt quy tắc và lý do cụ thể. Ngược lại, **Tổng đài bảo vệ trẻ em 111** và các trang `.edu.vn` luôn được miễn chặn vĩnh viễn theo nguyên tắc **NT6**."*

---

### CẢNH 4 — Chặn Ứng dụng theo mã băm SHA-256 chống đổi tên `.exe` (`02:25 – 03:00`)
- **Khung hình:** Toàn màn hình Máy Con.
- **Chữ chú thích:** `F1 + M3.3 · Chặn tiến trình theo SHA-256 (Chống đổi tên file .exe)`.
- **Thao tác:**
  1. **Máy Con:** Mở **Notepad** bình thường → trong vòng `2 giây`, `AppController` đóng Notepad và hiện thông báo giải thích minh bạch.
  2. **Máy Con (chi tiết ăn điểm cao!):** Chỉ vào tệp **`baitap_toan.exe`** trên Desktop (nói rõ đây là bản copy của `notepad.exe` đã đổi tên để giả dạng phần mềm học tập) → nhấp đúp mở lên.
  3. Trong vòng `2 giây`, Agent vẫn nhận diện đúng **mã băm SHA-256** của tệp thực thi và tự động đóng ngay!
  4. Mở nhanh **Calculator** (hoặc VS Code) → chạy hoàn toàn bình thường.
- **Lời thoại đọc mẫu:**
  > *"Với kiểm soát ứng dụng, nếu trẻ thử lách luật bằng cách đổi tên tệp thực thi — ở đây nhóm sao chép `notepad.exe` thành `baitap_toan.exe` — bộ kiểm soát tiến trình vẫn nhận diện chính xác qua **mã băm SHA-256** có bộ nhớ đệm tối ưu CPU và đóng ứng dụng sau 2 giây, trong khi các phần mềm học tập hợp lệ vẫn chạy bình thường."*

---

### CẢNH 5 — Đối thoại 2 chiều NT3 + Chấm Đỏ `#E11D48` & Live Toast `< 5s` (`03:00 – 04:05`)
> **Đây là cảnh ấn tượng nhất về trải nghiệm người dùng — NÊN QUAY SPLIT-SCREEN 2 MÁY SONG SONG!**

- **Khung hình:** **Split-Screen** (Trái: Web Máy Cha đang đứng ở trang **Tổng quan**, tuyệt đối **KHÔNG bấm F5** · Phải: Máy Con).
- **Chữ chú thích:** `Đối thoại 2 chiều NT3 · Cảnh báo chấm đỏ #E11D48 + Live Toast · WebSocket < 5s`.
- **Thao tác:**
  1. **Máy Con:** Trên **Trang chủ Máy Con V2** (hoặc ngay từ nút trên Popup NT4), bấm **Xin thêm giờ / Báo chặn nhầm**.
  2. Trong hộp thoại **Gửi yêu cầu cho Bố/Mẹ V2**, chọn **`Xin thêm 15 phút`**, gõ lý do: **`Con xin thêm 15 phút để nộp bài tập Toán trên LMS ạ`** → bấm **Gửi yêu cầu**.
  3. **Quay cận sang Máy Cha (KHÔNG F5):** Trong `2–4 giây`, chỉ tay/zoom nhẹ vào:
     - **Dấu chấm đỏ + số `1`** tự động xuất hiện trên mục **Yêu cầu** ở Sidebar (và thẻ KPI).
     - Hộp thông báo **Live Toast** trượt ra ở góc màn hình báo có yêu cầu mới từ `Bé Nam`.
  4. **Máy Cha:** Bấm thẳng vào nút trên Toast (hoặc mục **Yêu cầu**) → gõ lời nhắn **`Đồng ý, con nộp bài xong nhớ nghỉ mắt nhé!`** → bấm **Duyệt +15 phút**.
  5. **Quay ngay sang Máy Con (`< 5 giây` qua `wss://`):**
     - Biểu tượng chiếc khiên dưới khay hệ thống gắn thêm **chấm đỏ báo có phản hồi mới**.
     - Hộp thoại xanh **Được cộng thêm +15 phút!** bật lên hiển thị đúng nguyên văn lời nhắn của bố mẹ.
     - Trên Trang chủ Máy Con, thanh tiến độ thời gian còn lại tăng ngay thêm `+15 phút`.
- **Lời thoại đọc mẫu:**
  > *"Điểm nhân văn nổi bật của OpenGuard Kids là cơ chế **đối thoại hai chiều NT3**. Khi trẻ gửi yêu cầu xin thêm 15 phút kèm lý do học tập, chỉ sau vài giây không cần tải lại trang, giao diện phụ huynh ở mạng khác lập tức bật **dấu chấm đỏ** cùng hộp thông báo **Live Toast**. Ngay khi phụ huynh bấm duyệt kèm lời nhắn động viên, Máy Con nhận phản hồi dưới 5 giây qua WebSocket bảo mật và tự động cộng thêm thời lượng sử dụng."*

---

### CẢNH 6 — Điều khiển khẩn cấp thời gian thực: Khóa máy thật & Mở khóa (`04:05 – 04:40`)
- **Khung hình:** **Split-Screen** 2 máy song song.
- **Chữ chú thích:** `Lệnh khẩn WebSocket wss:// < 5s · LockWorkStation thật`.
- **Thao tác:**
  1. **Máy Cha (Dashboard):** Trên thẻ `Bé Nam`, bấm nút **Khóa máy ngay** → xác nhận.
  2. **Máy Con (trong `< 2 giây`):** Màn hình Windows **khóa cứng thật sự** chuyển ra Lock Screen!
  3. **Máy Cha:** Bấm **Mở khóa máy**.
  4. **Máy Con:** Mở lại màn hình Windows → hiện hộp thoại phản hồi xanh *"Phụ huynh đã mở khóa máy, em có thể tiếp tục sử dụng máy"*.
- **Lời thoại đọc mẫu:**
  > *"Trong tình huống khẩn cấp, phụ huynh có thể khóa máy tính từ xa qua Internet. Lệnh `LOCK_NOW` đẩy qua WebSocket kích hoạt hàm `LockWorkStation` khóa màn hình Windows trong chưa đầy 2 giây, và mở lại tức thì ngay khi phụ huynh bấm Mở khóa."*

---

### CẢNH 7 — Báo cáo Top 10, Xuất CSV, Audit Log JSON Diff & Minh bạch NT5 (`04:40 – 05:30`)
- **Khung hình:** Toàn màn hình Máy Cha (`30s`) → Chuyển sang Máy Con (`20s`).
- **Chữ chú thích:** `F3 Báo cáo Top 10 & CSV · F4 Nhật ký Kiểm toán · NT5 Trẻ & Bố mẹ xem cùng 1 bộ số liệu`.
- **Thao tác:**
  1. **Máy Cha → Báo cáo sử dụng** (chọn thiết bị **`Bé Minh`** có sẵn 14 ngày dữ liệu phong phú):
     - Lướt biểu đồ cột thời lượng theo ngày/tuần, **Top 10 ứng dụng**, **Top 10 tên miền** và thẻ nhắc **Quy tắc nghỉ mắt 20-20-20**.
     - Bấm **Xuất CSV** → mở nhanh 3 giây file `.csv` cho thấy tiếng Việt hiển thị chuẩn không lỗi phông (UTF-8 BOM).
  2. **Máy Cha → Nhật ký kiểm toán (Audit Log):**
     - Chỉ rõ cột người thao tác, thời gian, địa chỉ IP và mở chi tiết **JSON Diff (Trước → Sau)** của thao tác đổi chính sách vừa làm ở Cảnh 3.
  3. **Máy Con → Góc Minh Bạch (NT5):**
     - Bấm mở **Góc Minh Bạch** từ Trang chủ Máy Con → lướt lần lượt 3 tab: **Quy tắc đang áp dụng** · **Hôm nay em đã dùng gì** · **Lịch sử thay đổi của bố mẹ** — chứng minh trẻ nhìn thấy **đúng cùng một bộ số liệu và lịch sử thay đổi** với phụ huynh (quyền chỉ đọc `child-view`).
- **Lời thoại đọc mẫu:**
  > *"Hệ thống cung cấp báo cáo Top 10 ứng dụng, Top 10 tên miền và xuất tệp CSV tiếng Việt chuẩn UTF-8 BOM, lưu dữ liệu tối đa 90 ngày và tuyệt đối không chụp màn hình hay đọc tin nhắn theo nguyên tắc **NT2**. Mọi chỉnh sửa luật đều ghi nhận vào Nhật ký Kiểm toán có so sánh trước–sau. Đặc biệt theo nguyên tắc **NT5**, trẻ có thể mở Góc Minh Bạch trên máy mình để xem chung số liệu và biết rõ bố mẹ đã thay đổi quy tắc nào, vào lúc nào."*

---

### CẢNH 8 — An toàn Internet (`WindowsDNSGuard`) & Nghiệm thu 69/69 PASS (`05:30 – 06:00`)
- **Khung hình:** Máy Con (`15s`) → Terminal kết quả kiểm thử (`15s`).
- **Chữ chú thích:** `WindowsDNSGuard tự khôi phục DNS · 69/69 PASS (8 bộ test) trên Windows 11`.
- **Thao tác:**
  1. **Máy Con:** Bấm vào cửa sổ PowerShell đang chạy Agent → nhấn **`Ctrl + C`** để dừng dịch vụ.
  2. Chỉ nhanh dòng log **`WindowsDNSGuard` đã khôi phục DNS gốc** → mở Chrome tải lại một trang web bình thường (VD: `google.com` / `hcmus.edu.vn`) để chứng minh tắt Agent xong máy **không bao giờ bị kẹt mất mạng**.
  3. Chuyển sang màn hình terminal (hoặc ảnh/clip kết quả chạy kiểm thử): chiếu rõ bảng tổng kết chạy đủ **8 tệp kiểm thử trên Windows 11 đạt `69 PASS | 0 SKIP | 0 FAIL`** và bảng đo hiệu năng **M4** (độ trễ đẩy lệnh & DNS `p50/p95`, CPU/RAM nhẹ).
- **Lời thoại đọc mẫu:**
  > *"Khi dừng dịch vụ, `WindowsDNSGuard` tự động khôi phục lại DNS gốc của card mạng Windows nên không bao giờ gây đứt kết nối Internet. Toàn bộ 8 bộ kiểm thử tự động từ Giai đoạn 2 đến Giai đoạn 5 và kiểm thử an toàn mạng đều đạt **69/69 kịch bản PASS** trên Windows 11, không bỏ qua kịch bản nào."*

---

### CẢNH 9 — Kết thúc (`06:00 – 06:20`)
- **Khung hình:** Quay lại tổng quan Dashboard hoặc Slide kết tên đề tài + danh sách 3 thành viên + đường dẫn GitHub.
- **Lời thoại đọc mẫu:**
  > *"Trên đây là phần trình diễn trực tiếp hệ thống OpenGuard Kids hoạt động giữa hai máy trên hai mạng khác nhau. Nhóm hy vọng giải pháp này vừa đáp ứng vững chắc các yêu cầu kỹ thuật Mạng máy tính và An toàn thông tin, vừa lan tỏa tinh thần bảo vệ trẻ em minh bạch và tôn trọng. Nhóm em xin chân thành cảm ơn thầy cô đã theo dõi!"*

---

## PHẦN 3 — BẢNG XỬ LÝ SỰ CỐ NHANH KHI ĐANG QUAY (PLAN B)

| Sự cố có thể gặp lúc quay | Nguyên nhân | Cách xử lý ngay trong 10 giây |
| :--- | :--- | :--- |
| Trang Render tải lâu `20–30 giây` ở lần mở đầu | Render gói Free tự ngủ sau 15 phút nhàn rỗi | Mở trước `.../health` **1 phút trước khi bấm quay**, hoặc bấm F5 1 lần trước khi bắt đầu Cảnh 1. |
| Máy Con báo *"PolicyEnforcer từ chối chính sách mới (HMAC)"* | Khóa `OGK_JWT_SECRET` trên Render chưa khớp `OGK_POLICY_HMAC_SECRET` trên Máy Con | Kiểm tra lại mục **Phần 0.1**: đồng bộ 2 biến môi trường giống hệt nhau trước khi bấm quay. |
| Chrome vẫn vào được `tiktok.com` ở Cảnh 3 | Chrome bật *Secure DNS (DoH)* hoặc còn nhớ cache IP cũ | Tắt *Use secure DNS* trong `chrome://settings/security`, mở **Tab Ẩn danh** và chạy `ipconfig /flushdns`. |
| Mở `baitap_toan.exe` ở Cảnh 4 chưa thấy bị đóng | Chưa thêm mã băm SHA-256 của `notepad.exe` vào danh sách chặn của thiết bị | Lấy nhanh hash bằng `(Get-FileHash C:\Windows\System32\notepad.exe -Algorithm SHA256).Hash` rồi dán vào mục **03 · Kiểm soát ứng dụng** trên Web Cha trước khi quay. |
| Phòng quay mất Internet không vào được Render | Đứt Wi-Fi/4G | Chuyển ngay sang **Chế độ B (Hotspot LAN cổng `8443`)**: toàn bộ kịch bản Cảnh 1–9 vẫn chạy giống hệt 100%! |

---

## PHẦN 4 — HƯỚNG DẪN CÁCH QUAY & DỰNG VIDEO ĐẸP TỪ A–Z (NỘP `/demo/video.mp4`)

> **Mẹo vàng giúp video mượt, không bị vấp lời & đỡ mất thời gian quay đi quay lại:**
> **Đừng vừa thao tác vừa đọc thuyết minh một mạch!** Hãy **quay hình trước (câm hoặc chỉ thu nhẹ để nhớ mốc)**, sau đó ghép khung hình xong mới **thu lồng tiếng Voice-over trên CapCut** theo đúng lời thoại ở Phần 2. Cách này giúp giọng đọc cực đều, không dính tiếng gõ phím, không ngập ngừng và chỉ tốn ~15 phút dựng!

### Chọn 1 trong 3 cách quay phù hợp với thiết bị bạn đang có

#### Cách 1 (Đẹp nhất & Dễ nhất nếu có **1 Laptop + 1 Điện thoại**) — *Khuyên dùng!*
- **Ý tưởng:** Máy Cha mở trên **Điện thoại (dùng 4G)** + Máy Con chạy trên **Laptop Windows (dùng Wi-Fi)** → chứng minh cực thuyết phục **2 máy 2 mạng khác nhau** mà bạn chỉ cần **1 laptop duy nhất**!
- **Cách quay:**
  1. **Trên Laptop (Máy Con):** Cài **OBS Studio** (miễn phí tại `obsproject.com`) hoặc bấm phím tắt sẵn của Windows **`Win + Alt + R`** (hoặc Snipping Tool `Win + Shift + S` → chọn biểu tượng máy quay) để quay toàn màn hình `1080p`.
     - *Lưu ý với Cảnh 6 (Khóa màn hình Windows thật):* Windows tự ngắt phần mềm quay màn hình khi chuyển ra Lock Screen! Riêng đoạn 15 giây bấm **Khóa máy ngay**, hãy dùng **1 điện thoại thứ hai** (hoặc quay cầm tay) quay trực tiếp màn hình Laptop bật khóa thật rồi chèn đoạn 15s đó vào clip!
  2. **Trên Điện thoại (Máy Cha):** Bật **Quay màn hình điện thoại (Screen Recording)** có sẵn trên iPhone/Android (nhớ bật *Không làm phiền* để không nhảy tin nhắn).
  3. **Mẹo đồng bộ 2 video khớp từng giây:** Trước khi bắt đầu Cảnh 5 (tương tác 2 chiều), đứng trước cả 2 thiết bị **đếm to "3 – 2 – 1 – Bắt đầu!"** rồi bấm nút gửi yêu cầu trên Máy Con → khi ghép vào CapCut, chỉ cần căn 2 track khớp đúng giây đó là thấy Máy Con vừa bấm Gửi → 3 giây sau Điện thoại Máy Cha tự nhảy chấm đỏ & Live Toast song song cực đã mắt!

#### Cách 2 (Chuyên nghiệp nhất nếu có **2 Laptop**) — *Split-Screen OBS + CapCut*
1. Trên **cả Laptop Máy Cha và Laptop Máy Con**, cài **OBS Studio**:
   - *Sources* → bấm `+` → chọn **Display Capture** (chọn màn hình chính).
   - *Settings → Video*: đặt `Base = 1920x1080`, `Output = 1920x1080`, `FPS = 30`.
   - *Settings → Output → Recording Format*: chọn **`Matroska Video (.mkv)`** *(chống hỏng file nếu lỡ cúp điện; quay xong vào `File → Remux Recordings` chuyển 1 giây ra `.mp4`)*.
2. Bấm **Start Recording** trên cả 2 máy, quay lần lượt từ Cảnh 1 → Cảnh 8 (nghỉ 2 giây giữa mỗi cảnh để lát cắt ghép cho dễ).
3. Riêng Cảnh 6 (*Khóa máy thật*), quay thêm 15 giây bằng điện thoại bên ngoài để thấy rõ màn hình Windows chuyển sang màn hình khóa thực tế.

#### Cách 3 (Nhanh nhất — 1 shot không cần dựng phức tạp)
- Đặt 2 Laptop cạnh nhau (hoặc 1 Laptop + 1 Điện thoại đặt trên giá đỡ cạnh màn hình Laptop) ở nơi có **ánh sáng đều, tránh đèn chiếu thẳng gây lóa màn hình**.
- Gắn điện thoại quay phim lên tripod/giá đỡ **quay ngang (`1080p 60fps`)**, khóa lấy nét và giảm nhẹ độ sáng màn hình laptop xuống `70–80%` để camera không bị cháy trắng chữ.
- Chỉnh zoom trình duyệt Máy Cha lên **`120%`** (`Ctrl +`) để thầy ngồi xa vẫn đọc rõ từng nút bấm, biểu đồ và chấm đỏ.

---

### Các bước dựng & xuất file `/demo/video.mp4` bằng CapCut (10 phút xong)

1. Mở **CapCut PC** (hoặc CapCut Web/Mobile) → tạo dự án mới tỷ lệ **`16:9 (1920×1080)`**.
2. **Đưa các đoạn video vào Timeline theo đúng thứ tự Cảnh 1 → Cảnh 9:**
   - Ở Cảnh 1, 3, 4, 7, 8: để **toàn màn hình** máy đang thao tác để chữ rõ nhất (dùng công cụ *Scale / Zoom* phóng nhẹ `115–125%` vào vùng Popup NT4, Chấm đỏ, JSON Diff khi cần nhấn mạnh).
   - Ở **Cảnh 2, Cảnh 5 và Cảnh 6** (tương tác 2 máy song song): kéo track Máy Cha lên trên track Máy Con → đặt Máy Cha sang nửa trái (**Position X = `-480`, Scale = `50%`**) và Máy Con sang nửa phải (**Position X = `+480`, Scale = `50%`**) → tạo hiệu ứng **Split-Screen 2 máy**; thêm nhãn nhỏ góc trên mỗi nửa ghi **`MÁY CHA (Mạng 4G)`** và **`MÁY CON (Wi-Fi Windows 11)`**.
3. **Cắt bỏ khoảng chết:** Xóa các đoạn gõ mật khẩu lâu, đoạn chờ tải trang > 3 giây hoặc đoạn chuyển cửa sổ thừa để tổng thời lượng gọn đẹp ở mức **`5 phút 45 giây – 6 phút 30 giây`**.
4. **Chèn chữ chú thích (Text / Callout):** Thêm 1 dòng tiêu đề nhỏ ở góc dưới/trên khi chuyển từng cảnh (copy nguyên các dòng *Chữ chú thích* ở Phần 2).
5. **Thu lồng tiếng (Voice-over):**
   - Tắt tiếng gốc các clip màn hình (hoặc để nhỏ `10%`).
   - Bấm biểu tượng **Micro (Record)** trên CapCut, nhìn video chạy tới cảnh nào thì đọc bình tĩnh, rõ ràng theo đúng **Lời thoại đọc mẫu** ở Phần 2 (nếu đọc nhầm câu nào chỉ cần dừng và thu lại đúng 10 giây câu đó!).
   - Bật tùy chọn **Reduce Noise (Giảm ồn)** trên track giọng nói để tiếng trong trẻo như phòng thu.
6. **Xuất file nộp bài:**
   - Bấm **Export**: Resolution **`1080p`**, Frame rate **`30fps`**, Format **`MP4`**, Codec **`H.264`**.
   - Lưu thành file **`demo/video.mp4`** (kiểm tra dung lượng khoảng `40–120 MB` là vừa đẹp, dễ tải lên Drive/Git/nộp bài).
