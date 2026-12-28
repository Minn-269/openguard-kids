# Hướng dẫn Triển khai OGK-Server lên Render.com (Miễn phí · HTTPS thật · Chạy 2 máy khác mạng)

Với file cấu hình tự động **`render.yaml`** đã được tích hợp sẵn trong dự án, bạn chỉ cần khoảng **3 phút** để đưa máy chủ **OpenGuard Kids (`ogk-server`)** lên Internet với tên miền HTTPS cố định (ví dụ `https://openguard-kids-server.onrender.com`), **không cần thẻ tín dụng** và **không cần dùng `cloudflared`**.

---

## Phần 1 — Đưa `ogk-server` lên Render (1 lần duy nhất)

1. Truy cập **https://dashboard.render.com** và đăng nhập bằng tài khoản **GitHub** (tài khoản có quyền đọc repo `Minn-269/openguard-kids`).
2. Bấm nút **New +** (góc trên bên phải) → chọn **Blueprint**.
3. Chọn repository **`Minn-269/openguard-kids`** (nhánh `main`) → bấm **Connect**.
4. Render sẽ tự đọc file `render.yaml` và hiển thị sẵn dịch vụ **`openguard-kids-server`** (gói **Free**, tự sinh khóa `OGK_JWT_SECRET`, tự bật `OGK_AUTO_SEED=true` để luôn sẵn tài khoản demo).
5. Bấm **Apply** và chờ khoảng 2–3 phút để Render cài thư viện và khởi động.
6. Khi thấy trạng thái chuyển sang **Live** (chấm xanh lá), bạn sẽ có đường link cố định dạng:
   ```text
   https://openguard-kids-server.onrender.com
   ```
   *(Tên có thể thêm hậu tố ngẫu nhiên như `-xxxx` nếu tên trùng.)*

### Kiểm tra nhanh Server đã sống
- Mở `https://<ten-dich-vu>.onrender.com/health` → thấy `{"status":"ok","service":"openguard-kids-server"}`.
- Mở `https://<ten-dich-vu>.onrender.com/login` trên máy tính hoặc điện thoại 4G:
  - Tài khoản demo sẵn: **`phuhuynh_demo`**
  - Mật khẩu: **`MatKhauAnToan123!`**

---

## Phần 2 — Ghép nối MÁY CON (bất kỳ mạng Wi-Fi / 4G nào)

1. Trên Máy Con, kéo bản code mới nhất (`git pull origin main`).
2. Nhấp đúp **`scripts/chay_may_con.bat`** → bấm **Yes** cấp quyền Administrator.
3. Nếu máy từng ghép nối trước đó, gõ **`y`** rồi Enter để ghép nối với Server Render mới.
4. Tại dòng **`Nhap Link HTTPS hoac IP May Cha`**, dán nguyên link Render của bạn (không thêm dấu `/` cuối):
   ```text
   https://openguard-kids-server.onrender.com
   ```
   *(Script tự nhận diện HTTPS công khai chuẩn CA và dùng `--cert system`, **không cần copy file `server.crt`**!)*
5. Trên điện thoại / máy tính Máy Cha (đang mở trang Render `/login` → **Tổng quan**), bấm tạo **Mã ghép nối 8 ký tự** rồi nhập vào Máy Con → hoàn tất!
6. Nhấp đúp **`scripts/mo_giao_dien_may_con.bat`** (hoặc bấm biểu tượng khiên Calm Teal dưới khay hệ thống) để mở Trang chủ Máy Con và test gửi yêu cầu / chặn web / khóa máy từ xa!

---

## Phần 3 — Lưu ý quan trọng khi dùng gói Render Free để demo / bảo vệ

1. **Đánh thức trước khi chấm thi (~30 giây):**
   - Gói Free của Render tự tạm ngủ sau **15 phút không có truy cập**. Trước khi lên thuyết trình khoảng 1–2 phút, bạn chỉ cần mở link `https://<ten-dich-vu>.onrender.com/health` trên điện thoại để đánh thức Server dậy sẵn (hoặc dùng dịch vụ ping miễn phí như UptimeRobot / cron-job.org gọi `/health` mỗi 10 phút trong ngày bảo vệ).
2. **Dữ liệu khi Server khởi động lại (Ephemeral Disk):**
   - Gói Free không lưu đĩa cứng vĩnh viễn cho file SQLite: mỗi khi Render tự restart container, `OGK_AUTO_SEED=true` sẽ tự khởi tạo lại tài khoản `phuhuynh_demo` và dữ liệu mẫu ngay lập tức.
   - Do đó nếu thiết bị Máy Con ghép nối trước hôm bảo vệ mà qua đêm Render ngủ và reset ổ đĩa, bạn chỉ cần mở `scripts/chay_may_con.bat` → gõ **`y`** → nhập mã ghép nối 8 ký tự mới (mất ~15 giây) trước giờ demo là xong.
   - *(Nếu muốn dữ liệu & ghép nối lưu vĩnh viễn 100% không bao giờ mất, bạn có thể gắn thêm biến môi trường `DATABASE_URL` từ 1 PostgreSQL miễn phí như Neon / Supabase — `ogk-server/core/database.py` đã hỗ trợ sẵn!)*
3. **Phương án dự phòng không Internet:**
   - Khi phòng thi mất mạng, vẫn dùng được chế độ LAN/Hotspot cổng `8443` như bình thường.
