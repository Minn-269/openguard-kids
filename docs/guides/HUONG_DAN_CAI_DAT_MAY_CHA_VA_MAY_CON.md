# Hướng Dẫn Cài Đặt & Chạy OpenGuard Kids Trên 2 Máy (Máy Cha & Máy Con)

> **Hỗ trợ đầy đủ 2 chế độ kết nối:**
> - **Cách 1 (Khuyên dùng — 2 máy ở 2 mạng khác nhau):** Qua máy chủ HTTPS/WSS công cộng trên Render (`https://openguard-kids-server.onrender.com`) — Máy Cha có thể dùng **điện thoại 4G / Laptop mạng A**, Máy Con dùng **Laptop Windows mạng B**, **không cần mở Server trên Máy Cha, không cần copy chứng chỉ**.
> - **Cách 2 (Dự phòng không có Internet):** 2 laptop bắt chung **1 Hotspot điện thoại** và chạy `OGK-Server` cục bộ trên Máy Cha cổng `8443`.
>
> **Yêu cầu trên Máy Con (Windows 10/11 x64):** Đã cài **Git** và **Python 3.11+** *(nhớ tích `Add Python to PATH` lúc cài)*.

---

## CÁCH 1 (KHUYÊN DÙNG) — CHẠY 2 MÁY Ở 2 MẠNG KHÁC NHAU QUA RENDER CLOUD

### Bước 0 — Đánh thức Server Render *(chỉ mất 10–30 giây nếu lâu chưa mở)*
1. Mở link **https://openguard-kids-server.onrender.com/health** trên trình duyệt để đánh thức gói Free của Render dậy sẵn (`{"status":"ok"}`).
2. *(Khóa ký chính sách `HMAC-SHA256` đã được tách biệt khỏi `JWT_SECRET_KEY` và **tự động cấp phát + mã hóa DPAPI** ngay lúc ghép đôi mã 8 ký tự — **không cần chỉnh tay biến môi trường trên Render**!)*

### Bước 1 — Trên MÁY CHA (Điện thoại 4G hoặc Laptop bất kỳ)
1. Mở trình duyệt truy cập: **https://openguard-kids-server.onrender.com/login**
   *(Nếu Server gói Free vừa ngủ sau 15 phút không dùng, chờ ~30 giây ở lần mở đầu là hoạt động mượt lại ngay.)*
2. Đăng nhập bằng tài khoản demo có sẵn (hoặc bấm **Đăng nhập nhanh Demo**):
   - Tài khoản: **`phuhuynh_demo`**
   - Mật khẩu: **`MatKhauAnToan123!`**
3. Tại trang **Tổng quan**, bấm **Thêm thiết bị** → nhập tên con (VD: `Bé Nam`) → bấm **Tạo mã ghép đôi** → giữ nguyên màn hình thấy **mã 8 ký tự** *(hiệu lực 10 phút)*.

### Bước 2 — Trên MÁY CON (Laptop Windows 10/11 ở mạng khác)
1. **Lần đầu tải code & cài thư viện** *(nếu máy đã có thư mục dự án, chỉ cần chạy `git pull origin main`)*:
   ```powershell
   git clone https://github.com/Minn-269/openguard-kids.git
   cd openguard-kids
   python -m venv .venv
   .\.venv\Scripts\Activate.ps1
   pip install -r ogk-agent/requirements.txt
   ```
   *(Nếu PowerShell báo chặn script `.ps1`, chạy `Set-ExecutionPolicy -Scope CurrentUser RemoteSigned` → chọn `Y`, rồi kích hoạt lại `.venv`.)*
2. **Tắt Secure DNS trên Chrome** *(để Chrome dùng Local DNS Proxy `127.0.0.1:53` khi test chặn web)*:
   - Vào `chrome://settings/security` → tắt tạm **Use secure DNS** → mở PowerShell chạy `ipconfig /flushdns`.
3. **Khởi chạy 1 chạm:** Nhấp đúp file **`scripts\chay_may_con.bat`** → chọn **Yes** cấp quyền Administrator.
4. **Nhập lần lượt 3 thông tin trên màn hình:**
   - Nếu hỏi có dùng cấu hình cũ không → gõ **`y`** rồi Enter *(để ghép mới)*.
   - **Link HTTPS hoặc IP Máy Cha:** dán đúng địa chỉ (không thêm dấu `/` cuối):
     ```text
     https://openguard-kids-server.onrender.com
     ```
     *(Script tự nhận tên miền HTTPS chuẩn CA và dùng `--cert system`, **không cần copy file `server.crt`**.)*
   - **Mã ghép nối 8 ký tự:** nhập mã vừa tạo trên Máy Cha ở Bước 1.
   - **Chế độ khóa màn hình:** nhấn **`Enter`** để chạy thật 100% *(hoặc gõ **`d`** để chạy `--dry-run` nếu chưa muốn khóa màn hình Windows khi đang test thử)*.
5. **Xác nhận kết nối thành công:**
   - Góc dưới phải thanh tác vụ Máy Con hiện **biểu tượng chiếc khiên Calm Teal** (**NT1**).
   - Nhấp đúp **`scripts\mo_giao_dien_may_con.bat`** (hoặc bấm vào chiếc khiên) để mở **Trang chủ Máy Con V2** (`home_window.py`).
   - Trên Máy Cha bấm **F5**, thấy thiết bị `Bé Nam` hiện chấm xanh **Trực tuyến** → mọi lệnh **Khóa máy / +15 phút / Lưu chính sách / Gửi yêu cầu chấm đỏ `#E11D48`** đã thông suốt 2 chiều!
6. **Cách dừng an toàn (tự khôi phục DNS gốc, không mất mạng):**
   - Bấm vào cửa sổ PowerShell đang chạy Agent → nhấn **`Ctrl + C`** (hoặc chạy **`scripts\tat_may_con.bat`**). Chờ hiện dòng `WindowsDNSGuard` đã khôi phục DNS gốc rồi mới đóng cửa sổ.

---

## CÁCH 2 (DỰ PHÒNG KHÔNG CẦN INTERNET) — CHẠY 2 MÁY CHUNG 1 HOTSPOT / LAN

> **Lưu ý:** Cả 2 laptop bắt chung **1 Hotspot điện thoại** (không dùng Wi-Fi thư viện/trường vì hay bật *AP Isolation* chặn 2 máy thấy nhau).

### Bước 1 — Trên MÁY CHA (Laptop Windows chạy Server)
1. Tải code & cài thư viện Server *(chỉ làm 1 lần đầu)*:
   ```powershell
   git clone https://github.com/Minn-269/openguard-kids.git
   cd openguard-kids
   python -m venv .venv
   .\.venv\Scripts\Activate.ps1
   pip install -r ogk-server/requirements.txt
   ```
2. Xem địa chỉ IPv4 của Máy Cha trên mạng Hotspot:
   ```powershell
   ipconfig
   ```
   *(Ghi lại dòng `IPv4 Address`, ví dụ `172.20.10.2`.)*
3. Mở **PowerShell (Administrator)**, cấp chứng chỉ HTTPS gắn IP Máy Cha và mở cổng Firewall `8443` *(làm 1 lần mỗi khi đổi IP)*:
   ```powershell
   .\.venv\Scripts\Activate.ps1
   $IP_MAY_CHA = "172.20.10.2"   # <-- ĐỔI THÀNH IP THẬT CỦA MÁY CHA
   python -c "import os, ipaddress, datetime as dt; from cryptography import x509; from cryptography.x509.oid import NameOID; from cryptography.hazmat.primitives import hashes, serialization; from cryptography.hazmat.primitives.asymmetric import rsa; ip='$IP_MAY_CHA'; os.makedirs('certs', exist_ok=True); k=rsa.generate_private_key(65537, 2048); n=x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, ip)]); now=dt.datetime.now(dt.timezone.utc); c=x509.CertificateBuilder().subject_name(n).issuer_name(n).public_key(k.public_key()).serial_number(x509.random_serial_number()).not_valid_before(now-dt.timedelta(minutes=5)).not_valid_after(now+dt.timedelta(days=365)).add_extension(x509.SubjectAlternativeName([x509.DNSName('localhost'), x509.IPAddress(ipaddress.IPv4Address('127.0.0.1')), x509.IPAddress(ipaddress.IPv4Address(ip))]), False).sign(k, hashes.SHA256()); open('certs/server.key','wb').write(k.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.TraditionalOpenSSL, serialization.NoEncryption())); open('certs/server.crt','wb').write(c.public_bytes(serialization.Encoding.PEM)); print('OK:', ip)"
   New-NetFirewallRule -DisplayName "OpenGuard Kids Server 8443" -Direction Inbound -Protocol TCP -LocalPort 8443 -Profile Any -Action Allow -ErrorAction SilentlyContinue
   ```
4. Khởi chạy `OGK-Server` *(giữ cửa sổ này mở)*:
   ```powershell
   cd ogk-server
   $env:OGK_HOST = "0.0.0.0"
   $env:OGK_PORT = "8443"
   $env:OGK_JWT_SECRET = "ogk_lab_demo_shared_hmac_secret_2026_secure_key_384bit"
   python seed.py
   python main.py
   ```
5. Mở Chrome trên Máy Cha vào **`https://127.0.0.1:8443/login`** → đăng nhập `phuhuynh_demo` → bấm **Thêm thiết bị** lấy **mã ghép đôi 8 ký tự**.

### Bước 2 — Trên MÁY CON (Laptop Windows chung Hotspot)
1. Nhấp đúp **`scripts\chay_may_con.bat`** → bấm **Yes** cấp quyền Administrator.
2. Nhập **IP Máy Cha** (VD: `172.20.10.2`) → nhấn **Enter** giữ cổng `8443` *(script sẽ tự tải chứng chỉ công khai `server_from_parent.crt` từ Máy Cha, không cần copy thủ công!)* → nhập **mã 8 ký tự** → nhấn **Enter** chạy thật!

---

## BẢNG XỬ LÝ LỖI NHANH KHI CHẠY 2 MÁY

| Hiện tượng | Nguyên nhân | Cách khắc phục nhanh |
| :--- | :--- | :--- |
| Máy Con báo *Không kết nối được tới Server* | Chưa đánh thức Render hoặc LAN chặn Firewall cổng 8443 | Render: mở `.../health` trên trình duyệt trước. LAN: kiểm tra cả 2 máy chung Hotspot & đã chạy `New-NetFirewallRule` cổng 8443. |
| Máy Con báo *PolicyEnforcer từ chối chính sách mới (HMAC)* | Biến `OGK_JWT_SECRET` trên Server khác `OGK_POLICY_HMAC_SECRET` trên Máy Con | Đảm bảo cả 2 đầu đều dùng chung `ogk_lab_demo_shared_hmac_secret_2026_secure_key_384bit` (xem Bước 0). |
| Đã chặn `tiktok.com` nhưng Chrome vẫn vào được | Chrome bật *Use secure DNS* hoặc còn cache IP cũ | Tắt *Use secure DNS* trong `chrome://settings/security`, mở Tab ẩn danh và chạy `ipconfig /flushdns`. |
| Mở `chay_may_con.bat` bị lỗi cổng `53` đã có tiến trình chiếm | Có phần mềm DNS/VPN khác đang chiếm UDP 53 | Tắt tạm VPN/WARP/AdGuard trên Máy Con rồi chạy lại `chay_may_con.bat`. |
| Lỡ đóng đột ngột cửa sổ Agent khiến máy không vào được web | Card mạng còn giữ DNS `127.0.0.1` | Chạy **`scripts\tat_may_con.bat`** (hoặc chạy lại `chay_may_con.bat` rồi bấm `Ctrl+C`) để `WindowsDNSGuard` khôi phục DNS tự động. |
