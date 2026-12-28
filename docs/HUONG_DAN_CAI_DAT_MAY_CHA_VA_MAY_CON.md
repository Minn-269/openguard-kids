# Hướng Dẫn Cài Đặt & Chạy OpenGuard Kids Trên 2 Máy (Máy Cha & Máy Con)

> **Áp dụng cho bản code mới nhất:** Commit `79bb266` (`origin/main` — đã tích hợp `WindowsDNSGuard --manage-dns` tự động chuyển & khôi phục DNS an toàn).
> **Yêu cầu trên cả 2 máy:** Windows 10/11 (x64), đã cài **Git** và **Python 3.11+** *(lúc cài Python nhớ tích chọn `Add Python to PATH`)*.

---

## CHUẨN BỊ MẠNG CHUNG CHO 2 MÁY

- Cho **Máy Cha** và **Máy Con** bắt chung **1 mạng Hotspot** (Hotspot điện thoại hoặc Mobile Hotspot phát từ Laptop Máy Cha).
- **Không dùng Wi-Fi trường/thư viện trực tiếp** vì mạng trường thường bật *Client Isolation* (chặn 2 laptop kết nối với nhau).
- **Khóa bí mật dùng chung cho cả 2 máy** *(phải giống hệt từng ký tự để xác minh chữ ký HMAC-SHA256)*:
  ```text
  ogk_lab_demo_shared_hmac_secret_2026_secure_key_384bit
  ```

---

## PHẦN 1 — CÀI ĐẶT & CHẠY TRÊN MÁY CHA (SERVER + WEB QUẢN LÝ)

### Bước 1.1 — Tải code & cài thư viện (chỉ làm 1 lần đầu)
Mở **PowerShell** tại thư mục bạn muốn đặt dự án (VD: `D:\`) và chạy:

```powershell
# Nếu chưa có thư mục dự án:
git clone https://github.com/Minn-269/openguard-kids.git
cd openguard-kids

# (Nếu đã có thư mục dự án sẵn thì chỉ cần chạy:)
# git pull origin main

# Tạo môi trường ảo và cài thư viện Server
python -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -r ogk-server/requirements.txt
```

*(Nếu PowerShell báo lỗi chặn chạy script `.ps1`, chạy 1 lệnh `Set-ExecutionPolicy -Scope CurrentUser RemoteSigned` rồi chọn `Y`, sau đó chạy lại `.\.venv\Scripts\Activate.ps1`.)*

### Bước 1.2 — Lấy địa chỉ IP LAN/Hotspot của Máy Cha
```powershell
ipconfig
```
Tìm dòng **IPv4 Address** của mạng Wi-Fi/Hotspot đang dùng (ví dụ: `172.20.10.3` hoặc `192.168.137.1`). Ghi nhớ IP này để điền vào `$IP_MAY_CHA`.

### Bước 1.3 — Tạo chứng chỉ HTTPS & mở Firewall cổng `8443`
Mở **PowerShell với quyền Administrator** (chuột phải biểu tượng Windows → *Terminal (Admin)* / *PowerShell (Admin)*), đi tới thư mục `openguard-kids` và chạy:

```powershell
.\.venv\Scripts\Activate.ps1
$IP_MAY_CHA = "172.20.10.3"   # <-- ĐỔI THÀNH IP THẬT CỦA MÁY CHA TỪ BƯỚC 1.2

# 1. Tạo cặp chứng chỉ certs/server.crt & certs/server.key gắn đúng IP Máy Cha
python -c "import os, ipaddress, datetime as dt; from cryptography import x509; from cryptography.x509.oid import NameOID; from cryptography.hazmat.primitives import hashes, serialization; from cryptography.hazmat.primitives.asymmetric import rsa; ip='$IP_MAY_CHA'; os.makedirs('certs', exist_ok=True); k=rsa.generate_private_key(65537, 2048); n=x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, ip)]); now=dt.datetime.now(dt.timezone.utc); c=x509.CertificateBuilder().subject_name(n).issuer_name(n).public_key(k.public_key()).serial_number(x509.random_serial_number()).not_valid_before(now-dt.timedelta(minutes=5)).not_valid_after(now+dt.timedelta(days=365)).add_extension(x509.SubjectAlternativeName([x509.DNSName('localhost'), x509.IPAddress(ipaddress.IPv4Address('127.0.0.1')), x509.IPAddress(ipaddress.IPv4Address(ip))]), False).sign(k, hashes.SHA256()); open('certs/server.key','wb').write(k.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.TraditionalOpenSSL, serialization.NoEncryption())); open('certs/server.crt','wb').write(c.public_bytes(serialization.Encoding.PEM)); print('OK: Da tao certs/server.crt cho IP', ip)"

# 2. Mở cổng Firewall TCP 8443 cho mọi mạng (Public & Private)
New-NetFirewallRule -DisplayName "OpenGuard Kids Server 8443" -Direction Inbound -Protocol TCP -LocalPort 8443 -Profile Any -Action Allow -ErrorAction SilentlyContinue
```

> **Lưu ý:** Copy file **`certs\server.crt`** vừa tạo gửi sang Máy Con *(chỉ gửi file `.crt`, tuyệt đối không gửi `server.key`)*.

### Bước 1.4 — Chạy `OGK-Server` (giữ cửa sổ này mở suốt quá trình dùng)
```powershell
cd ogk-server
$env:OGK_HOST = "0.0.0.0"
$env:OGK_PORT = "8443"
$env:OGK_JWT_SECRET = "ogk_lab_demo_shared_hmac_secret_2026_secure_key_384bit"
python seed.py
python main.py
```
Thấy dòng `Uvicorn running on https://0.0.0.0:8443` là Máy Cha đã sẵn sàng!

### Bước 1.5 — Mở Web Quản lý & lấy mã ghép nối 8 ký tự
1. Mở Google Chrome trên Máy Cha vào **`https://127.0.0.1:8443/login`** *(lần đầu chọn `Advanced` → `Proceed to 127.0.0.1`)*.
2. Bấm **Đăng nhập nhanh Demo** (hoặc nhập `phuhuynh_demo` / `MatKhauAnToan123!`).
3. Bấm **Thêm thiết bị** → nhập tên con & tên máy → bấm **Sinh mã 8 ký tự** (mã có hiệu lực 10 phút).

---

## PHẦN 2 — CÀI ĐẶT & CHẠY TRÊN MÁY CON (OGK-AGENT + TRAY UI)

### Bước 2.1 — Kiểm tra mạng thông sang Máy Cha
Mở **PowerShell (Administrator)** trên Máy Con và kiểm tra:
```powershell
Test-NetConnection 172.20.10.3 -Port 8443   # <-- Đổi thành IP Máy Cha
```
- Bắt buộc thấy **`TcpTestSucceeded : True`** mới đi tiếp.
- Nếu báo `False`: kiểm tra Máy Con đã bắt đúng Hotspot với Máy Cha chưa, Máy Cha đã mở Firewall cổng `8443` ở Bước 1.3 và đang chạy `main.py` chưa.

### Bước 2.2 — Tải code, copy chứng chỉ & cài thư viện Agent (chỉ làm 1 lần đầu)
Trong cửa sổ **PowerShell (Administrator)** trên Máy Con:
```powershell
git clone https://github.com/Minn-269/openguard-kids.git
cd openguard-kids

# Tạo môi trường ảo và cài thư viện cho OGK-Agent
python -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -r ogk-agent/requirements.txt
```
Sau đó copy file **`server.crt`** từ Máy Cha đặt vào đúng đường dẫn **`openguard-kids\certs\server.crt`** trên Máy Con.

### Bước 2.3 — Ghép nối Máy Con bằng mã 8 ký tự (chỉ làm 1 lần cho mỗi thiết bị)
```powershell
cd ogk-agent
$IP_MAY_CHA = "172.20.10.3"   # <-- Đổi thành IP Máy Cha
$MA_8_KY_TU = Read-Host "Nhap ma ghep noi 8 ky tu tu Dashboard May Cha"

python installer/enroll_cli.py --server "https://$IP_MAY_CHA`:8443" --code $MA_8_KY_TU --cert ../certs/server.crt
```
Thành công sẽ hiện: `Ghép đôi thành công! Device ID = ...` và lưu cấu hình mã hóa AES-256-GCM + DPAPI vào `ogk-agent\agent_data\agent_config.json`.

### Bước 2.4 — Chạy `OGK-Agent` (cửa sổ PowerShell **Administrator** số 1 — giữ mở)
```powershell
$env:OGK_POLICY_HMAC_SECRET = "ogk_lab_demo_shared_hmac_secret_2026_secure_key_384bit"

# Chạy THẬT 100% (chặn Web tự động qua --manage-dns + chặn App .exe + khóa Windows thật):
python service/win_service.py debug --manage-dns

# (Hoặc nếu chỉ muốn test chặn Web & App mà CHƯA khóa màn hình Windows, thêm --dry-run:)
# python service/win_service.py debug --dry-run --manage-dns
```
> **Tác dụng của cờ `--manage-dns` (`WindowsDNSGuard`):**
> - Tự động sao lưu cấu hình DNS gốc của Máy Con.
> - Tự động trỏ DNS card mạng Wi-Fi/Ethernet sang `127.0.0.1` (Local DNS Proxy cổng `53`).
> - Tự động làm mới DNS cache mỗi khi Máy Cha bỏ chặn trang web.
> - **Tự động khôi phục lại DNS gốc khi bạn nhấn `Ctrl + C` hoặc bấm nút `[X]` đóng cửa sổ**, giúp Máy Con không bao giờ bị mất mạng sau khi tắt Agent.

### Bước 2.5 — Bật giao diện Khay hệ thống `Tray UI` (cửa sổ PowerShell **thường** số 2 — **BẮT BUỘC**)
> Theo nguyên tắc minh bạch **NT1**, nếu `Tray UI` không chạy thì Agent sẽ tạm dừng cưỡng chế giờ và ứng dụng.

Mở **cửa sổ PowerShell thứ 2** (quyền người dùng thường) tại thư mục `openguard-kids` trên Máy Con:
```powershell
.\.venv\Scripts\Activate.ps1
cd ogk-agent
python tray_ui/main_tray.py
```
Lúc này:
- Góc dưới phải màn hình Máy Con hiện biểu tượng khiên **OpenGuard Kids**.
- Trên Dashboard **Máy Cha**, thiết bị Máy Con lập tức chuyển sang **Trực tuyến (chấm xanh)**.

### Bước 2.6 — Tắt Secure DNS trên trình duyệt Máy Con (để lọc Web qua `127.0.0.1`)
- Trên **Google Chrome** của Máy Con: mở `chrome://settings/security` → kéo xuống tắt tạm **Use secure DNS**.
- Trên **Microsoft Edge** của Máy Con: mở `edge://settings/privacy` → tắt tạm **Use secure DNS**.

---

## PHẦN 3 — KIỂM TRA NHANH SAU KHI CHẠY

1. **Test chặn Web:** Trên Máy Cha vào **Chính sách** → đảm bảo có `tiktok.com` trong danh sách chặn → bấm **Lưu**. Trên Máy Con mở `tiktok.com` sẽ **bị chặn thật**; mở `hcmus.edu.vn` hoặc `tongdai111.vn` **luôn mở bình thường (NT6)**.
2. **Test chặn App:** Trên Máy Cha thêm `notepad.exe` vào *Ứng dụng bị giới hạn* → bấm **Lưu**. Mở Notepad trên Máy Con sẽ tự đóng trong ~2 giây kèm thông báo lý do trên Tray UI.
3. **Test WebSocket `< 5s`:** Bấm **Thưởng +15 phút** hoặc **Khóa máy ngay** trên Máy Cha → quan sát Máy Con phản hồi gần như tức thì.
4. **Test Đối thoại NT3 & Minh bạch NT5:** Chuột phải biểu tượng khiên trên Máy Con để **Xin thêm giờ** hoặc mở **Cửa sổ Minh bạch** xem cùng nhật ký thay đổi với Máy Cha.

---

## PHẦN 4 — LỆNH KHÔI PHỤC DNS DỰ PHÒNG & XỬ LÝ LỖI NHANH

- **Tắt an toàn khi xong việc:** Bấm **`Ctrl + C`** ở cửa sổ `win_service.py` trên Máy Con (`WindowsDNSGuard` sẽ tự trả lại DNS gốc), sau đó tắt Tray UI và Server.
- **Lệnh dự phòng nếu Máy Con bị sập nguồn đột ngột khiến chưa kịp trả DNS** (chạy PowerShell **Administrator** trên Máy Con):
  ```powershell
  Set-DnsClientServerAddress -InterfaceAlias "Wi-Fi" -ResetServerAddresses
  ipconfig /flushdns
  ```
- **Các lỗi thường gặp:**
  - *Báo sai chữ ký HMAC:* Kiểm tra `OGK_JWT_SECRET` (Máy Cha) và `OGK_POLICY_HMAC_SECRET` (Máy Con) đã đặt giống hệt nhau chưa.
  - *Agent chạy nhưng không chặn Notepad:* Kiểm tra đã mở cửa sổ thứ 2 chạy `python tray_ui/main_tray.py` chưa (nguyên tắc NT1).
  - *DNS Proxy báo lùi sang cổng `5353`:* Bạn đang chạy `win_service.py` ở PowerShell thường — hãy đóng và mở lại bằng **Run as Administrator**.
  - *Chrome vẫn vào được trang bị chặn dù `nslookup tiktok.com 127.0.0.1` trả `0.0.0.0`:* Tắt *Use secure DNS* trong Chrome, mở `chrome://net-internals/#dns` bấm **Clear host cache**, rồi chạy `ipconfig /flushdns`.
