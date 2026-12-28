# Hướng Dẫn Chạy OpenGuard Kids (1 Máy Demo & 2 Máy Windows Chặn Thật Qua LAN / Hotspot)

Tài liệu hướng dẫn từng bước chạy **OpenGuard Kids (OGK)** theo hai chế độ:
- **Cách 1:** Demo nhanh trên **1 máy tính** (Web Quản lý + Trang giả lập Máy Con trên 2 cửa sổ Chrome).
- **Cách 2:** Triển khai **chặn Web/App và khóa máy thật trên 2 máy Windows** nối chung **Mobile Hotspot** (hoạt động ổn định ngay tại thư viện/trường học, tránh lỗi *Client Isolation* của Wi-Fi trường và không tốn 4G).

> **Yêu cầu chung:** Windows 10/11 (x64) đã cài **Python 3.11+** (tích chọn `Add Python to PATH`).

---

## CÁCH 1 — Demo nhanh trên 1 máy (2 cửa sổ Chrome)

Dùng khi cần trình diễn nhanh giao diện Dashboard, WebSocket hai chiều, Xin thêm giờ (NT3) và Báo cáo minh bạch (NT5) mà không cần chạm cấu hình DNS của Windows.

### Bước 1: Khởi chạy `OGK-Server`
Mở **PowerShell** và chạy:
```powershell
cd "D:\Dồ án học tập 2627 HK1\openguard-kids\ogk-server"
$env:OGK_JWT_SECRET = "ogk_lab_demo_shared_hmac_secret_2026_secure_key_384bit"
$env:OGK_COOKIE_SECURE = "false"
python seed.py
python -m uvicorn main:app --host 127.0.0.1 --port 8080
```

### Bước 2: Mở 2 cửa sổ Chrome
Nhấp đúp tệp `scripts/mo_2_may_chrome.bat` trong thư mục `openguard-kids`, hoặc mở thủ công:
- **Cửa sổ 1 (Máy Quản lý — Phụ huynh):** `http://127.0.0.1:8080/login`
  - Bấm **Đăng nhập nhanh Demo** (hoặc nhập `phuhuynh_demo` / `MatKhauAnToan123!`).
- **Cửa sổ 2 (Máy Con — mở cửa sổ Ẩn danh `Ctrl + Shift + N`):** `http://127.0.0.1:8080/child-demo?autoconnect=minh`
  - Tự động nối WebSocket làm **Bé Minh (#1)**, hoặc bấm **Đổi máy** để nhập mã 8 ký tự ghép nối máy mới.

---

## CÁCH 2 — Chạy CHẶN THẬT trên 2 máy Windows (Qua Mobile Hotspot / LAN)

> **Lưu ý quan trọng trước khi chạy:**
> 1. Wi-Fi thư viện/trường đại học thường bật **Client Isolation** (chặn 2 laptop giao tiếp ngang hàng). Hãy dùng **Mobile Hotspot của Máy 1** chia sẻ lại Wi-Fi trường (không tốn 4G, vẫn có Internet cho DNS Proxy).
> 2. Biến môi trường **`OGK_JWT_SECRET`** (trên Máy 1) và **`OGK_POLICY_HMAC_SECRET`** (trên Máy 2) **phải giống hệt nhau** để Agent xác minh chữ ký toàn vẹn HMAC-SHA256 của chính sách.

---

### PHẦN A — Trên Máy 1 (Máy Quản Lý / Chạy `OGK-Server`)

#### Bước 1: Bật Mobile Hotspot (chia sẻ Wi-Fi trường)
1. Nhấn `Win + I` → **Network & internet** → **Mobile hotspot**.
2. Ở mục **Share my internet connection from**, chọn **Wi-Fi**.
3. Gạt **Mobile hotspot** sang **On**.
4. Cho **Máy 2 (Máy Con)** bắt vào mạng Wi-Fi Hotspot vừa phát từ Máy 1.
5. Kiểm tra IP Hotspot của Máy 1 bằng lệnh:
   ```powershell
   ipconfig
   ```
   Tìm mục **Wireless LAN adapter Local Area Connection\*** — trên Windows mặc định địa chỉ IPv4 là **`192.168.137.1`**. *(Nếu máy bạn ra IP khác, thay `192.168.137.1` trong các lệnh bên dưới bằng IP thật đó.)*

#### Bước 2: Tạo chứng chỉ HTTPS gắn IP LAN & Mở Firewall cổng `8443`
Mở **PowerShell với quyền Administrator** trên Máy 1:
```powershell
cd "D:\Dồ án học tập 2627 HK1\openguard-kids"
$IP_SERVER = "192.168.137.1"   # Đổi nếu IP Hotspot/LAN của Máy 1 khác

# 1. Tạo cặp chứng chỉ certs/server.crt & certs/server.key gắn đúng IP SAN
python -c "import os, ipaddress, datetime as dt; from cryptography import x509; from cryptography.x509.oid import NameOID; from cryptography.hazmat.primitives import hashes, serialization; from cryptography.hazmat.primitives.asymmetric import rsa; ip='$IP_SERVER'; os.makedirs('certs', exist_ok=True); k=rsa.generate_private_key(65537, 2048); n=x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, ip)]); now=dt.datetime.now(dt.timezone.utc); c=x509.CertificateBuilder().subject_name(n).issuer_name(n).public_key(k.public_key()).serial_number(x509.random_serial_number()).not_valid_before(now-dt.timedelta(minutes=5)).not_valid_after(now+dt.timedelta(days=365)).add_extension(x509.SubjectAlternativeName([x509.DNSName('localhost'), x509.IPAddress(ipaddress.IPv4Address('127.0.0.1')), x509.IPAddress(ipaddress.IPv4Address(ip))]), False).sign(k, hashes.SHA256()); open('certs/server.key','wb').write(k.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.TraditionalOpenSSL, serialization.NoEncryption())); open('certs/server.crt','wb').write(c.public_bytes(serialization.Encoding.PEM)); print('OK: Da tao certs/server.crt cho IP', ip)"

# 2. Mở Firewall cổng TCP 8443 cho mọi profile mạng (Public/Private)
New-NetFirewallRule -DisplayName "OpenGuard Kids Server 8443" -Direction Inbound -Protocol TCP -LocalPort 8443 -Profile Any -Action Allow -ErrorAction SilentlyContinue
```

#### Bước 3: Khởi chạy `OGK-Server` lắng nghe mạng LAN (`0.0.0.0:8443`)
Giữ nguyên cửa sổ PowerShell này chạy suốt quá trình test:
```powershell
cd "D:\Dồ án học tập 2627 HK1\openguard-kids\ogk-server"
$env:OGK_HOST = "0.0.0.0"
$env:OGK_PORT = "8443"
$env:OGK_JWT_SECRET = "ogk_lab_demo_shared_hmac_secret_2026_secure_key_384bit"
python seed.py
python main.py
```

#### Bước 4: Đăng nhập Dashboard & Lấy mã ghép nối 8 ký tự
1. Mở Chrome trên Máy 1 vào: **`https://127.0.0.1:8443/login`** (chọn *Advanced → Proceed to 127.0.0.1* khi thấy cảnh báo chứng chỉ phòng Lab).
2. Bấm **Đăng nhập nhanh Demo** (`phuhuynh_demo` / `MatKhauAnToan123!`).
3. Lấy mã 8 ký tự có sẵn của **Bé An** hoặc bấm **Thêm thiết bị** để tạo mã mới (hiệu lực 10 phút).

---

### PHẦN B — Trên Máy 2 (Máy Con Windows — Chạy `OGK-Agent` + `Tray UI`)

#### Bước 1: Chép dự án & chứng chỉ sang Máy 2
1. Copy thư mục `openguard-kids` sang Máy 2.
2. **Quan trọng:** Copy file `certs/server.crt` mới vừa tạo ở **Phần A — Bước 2** từ Máy 1 sang đúng vị trí `openguard-kids\certs\server.crt` trên Máy 2.

#### Bước 2: Kiểm tra thông mạng & Cài thư viện Agent
Mở **PowerShell với quyền Administrator** tại thư mục `openguard-kids` trên Máy 2:
```powershell
# Kiểm tra kết nối tới Máy 1 (PHẢI thấy TcpTestSucceeded : True)
Test-NetConnection 192.168.137.1 -Port 8443

# Tạo môi trường ảo và cài thư viện (chỉ cần chạy lần đầu)
python -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -r ogk-agent/requirements.txt
```

#### Bước 3: Ghép nối Máy 2 với Máy 1 bằng mã 8 ký tự
```powershell
cd ogk-agent
$IP_SERVER = "192.168.137.1"
$MA_8_KY_TU = Read-Host "Nhap ma ghep noi 8 ky tu tu Dashboard May 1"
python installer/enroll_cli.py --server "https://$IP_SERVER`:8443" --code $MA_8_KY_TU --cert ../certs/server.crt
```
Thành công sẽ hiện: `Ghép đôi thành công! Device ID = ...`.

#### Bước 4: Chạy dịch vụ `OGK-Agent` (Giữ cửa sổ PowerShell Administrator này mở)
```powershell
$env:OGK_POLICY_HMAC_SECRET = "ogk_lab_demo_shared_hmac_secret_2026_secure_key_384bit"

# Chế độ test an toàn (chặn App + Web thật, CHƯA khóa màn hình Windows):
python service/win_service.py debug --dry-run

# HOẶC chế độ thực thi 100% (bấm "Khóa máy ngay" sẽ khóa màn hình Windows thật):
# python service/win_service.py debug
```
> Kiểm tra log trên màn hình: đảm bảo DNS Proxy đã mở thành công trên **`127.0.0.1:53`**.

#### Bước 5: Mở giao diện Khay hệ thống `Tray UI` (**Bắt buộc theo nguyên tắc NT1**)
> Nếu `Tray UI` không chạy, `OGK-Agent` sẽ tự tạm ngưng cưỡng chế giờ và ứng dụng để đảm bảo minh bạch với trẻ (NT1).

Mở **cửa sổ PowerShell thứ 2** (chế độ người dùng thường) tại thư mục `openguard-kids` trên Máy 2:
```powershell
.\.venv\Scripts\Activate.ps1
cd ogk-agent
python tray_ui/main_tray.py
```
Lúc này biểu tượng khiên **OpenGuard Kids** hiện ở khay hệ thống góc dưới phải Máy 2, và trên Dashboard Máy 1 thiết bị sẽ chuyển sang **Trực tuyến (Online)**.

#### Bước 6: Trỏ DNS của Máy 2 về `127.0.0.1` để kích hoạt **chặn Web thật**
Mở **PowerShell (Administrator)** trên Máy 2:
```powershell
# 1. Kiểm tra tên card mạng đang dùng (thường là "Wi-Fi" hoặc "Ethernet")
Get-NetAdapter | Where-Object Status -eq "Up" | Select-Object Name

# 2. Trỏ DNS về Local DNS Proxy của Agent (đổi "Wi-Fi" nếu tên card khác)
Set-DnsClientServerAddress -InterfaceAlias "Wi-Fi" -ServerAddresses ("127.0.0.1")
ipconfig /flushdns
```
> **Lưu ý trình duyệt Chrome/Edge trên Máy 2:** Vào `chrome://settings/security` → tắt tạm mục **Use secure DNS (DNS-over-HTTPS)** khi test để Chrome phân giải qua DNS Windows `127.0.0.1`.

---

## Các bài kiểm thử chặn thật giữa 2 máy

1. **Test chặn Website thật:**
   - Trên Máy 2 chạy `nslookup tiktok.com 127.0.0.1` → trả về **`0.0.0.0`** (đã chặn).
   - Mở trình duyệt trên Máy 2 vào `tiktok.com` → bị chặn truy cập thật.
   - Mở `hcmus.edu.vn` hoặc `tongdai111.vn` → **luôn cho phép** (nguyên tắc an toàn NT6).
2. **Test chặn ứng dụng `.exe` thật:**
   - Trên Máy 1 vào **Chính sách** → chọn thiết bị của Máy 2 → thêm `notepad.exe` vào mục **Ứng dụng bị giới hạn** → bấm **Lưu chính sách**.
   - Mở Notepad trên Máy 2 → bị tự động đóng kèm thông báo lý do minh bạch trên Tray UI (NT4).
3. **Test lệnh khẩn cấp thời gian thực (`< 5 giây`):**
   - Trên Máy 1 bấm **Thưởng +15 phút** → Tray UI trên Máy 2 bật thông báo cộng giờ ngay lập tức.
   - Trên Máy 1 bấm **Khóa máy ngay** → Máy 2 nhận lệnh tức thời (nếu bỏ `--dry-run` sẽ khóa màn hình Windows thật).
4. **Test đối thoại hai chiều (NT3) & Minh bạch (NT5):**
   - Nhấn chuột phải vào biểu tượng OpenGuard Kids ở khay hệ thống Máy 2 → chọn **Xin thêm giờ** gửi lên Máy 1 → duyệt trên trang **Yêu cầu từ con** ở Máy 1 và quan sát phản hồi hiện lại trên Máy 2.

---

## Khôi phục DNS Máy 2 sau khi test xong (**Rất quan trọng!**)

Sau khi dừng `win_service.py` trên Máy 2, **bắt buộc** chạy lệnh sau trong **PowerShell (Administrator)** trên Máy 2 để trả DNS về tự động (nếu quên, Máy 2 sẽ không vào được mạng sau khi tắt Agent):

```powershell
Set-DnsClientServerAddress -InterfaceAlias "Wi-Fi" -ResetServerAddresses
ipconfig /flushdns
```

---

## Xử lý nhanh các lỗi thường gặp

| Hiện tượng | Nguyên nhân | Cách khắc phục |
| :--- | :--- | :--- |
| `Test-NetConnection` báo `False` | Chưa bật Hotspot hoặc Windows Firewall chặn cổng `8443` | Kiểm tra Máy 2 đã bắt đúng Hotspot của Máy 1; chạy lại lệnh `New-NetFirewallRule ... -Profile Any` trên Máy 1; đảm bảo Server chạy `--host 0.0.0.0`. |
| Agent báo lỗi chữ ký HMAC không hợp lệ | Khóa bí mật 2 máy khác nhau | Đảm bảo `OGK_JWT_SECRET` (Máy 1) và `OGK_POLICY_HMAC_SECRET` (Máy 2) giống hệt từng ký tự. |
| Agent chạy nhưng không chặn App / không đếm giờ | Chưa mở `tray_ui/main_tray.py` | Bật `python tray_ui/main_tray.py` trên Máy 2 (quy tắc minh bạch NT1). |
| `nslookup` ra `0.0.0.0` nhưng Chrome vẫn vào được `tiktok.com` | Chrome đang bật Secure DNS (DoH) hoặc còn cache DNS | Tắt **Use secure DNS** trong `chrome://settings/security`, mở `chrome://net-internals/#dns` bấm **Clear host cache**, rồi chạy `ipconfig /flushdns`. |
| Agent báo không mở được cổng `53` (lùi về `5353`) | Chưa chạy PowerShell bằng quyền Administrator | Đóng cửa sổ cũ và mở lại PowerShell bằng **Run as Administrator** trước khi chạy `win_service.py debug`. |
