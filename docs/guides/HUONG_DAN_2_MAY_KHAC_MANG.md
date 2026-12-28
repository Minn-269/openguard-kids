# Hướng Dẫn Chạy OpenGuard Kids Trên 2 Máy Khác Mạng (Qua Internet / 4G)

Từ bản nâng cấp này, **Máy Cha** và **Máy Con** có thể chạy ở **2 mạng hoàn toàn khác nhau** (ví dụ: Máy Cha dùng Wi-Fi ở nhà hoặc 4G, Máy Con dùng Wi-Fi trường học / 4G khác nhà mạng) mà **không cần cùng mạng LAN**, **không cần mở port Router** và **không cần copy chứng chỉ `server.crt`**.

---

## CÁCH 1 — Nhanh nhất & Miễn phí 100%: Dùng Cloudflare Tunnel (`scripts/chay_may_cha_internet.bat`)

> Không cần đăng ký tài khoản, không cần thẻ ngân hàng, có sẵn **HTTPS + WebSocket `wss://` chuẩn CA toàn cầu**.

### Bước 1 — Trên Máy Cha (mạng A bất kỳ)
1. Nhấp đúp file **`scripts/chay_may_cha_internet.bat`** trong thư mục `openguard-kids`.
   - Lần đầu tiên script sẽ tự tải `cloudflared.exe` chính chủ từ Cloudflare vào thư mục `tools/` (~35 MB).
   - Sau 3–5 giây, màn hình hiện dòng màu xanh lá chứa đường link công khai dạng:
     ```text
     https://something-random-words.trycloudflare.com
     ```
2. Mở Chrome trên Máy Cha (hoặc ngay trên điện thoại 4G) vào link `https://<link-tren>/login`, đăng nhập `phuhuynh_demo` / `MatKhauAnToan123!`, rồi bấm **Thêm thiết bị** để lấy **mã ghép nối 8 ký tự** (hiệu lực 10 phút).

### Bước 2 — Trên Máy Con (mạng B bất kỳ — 4G, Wi-Fi trường, Wi-Fi nhà khác)
1. Nhấp đúp file **`scripts/chay_may_con.bat`** → bấm **Yes** cấp quyền Administrator.
2. Khi được hỏi nhập Link HTTPS hoặc IP Máy Cha, dán nguyên đường link **`https://<link-tren>`** (ví dụ `https://something-random-words.trycloudflare.com`).
   - Script tự động nhận diện tên miền Internet công khai, xác thực HTTPS bằng **kho chứng chỉ CA chuẩn của hệ điều hành (`--cert system`)**, không cần copy `server.crt`.
3. Nhập **mã ghép nối 8 ký tự** lấy từ Máy Cha → chọn chế độ khóa → Máy Con tự bật **Tray UI (khiên Calm Teal)** và **`OGK-Agent --manage-dns`**.
4. **An toàn mạng tích hợp sẵn:**
   - `dns_proxy.py` tự động miễn chặn tên miền `*.trycloudflare.com` của Máy Cha kể cả khi bật *Chế độ nghiêm ngặt*, nên Máy Con không bao giờ tự cắt liên lạc.
   - `sync_client.py` tự bật **WebSocket keepalive ping/pong mỗi 20 giây** và tự làm mới Access Token khi rớt mạng/chuyển Wi-Fi↔4G.
   - Khi nhấn `Ctrl + C` tắt Máy Con, `WindowsDNSGuard` tự động khôi phục DNS gốc.

> **Lưu ý về Cloudflare Quick Tunnel:** Mỗi lần tắt và bật lại `scripts/chay_may_cha_internet.bat`, link `*.trycloudflare.com` sẽ đổi sang một tên ngẫu nhiên mới → nếu muốn dùng lâu dài 24/7 với **1 link cố định vĩnh viễn**, dùng Cách 2 (Tailscale) hoặc Cách 3 (Cloud VPS / Render).

---

## CÁCH 2 — Dùng lâu dài, IP cố định miễn phí (Tailscale VPN Mesh)
1. Cài **Tailscale** miễn phí và đăng nhập cùng 1 tài khoản trên cả Máy Cha và Máy Con.
2. Máy Cha có IP cố định dạng `100.x.y.z` — chạy `OGK-Server` với chứng chỉ gắn IP `100.x.y.z` và ghép nối Máy Con tới `https://100.x.y.z:8443` là chạy xuyên mọi mạng, không bao giờ đổi địa chỉ.

## CÁCH 3 — Triển khai Cloud cố định (Render / Railway / VPS có tên miền)
1. Đẩy `ogk-server/` lên VPS/Render với biến môi trường:
   ```text
   OGK_ENV=production
   OGK_TUNNEL_MODE=true
   OGK_COOKIE_SECURE=auto
   OGK_JWT_SECRET=<khóa_ngẫu_nhiên_tối_thiểu_32_ký_tự>
   ```
2. Trên Máy Con chạy:
   ```powershell
   python installer/enroll_cli.py --server https://ogk.tenmiencuaban.com --code <MA_8_KY_TU> --cert system
   ```
   *(Nhớ đặt `OGK_POLICY_HMAC_SECRET` trên Máy Con khớp với `OGK_JWT_SECRET` của Server.)*
