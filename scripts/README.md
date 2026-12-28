# Thư mục `scripts/` — Kịch bản khởi chạy nhanh trên Windows

Chỉ cần nhấp đúp các tệp **`.bat`** ngay trong thư mục này. Thư mục con [`lib/`](lib/) chứa các tệp thực thi nền (`.ps1`, `.py`) được gọi bởi các tệp `.bat` — không cần mở trực tiếp hay sửa tay nếu không thay đổi logic khởi chạy.

| Tệp `.bat` | Công dụng | Khi nào dùng |
| --- | --- | --- |
| [`chay_may_cha_internet.bat`](chay_may_cha_internet.bat) | Khởi chạy `OGK-Server` + Cloudflare Quick Tunnel (`https://*.trycloudflare.com`). | Demo 2 máy khác mạng (Wi-Fi / 4G) không cần VPS hay mở port. |
| [`chay_may_con.bat`](chay_may_con.bat) | Tự xin quyền Admin, ghép nối mã 8 ký tự, mở Tray UI (NT1) và chạy `OGK-Agent --manage-dns`. | Chạy trên Máy Con Windows. |
| [`mo_giao_dien_may_con.bat`](mo_giao_dien_may_con.bat) | Mở nhanh cửa sổ Trang chủ Máy Con (`Quiet Clarity · Calm Teal`) qua IPC cục bộ. | Khi `OGK-Agent` đã chạy và muốn mở lại giao diện Máy Con. |
| [`tat_may_con.bat`](tat_may_con.bat) | Dừng sạch `OGK-Agent` / `Tray UI`, khôi phục DNS card mạng về tự động (DHCP) và xóa cache DNS. | Khi muốn tắt hẳn Máy Con hoặc khôi phục mạng. |
| [`mo_2_may_chrome.bat`](mo_2_may_chrome.bat) | Mở song song 2 cửa sổ Chrome: Quản lý (`127.0.0.1:8080/login`) và Giả lập Máy Con (`child-demo`). | Demo nhanh giao diện trên 1 máy (cần chạy `OGK-Server` cổng `8080` trước). |

> **Lưu ý:** Trình cài đặt Windows Service (`install_service.bat`, `set_acl.ps1`, `enroll_cli.py`, `uninstall_cli.py`) vẫn đặt tại [`ogk-agent/installer/`](../ogk-agent/installer/).
