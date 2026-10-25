"""
FILE: ogk-agent/tray_ui/main_tray.py
PHỤ TRÁCH: Sinh viên 4 (Desktop UI Lead) - Tuần 1 đến Tuần 3
MỤC TIÊU: Hiển thị biểu tượng OpenGuard Kids trên khay hệ thống (System Tray),
          đồng hồ đếm ngược thời gian còn lại và menu mở Màn hình minh bạch / Xin thêm giờ.
"""
from tray_ui.ipc_client import TrayIPCClient
from tray_ui.notifications import CountdownNotifier


class OGKTrayApp:
    def __init__(self):
        self.ipc = TrayIPCClient()
        self.notifier = CountdownNotifier()

    def run(self):
        """
        TODO [SV4 - Tuần 1 & Tuần 2]: Xây dựng giao diện khay hệ thống bằng `pystray` + `tkinter`.
        Các bước thực hiện:
          1. Tạo icon trên System Tray với menu gồm 3 mục:
             - "Thời gian còn lại: -- phút" (cập nhật mỗi 5 giây qua `self.ipc.send_ipc_command("GET_STATUS")`).
             - "Màn hình Minh bạch (Quy tắc & Dữ liệu)" -> mở `TransparencyWindow`.
             - "Xin thêm giờ / Xin mở khóa" -> mở `RequestDialog`.
          2. Trong vòng lặp cập nhật trạng thái:
             - Gọi `self.notifier.check_and_notify(remaining_minutes, ...)` để cảnh báo mốc 15p / 5p.
             - Nếu phát hiện có sự kiện chặn App/Web mới từ Service đẩy sang, tự động bật `BlockPopup`
               giải thích rõ lý do bị chặn cho trẻ.
        """
        print("[OGK-TrayUI] Khởi chạy giao diện System Tray cho trẻ (TODO: SV4 hoàn thiện pystray/Tkinter)")


if __name__ == "__main__":
    app = OGKTrayApp()
    app.run()
