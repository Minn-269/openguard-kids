"""
FILE: ogk-agent/service/app_controller.py
PHỤ TRÁCH: Sinh viên 3 - Tuần 2
MỤC TIÊU: Quét tiến trình định kỳ qua `psutil`, đóng các file thực thi (.exe) nằm trong danh sách cấm
          và bắn sự kiện sang Tray UI để hiển thị thông báo rõ lý do cho trẻ.
"""
from typing import List, Callable
import psutil


class AppController:
    def __init__(self, on_app_blocked_callback: Callable[[str, str], None]):
        """
        `on_app_blocked_callback(exe_name, reason)`: Hàm callback gọi sang IPC Server và LocalCache
        để vừa hiển thị popup minh bạch cho trẻ, vừa lưu sự kiện gửi về cho phụ huynh.
        """
        self.on_app_blocked = on_app_blocked_callback

    def scan_and_enforce(self, blacklist_exes: List[str], whitelist_exes: List[str], is_study_hour: bool = False):
        """
        TODO [SV3 - Tuần 2]: Duyệt danh sách tiến trình đang chạy và chặn ứng dụng vi phạm.
        Các bước thực hiện:
          1. Chuẩn hóa danh sách `blacklist_exes` và `whitelist_exes` về chữ thường (`.lower()`).
          2. Duyệt qua `psutil.process_iter(['pid', 'name'])`.
          3. Với mỗi tiến trình:
             - Bỏ qua các tiến trình hệ thống cốt lõi của Windows và chính tiến trình của OGK-Agent.
             - Nếu tên file `.exe` nằm trong `blacklist_exes`:
               + Gọi `proc.terminate()` (hoặc `proc.kill()` nếu không đóng sau 1 giây).
               + Gọi `self.on_app_blocked(exe_name, "Ứng dụng nằm trong danh sách giới hạn của phụ huynh")`.
             - Mở rộng: Nếu đang trong giờ học (`is_study_hour == True`) và phụ huynh bật chế độ Whitelist,
               chỉ cho phép các ứng dụng học tập trong `whitelist_exes` hoạt động.
          4. Bắt các ngoại lệ `psutil.NoSuchProcess` và `psutil.AccessDenied` để vòng lặp không bị crash.
        """
        # --- VIẾT CODE CỦA BẠN Ở ĐÂY ---
        pass
