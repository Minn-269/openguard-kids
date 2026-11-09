"""
FILE: ogk-agent/service/app_controller.py
PHỤ TRÁCH: Sinh viên 3 - Tuần 2
MỤC TIÊU: Quét tiến trình định kỳ qua `psutil`, đóng các file thực thi (.exe) nằm trong danh sách cấm
          và bắn sự kiện sang Tray UI để hiển thị thông báo rõ lý do cho trẻ.
"""
from typing import List, Callable, Optional
import psutil
import os

SAFE_SYSTEM_EXES = {
    "system", "registry", "smss.exe", "csrss.exe", "wininit.exe",
    "services.exe", "lsass.exe", "svchost.exe", "winlogon.exe",
    "explorer.exe", "dwm.exe", "taskhostw.exe", "sihost.exe",
    "runtimebroker.exe", "conhost.exe", "fontdrvhost.exe",
    "spoolsv.exe", "searchindexer.exe", "ctfmon.exe", "logonui.exe",
    "cmd.exe", "powershell.exe", "python.exe", "pythonw.exe",
}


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
        blacklist = {exe.lower().strip() for exe in (blacklist_exes or []) if exe}
        whitelist = {exe.lower().strip() for exe in (whitelist_exes or []) if exe}
        current_pid = os.getpid()

        notified_apps = set()

        for proc in psutil.process_iter(['pid', 'name']):
            try:
                pid = proc.info['pid']
                raw_name = proc.info['name']

                if not raw_name:
                    continue

                exe_name = raw_name.lower()

                if pid == current_pid or exe_name in SAFE_SYSTEM_EXES:
                    continue

                block_reason = None
                if exe_name in blacklist:
                    block_reason = "Ứng dụng nằm trong danh sách giới hạn của phụ huynh"
                elif is_study_hour and whitelist and exe_name not in whitelist:
                    block_reason = "Đang trong giờ học, chỉ cho phép các ứng dụng học tập"

                if block_reason:
                    proc.terminate()
                    try:
                        proc.wait(timeout=1.0)
                    except psutil.TimeoutExpired:
                        proc.kill()

                    if exe_name not in notified_apps:
                        notified_apps.add(exe_name)
                        if self.on_app_blocked:
                            self.on_app_blocked(raw_name, block_reason)

            except (psutil.NoSuchProcess, psutil.AccessDenied, psutil.ZombieProcess):
                continue

    def get_active_foreground_app(self) -> Optional[str]:
        """
        Lấy tên file .exe của cửa sổ đang active trên màn hình (hoặc tiến trình người dùng đang chạy)
        để gửi kèm trong gói tin HeartbeatRequest.
        """
        if os.name == "nt":
            try:
                import ctypes
                from ctypes import wintypes

                hwnd = ctypes.windll.user32.GetForegroundWindow()
                if hwnd:
                    pid = wintypes.DWORD()
                    ctypes.windll.user32.GetWindowThreadProcessId(hwnd, ctypes.byref(pid))
                    if pid.value > 0:
                        proc = psutil.Process(pid.value)
                        name = proc.name()
                        if name:
                            return name.lower()
            except Exception:
                pass
        return None
