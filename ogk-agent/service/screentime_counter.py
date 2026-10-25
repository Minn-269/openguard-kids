"""
FILE: ogk-agent/service/screentime_counter.py
PHỤ TRÁCH: Sinh viên 3 - Tuần 2
MỤC TIÊU: Đếm thời gian sử dụng thực tế bằng đồng hồ đơn điệu (monotonic clock)
          và khóa màn hình khi hết hạn mức (Quota) hoặc rơi vào khung giờ cấm.
"""
import time
import ctypes


class ScreenTimeCounter:
    def __init__(self, used_seconds_initial: int = 0):
        self.used_seconds_today = used_seconds_initial
        # Lưu mốc monotonic để trẻ đổi giờ hệ thống Windows cũng không ăn gian được thời gian
        self._last_tick = time.monotonic()

    def is_user_session_active(self) -> bool:
        """
        TODO [SV3 - Tuần 2]: Kiểm tra xem phiên đăng nhập của trẻ có đang hoạt động (active) không.
        Gợi ý:
          - Kiểm tra xem màn hình Windows có đang ở trạng thái khóa (`LogonUI.exe` đang chạy)
            hoặc dùng Windows API `WTSQuerySessionInformation` trong `pywin32` để kiểm tra `WTSActive`.
        """
        # --- VIẾT CODE CỦA BẠN Ở ĐÂY ---
        return True

    def tick(self) -> int:
        """
        TODO [SV3 - Tuần 2]: Cập nhật số giây sử dụng thực tế dựa trên `time.monotonic()`.
        Vì sao phải dùng `time.monotonic()` thay vì `time.time()`?
          - Nếu dùng `time.time()`, trẻ có thể chỉnh lùi đồng hồ Windows để tránh bị tính giờ.
          - `time.monotonic()` luôn tăng đều kể từ lúc máy bật, bất chấp đồng hồ hệ thống bị đổi.
        Các bước thực hiện:
          1. Tính `delta = time.monotonic() - self._last_tick` và cập nhật `self._last_tick`.
          2. Nếu `self.is_user_session_active()` là True, cộng `delta` vào `self.used_seconds_today`.
          3. Trả về tổng số phút đã dùng hôm nay (`int(self.used_seconds_today // 60)`).
        """
        # --- VIẾT CODE CỦA BẠN Ở ĐÂY ---
        return int(self.used_seconds_today // 60)

    def lock_workstation(self, reason: str):
        """
        TODO [SV3 - Tuần 2]: Thực hiện khóa màn hình Windows hoặc đăng xuất phiên của trẻ khi hết giờ.
        Lưu ý kỹ thuật Windows Service:
          - Trên user session, có thể gọi `ctypes.windll.user32.LockWorkStation()`.
          - Từ Windows Service (Session 0), sử dụng `win32ts.WTSDisconnectSession(win32ts.WTS_CURRENT_SERVER_HANDLE, session_id, False)`
            để đưa máy trẻ về màn hình khóa đăng nhập ngay lập tức.
        """
        # --- VIẾT CODE CỦA BẠN Ở ĐÂY ---
        pass
