"""
FILE: ogk-agent/service/screentime_counter.py
PHỤ TRÁCH: Văn Quân - Giai đoạn 2
MỤC TIÊU: Đếm thời gian sử dụng thực tế bằng đồng hồ đơn điệu (monotonic clock)
          và khóa màn hình khi hết hạn mức (Quota) hoặc rơi vào khung giờ cấm.
"""
import time
import ctypes
import logging

import psutil

logger = logging.getLogger("OGKScreenTime")


class ScreenTimeCounter:
    def __init__(self, used_seconds_initial: int = 0, dry_run: bool = False):
        self.used_seconds_today = used_seconds_initial
        # Lưu mốc monotonic để trẻ đổi giờ hệ thống Windows cũng không ăn gian được thời gian
        self._last_tick = time.monotonic()
        # dry_run=True: chỉ ghi log khi khóa máy (dùng khi chạy script kiểm thử), không khóa màn hình thật
        self.dry_run = dry_run
        # Đếm số lần đã gọi lệnh khóa (phục vụ kiểm thử)
        self.lock_count = 0
        self.last_lock_reason = None

    def is_user_session_active(self) -> bool:
        """
        TODO [SV3 - Tuần 2]: Kiểm tra xem phiên đăng nhập của trẻ có đang hoạt động (active) không.
        Gợi ý:
          - Kiểm tra xem màn hình Windows có đang ở trạng thái khóa (`LogonUI.exe` đang chạy)
            hoặc dùng Windows API `WTSQuerySessionInformation` trong `pywin32` để kiểm tra `WTSActive`.
        """
        # --- VIẾT CODE CỦA BẠN Ở ĐÂY ---
        # Khi Windows đang ở màn hình khóa / đăng nhập, tiến trình hệ thống LogonUI.exe sẽ xuất hiện
        # -> không tính giờ oan cho trẻ trong khoảng thời gian này.
        for proc in psutil.process_iter(["name"]):
            try:
                name = proc.info["name"]
                if name and name.lower() == "logonui.exe":
                    return False
            except (psutil.NoSuchProcess, psutil.AccessDenied, psutil.ZombieProcess):
                continue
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
        now = time.monotonic()
        delta = now - self._last_tick
        self._last_tick = now
        if delta > 0 and self.is_user_session_active():
            self.used_seconds_today += int(round(delta))
        return int(self.used_seconds_today // 60)

    def reset_for_new_day(self):
        """Gọi khi đồng hồ bước qua 00:00 ngày mới: đưa số giây đã dùng về 0."""
        self.used_seconds_today = 0
        self._last_tick = time.monotonic()
        logger.info("[NEW DAY] Đã reset bộ đếm thời gian sử dụng về 0.")

    def lock_workstation(self, reason: str):
        """
        TODO [SV3 - Tuần 2]: Thực hiện khóa màn hình Windows hoặc đăng xuất phiên của trẻ khi hết giờ.
        Lưu ý kỹ thuật Windows Service:
          - Trên user session, có thể gọi `ctypes.windll.user32.LockWorkStation()`.
          - Từ Windows Service (Session 0), sử dụng `win32ts.WTSDisconnectSession(win32ts.WTS_CURRENT_SERVER_HANDLE, session_id, False)`
            để đưa máy trẻ về màn hình khóa đăng nhập ngay lập tức.
        """
        # --- VIẾT CODE CỦA BẠN Ở ĐÂY ---
        self.lock_count += 1
        self.last_lock_reason = reason
        logger.warning(f"[LOCK] Khóa màn hình: {reason}")

        if self.dry_run:
            logger.info("[LOCK][DRY-RUN] Đã gọi lệnh khóa màn hình (bỏ qua khóa thật khi kiểm thử).")
            return

        try:
            # Cách 1: Đang chạy trong phiên người dùng -> khóa trực tiếp
            if ctypes.windll.user32.LockWorkStation():
                return
        except (AttributeError, OSError) as e:
            logger.debug(f"LockWorkStation thất bại: {e}")

        try:
            # Cách 2: Đang chạy dưới dạng Windows Service (Session 0) -> ngắt phiên console đang hoạt động
            import win32ts

            session_id = win32ts.WTSGetActiveConsoleSessionId()
            win32ts.WTSDisconnectSession(win32ts.WTS_CURRENT_SERVER_HANDLE, session_id, False)
        except Exception as e:
            logger.error(f"[LOCK] Không thể khóa màn hình: {e}")
