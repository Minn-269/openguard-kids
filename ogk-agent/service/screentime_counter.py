"""
FILE: ogk-agent/service/screentime_counter.py
PHỤ TRÁCH: Văn Quân - Giai đoạn 2 & Giai đoạn 3
MỤC TIÊU: Đếm thời gian sử dụng thực tế bằng đồng hồ đơn điệu (monotonic clock),
          ngưng tính giờ khi không thao tác chuột/phím quá 5 phút (Idle Detection - F1),
          phát hiện hành vi chỉnh lùi đồng hồ hệ thống (Clock Tampering - F1),
          và khóa màn hình khi hết hạn mức (Quota) hoặc rơi vào khung giờ cấm.
"""

import ctypes
import logging
import os
import sys
import time

import psutil

# Đảm bảo import được `shared.constants` bất kể chạy từ thư mục nào
_SERVICE_DIR = os.path.dirname(os.path.abspath(__file__))
_ROOT_DIR = os.path.dirname(os.path.dirname(_SERVICE_DIR))
if _ROOT_DIR not in sys.path:
    sys.path.insert(0, _ROOT_DIR)

try:
    from shared.constants import IDLE_TIMEOUT_SECONDS
except ImportError:
    IDLE_TIMEOUT_SECONDS = 300

logger = logging.getLogger("OGKScreenTime")


class _LASTINPUTINFO(ctypes.Structure):
    """Cấu trúc LASTINPUTINFO của Win32 API dùng cho `user32.GetLastInputInfo`."""

    _fields_ = [
        ("cbSize", ctypes.c_uint),
        ("dwTime", ctypes.c_uint),
    ]


class ScreenTimeCounter:
    def __init__(
        self,
        used_seconds_initial: int = 0,
        dry_run: bool = False,
        idle_timeout_seconds: float = IDLE_TIMEOUT_SECONDS,
        clock_tamper_threshold_seconds: float = 120.0,
    ):
        self.used_seconds_today = used_seconds_initial
        # Lưu mốc monotonic để trẻ đổi giờ hệ thống Windows cũng không ăn gian được thời gian
        self._last_tick = time.monotonic()
        # Lưu độ lệch ban đầu giữa đồng hồ hệ thống (time.time) và đồng hồ phần cứng (time.monotonic)
        # để phát hiện hành vi chỉnh lùi/chỉnh sai đồng hồ Windows (F1)
        self._initial_offset: float = time.time() - time.monotonic()
        self.idle_timeout_seconds: float = float(idle_timeout_seconds)
        self.clock_tamper_threshold_seconds: float = float(clock_tamper_threshold_seconds)
        self._clock_tampered_pending: bool = False
        self.clock_tamper_detected: bool = False
        self.clock_tamper_count: int = 0

        # dry_run=True: chỉ ghi log khi khóa máy (dùng khi chạy script kiểm thử), không khóa màn hình thật
        self.dry_run = dry_run
        # Đếm số lần đã gọi lệnh khóa (phục vụ kiểm thử)
        self.lock_count = 0
        self.last_lock_reason = None

    def get_idle_seconds(self) -> float:
        """
        Lấy số giây kể từ lần thao tác chuột hoặc bàn phím cuối cùng của người dùng trên Windows
        bằng `ctypes.windll.user32.GetLastInputInfo` (F1 - Idle Detection).
        Nếu không phải Windows hoặc API không khả dụng (VD: chạy trong Session 0), trả về 0.0.
        """
        if os.name != "nt":
            return 0.0
        try:
            lii = _LASTINPUTINFO()
            lii.cbSize = ctypes.sizeof(_LASTINPUTINFO)
            if not ctypes.windll.user32.GetLastInputInfo(ctypes.byref(lii)):
                return 0.0
            tick_count = ctypes.windll.kernel32.GetTickCount()
            # Xử lý tràn số 32-bit unsigned (GetTickCount quay vòng sau ~49.7 ngày)
            elapsed_ms = (tick_count - lii.dwTime) & 0xFFFFFFFF
            return elapsed_ms / 1000.0
        except (AttributeError, OSError) as e:
            logger.debug(f"[IDLE] Không thể đọc GetLastInputInfo: {e}")
            return 0.0

    def _evaluate_clock_offset(self) -> bool:
        """
        So sánh độ lệch giữa `time.time()` và `time.monotonic()`.
        Nếu đồng hồ hệ thống bị chỉnh lệch quá `clock_tamper_threshold_seconds` (mặc định 120s),
        cập nhật lại `_initial_offset` và đánh dấu cờ `_clock_tampered_pending` để báo về PolicyEnforcer.
        """
        current_offset = time.time() - time.monotonic()
        drift = abs(current_offset - self._initial_offset)
        if drift > self.clock_tamper_threshold_seconds:
            self._initial_offset = current_offset
            self.clock_tamper_detected = True
            self.clock_tamper_count += 1
            self._clock_tampered_pending = True
            logger.warning(
                f"[SECURITY] Phát hiện đồng hồ hệ thống bị chỉnh lệch {drift:.1f}s "
                f"(ngưỡng {self.clock_tamper_threshold_seconds:.0f}s)!"
            )
            return True
        return False

    def check_clock_tampering(self) -> bool:
        """
        Kiểm tra xem có hành vi chỉnh lùi/chỉnh lệch đồng hồ hệ thống Windows quá 2 phút hay không (F1).
        Trả về `True` một lần cho mỗi lần phát hiện bất thường (hỗ trợ cả gọi trực tiếp lẫn gọi sau `tick()`).
        """
        self._evaluate_clock_offset()
        if self._clock_tampered_pending:
            self._clock_tampered_pending = False
            return True
        return False

    def is_user_session_active(self) -> bool:
        """
        Kiểm tra xem phiên đăng nhập của trẻ có đang hoạt động (active) không:
          1. Nếu màn hình Windows đang khóa (`LogonUI.exe` đang chạy) -> trả về `False`.
          2. Nếu người dùng không thao tác chuột/bàn phím quá `idle_timeout_seconds` (300s = 5 phút)
             -> trả về `False` để không tính giờ oan cho trẻ (F1).
        """
        # Khi Windows đang ở màn hình khóa / đăng nhập, tiến trình hệ thống LogonUI.exe sẽ xuất hiện
        for proc in psutil.process_iter(["name"]):
            try:
                name = proc.info["name"]
                if name and name.lower() == "logonui.exe":
                    return False
            except (psutil.NoSuchProcess, psutil.AccessDenied, psutil.ZombieProcess):
                continue

        # Không tính giờ nếu không thao tác chuột/bàn phím quá 5 phút (300 giây)
        return self.get_idle_seconds() <= self.idle_timeout_seconds

    def tick(self) -> int:
        """
        Cập nhật số giây sử dụng thực tế dựa trên `time.monotonic()` và kiểm tra độ lệch đồng hồ.
        Trả về tổng số phút đã dùng hôm nay (`int(self.used_seconds_today // 60)`).
        """
        self._evaluate_clock_offset()
        now = time.monotonic()
        delta = now - self._last_tick
        self._last_tick = now
        if delta > 0 and self.is_user_session_active():
            self.used_seconds_today += round(delta)
        return int(self.used_seconds_today // 60)

    def reset_for_new_day(self):
        """Gọi khi đồng hồ bước qua 00:00 ngày mới: đưa số giây đã dùng về 0."""
        self.used_seconds_today = 0
        self._last_tick = time.monotonic()
        self._initial_offset = time.time() - time.monotonic()
        logger.info("[NEW DAY] Đã reset bộ đếm thời gian sử dụng về 0.")

    def lock_workstation(self, reason: str):
        """
        Thực hiện khóa màn hình Windows hoặc đăng xuất phiên của trẻ khi hết giờ.
        """
        self.lock_count += 1
        self.last_lock_reason = reason
        logger.warning(f"[LOCK] Khóa màn hình: {reason}")

        if self.dry_run:
            logger.info(
                "[LOCK][DRY-RUN] Đã gọi lệnh khóa màn hình (bỏ qua khóa thật khi kiểm thử)."
            )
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


class AppGroupBudgetTracker:
    """
    Bộ đếm ngân sách thời gian độc lập theo từng nhóm ứng dụng (F1 — Nên có, Trang 6 PDF):
      - Mỗi nhóm ứng dụng (VD: `hoc_tap`, `tro_choi`) có một bộ đếm giây sử dụng riêng hoàn toàn
        độc lập với bộ đếm tổng ngày và độc lập với các nhóm khác.
      - `limit_minutes == 0`: không giới hạn thời gian (ví dụ nhóm `hoc_tap`: VS Code, Word...).
      - `limit_minutes > 0`: khi tổng giây sử dụng của nhóm vượt `limit_minutes * 60`, trả về danh sách
        ứng dụng thuộc nhóm đó để `AppController` đóng riêng nhóm quá hạn mà không ảnh hưởng nhóm học tập.
    """

    def __init__(self):
        self.used_seconds_by_group: dict[str, int] = {}

    def reset_for_new_day(self) -> None:
        self.used_seconds_by_group.clear()

    def record_tick(
        self,
        running_exes: set[str] | list[str],
        group_budgets: dict[str, dict] | None,
        elapsed_seconds: float,
    ) -> list[str]:
        if not group_budgets or elapsed_seconds <= 0:
            return []
        running_norm = {str(x).strip().lower() for x in (running_exes or []) if x}
        exceeded_exes: list[str] = []
        delta = max(0, round(float(elapsed_seconds)))

        for group_name, cfg in group_budgets.items():
            if not isinstance(cfg, dict):
                continue
            apps = {str(a).strip().lower() for a in (cfg.get("apps") or []) if a and str(a).strip()}
            if not apps:
                continue
            active_in_group = running_norm & apps
            if active_in_group:
                self.used_seconds_by_group[group_name] = (
                    int(self.used_seconds_by_group.get(group_name, 0)) + delta
                )
            limit_minutes = int(cfg.get("limit_minutes", 0) or 0)
            if (
                limit_minutes > 0
                and self.used_seconds_by_group.get(group_name, 0) >= limit_minutes * 60
            ):
                for exe in sorted(active_in_group):
                    if exe not in exceeded_exes:
                        exceeded_exes.append(exe)
        return exceeded_exes

    def get_summary(self, group_budgets: dict[str, dict] | None) -> dict[str, dict]:
        summary: dict[str, dict] = {}
        for group_name, cfg in (group_budgets or {}).items():
            if not isinstance(cfg, dict):
                continue
            used_sec = int(self.used_seconds_by_group.get(group_name, 0))
            limit_min = int(cfg.get("limit_minutes", 0) or 0)
            summary[group_name] = {
                "used_seconds": used_sec,
                "used_minutes": used_sec // 60,
                "limit_minutes": limit_min,
                "unlimited": limit_min <= 0,
                "exceeded": limit_min > 0 and used_sec >= limit_min * 60,
            }
        return summary
