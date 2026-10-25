"""
FILE: ogk-agent/service/policy_enforcer.py
PHỤ TRÁCH: Sinh viên 3 - Tuần 2 & Tuần 3
MỤC TIÊU: Bộ não trung tâm trên máy trẻ, kết hợp kiểm tra Quota ngày, Lịch biểu tuần (Weekly Schedule),
          trạng thái khóa khẩn cấp và điều phối ScreenTimeCounter + AppController + DNSProxy.
"""
from datetime import datetime
from typing import Dict, Any


class PolicyEnforcer:
    def __init__(self, local_cache, screentime_counter, app_controller, dns_proxy, ipc_server):
        self.local_cache = local_cache
        self.counter = screentime_counter
        self.app_controller = app_controller
        self.dns_proxy = dns_proxy
        self.ipc_server = ipc_server
        self.current_policy: Dict[str, Any] = self.local_cache.load_policy() or {}

    def is_within_blocked_schedule(self, now: datetime) -> bool:
        """
        TODO [SV3 - Tuần 2]: Kiểm tra giờ hiện tại (`now`) có rơi vào khung giờ cấm trong tuần không.
        Lưu ý trường hợp khung giờ qua đêm (ví dụ: từ 21:30 tối hôm trước đến 06:00 sáng hôm sau):
          - Nếu `start <= end` (ví dụ `19:00` đến `21:00`): cấm khi `start <= current_time <= end`.
          - Nếu `start > end` (ví dụ `21:30` đến `06:00`): cấm khi `current_time >= start` HOẶC `current_time <= end`.
        """
        # --- VIẾT CODE CỦA BẠN Ở ĐÂY ---
        return False

    def get_remaining_minutes_today(self) -> int:
        """
        TODO [SV3 - Tuần 2]: Tính số phút còn lại trong ngày hôm nay của trẻ.
        Công thức:
          - Xác định hôm nay là ngày thường (Thứ 2 - Thứ 6 -> dùng `weekday_quota_minutes`)
            hay cuối tuần (Thứ 7, Chủ nhật -> dùng `weekend_quota_minutes`).
          - Tổng quỹ thời gian hôm nay = `base_quota + bonus_minutes_today`.
          - Số phút còn lại = `max(0, total_quota - used_minutes_today)`.
        """
        # --- VIẾT CODE CỦA BẠN Ở ĐÂY ---
        return 60

    def enforce_cycle(self):
        """
        TODO [SV3 - Tuần 2 & Tuần 3]: Thực thi một chu kỳ kiểm tra chính sách (gọi mỗi 2 giây).
        Các bước thực hiện:
          1. Cập nhật bộ đếm thời gian `used_minutes = self.counter.tick()`.
          2. Kiểm tra 3 điều kiện khóa máy:
             (a) `self.current_policy.get("is_emergency_locked") == True` (Phụ huynh bấm khóa khẩn).
             (b) `self.is_within_blocked_schedule(datetime.now()) == True` (Đang trong giờ đi ngủ / giờ cấm).
             (c) `self.get_remaining_minutes_today() <= 0` (Hết hạn mức thời gian trong ngày).
             -> Nếu vi phạm bất kỳ điều kiện nào, thông báo cho Tray UI và gọi `self.counter.lock_workstation(reason)`.
          3. Nếu còn trong thời gian được phép dùng máy, gọi `self.app_controller.scan_and_enforce(...)`.
        """
        # --- VIẾT CODE CỦA BẠN Ở ĐÂY ---
        pass
