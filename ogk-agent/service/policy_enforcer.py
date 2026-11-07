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
        blocked_hours = self.current_policy.get("blocked_hours") or {}
        if not blocked_hours:
            return False
        
        day_keys = ["mon", "tue", "wed", "thu", "fri", "sat", "sun"]
        today_key = day_keys[now.weekday()]
        slots = blocked_hours.get(today_key, [])
        current_time = now.strftime("%H:%M")
        for slot in slots:
            start = slot.get("start") if isinstance(slot, dict) else getattr(slot, "start", None)
            end = slot.get("end") if isinstance(slot, dict) else getattr(slot, "end", None)
            if not start or not end:
                continue
            if start <= end:
                if start <= current_time <= end:
                    return True
            else:
                if current_time >= start or current_time <= end:
                    return True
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
        now = datetime.now()
        if now.weekday() < 5:
            base_quota = self.current_policy.get("weekday_quota_minutes", 120)
        else:
            base_quota = self.current_policy.get("weekend_quota_minutes", 180)
        bonus_minutes = self.current_policy.get("bonus_minutes_today", 0)
        total_quota = base_quota + bonus_minutes
        used_minutes = int(self.counter.used_seconds_today // 60)
        return max(0, total_quota - used_minutes)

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
        self.counter.tick()
        
        if not self.counter.is_user_session_active():
            return
        now = datetime.now()
        
        if self.current_policy.get("is_emergency_locked", False):
            reason = "Thiết bị đã bị khóa khẩn cấp bởi phụ huynh."
            self.counter.lock_workstation(reason)
            return
        
        if self.is_within_blocked_schedule(now):
            reason = "Đang trong khung giờ nghỉ ngơi theo lịch biểu của phụ huynh."
            self.local_cache.enqueue_event({
                "event_type": "SCHEDULE_LOCKED",
                "target_name": "WINDOWS_SESSION",
                "reason": reason,
                "duration_seconds": 0,
                "occurred_at": now.isoformat()
            })
            self.counter.lock_workstation(reason)
            return
        
        if self.get_remaining_minutes_today() <= 0:
            reason = "Đã hết hạn mức thời gian sử dụng máy tính trong ngày hôm nay."
            self.local_cache.enqueue_event({
                "event_type": "QUOTA_EXCEEDED",
                "target_name": "WINDOWS_SESSION",
                "reason": reason,
                "duration_seconds": int(self.counter.used_seconds_today),
                "occurred_at": now.isoformat()
            })
            self.counter.lock_workstation(reason)
            return
        
        app_blacklist = self.current_policy.get("app_blacklist", [])
        app_whitelist = self.current_policy.get("app_whitelist", [])
        is_study_hour = self.current_policy.get("is_study_hour", False)
        self.app_controller.scan_and_enforce(
            blacklist_exes=app_blacklist,
            whitelist_exes=app_whitelist,
            is_study_hour=is_study_hour
        )
