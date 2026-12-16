"""
FILE: ogk-agent/service/policy_enforcer.py
PHỤ TRÁCH: Quang Minh - Giai đoạn 2 & Giai đoạn 3
MỤC TIÊU: Bộ não trung tâm trên máy trẻ, kết hợp kiểm tra chữ ký toàn vẹn HMAC-SHA256 cho Policy,
          kiểm tra Quota ngày + cảnh báo mốc 10/5/1 phút + 60 giây ân hạn trước khi khóa,
          Lịch biểu tuần (Weekly Schedule), chống lạm dụng (F5 - Tray UI heartbeat),
          cơ chế hết hạn chính sách (Fail-open sau 7 ngày mất kết nối)
          và điều phối ScreenTimeCounter + AppController + DNSProxy.
"""
import logging
from datetime import datetime
import hashlib
import hmac
import json
import logging
import math
import os
import sys
import threading
import time
import uuid
from typing import Any, Dict, List, Optional

_AGENT_DIR = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
_ROOT_DIR = os.path.dirname(_AGENT_DIR)
for _path in (_AGENT_DIR, _ROOT_DIR):
    if _path not in sys.path:
        sys.path.insert(0, _path)

from shared.web_policy import approved_host

try:
    from shared import constants as _shared_constants
except ImportError:
    _shared_constants = None

GRACE_PERIOD_SECONDS = int(getattr(_shared_constants, "GRACE_PERIOD_SECONDS", 60))
EVENT_QUOTA_EXCEEDED = getattr(_shared_constants, "EVENT_QUOTA_EXCEEDED", "QUOTA_EXCEEDED")
EVENT_SCHEDULE_LOCKED = getattr(_shared_constants, "EVENT_SCHEDULE_LOCKED", "SCHEDULE_LOCKED")
CMD_LOCK_NOW = getattr(_shared_constants, "CMD_LOCK_NOW", "LOCK_NOW")
CMD_UNLOCK_NOW = getattr(_shared_constants, "CMD_UNLOCK_NOW", "UNLOCK_NOW")
CMD_ADD_TIME = getattr(_shared_constants, "CMD_ADD_TIME", "ADD_TIME")
CMD_RELOAD_POLICY = getattr(_shared_constants, "CMD_RELOAD_POLICY", "RELOAD_POLICY")
CMD_REQUEST_DECISION = getattr(_shared_constants, "CMD_REQUEST_DECISION", "REQUEST_DECISION")
CMD_PURGE_CACHE = getattr(_shared_constants, "CMD_PURGE_CACHE", "PURGE_CACHE")

DEFAULT_POLICY_HMAC_SECRET = "CHANGE_ME_IN_PRODUCTION_SUPER_SECRET_KEY"
DEFAULT_POLICY_MAX_OFFLINE_DAYS = 7
DEFAULT_FAIL_OPEN_WEEKDAY_QUOTA = 120
DEFAULT_FAIL_OPEN_WEEKEND_QUOTA = 180

logger = logging.getLogger("OGKPolicyEnforcer")


def _get_warning_thresholds() -> List[int]:
    """
    Lấy danh sách mốc cảnh báo phút còn lại (mặc định [10, 5, 1] theo F1).
    Tự động đọc từ `shared.constants.WARNING_THRESHOLDS_MINUTES` ngay khi GĐ3 hợp nhất.
    """
    if _shared_constants is not None and hasattr(_shared_constants, "GRACE_PERIOD_SECONDS"):
        thresholds = getattr(_shared_constants, "WARNING_THRESHOLDS_MINUTES", [10, 5, 1])
        return sorted({int(t) for t in thresholds if int(t) > 0}, reverse=True)
    return [10, 5, 1]


def _normalize_for_signing(value: Any) -> Any:
    """Chuyển đổi đệ quy các đối tượng Pydantic sang dict/list chuẩn JSON giống phía Server."""
    if hasattr(value, "model_dump"):
        return value.model_dump(mode="json")
    if isinstance(value, dict):
        return {k: _normalize_for_signing(v) for k, v in value.items()}
    if isinstance(value, list):
        return [_normalize_for_signing(item) for item in value]
    return value


class PolicyEnforcer:
    def __init__(
        self,
        local_cache,
        screentime_counter,
        app_controller,
        dns_proxy,
        ipc_server,
        hmac_secret: Optional[str] = None,
        grace_period_seconds: Optional[int] = None,
        max_offline_days: int = DEFAULT_POLICY_MAX_OFFLINE_DAYS,
        sync_client=None,
    ):
        self.local_cache = local_cache
        self.counter = screentime_counter
        self.app_controller = app_controller
        self.dns_proxy = dns_proxy
        self.ipc_server = ipc_server
        self.sync_client = sync_client

        self._lock = threading.RLock()
        self._hmac_secret = hmac_secret
        self.grace_period_seconds = (
            GRACE_PERIOD_SECONDS if grace_period_seconds is None else int(grace_period_seconds)
        )
        self.max_offline_days = int(max_offline_days)

        self._current_date_str: str = datetime.now().strftime("%Y-%m-%d")
        self.recent_blocked_events: List[Dict[str, Any]] = []
        self.pending_ui_notifications: List[Dict[str, Any]] = []
        self._warned_thresholds: set = set()
        self.active_warning: Optional[Dict[str, Any]] = None

        # Trạng thái đếm ngược 60 giây ân hạn trước khi khóa màn hình
        self._grace_period_start: Optional[float] = None
        self.in_grace_period: bool = False
        self.grace_seconds_remaining: int = 0
        self._quota_exceeded_recorded: bool = False
        self._schedule_lock_recorded_at: Optional[float] = None

        # Trạng thái chống lạm dụng (F5) và hết hạn chính sách ngoại tuyến (F4)
        self.enforcement_paused: bool = False
        self.last_server_sync_at: Optional[datetime] = None
        self._fail_open_logged: bool = False

        # Nạp chính sách đã lưu trong SQLite cục bộ (kiểm tra chữ ký HMAC nếu bản lưu có đính kèm chữ ký)
        self.current_policy: Dict[str, Any] = self._load_initial_policy()
        self._sync_dns_proxy_settings()

    def _get_hmac_secret(self) -> str:
        """Lấy khóa bí mật dùng để xác thực chữ ký HMAC-SHA256 của chính sách."""
        if self._hmac_secret is not None:
            return self._hmac_secret
        return (
            os.getenv("OGK_POLICY_HMAC_SECRET")
            or os.getenv("OGK_JWT_SECRET")
            or DEFAULT_POLICY_HMAC_SECRET
        )

    def _load_initial_policy(self) -> Dict[str, Any]:
        """
        Đọc chính sách từ LocalCacheDB lúc khởi động.
        - Nếu bản ghi trong SQLite có trường `hmac_signature` nhưng chữ ký sai -> nghi ngờ
          bị chỉnh sửa trộm file SQLite cục bộ, từ chối nạp và trả về `{}`.
        - Nếu bản ghi không có `hmac_signature` (dữ liệu giả lập offline GĐ2) -> vẫn cho nạp.
        """
        if not self.local_cache:
            return {}
        cached = self.local_cache.load_policy()
        if not isinstance(cached, dict):
            return {}
        if "hmac_signature" in cached and cached["hmac_signature"] is not None:
            if not self.verify_policy_signature(cached):
                logger.error(
                    "[SECURITY] Chính sách trong agent_cache.db có chữ ký HMAC không hợp lệ "
                    "(nghi ngờ bị chỉnh sửa trái phép). Từ chối nạp bản cache này!"
                )
                return {}
        return cached

    def _sync_dns_proxy_settings(self):
        """Đồng bộ danh sách chặn tên miền và cờ SafeSearch xuống LocalDNSProxy."""
        if not self.dns_proxy:
            return
        dns_blacklist = self.current_policy.get("dns_blacklist", [])
        if hasattr(self.dns_proxy, "update_blocklist"):
            self.dns_proxy.update_blocklist(dns_blacklist)
        if callable(getattr(self.dns_proxy, "configure_web_filter", None)):
            self.dns_proxy.configure_web_filter(self.current_policy.get("web_filter"))
        safe_search = bool(self.current_policy.get("safe_search_enabled", True))
        if callable(getattr(self.dns_proxy, "set_safe_search", None)):
            self.dns_proxy.set_safe_search(safe_search)
        try:
            self.dns_proxy.safe_search_enabled = safe_search
        except AttributeError:
            pass

    def _reset_grace_period(self):
        """Hủy trạng thái đếm ngược 60s ân hạn (khi được cấp thêm giờ hoặc sang ngày mới)."""
        self._grace_period_start = None
        self.in_grace_period = False
        self.grace_seconds_remaining = 0
        self._quota_exceeded_recorded = False
        if self.active_warning and self.active_warning.get("type") == "GRACE_PERIOD":
            self.active_warning = None

    def verify_policy_signature(self, policy_dict: Dict[str, Any]) -> bool:
        """
        Xác thực chữ ký toàn vẹn HMAC-SHA256 của gói tin Policy nhận từ Server hoặc từ SQLite.
        So sánh bằng `hmac.compare_digest` để chống tấn công timing attack.
        """
        normalized = _normalize_for_signing(policy_dict)
        if not isinstance(normalized, dict):
            return False

        provided_sig = normalized.get("hmac_signature")
        if not isinstance(provided_sig, str) or not provided_sig.strip():
            return False

        payload_without_sig = {k: v for k, v in normalized.items() if k != "hmac_signature"}
        canonical_json_bytes = json.dumps(
            payload_without_sig,
            sort_keys=True,
            separators=(",", ":"),
            ensure_ascii=False,
        ).encode("utf-8")

        expected_sig = hmac.new(
            self._get_hmac_secret().encode("utf-8"),
            canonical_json_bytes,
            hashlib.sha256,
        ).hexdigest()

        return hmac.compare_digest(expected_sig, provided_sig.strip())

    def reload_policy(self, new_policy: Dict[str, Any], verify_signature: bool = True) -> bool:
        """
        Cập nhật nóng chính sách mới từ Server và đồng bộ xuống LocalCache + DNSProxy.
        - Bắt buộc kiểm tra chữ ký `hmac_signature` trước khi áp dụng (trừ khi truyền `verify_signature=False`).
        - Nếu chữ ký không hợp lệ hoặc bị thiếu -> từ chối nạp, giữ nguyên chính sách hiện tại và trả về `False`.
        """
        normalized = _normalize_for_signing(new_policy)
        if not isinstance(normalized, dict) or not normalized:
            logger.warning("[PolicyEnforcer] Từ chối nạp chính sách rỗng hoặc sai định dạng.")
            return False

        if verify_signature and not self.verify_policy_signature(normalized):
            logger.error(
                "[SECURITY] Từ chối nạp chính sách mới: chữ ký toàn vẹn HMAC-SHA256 không hợp lệ hoặc bị thiếu!"
            )
            return False

        with self._lock:
            self.current_policy = dict(normalized)
            self.last_server_sync_at = datetime.now()
            self._fail_open_logged = False
            version = int(self.current_policy.get("version", 1))

            if self.local_cache:
                self.local_cache.save_policy(version, self.current_policy)
            self._sync_dns_proxy_settings()

            remaining = self.get_remaining_minutes_today()
            if remaining > 0:
                self._reset_grace_period()
                self._warned_thresholds = {t for t in self._warned_thresholds if t >= remaining}

        logger.info(
            f"[PolicyEnforcer] Xác thực HMAC thành công và đã cập nhật chính sách phiên bản v{version}."
        )
        return True

    def mark_server_synced(self, synced_at: Optional[datetime] = None):
        """Ghi nhận mốc thời gian đồng bộ Heartbeat thành công mới nhất từ Server."""
        with self._lock:
            self.last_server_sync_at = synced_at or datetime.now()
            self._fail_open_logged = False

    def is_policy_expired(self) -> bool:
        """
        Kiểm tra xem Agent đã mất kết nối với Server quá `max_offline_days` (mặc định 7 ngày) chưa.
        Nếu quá hạn -> kích hoạt chế độ an toàn `FAIL_OPEN_WITH_DEFAULT_QUOTA` (F4).
        """
        if self.last_server_sync_at is None:
            return False

        sync_dt: Optional[datetime] = None
        if isinstance(self.last_server_sync_at, datetime):
            sync_dt = self.last_server_sync_at
        elif isinstance(self.last_server_sync_at, (int, float)):
            sync_dt = datetime.fromtimestamp(self.last_server_sync_at)
        elif isinstance(self.last_server_sync_at, str):
            try:
                sync_dt = datetime.fromisoformat(self.last_server_sync_at)
            except ValueError:
                return False

        if sync_dt is None:
            return False

        offline_seconds = (datetime.now() - sync_dt).total_seconds()
        return offline_seconds > (self.max_offline_days * 86400)

    def record_violation_event(
        self,
        event_type: str,
        target_name: str,
        reason: str,
        duration_seconds: int = 0,
    ):
        """
        Ghi nhận sự kiện vi phạm vào hàng đợi SQLite (kèm `idempotency_key` UUID4 chống trùng
        khi đồng bộ bù offline) và lưu danh sách 20 sự kiện gần nhất cho Tray UI.
        """
        event_data = {
            "idempotency_key": str(uuid.uuid4()),
            "event_type": event_type,
            "target_name": target_name,
            "reason": reason,
            "duration_seconds": int(duration_seconds),
            "occurred_at": datetime.now().isoformat(),
        }
        if self.local_cache:
            self.local_cache.enqueue_event(event_data)
        with self._lock:
            self.recent_blocked_events.append(event_data)
            if len(self.recent_blocked_events) > 20:
                self.recent_blocked_events = self.recent_blocked_events[-20:]

    def is_within_blocked_schedule(self, now: datetime) -> bool:
        """
        Kiểm tra giờ hiện tại (`now`) có rơi vào khung giờ cấm trong tuần không.
        Hỗ trợ khung giờ qua đêm (ví dụ `21:30` đến `06:00`).
        """
        with self._lock:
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
        Tính số phút còn lại trong ngày hôm nay của trẻ:
          - Ngày thường (T2–T6) dùng `weekday_quota_minutes`, cuối tuần (T7–CN) dùng `weekend_quota_minutes`.
          - Nếu chính sách đã hết hạn ngoại tuyến > N ngày -> áp dụng hạn mức mặc định Fail-open.
          - Tổng quỹ thời gian = `base_quota + bonus_minutes_today`.
        """
        now = datetime.now()
        with self._lock:
            if self.is_policy_expired():
                base_quota = (
                    DEFAULT_FAIL_OPEN_WEEKDAY_QUOTA
                    if now.weekday() < 5
                    else DEFAULT_FAIL_OPEN_WEEKEND_QUOTA
                )
                bonus_minutes = 0
            else:
                if now.weekday() < 5:
                    base_quota = int(self.current_policy.get("weekday_quota_minutes", 120))
                else:
                    base_quota = int(self.current_policy.get("weekend_quota_minutes", 180))
                bonus_minutes = int(self.current_policy.get("bonus_minutes_today", 0))
        total_quota = base_quota + bonus_minutes
        used_minutes = int(self.counter.used_seconds_today // 60)
        return max(0, total_quota - used_minutes)

    def _update_countdown_warnings(self, remaining_minutes: int, now: datetime):
        """
        Cập nhật cảnh báo khi thời gian còn lại chạm các mốc [10, 5, 1] phút (F1)
        để Tray UI lấy qua IPC `GET_STATUS` và thông báo cho trẻ lưu bài.
        """
        thresholds = _get_warning_thresholds()
        if not thresholds:
            return

        # Nếu trẻ vừa được phụ huynh cộng thêm giờ, bỏ đánh dấu các mốc đã nhỏ hơn số phút còn lại mới
        self._warned_thresholds = {t for t in self._warned_thresholds if t >= remaining_minutes}
        if remaining_minutes > max(thresholds):
            if self.active_warning and self.active_warning.get("type") == "COUNTDOWN":
                self.active_warning = None
            return

        crossed = [t for t in sorted(thresholds) if remaining_minutes <= t]
        if not crossed:
            return

        tightest_threshold = crossed[0]
        if tightest_threshold not in self._warned_thresholds:
            # Đánh dấu luôn các mốc lớn hơn đã vượt qua để tránh báo ngược
            for t in crossed:
                self._warned_thresholds.add(t)
            self.active_warning = {
                "type": "COUNTDOWN",
                "threshold_minutes": tightest_threshold,
                "remaining_minutes": remaining_minutes,
                "message": f"Bạn còn {remaining_minutes} phút sử dụng máy tính hôm nay. Hãy lưu lại bài tập nhé!",
                "triggered_at": now.isoformat(),
            }
            logger.info(f"[WARNING] Cảnh báo mốc {tightest_threshold} phút (còn {remaining_minutes} phút).")

    def _is_tray_ui_alive(self) -> bool:
        """Kiểm tra Tray UI còn đang hiển thị công khai qua nhịp tim IPC (Chống lạm dụng F5)."""
        if self.ipc_server is None:
            return True
        if hasattr(self.ipc_server, "is_tray_ui_alive"):
            return bool(self.ipc_server.is_tray_ui_alive())
        return True

    def enforce_cycle(self):
        """
        Thực thi một chu kỳ kiểm tra chính sách (gọi mỗi 2 giây):
          1. Reset bộ đếm khi sang 00:00 ngày mới; cập nhật `counter.tick()` và lưu SQLite.
          2. Phát hiện chỉnh lùi đồng hồ hệ thống (nếu `ScreenTimeCounter.check_clock_tampering` có sẵn).
          3. Kiểm tra chống lạm dụng F5: nếu Tray UI bị tắt quá ngưỡng khi phiên User đang mở -> tạm dừng chặn.
          4. Kiểm tra khóa khẩn cấp, lịch biểu cấm, và hạn mức ngày (kèm 60s ân hạn lưu bài trước khi khóa).
          5. Quét và chặn ứng dụng theo tên `.exe` lẫn mã băm SHA-256.
        """
        now = datetime.now()
        today_str = now.strftime("%Y-%m-%d")

        # 1. Kiểm tra sang ngày mới (00:00) để reset bộ đếm về 0
        with self._lock:
            if today_str != self._current_date_str:
                self._current_date_str = today_str
                self._warned_thresholds.clear()
                self.active_warning = None
                self._reset_grace_period()
                if hasattr(self.counter, "reset_for_new_day"):
                    self.counter.reset_for_new_day()
                else:
                    self.counter.used_seconds_today = 0

        self.counter.tick()
        if self.local_cache and hasattr(self.local_cache, "save_daily_usage"):
            self.local_cache.save_daily_usage(self._current_date_str, self.counter.used_seconds_today)

        # 2. Tương thích với nâng cấp phát hiện lùi đồng hồ hệ thống của Văn Quân (F1)
        if hasattr(self.counter, "check_clock_tampering"):
            try:
                if self.counter.check_clock_tampering():
                    self.record_violation_event(
                        event_type="CLOCK_TAMPERED",
                        target_name="SYSTEM_CLOCK",
                        reason="Phát hiện đồng hồ hệ thống Windows bị thay đổi bất thường (lệch > 2 phút).",
                        duration_seconds=0,
                    )
            except Exception as exc:
                logger.debug(f"[PolicyEnforcer] Lỗi khi gọi check_clock_tampering: {exc}")

        if not self.counter.is_user_session_active():
            return

        # 3. Chống lạm dụng (Anti-stalkerware F5): tạm ngưng chặn nếu Tray UI không gửi nhịp tim
        if not self._is_tray_ui_alive():
            if not self.enforcement_paused:
                logger.warning(
                    "[ANTI-STALKERWARE] Không nhận được tín hiệu từ Tray UI quá thời gian quy định — "
                    "tạm dừng việc chặn và khóa máy để đảm bảo minh bạch (F5)."
                )
            self.enforcement_paused = True
            return

        if self.enforcement_paused:
            logger.info("[ANTI-STALKERWARE] Tray UI đã hoạt động trở lại — khôi phục thực thi chính sách.")
            self.enforcement_paused = False

        # 4. Cơ chế chính sách hết hạn sau N=7 ngày mất kết nối (FAIL_OPEN_WITH_DEFAULT_QUOTA - F4)
        policy_expired = self.is_policy_expired()
        if policy_expired:
            if not self._fail_open_logged:
                logger.warning(
                    f"[FAIL-OPEN] Đã mất kết nối Server quá {self.max_offline_days} ngày — "
                    "áp dụng chế độ FAIL_OPEN_WITH_DEFAULT_QUOTA (bỏ chặn app/lịch cũ, giữ hạn mức mặc định)."
                )
                self._fail_open_logged = True
        else:
            with self._lock:
                is_emergency_locked = bool(self.current_policy.get("is_emergency_locked", False))

            if is_emergency_locked:
                reason = "Thiết bị đã bị khóa khẩn cấp bởi phụ huynh."
                self.counter.lock_workstation(reason)
                return

            if self.is_within_blocked_schedule(now):
                reason = "Đang trong khung giờ nghỉ ngơi theo lịch biểu của phụ huynh."
                now_mono = time.monotonic()
                if (
                    self._schedule_lock_recorded_at is None
                    or (now_mono - self._schedule_lock_recorded_at) >= 60.0
                ):
                    self._schedule_lock_recorded_at = now_mono
                    self.record_violation_event(
                        event_type=EVENT_SCHEDULE_LOCKED,
                        target_name="WINDOWS_SESSION",
                        reason=reason,
                        duration_seconds=0,
                    )
                self.counter.lock_workstation(reason)
                return

        # 5. Kiểm tra hạn mức ngày + đếm ngược 60 giây ân hạn để trẻ kịp bấm Ctrl + S lưu bài
        remaining_minutes = self.get_remaining_minutes_today()
        if remaining_minutes <= 0:
            now_mono = time.monotonic()
            with self._lock:
                if self._grace_period_start is None:
                    self._grace_period_start = now_mono
                    self.in_grace_period = True
                    self.grace_seconds_remaining = max(0, self.grace_period_seconds)
                    logger.warning(
                        f"[GRACE PERIOD] Đã hết hạn mức sử dụng hôm nay — bắt đầu {self.grace_period_seconds} giây "
                        "ân hạn để trẻ lưu bài tập (Ctrl + S) trước khi khóa màn hình."
                    )

                elapsed = now_mono - self._grace_period_start
                remaining_grace = max(0, int(math.ceil(self.grace_period_seconds - elapsed)))
                self.grace_seconds_remaining = remaining_grace

                if elapsed < self.grace_period_seconds:
                    self.active_warning = {
                        "type": "GRACE_PERIOD",
                        "threshold_minutes": 0,
                        "remaining_minutes": 0,
                        "seconds_remaining": remaining_grace,
                        "message": (
                            f"Đã hết thời gian sử dụng hôm nay! Bạn còn {remaining_grace} giây ân hạn "
                            "để bấm Ctrl + S lưu bài tập trước khi máy tự khóa."
                        ),
                        "triggered_at": now.isoformat(),
                    }
                else:
                    self.grace_seconds_remaining = 0

            if elapsed >= self.grace_period_seconds:
                reason = "Đã hết hạn mức thời gian sử dụng máy tính trong ngày hôm nay."
                if not self._quota_exceeded_recorded:
                    self._quota_exceeded_recorded = True
                    self.record_violation_event(
                        event_type=EVENT_QUOTA_EXCEEDED,
                        target_name="WINDOWS_SESSION",
                        reason=reason,
                        duration_seconds=int(self.counter.used_seconds_today),
                    )
                self.counter.lock_workstation(reason)
                return
        else:
            with self._lock:
                self._reset_grace_period()
                self._update_countdown_warnings(remaining_minutes, now)

        # 6. Quét và đóng các ứng dụng vi phạm (bỏ qua khi ở trạng thái fail-open quá 7 ngày offline)
        if policy_expired or not self.app_controller:
            return

        with self._lock:
            app_blacklist = list(self.current_policy.get("app_blacklist", []))
            app_whitelist = list(self.current_policy.get("app_whitelist", []))
            app_blacklist_sha256 = list(self.current_policy.get("app_blacklist_sha256", []))
            is_study_hour = bool(self.current_policy.get("is_study_hour", False))

        self.app_controller.scan_and_enforce(
            blacklist_exes=app_blacklist,
            whitelist_exes=app_whitelist,
            is_study_hour=is_study_hour,
            blacklist_sha256=app_blacklist_sha256,
        )

    def push_ui_notification(
        self,
        notif_type: str,
        title: str,
        message: str,
        extra: Optional[Dict[str, Any]] = None,
    ):
        """Đẩy 1 thông báo vào hàng đợi `pending_ui_notifications` để Tray UI hiển thị cho trẻ."""
        item: Dict[str, Any] = {
            "id": str(uuid.uuid4()),
            "type": str(notif_type),
            "title": str(title),
            "message": str(message),
            "created_at": datetime.now().isoformat(timespec="seconds"),
        }
        if isinstance(extra, dict):
            item.update(extra)
        with self._lock:
            self.pending_ui_notifications.append(item)
            if len(self.pending_ui_notifications) > 20:
                self.pending_ui_notifications = self.pending_ui_notifications[-20:]

    def pop_ui_notifications(self) -> List[Dict[str, Any]]:
        """Lấy và xóa sạch các thông báo đang chờ hiển thị trên Tray UI (an toàn đa luồng)."""
        with self._lock:
            items = list(self.pending_ui_notifications)
            self.pending_ui_notifications.clear()
            return items

    def _persist_local_policy_update(self):
        """
        Lưu cập nhật nóng của `current_policy` xuống `local_cache`.
        Loại bỏ chữ ký `hmac_signature` cũ trước khi lưu tạm để tránh lệch chữ ký khi khởi động lại;
        ngay sau đó luồng nền sẽ kéo bản Policy đã ký HMAC mới nhất từ Server về ghi đè.
        """
        if not self.local_cache:
            return
        with self._lock:
            policy_snapshot = dict(self.current_policy)
            policy_snapshot.pop("hmac_signature", None)
            version = int(policy_snapshot.get("version", 1))
        self.local_cache.save_policy(version, policy_snapshot)

    def _trigger_async_policy_sync(self):
        """Kích hoạt luồng nền gọi Heartbeat kéo bản Policy đã ký HMAC mới nhất từ Server."""
        if self.sync_client is None or not callable(getattr(self.sync_client, "send_heartbeat_once", None)):
            return
        threading.Thread(
            target=self.sync_client.send_heartbeat_once,
            name="OGK-PolicySyncNow",
            daemon=True,
        ).start()

    def apply_emergency_command(self, cmd_data: Dict[str, Any]) -> Dict[str, Any]:
        """
        Thực thi ngay lập tức (< 5 giây) gói tin lệnh khẩn cấp nhận từ WebSocket Server:
          - `LOCK_NOW`: bật khóa khẩn cấp, lưu cache và khóa màn hình ngay.
          - `UNLOCK_NOW`: tắt khóa khẩn cấp và lưu cache.
          - `ADD_TIME`: cộng phút thưởng hôm nay, hủy ân hạn và báo tin vui cho Tray UI.
          - `RELOAD_POLICY`: gọi `sync_client.send_heartbeat_once()` kéo Policy mới (có HMAC).
          - `REQUEST_DECISION`: xử lý kết quả duyệt/từ chối yêu cầu (MORE_TIME / UNLOCK_TARGET)
            kèm `parent_note` đẩy sang Tray UI.
        """
        if not isinstance(cmd_data, dict):
            logger.warning("[EmergencyCmd] Bỏ qua gói lệnh không phải dict.")
            return {"ok": False, "command": None, "handled": False}

        command = str(cmd_data.get("command") or "").strip().upper()
        params = cmd_data.get("params") if isinstance(cmd_data.get("params"), dict) else {}

        if command == CMD_LOCK_NOW:
            reason = str(
                params.get("reason") or "Phụ huynh đã kích hoạt khóa khẩn cấp từ xa"
            ).strip()
            with self._lock:
                self.current_policy["is_emergency_locked"] = True
            self._persist_local_policy_update()
            self.push_ui_notification(
                notif_type="EMERGENCY_LOCK",
                title="Máy tính tạm khóa từ xa",
                message=reason,
            )
            logger.warning(f"[EmergencyCmd] Thực thi LOCK_NOW: {reason}")
            if self.counter is not None:
                self.counter.lock_workstation(reason)
            self._trigger_async_policy_sync()
            return {"ok": True, "command": command, "handled": True}

        if command == CMD_UNLOCK_NOW:
            with self._lock:
                self.current_policy["is_emergency_locked"] = False
            self._persist_local_policy_update()
            self.push_ui_notification(
                notif_type="EMERGENCY_UNLOCK",
                title="Phụ huynh đã mở khóa máy",
                message="Phụ huynh đã tắt chế độ khóa khẩn cấp, em có thể tiếp tục sử dụng máy.",
            )
            logger.info("[EmergencyCmd] Thực thi UNLOCK_NOW thành công.")
            self._trigger_async_policy_sync()
            return {"ok": True, "command": command, "handled": True}

        if command == CMD_ADD_TIME:
            raw_minutes = params.get("added_minutes", params.get("minutes", 15))
            try:
                added_minutes = max(0, int(raw_minutes))
            except (TypeError, ValueError):
                added_minutes = 15
            parent_note = str(params.get("parent_note") or "").strip()

            with self._lock:
                current_bonus = int(self.current_policy.get("bonus_minutes_today", 0) or 0)
                self.current_policy["bonus_minutes_today"] = current_bonus + added_minutes
                remaining = self.get_remaining_minutes_today()
                if remaining > 0:
                    self._reset_grace_period()
                    self._warned_thresholds = {
                        t for t in self._warned_thresholds if t >= remaining
                    }
            self._persist_local_policy_update()

            msg = f"Phụ huynh vừa thưởng thêm +{added_minutes} phút sử dụng máy hôm nay!"
            if parent_note:
                msg += f" Lời nhắn của bố mẹ: \"{parent_note}\""
            self.push_ui_notification(
                notif_type="TIME_ADDED",
                title=f"Được cộng thêm +{added_minutes} phút!",
                message=msg,
                extra={"added_minutes": added_minutes, "parent_note": parent_note},
            )
            logger.info(f"[EmergencyCmd] Thực thi ADD_TIME (+{added_minutes} phút).")
            self._trigger_async_policy_sync()
            return {
                "ok": True,
                "command": command,
                "handled": True,
                "added_minutes": added_minutes,
            }

        if command == CMD_RELOAD_POLICY:
            logger.info("[EmergencyCmd] Thực thi RELOAD_POLICY -> kéo chính sách mới qua Heartbeat.")
            synced = False
            if self.sync_client is not None and callable(
                getattr(self.sync_client, "send_heartbeat_once", None)
            ):
                synced = bool(self.sync_client.send_heartbeat_once())
            return {"ok": True, "command": command, "handled": True, "synced": synced}

        if command == CMD_REQUEST_DECISION:
            decision_status = str(params.get("status") or "").strip().upper()
            request_type = str(params.get("request_type") or "").strip().upper()
            parent_note = str(params.get("parent_note") or "").strip()
            target_name = str(params.get("target_name") or "").strip()
            raw_added = params.get("added_minutes", params.get("requested_minutes", 0))
            try:
                added_minutes = max(0, int(raw_added or 0))
            except (TypeError, ValueError):
                added_minutes = 0

            if decision_status == "APPROVED":
                changed_local = False
                if request_type == "MORE_TIME" and added_minutes > 0:
                    with self._lock:
                        current_bonus = int(self.current_policy.get("bonus_minutes_today", 0) or 0)
                        self.current_policy["bonus_minutes_today"] = current_bonus + added_minutes
                        remaining = self.get_remaining_minutes_today()
                        if remaining > 0:
                            self._reset_grace_period()
                            self._warned_thresholds = {
                                t for t in self._warned_thresholds if t >= remaining
                            }
                    changed_local = True
                    title = f"Yêu cầu xin thêm +{added_minutes} phút được duyệt!"
                    msg = f"Bố mẹ đã đồng ý cộng thêm {added_minutes} phút cho em."
                elif request_type == "UNLOCK_TARGET" and target_name:
                    clean_target = target_name.lower().strip().strip(".")
                    with self._lock:
                        dns_list = [
                            d for d in (self.current_policy.get("dns_blacklist") or [])
                            if str(d).lower().strip().strip(".") != clean_target
                        ]
                        app_list = [
                            a for a in (self.current_policy.get("app_blacklist") or [])
                            if str(a).lower().strip() != clean_target
                        ]
                        self.current_policy["dns_blacklist"] = dns_list
                        host = approved_host(clean_target)
                        if host:
                            options = self.current_policy.setdefault("web_filter", {})
                            approved = options.setdefault("allowlist", [])
                            if host not in approved:
                                approved.append(host)
                        self.current_policy["app_blacklist"] = app_list
                        self._sync_dns_proxy_settings()
                    changed_local = True
                    title = f"Đã mở khóa '{clean_target}'!"
                    msg = f"Bố mẹ đã đồng ý gỡ chặn cho '{clean_target}'."
                else:
                    title = "Yêu cầu của em đã được duyệt!"
                    msg = "Bố mẹ đã phê duyệt yêu cầu của em."

                if parent_note:
                    msg += f" Lời nhắn của bố mẹ: \"{parent_note}\""
                if changed_local:
                    self._persist_local_policy_update()
                self.push_ui_notification(
                    notif_type="REQUEST_APPROVED",
                    title=title,
                    message=msg,
                    extra={
                        "status": "APPROVED",
                        "request_type": request_type,
                        "added_minutes": added_minutes,
                        "target_name": target_name,
                        "parent_note": parent_note,
                    },
                )
                logger.info(
                    f"[EmergencyCmd] REQUEST_DECISION APPROVED ({request_type}, "
                    f"added_minutes={added_minutes}, target={target_name})."
                )
                self._trigger_async_policy_sync()
            else:
                msg = "Bố mẹ chưa đồng ý yêu cầu lần này."
                if parent_note:
                    msg += f" Lời nhắn của bố mẹ: \"{parent_note}\""
                self.push_ui_notification(
                    notif_type="REQUEST_REJECTED",
                    title="Phản hồi từ bố mẹ",
                    message=msg,
                    extra={
                        "status": decision_status or "REJECTED",
                        "request_type": request_type,
                        "target_name": target_name,
                        "parent_note": parent_note,
                    },
                )
                logger.info(f"[EmergencyCmd] REQUEST_DECISION {decision_status or 'REJECTED'}.")

            return {
                "ok": True,
                "command": command,
                "handled": True,
                "status": decision_status,
            }

        if command == CMD_PURGE_CACHE:
            purged_count = self._purge_local_event_cache()
            self.push_ui_notification(
                notif_type="DATA_PURGED",
                title="Bố mẹ đã xóa lịch sử hoạt động",
                message=(
                    "Toàn bộ bộ đệm sự kiện và lịch sử chặn cục bộ trên máy đã được xóa sạch "
                    "theo yêu cầu 'Xóa toàn bộ dữ liệu của con tôi' từ bố mẹ."
                ),
                extra={"purged_events": purged_count},
            )
            logger.info(
                f"[EmergencyCmd] Thực thi PURGE_CACHE thành công (đã xóa {purged_count} sự kiện cục bộ)."
            )
            return {
                "ok": True,
                "command": command,
                "handled": True,
                "purged_events": purged_count,
            }

        logger.warning(f"[EmergencyCmd] Không nhận diện được lệnh WebSocket: '{command}'")
        return {"ok": False, "command": command, "handled": False}

    def _purge_local_event_cache(self) -> int:
        """
        Xóa sạch hàng đợi sự kiện ngoại tuyến (`offline_events_queue`) trong `LocalCacheDB`
        và danh sách lịch sử chặn gần đây (`recent_blocked_events`) khi phụ huynh bấm nút Purge (F3).
        """
        purged_total = 0
        if (
            self.local_cache is not None
            and hasattr(self.local_cache, "pop_pending_events")
            and hasattr(self.local_cache, "delete_events_by_ids")
        ):
            for _ in range(100):
                rows = self.local_cache.pop_pending_events(limit=500)
                if not rows:
                    break
                ids = [int(r["id"]) for r in rows if isinstance(r, dict) and r.get("id") is not None]
                if not ids:
                    break
                self.local_cache.delete_events_by_ids(ids)
                purged_total += len(ids)

        with self._lock:
            self.recent_blocked_events.clear()

        return purged_total
