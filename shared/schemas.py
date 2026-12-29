"""
FILE: shared/schemas.py
PHỤ TRÁCH: Văn Quân - Giai đoạn 3 & Giai đoạn 5
Định nghĩa cấu trúc gói tin JSON (Pydantic Schemas) trao đổi qua HTTPS REST API và WebSocket.
"""

from datetime import datetime
from typing import Any

from pydantic import BaseModel, Field, field_validator

from shared.web_policy import hostname


class WebFilter(BaseModel):
    """Opt-in per device. Missing keys preserve the original DNS policy."""

    model_config = {"extra": "forbid"}
    family_dns: bool = False
    adult: bool = False
    gambling: bool = False
    threats: bool = False
    auto_update: bool = False
    ai: bool = False
    strict: bool = False
    allowlist: list[str] = Field(default_factory=list, max_length=1000)

    @field_validator("allowlist")
    @classmethod
    def normalize_exceptions(cls, values):
        return list(dict.fromkeys(hostname(item) for item in values))


class TimeSlot(BaseModel):
    """Khung giờ cấm hoặc cho phép trong ngày (Ví dụ: start='21:30', end='06:00')."""

    start: str = Field(..., description="Giờ bắt đầu định dạng HH:MM")
    end: str = Field(..., description="Giờ kết thúc định dạng HH:MM")


class PolicyPayload(BaseModel):
    """Cấu trúc chính sách dùng để đồng bộ và xác minh chữ ký HMAC-SHA256."""

    version: int = Field(1, description="Số phiên bản của chính sách để Agent kiểm tra cập nhật")
    weekday_quota_minutes: int = Field(120, ge=0, le=1440, description="Hạn mức ngày thường (phút)")
    weekend_quota_minutes: int = Field(180, ge=0, le=1440, description="Hạn mức cuối tuần (phút)")
    bonus_minutes_today: int = Field(
        0, ge=0, description="Số phút phụ huynh thưởng/duyệt thêm trong ngày"
    )
    is_emergency_locked: bool = Field(False, description="Trạng thái khóa khẩn cấp từ phụ huynh")
    blocked_hours: dict[str, list[TimeSlot]] = Field(
        default_factory=dict,
        description="Lịch cấm theo thứ trong tuần (mon, tue, wed, thu, fri, sat, sun)",
    )
    app_blacklist: list[str] = Field(
        default_factory=list,
        description="Danh sách tên file thực thi bị cấm (ví dụ: ['valorant.exe', 'steam.exe'])",
    )
    app_blacklist_sha256: list[str] = Field(
        default_factory=list, description="Danh sách mã băm SHA-256 của file .exe bị chặn"
    )
    app_whitelist: list[str] = Field(
        default_factory=list,
        description="Danh sách ứng dụng học tập luôn được phép chạy (ví dụ: ['code.exe', 'winword.exe'])",
    )
    app_group_budgets: dict[str, dict[str, Any]] = Field(
        default_factory=dict,
        description=(
            "Ngân sách thời gian độc lập theo nhóm ứng dụng (F1 Nên có), "
            "VD: {'hoc_tap': {'apps': ['code.exe'], 'limit_minutes': 0}, "
            "'tro_choi': {'apps': ['roblox.exe'], 'limit_minutes': 45}}"
        ),
    )
    web_filter: WebFilter = Field(default_factory=WebFilter)
    dns_blacklist: list[str] = Field(
        default_factory=list,
        description="Danh sách tên miền bị chặn (ví dụ: ['tiktok.com', 'facebook.com'])",
    )
    safe_search_enabled: bool = Field(
        True, description="Bật/tắt cưỡng chế SafeSearch trên DNS Proxy"
    )
    hmac_signature: str | None = Field(None, description="Chữ ký toàn vẹn HMAC-SHA256 của Policy")


class AgentEventItem(BaseModel):
    """
    Một sự kiện ghi nhận trên máy trẻ (tương thích lược đồ tối thiểu dữ liệu F3:
    ts/occurred_at, device_id, child_id, type/event_type, subject/target_name, duration_sec, policy_id).
    """

    idempotency_key: str = Field(
        ..., description="UUID duy nhất chống trùng lặp khi gửi bù sự kiện offline"
    )
    event_type: str
    target_name: str = Field(
        ..., description="Tên file .exe hoặc tên miền cấp hai (không lưu URL đầy đủ)"
    )
    reason: str = Field(..., description="Lý do chặn hiển thị minh bạch cho trẻ")
    duration_seconds: int = Field(0, description="Thời lượng sử dụng (nếu là bản ghi thống kê)")
    occurred_at: datetime
    child_id: int | None = Field(None, description="ID hồ sơ trẻ")
    policy_id: int | None = Field(None, description="ID chính sách áp dụng tại thời điểm ghi nhận")


class FeedSnapshot(BaseModel):
    count: int = Field(ge=0, le=2000000)
    updated_at: int = Field(ge=0, le=32503680000)


class FeedStatus(BaseModel):
    adult: FeedSnapshot | None = None
    threats: FeedSnapshot | None = None
    gambling: FeedSnapshot | None = None


class HeartbeatRequest(BaseModel):
    """Gói tin Agent gửi lên Server mỗi 60 giây qua HTTPS POST /events/heartbeat."""

    device_id: int
    child_id: int | None = Field(
        None, description="ID hồ sơ trẻ (1 phụ huynh : n trẻ : m thiết bị)"
    )
    current_policy_version: int
    used_minutes_today: int
    active_app: str | None = None
    events_batch: list[AgentEventItem] = Field(default_factory=list)
    feed_status: FeedStatus | None = None


class HeartbeatResponse(BaseModel):
    """Gói tin Server trả về cho Agent sau mỗi lần Heartbeat."""

    server_time: datetime
    policy_updated: bool
    latest_policy: PolicyPayload | None = None


class AccessRequestCreate(BaseModel):
    """Yêu cầu 'Xin thêm giờ' hoặc 'Xin mở khóa' từ trẻ gửi lên phụ huynh."""

    request_type: str = Field(..., description="'MORE_TIME' hoặc 'UNLOCK_TARGET'")
    requested_minutes: int = Field(15, description="Số phút xin thêm (15, 30...)")
    target_name: str | None = Field(None, description="Tên web/app muốn xin mở")
    child_reason: str = Field(..., min_length=3, description="Lý do trẻ nhập trên Tray UI")


class EmergencyCommandPayload(BaseModel):
    """Gói tin đẩy qua WebSocket từ Server xuống Agent trong vòng < 5 giây."""

    command: str = Field(
        ...,
        description="LOCK_NOW | UNLOCK_NOW | ADD_TIME | RELOAD_POLICY | REQUEST_DECISION | PURGE_CACHE | PARENT_PAUSE",
    )
    params: dict[str, Any] = Field(default_factory=dict)
    issued_at: datetime = Field(default_factory=datetime.utcnow)
