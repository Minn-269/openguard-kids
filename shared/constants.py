"""
FILE: shared/constants.py
PHỤ TRÁCH: Văn Quân - Giai đoạn 3 & Giai đoạn 5
Định nghĩa các hằng số dùng chung trong giao thức giao tiếp giữa OGK-Agent và OGK-Server.
"""

# Chu kỳ gửi Heartbeat đồng bộ trạng thái (giây)
HEARTBEAT_INTERVAL_SECONDS = 60

# Cổng giao tiếp mặc định
DEFAULT_SERVER_PORT = 8443
DEFAULT_DNS_PROXY_HOST = "127.0.0.1"
DEFAULT_DNS_PROXY_PORT = 53
DEFAULT_IPC_HOST = "127.0.0.1"
DEFAULT_IPC_PORT = 49152

# Các loại sự kiện (Event Types) Agent gửi về Server (hỗ trợ cả mã nội bộ và lược đồ F3)
EVENT_APP_BLOCKED = "APP_BLOCKED"
EVENT_WEB_BLOCKED = "WEB_BLOCKED"
EVENT_WEB_WARNING = "WEB_WARNING"
EVENT_QUOTA_EXCEEDED = "QUOTA_EXCEEDED"
EVENT_SCHEDULE_LOCKED = "SCHEDULE_LOCKED"
EVENT_HEARTBEAT_USAGE = "HEARTBEAT_USAGE"
EVENT_CLOCK_TAMPERED = "CLOCK_TAMPERED"
EVENT_DNS_TAMPERED = "DNS_TAMPERED"

# Tên chuẩn lược đồ sự kiện F3 (Trang 7 PDF)
EVENT_APP_START = "app_start"
EVENT_APP_STOP = "app_stop"
EVENT_DOMAIN_QUERY = "domain_query"
EVENT_BLOCKED_APP = "blocked_app"
EVENT_BLOCKED_DOMAIN = "blocked_domain"
EVENT_QUOTA_WARNING = "quota_warning"
EVENT_LOCKED = "locked"
EVENT_UNLOCK_REQUEST = "unlock_request"
EVENT_OVERRIDE_GRANTED = "override_granted"

F3_CANONICAL_EVENT_TYPES = (
    EVENT_APP_START,
    EVENT_APP_STOP,
    EVENT_DOMAIN_QUERY,
    EVENT_BLOCKED_APP,
    EVENT_BLOCKED_DOMAIN,
    EVENT_QUOTA_WARNING,
    EVENT_LOCKED,
    EVENT_UNLOCK_REQUEST,
    EVENT_OVERRIDE_GRANTED,
)

# Các loại lệnh khẩn cấp (WebSocket Emergency Commands) từ Server đẩy xuống Agent (< 5s)
CMD_LOCK_NOW = "LOCK_NOW"
CMD_UNLOCK_NOW = "UNLOCK_NOW"
CMD_ADD_TIME = "ADD_TIME"
CMD_RELOAD_POLICY = "RELOAD_POLICY"
CMD_REQUEST_DECISION = "REQUEST_DECISION"
CMD_PURGE_CACHE = "PURGE_CACHE"
CMD_PARENT_PAUSE = "PARENT_PAUSE"

# Thời lượng mặc định cho chế độ 'Tạm nghỉ của phụ huynh' (phút = 2 giờ) — F4 Có thì tốt
PARENT_PAUSE_DEFAULT_MINUTES = 120

# Các mốc cảnh báo trước khi hết giờ (phút) theo yêu cầu F1 (Trang 6 PDF)
WARNING_THRESHOLDS_MINUTES = [10, 5, 1]

# Thời gian ân hạn trước khi khóa màn hình để trẻ kịp lưu bài tập (giây) — F1
GRACE_PERIOD_SECONDS = 60

# Thời gian không thao tác chuột/bàn phím tối đa trước khi ngưng tính giờ (giây = 5 phút) — F1
IDLE_TIMEOUT_SECONDS = 300

# Danh sách tên miền miễn chặn vĩnh viễn theo nguyên tắc NT6 (An toàn có ưu tiên tuyệt đối)
PERMANENT_ALLOWLIST_DOMAINS = [
    "tongdai111.vn",
    "baovetreem.gov.vn",
    "moet.gov.vn",
    "hcmus.edu.vn",
]
