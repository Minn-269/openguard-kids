"""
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

# Các loại sự kiện (Event Types) Agent gửi về Server
EVENT_APP_BLOCKED = "APP_BLOCKED"
EVENT_WEB_BLOCKED = "WEB_BLOCKED"
EVENT_QUOTA_EXCEEDED = "QUOTA_EXCEEDED"
EVENT_SCHEDULE_LOCKED = "SCHEDULE_LOCKED"
EVENT_HEARTBEAT_USAGE = "HEARTBEAT_USAGE"

# Các loại lệnh khẩn cấp (WebSocket Emergency Commands) từ Server đẩy xuống Agent (< 2s)
CMD_LOCK_NOW = "LOCK_NOW"
CMD_UNLOCK_NOW = "UNLOCK_NOW"
CMD_ADD_TIME = "ADD_TIME"
CMD_RELOAD_POLICY = "RELOAD_POLICY"
CMD_REQUEST_DECISION = "REQUEST_DECISION"

# Các mốc cảnh báo trước khi hết giờ (phút)
WARNING_THRESHOLDS_MINUTES = [15, 5]
