"""
FILE: ogk-agent/service/sync_client.py
PHỤ TRÁCH: Sinh viên 2 (Network Lead) - Tuần 2 & Tuần 3
MỤC TIÊU: Đảm nhiệm 2 kênh truyền thông mạng giữa OGK-Agent và OGK-Server qua TLS 1.2+:
          1. Kênh Heartbeat định kỳ mỗi 60 giây (HTTPS POST) kèm đồng bộ bù khi mất mạng.
          2. Kênh WebSocket thời gian thực (< 2 giây) nhận lệnh khẩn cấp từ phụ huynh.
"""
import asyncio
import time
import logging

logger = logging.getLogger("OGKSyncClient")


class AgentSyncClient:
    def __init__(self, server_url: str, device_id: int, agent_token: str, ca_cert_path: str, local_cache, policy_enforcer):
        self.server_url = server_url.rstrip("/")
        self.device_id = device_id
        self.agent_token = agent_token
        self.ca_cert_path = ca_cert_path
        self.local_cache = local_cache
        self.policy_enforcer = policy_enforcer

    def send_heartbeat_once(self):
        """
        TODO [SV2 - Tuần 2 & Tuần 3]: Gửi 1 gói tin Heartbeat qua HTTPS POST `/events/heartbeat`.
        Các bước thực hiện:
          1. Lấy danh sách sự kiện đang tồn đọng trong `self.local_cache.pop_pending_events()`.
          2. Đóng gói JSON `HeartbeatRequest` (gồm `device_id`, `current_policy_version`, `used_minutes_today`, `events_batch`).
          3. Dùng `httpx.Client(verify=self.ca_cert_path, timeout=10.0)` gửi POST kèm header:
             `X-Device-Id` và `X-Agent-Token`.
          4. Nếu thành công (HTTP 200):
             - Xóa các sự kiện đã gửi thành công khỏi hàng đợi SQLite cục bộ.
             - Kiểm tra trường `policy_updated` trong `HeartbeatResponse`: nếu `True`, lưu `latest_policy`
               vào `self.local_cache` và cập nhật nóng cho `self.policy_enforcer`.
          5. Nếu lỗi mạng (`httpx.RequestError`):
             - Giữ nguyên các sự kiện trong SQLite cục bộ để chu kỳ 60 giây tiếp theo tự động gửi bù (Offline Resilience).
        """
        # --- VIẾT CODE CỦA BẠN Ở ĐÂY ---
        pass

    async def listen_websocket_commands(self):
        """
        TODO [SV2 - Tuần 3]: Kết nối WebSocket (`wss://.../commands/ws/{device_id}`) và tự động kết nối lại nếu đứt mạng.
        Các bước thực hiện:
          1. Đổi tiền tố `https://` của `self.server_url` thành `wss://`.
          2. Tạo `ssl_context = ssl.create_default_context(cafile=self.ca_cert_path)`.
          3. Dùng vòng lặp `while True:` bọc quanh `async with websockets.connect(ws_url, ssl=ssl_context, extra_headers=...) as ws:`.
          4. Khi nhận được gói tin JSON từ Server (`await ws.recv()`):
             - Nếu `command == "LOCK_NOW"`: bật cờ khóa khẩn và gọi `policy_enforcer.enforce_cycle()` ngay lập tức.
             - Nếu `command == "ADD_TIME"`: cộng số phút được duyệt vào `bonus_minutes_today` và báo cho Tray UI.
             - Nếu `command == "RELOAD_POLICY"`: gọi ngay `self.send_heartbeat_once()` để kéo Policy mới về.
          5. Nếu mất kết nối mạng, chờ `await asyncio.sleep(5)` rồi tự động kết nối lại (Exponential Backoff).
        """
        # --- VIẾT CODE CỦA BẠN Ở ĐÂY ---
        pass
