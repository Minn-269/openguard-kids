"""
FILE: ogk-server/services/ws_manager.py
PHỤ TRÁCH: Văn Quân - Giai đoạn 4
MỤC TIÊU: Quản lý danh sách kết nối WebSocket đang hoạt động của các OGK-Agent
          và đẩy gói tin lệnh khẩn cấp (EmergencyCommandPayload) xuống máy trẻ (< 5s).
"""

import logging
import os
import sys
from typing import Any

from fastapi import WebSocket

# Đảm bảo import được gói `shared` bất kể khởi chạy Server từ thư mục nào
_ROOT_DIR = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
if _ROOT_DIR not in sys.path:
    sys.path.insert(0, _ROOT_DIR)

from shared.schemas import EmergencyCommandPayload

logger = logging.getLogger("OGKWSManager")


class WebSocketConnectionManager:
    def __init__(self):
        # Ánh xạ từ device_id -> đối tượng WebSocket đang kết nối
        self.active_connections: dict[int, WebSocket] = {}

    async def connect(self, device_id: int, websocket: WebSocket):
        await websocket.accept()
        self.active_connections[int(device_id)] = websocket

    def disconnect(self, device_id: int, websocket: WebSocket | None = None):
        dev_id = int(device_id)
        if websocket is not None:
            current = self.active_connections.get(dev_id)
            if current is not websocket:
                return
        self.active_connections.pop(dev_id, None)

    def is_online(self, device_id: int) -> bool:
        return int(device_id) in self.active_connections

    async def send_command(
        self,
        device_id: int,
        command: str,
        params: dict[str, Any] | None = None,
    ) -> bool:
        """
        Đẩy gói tin lệnh khẩn cấp xuống Agent qua WebSocket theo chuẩn `EmergencyCommandPayload`:
          1. Kiểm tra `device_id` có đang kết nối trong `self.active_connections` không.
          2. Đóng gói JSON bằng `EmergencyCommandPayload(command=command, params=params).model_dump(mode="json")`.
          3. Gọi `await ws.send_json(payload)`; nếu kết nối mạng đứt đột ngột, dọn khỏi `active_connections` và trả `False`.
        """
        dev_id = int(device_id)
        ws = self.active_connections.get(dev_id)
        if ws is None:
            return False

        payload = EmergencyCommandPayload(
            command=command,
            params=params or {},
        ).model_dump(mode="json")

        try:
            await ws.send_json(payload)
            return True
        except Exception as exc:
            logger.warning(
                f"[WSManager] Không gửi được lệnh '{command}' tới thiết bị #{dev_id}: {exc}"
            )
            self.disconnect(dev_id, websocket=ws)
            return False


ws_manager = WebSocketConnectionManager()
