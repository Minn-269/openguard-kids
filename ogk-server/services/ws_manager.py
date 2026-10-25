"""
FILE: ogk-server/services/ws_manager.py
PHỤ TRÁCH: Sinh viên 2 (Network Lead) - Tuần 3
MỤC TIÊU: Quản lý danh sách kết nối WebSocket đang hoạt động của các OGK-Agent.
"""
from typing import Dict, Any
from fastapi import WebSocket


class WebSocketConnectionManager:
    def __init__(self):
        # Ánh xạ từ device_id -> đối tượng WebSocket đang kết nối
        self.active_connections: Dict[int, WebSocket] = {}

    async def connect(self, device_id: int, websocket: WebSocket):
        await websocket.accept()
        self.active_connections[device_id] = websocket

    def disconnect(self, device_id: int):
        self.active_connections.pop(device_id, None)

    def is_online(self, device_id: int) -> bool:
        return device_id in self.active_connections

    async def send_command(self, device_id: int, command: str, params: Dict[str, Any]) -> bool:
        """
        TODO [SV2 - Tuần 3]: Đẩy gói tin lệnh khẩn cấp xuống Agent qua WebSocket.
        Các bước thực hiện:
          1. Kiểm tra `device_id` có nằm trong `self.active_connections` hay không.
          2. Nếu có, đóng gói JSON theo cấu trúc `EmergencyCommandPayload` và gọi `await ws.send_json(...)`.
          3. Nếu xảy ra lỗi mạng khi gửi, gọi `self.disconnect(device_id)` và trả về `False`.
        """
        # --- VIẾT CODE CỦA BẠN Ở ĐÂY ---
        return False


ws_manager = WebSocketConnectionManager()
