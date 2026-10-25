"""
FILE: ogk-agent/tray_ui/ipc_client.py
PHỤ TRÁCH: Sinh viên 4 - Tuần 1
MỤC TIÊU: Client chạy trong phiên User của trẻ để hỏi trạng thái và gửi yêu cầu "Xin thêm giờ"
          sang Windows Service qua `127.0.0.1:49152` kèm `Local Token`.
"""
import os
import json
import socket
from typing import Dict, Any


class TrayIPCClient:
    def __init__(self, token_file_path: str = "./agent_data/ipc_token.txt", host: str = "127.0.0.1", port: int = 49152):
        self.token_file_path = token_file_path
        self.host = host
        self.port = port

    def _read_local_token(self) -> str:
        if not os.path.exists(self.token_file_path):
            return ""
        with open(self.token_file_path, "r", encoding="utf-8") as f:
            return f.read().strip()

    def send_ipc_command(self, action: str, payload: Dict[str, Any] = None) -> Dict[str, Any]:
        """
        TODO [SV4 - Tuần 1]: Mở kết nối TCP tới `(self.host, self.port)`, gửi gói tin JSON kèm `token`,
        và nhận phản hồi JSON từ `LocalIPCServer`.
        Các bước thực hiện:
          1. Đọc `token = self._read_local_token()`.
          2. Tạo `socket.create_connection((self.host, self.port), timeout=2.0)`.
          3. Gửi chuỗi JSON `{"token": token, "action": action, "payload": payload or {}}`.
          4. Đọc dữ liệu trả về và `json.loads(...)`.
        """
        # --- VIẾT CODE CỦA BẠN Ở ĐÂY ---
        return {"ok": False, "remaining_minutes": 0}
