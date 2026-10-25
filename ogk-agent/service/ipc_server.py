"""
FILE: ogk-agent/service/ipc_server.py
PHỤ TRÁCH: Sinh viên 3 - Tuần 1 & Tuần 3
MỤC TIÊU: Máy chủ giao tiếp nội bộ (IPC) giữa Windows Service (quyền SYSTEM) và Tray UI (quyền User)
          qua cổng TCP `127.0.0.1:49152` (hoặc Named Pipe) có xác thực bằng `Local Token`.
"""
import secrets
import socket
import json
from service.config import LOCAL_TOKEN_FILE


class LocalIPCServer:
    """
    Vì sao cần xác thực `Local Token` trên `127.0.0.1`? (Mục 5 trong Đặc tả)
      - Bất kỳ phần mềm hoặc script nào chạy trên máy của trẻ cũng có thể kết nối vào `127.0.0.1`.
      - Do đó, khi khởi động, Service sinh một `Local Token` lưu vào file chỉ đọc được bởi người dùng hợp lệ,
        và mọi gói tin IPC giữa Tray UI <-> Service đều phải đính kèm token này để chống giả mạo lệnh.
    """
    def __init__(self, policy_enforcer, sync_client, host: str = "127.0.0.1", port: int = 49152):
        self.policy_enforcer = policy_enforcer
        self.sync_client = sync_client
        self.host = host
        self.port = port
        self.local_token = self._init_local_token()

    def _init_local_token(self) -> str:
        token = secrets.token_hex(24)
        with open(LOCAL_TOKEN_FILE, "w", encoding="utf-8") as f:
            f.write(token)
        return token

    def handle_client_request(self, raw_message: str) -> str:
        """
        TODO [SV3 - Tuần 1 & Tuần 3]: Xử lý yêu cầu JSON từ Tray UI gửi sang.
        Các loại `action` cần hỗ trợ:
          1. `"GET_STATUS"`: Trả về số phút còn lại hôm nay, trạng thái khóa, và danh sách sự kiện bị chặn gần nhất.
          2. `"GET_TRANSPARENCY_INFO"`: Trả về toàn bộ thông tin minh bạch (tên phụ huynh quản lý,
             quota ngày thường/cuối tuần, danh sách app/web bị giới hạn, cam kết không thu thập dữ liệu riêng tư).
          3. `"SUBMIT_ACCESS_REQUEST"`: Nhận yêu cầu "Xin thêm giờ / Mở khóa" kèm lý do của trẻ và chuyển cho
             `self.sync_client` gửi lên OGK-Server.
        Đừng quên bước đầu tiên: Kiểm tra `request_json.get("token") == self.local_token`!
        """
        # --- VIẾT CODE CỦA BẠN Ở ĐÂY ---
        return json.dumps({"ok": False, "error": "TODO: SV3 cài đặt xử lý IPC request"})
