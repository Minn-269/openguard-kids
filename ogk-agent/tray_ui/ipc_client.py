"""
FILE: ogk-agent/tray_ui/ipc_client.py
PHỤ TRÁCH: Quang Minh - Giai đoạn 3
MỤC TIÊU: Client chạy trong phiên User của trẻ để hỏi trạng thái và gửi yêu cầu "Xin thêm giờ"
          sang Windows Service qua TCP `127.0.0.1:49152` kèm `Local Token`.
"""

import json
import os
import socket
from typing import Any


_FALLBACK_IPC_PORTS = (39152, 39153, 39154)


class TrayIPCClient:
    def __init__(
        self,
        token_file_path: str | None = None,
        host: str = "127.0.0.1",
        port: int = 49152,
        timeout: float = 3.0,
    ):
        if token_file_path is None:
            data_dir = os.getenv("OGK_AGENT_DATA_DIR", "./agent_data")
            token_file_path = os.path.join(data_dir, "ipc_token.txt")
        self.token_file_path = token_file_path
        self.host = host
        self.port = int(port)
        self.timeout = float(timeout)

    def _read_local_token(self) -> str:
        """Đọc `Local Token` do OGK-Agent Service sinh ra trong thư mục cấu hình cục bộ."""
        if not os.path.exists(self.token_file_path):
            return ""
        try:
            with open(self.token_file_path, "r", encoding="utf-8") as f:
                return f.read().strip()
        except OSError:
            return ""

    def _candidate_ports(self) -> list[int]:
        """
        Xác định danh sách cổng IPC cần thử:
          - Nếu dùng cổng tùy chỉnh (khác 49152, ví dụ trong unit test): chỉ dùng đúng `self.port`.
          - Nếu đang ở cổng mặc định 49152: ưu tiên đọc `ipc_port.txt` cạnh `ipc_token.txt`
            (phòng trường hợp cổng 49152 bị Windows Ephemeral Port chiếm và Service chuyển sang 39152).
        """
        ports: list[int] = []
        if self.port in (49152, *_FALLBACK_IPC_PORTS):
            port_file = os.path.join(
                os.path.dirname(os.path.abspath(self.token_file_path)), "ipc_port.txt"
            )
            if os.path.exists(port_file):
                try:
                    with open(port_file, "r", encoding="utf-8") as f:
                        discovered = int(f.read().strip())
                    if 1 <= discovered <= 65535:
                        ports.append(discovered)
                except (OSError, ValueError):
                    pass
            if self.port not in ports:
                ports.append(self.port)
            for fb in _FALLBACK_IPC_PORTS:
                if fb not in ports:
                    ports.append(fb)
            return ports
        return [self.port]

    def send_ipc_command(
        self,
        action: str,
        payload: dict[str, Any] | None = None,
        token_override: str | None = None,
    ) -> dict[str, Any]:
        """
        Mở kết nối TCP tới `(self.host, self.port)`, gửi gói tin JSON kèm `token`,
        và nhận toàn bộ phản hồi JSON từ `LocalIPCServer`.
        - `token_override`: cho phép truyền token tùy chọn (phục vụ kiểm thử trường hợp token giả).
        """
        token = self._read_local_token() if token_override is None else token_override
        request_obj = {
            "token": token,
            "action": action,
            "payload": payload or {},
        }
        raw_request = (json.dumps(request_obj, ensure_ascii=False) + "\n").encode("utf-8")

        last_exc: Exception | None = None
        for target_port in self._candidate_ports():
            try:
                with socket.create_connection(
                    (self.host, target_port), timeout=self.timeout
                ) as sock:
                    sock.settimeout(self.timeout)
                    sock.sendall(raw_request)
                    try:
                        sock.shutdown(socket.SHUT_WR)
                    except OSError:
                        pass

                    chunks = []
                    while True:
                        chunk = sock.recv(4096)
                        if not chunk:
                            break
                        chunks.append(chunk)

                self.port = target_port
                raw_response = b"".join(chunks).decode("utf-8", errors="replace").strip()
                if not raw_response:
                    return {
                        "ok": False,
                        "error": "Không nhận được dữ liệu phản hồi từ OGK IPC Server.",
                        "remaining_minutes": 0,
                    }

                parsed = json.loads(raw_response)
                if not isinstance(parsed, dict):
                    return {
                        "ok": False,
                        "error": "Phản hồi IPC không đúng định dạng JSON object.",
                        "remaining_minutes": 0,
                    }
                return parsed
            except (ConnectionRefusedError, TimeoutError, OSError) as exc:
                last_exc = exc
                continue
            except json.JSONDecodeError:
                return {
                    "ok": False,
                    "error": "Phản hồi từ OGK IPC Server không phải JSON hợp lệ.",
                    "remaining_minutes": 0,
                }

        return {
            "ok": False,
            "error": f"Không thể kết nối OGK Service tại {self.host}:{self.port}: {last_exc}",
            "remaining_minutes": 0,
        }
