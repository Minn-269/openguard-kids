"""
Trình mở trực tiếp Giao diện Chính Máy Con (OpenGuard Kids — Quiet Clarity · Calm Teal),
kết nối IPC tới OGK-Agent đang chạy cục bộ.
"""

import os
import sys

ROOT_DIR = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
AGENT_DIR = os.path.join(ROOT_DIR, "ogk-agent")
for p in (AGENT_DIR, ROOT_DIR):
    if p not in sys.path:
        sys.path.insert(0, p)

from tray_ui.ipc_client import TrayIPCClient
from tray_ui.views.home_window import show_child_home_window


def main() -> None:
    token_path = os.path.join(AGENT_DIR, "agent_data", "ipc_token.txt")
    ipc = TrayIPCClient(token_file_path=token_path)
    show_child_home_window(ipc_client=ipc, parent=None)


if __name__ == "__main__":
    main()
