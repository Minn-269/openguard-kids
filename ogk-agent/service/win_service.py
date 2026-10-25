"""
FILE: ogk-agent/service/win_service.py
PHỤ TRÁCH: Sinh viên 3 (Windows System Lead) - Tuần 1
MỤC TIÊU: Điểm khởi chạy Windows Service chạy nền dưới quyền LocalSystem.
"""
import sys
import time
import threading
import logging

logging.basicConfig(level=logging.INFO, format="[%(asctime)s] [%(levelname)s] %(message)s")
logger = logging.getLogger("OGKAgentService")


class OGKServiceRunner:
    """
    Lớp điều phối toàn bộ các luồng (threads) chạy nền của OGK-Agent:
      1. Luồng IPC Server (giao tiếp với Tray UI qua 127.0.0.1 + Local Token).
      2. Luồng DNS Proxy (lắng nghe truy vấn DNS tại 127.0.0.1:53).
      3. Luồng Policy Enforcer (đếm giờ monotonic + quét tiến trình psutil mỗi 2 giây).
      4. Luồng Sync Client (gửi Heartbeat mỗi 60s + duy trì WebSocket nhận lệnh khẩn).
    """
    def __init__(self):
        self.running = False

    def start(self):
        logger.info("Đang khởi động các thành phần của OGK-Agent Service...")
        self.running = True
        # ======================================================================
        # TODO [SV3 - Tuần 1 & Tuần 2]: Khởi tạo và chạy các worker thread:
        #   1. Khởi tạo `LocalCacheDB` (SQLite cục bộ).
        #   2. Khởi chạy `IPCServer` trong một `threading.Thread(daemon=True)`.
        #   3. Khởi chạy `DNSProxyServer` trong một `threading.Thread(daemon=True)`.
        #   4. Khởi chạy `SyncClient` (Heartbeat 60s + WebSocket) trong một `threading.Thread(daemon=True)`.
        #   5. Chạy vòng lặp chính của `PolicyEnforcer` kiểm tra thời gian & ứng dụng mỗi 2 giây.
        # ======================================================================
        while self.running:
            time.sleep(2)

    def stop(self):
        logger.info("Đang dừng OGK-Agent Service...")
        self.running = False


# ==============================================================================
# TODO [SV3 - Tuần 1]: Tích hợp với `win32serviceutil.ServiceFramework` của thư viện `pywin32`
# Yêu cầu cần làm:
#   - Khi chạy trên Windows, tạo lớp `OGKWindowsService(win32serviceutil.ServiceFramework)`
#     với `_svc_name_ = "OGKAgentService"` và `_svc_display_name_ = "OpenGuard Kids Policy Service"`.
#   - Cài đặt phương thức `SvcDoRun(self)` gọi `self.runner.start()` và `SvcStop(self)` gọi `self.runner.stop()`.
#   - Giữ lại chế độ chạy trực tiếp `python win_service.py debug` để các bạn trong nhóm dễ debug trên terminal.
# ==============================================================================

if __name__ == "__main__":
    if len(sys.argv) > 1 and sys.argv[1] == "debug":
        runner = OGKServiceRunner()
        try:
            runner.start()
        except KeyboardInterrupt:
            runner.stop()
    else:
        print("Chạy chế độ debug bằng lệnh: python service/win_service.py debug")
