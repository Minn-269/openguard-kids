"""
FILE: ogk-agent/service/win_service.py
PHỤ TRÁCH: Quang Minh - Giai đoạn 3
MỤC TIÊU: Điểm khởi chạy Windows Service chạy nền dưới quyền LocalSystem (và chế độ `debug`),
          ghép nối toàn bộ các thành phần của OGK-Agent:
          LocalCacheDB, ScreenTimeCounter, AppController, LocalDNSProxy,
          PolicyEnforcer, LocalIPCServer và AgentSyncClient.
"""

import asyncio
import atexit
import json
import logging
import os
import sys
import threading
from datetime import datetime
from typing import Any

# Đảm bảo import được cả `service.*` và `shared.*` dù chạy từ thư mục gốc hay `ogk-agent/`
_SERVICE_DIR = os.path.dirname(os.path.abspath(__file__))
_AGENT_DIR = os.path.dirname(_SERVICE_DIR)
_ROOT_DIR = os.path.dirname(_AGENT_DIR)
for _path in (_AGENT_DIR, _ROOT_DIR):
    if _path not in sys.path:
        sys.path.insert(0, _path)

# Tránh lỗi UnicodeEncodeError khi in log tiếng Việt trên console Windows
try:
    sys.stdout.reconfigure(encoding="utf-8")
    sys.stderr.reconfigure(encoding="utf-8")
except Exception:
    pass

from service.app_controller import AppController
from service.config import (
    AGENT_CONFIG_FILE,
    LOCAL_DB_PATH,
    LOCAL_TOKEN_FILE,
    SERVER_CERT_PATH,
)
from service.dns_proxy import LocalDNSProxy
from service.ipc_server import LocalIPCServer
from service.local_cache import LocalCacheDB
from service.network_guard import WindowsDNSGuard
from service.policy_enforcer import PolicyEnforcer
from service.screentime_counter import ScreenTimeCounter
from service.sync_client import AgentSyncClient, decrypt_sensitive_value

try:
    from shared.constants import (
        DEFAULT_DNS_PROXY_HOST,
        DEFAULT_DNS_PROXY_PORT,
        DEFAULT_IPC_HOST,
        DEFAULT_IPC_PORT,
        EVENT_APP_BLOCKED,
        EVENT_WEB_BLOCKED,
        EVENT_WEB_WARNING,
        HEARTBEAT_INTERVAL_SECONDS,
    )
except ImportError:
    DEFAULT_DNS_PROXY_HOST = "127.0.0.1"
    DEFAULT_DNS_PROXY_PORT = 53
    DEFAULT_IPC_HOST = "127.0.0.1"
    DEFAULT_IPC_PORT = 49152
    EVENT_APP_BLOCKED = "APP_BLOCKED"
    EVENT_WEB_BLOCKED = "WEB_BLOCKED"
    EVENT_WEB_WARNING = "WEB_WARNING"
    HEARTBEAT_INTERVAL_SECONDS = 60

try:
    import servicemanager
    import win32event
    import win32service
    import win32serviceutil

    HAS_PYWIN32 = True
except ImportError:
    HAS_PYWIN32 = False

logging.basicConfig(
    level=logging.INFO,
    format="[%(asctime)s] [%(levelname)s] [%(name)s] %(message)s",
)
logger = logging.getLogger("OGKAgentService")


class OGKServiceRunner:
    """
    Lớp điều phối toàn bộ các luồng (threads) chạy nền của OGK-Agent:
      1. Luồng IPC Server (giao tiếp với Tray UI qua TCP 127.0.0.1:49152 + Local Token).
      2. Luồng DNS Proxy (lắng nghe truy vấn DNS tại 127.0.0.1:53 hoặc cổng dự phòng 5353).
      3. Luồng Sync Client (gửi Heartbeat định kỳ 60s để đồng bộ sự kiện & kéo Policy mới).
      4. Vòng lặp chính PolicyEnforcer (đếm giờ monotonic, kiểm tra lịch/quota/ân hạn 60s
         và quét tiến trình theo tên `.exe` + mã băm SHA-256 mỗi 2 giây).
    """

    def __init__(
        self,
        config_path: str = AGENT_CONFIG_FILE,
        db_path: str = LOCAL_DB_PATH,
        token_file_path: str = LOCAL_TOKEN_FILE,
        dry_run: bool = False,
        ipc_port: int = DEFAULT_IPC_PORT,
        dns_port: int | None = None,
        manage_system_dns: bool | None = None,
    ):
        self.config_path = config_path
        self.db_path = db_path
        self.token_file_path = token_file_path
        self.dry_run = dry_run
        self.ipc_port = int(ipc_port)
        self.dns_port = (
            int(dns_port)
            if dns_port is not None
            else int(os.getenv("OGK_DNS_PORT", str(DEFAULT_DNS_PROXY_PORT)))
        )
        if manage_system_dns is None:
            raw_manage = os.getenv("OGK_MANAGE_SYSTEM_DNS", "0").strip().lower()
            self.manage_system_dns = raw_manage in ("1", "true", "yes", "on")
        else:
            self.manage_system_dns = bool(manage_system_dns)

        self.running: bool = False
        self._stop_event = threading.Event()
        self._stop_lock = threading.Lock()
        self._stopped_once: bool = False

        # Các thành phần con (khởi tạo khi gọi `start()`)
        self.agent_config: dict[str, Any] | None = None
        self.local_cache: LocalCacheDB | None = None
        self.counter: ScreenTimeCounter | None = None
        self.app_controller: AppController | None = None
        self.dns_proxy: LocalDNSProxy | None = None
        self.dns_guard: WindowsDNSGuard | None = None
        self.policy_enforcer: PolicyEnforcer | None = None
        self.sync_client: AgentSyncClient | None = None
        self.ipc_server: LocalIPCServer | None = None

    def _load_agent_config(self) -> dict[str, Any] | None:
        """Đọc file `agent_config.json` do `enroll_cli.py` tạo ra sau khi ghép nối thiết bị."""
        if not os.path.exists(self.config_path):
            logger.warning(
                f"Chưa tìm thấy file cấu hình '{self.config_path}' (thiết bị chưa chạy enroll_cli.py). "
                "Service sẽ khởi chạy ở chế độ cục bộ (Offline) không đồng bộ Server."
            )
            return None

        try:
            with open(self.config_path, "r", encoding="utf-8") as f:
                data = json.load(f)
        except (OSError, json.JSONDecodeError) as exc:
            logger.error(f"Không thể đọc file cấu hình '{self.config_path}': {exc}")
            return None

        if not isinstance(data, dict):
            logger.error(f"File cấu hình '{self.config_path}' không đúng định dạng JSON object.")
            return None

        required = ("server_url", "device_id", "agent_token")
        missing = [k for k in required if not data.get(k)]
        if missing:
            logger.warning(
                f"File cấu hình '{self.config_path}' thiếu trường {missing}. "
                "Tạm bỏ qua đồng bộ Server."
            )
            return None

        return data

    def _on_app_blocked(self, exe_name: str, reason: str):
        """Callback khi AppController đóng một tiến trình vi phạm."""
        clean_name = (exe_name or "").strip().lower()
        logger.warning(f"[APP BLOCKED] Đã chặn '{clean_name}': {reason}")
        if self.policy_enforcer is not None:
            self.policy_enforcer.record_violation_event(
                event_type=EVENT_APP_BLOCKED,
                target_name=clean_name,
                reason=reason,
                duration_seconds=0,
            )

    def _on_domain_blocked(self, domain: str, reason: str):
        self._record_web_event(EVENT_WEB_BLOCKED, domain, reason)

    def _on_domain_warning(self, domain: str, reason: str):
        self._record_web_event(EVENT_WEB_WARNING, domain, reason)

    def _record_web_event(self, event_type: str, domain: str, reason: str):
        # NT2: keep no more than three DNS labels in logs, IPC and synced events.
        labels = domain.lower().rstrip(".").split(".")
        clean_domain = ".".join(labels[-3:])
        if len(labels) > 3:
            reason += " (tên miền đã rút gọn)"
        if self.policy_enforcer is not None:
            self.policy_enforcer.record_violation_event(
                event_type=event_type,
                target_name=clean_domain,
                reason=reason,
                duration_seconds=0,
            )

    def _run_ipc_server(self):
        """Worker thread chạy LocalIPCServer (TCP 127.0.0.1:49152)."""
        try:
            if self.ipc_server is not None:
                self.ipc_server.start_background()
        except OSError as exc:
            logger.error(f"[IPCServer] Không thể mở cổng {DEFAULT_IPC_HOST}:{self.ipc_port}: {exc}")
        except Exception:
            logger.exception("[IPCServer] Lỗi không mong đợi")

    def _run_dns_proxy(self):
        """Worker thread chạy LocalDNSProxy (UDP 127.0.0.1:53 hoặc 5353)."""
        try:
            if self.dns_proxy is not None:
                self.dns_proxy.start_background()
        except OSError as exc:
            logger.error(f"[DNSProxy] Không thể khởi chạy DNS Proxy: {exc}")
        except Exception:
            logger.exception("[DNSProxy] Lỗi không mong đợi")

    def _heartbeat_loop(self):
        """Worker thread gửi Heartbeat định kỳ mỗi 60 giây lên OGK-Server."""
        logger.info(
            f"[Heartbeat] Bắt đầu vòng lặp đồng bộ mỗi {HEARTBEAT_INTERVAL_SECONDS} giây "
            f"tới {self.sync_client.server_url} (device_id={self.sync_client.device_id})."
        )
        while self.running and not self._stop_event.is_set():
            try:
                if self.sync_client is not None:
                    self.sync_client.send_heartbeat_once()
            except Exception as exc:
                logger.error(f"[Heartbeat] Lỗi trong nhịp đồng bộ: {exc}")
            self._stop_event.wait(HEARTBEAT_INTERVAL_SECONDS)

    def _websocket_loop(self):
        """Worker thread duy trì kênh WebSocket hai chiều (< 5 giây) với OGK-Server."""
        if self.sync_client is None:
            return
        logger.info(
            f"[WebSocket] Bắt đầu luồng nhận lệnh khẩn cấp tới {self.sync_client.server_url} "
            f"(device_id={self.sync_client.device_id})."
        )
        try:
            asyncio.run(self.sync_client.listen_websocket_commands())
        except Exception as exc:
            logger.error(f"[WebSocket] Luồng WebSocket dừng với lỗi: {exc}")

    def initialize_components(self):
        """Khởi tạo và nối dây tất cả 7 thành phần cốt lõi của OGK-Agent."""
        self.agent_config = self._load_agent_config()

        # 1. Cơ sở dữ liệu SQLite cục bộ (Cache Policy + Hàng đợi sự kiện + Số giây đã dùng)
        self.local_cache = LocalCacheDB(db_path=self.db_path)

        # 2. Bộ đếm giờ monotonic (khôi phục đúng số giây đã dùng hôm nay để tránh reset khi khởi động lại)
        today_str = datetime.now().strftime("%Y-%m-%d")
        used_seconds_initial = self.local_cache.load_daily_usage(today_str)
        self.counter = ScreenTimeCounter(
            used_seconds_initial=used_seconds_initial,
            dry_run=self.dry_run,
        )

        # 3. Bộ kiểm soát ứng dụng (chặn theo tên `.exe` và mã băm SHA-256)
        self.app_controller = AppController(on_app_blocked_callback=self._on_app_blocked)

        # 4. Máy chủ DNS Proxy cục bộ & Bộ bảo vệ cấu hình DNS card mạng Windows
        data_dir = os.path.dirname(os.path.abspath(self.db_path))
        self.dns_proxy = LocalDNSProxy(
            listen_host=DEFAULT_DNS_PROXY_HOST,
            listen_port=self.dns_port,
            on_domain_blocked=self._on_domain_blocked,
            on_domain_warning=self._on_domain_warning,
            feed_directory=os.path.join(data_dir, "web-feeds"),
        )
        self.dns_guard = WindowsDNSGuard(
            data_dir=data_dir,
            manage_system_dns=self.manage_system_dns,
        )

        # 5. Bộ não PolicyEnforcer (sẽ gắn `ipc_server` và `sync_client` ngay sau khi khởi tạo)
        raw_hmac_secret = self.agent_config.get("policy_hmac_secret") if self.agent_config else None
        hmac_secret = (
            decrypt_sensitive_value(
                str(raw_hmac_secret),
                key_dir=os.path.dirname(os.path.abspath(self.config_path)),
            )
            if raw_hmac_secret
            else None
        ) or None
        self.policy_enforcer = PolicyEnforcer(
            local_cache=self.local_cache,
            screentime_counter=self.counter,
            app_controller=self.app_controller,
            dns_proxy=self.dns_proxy,
            ipc_server=None,
            hmac_secret=hmac_secret,
            on_strict_tray_loss_stop=self.stop,
        )

        # 6. Client đồng bộ Heartbeat 60s + WebSocket (chỉ bật nếu thiết bị đã ghép nối qua enroll_cli.py)
        if self.agent_config is not None:
            server_url = str(self.agent_config["server_url"])
            self.dns_proxy.set_server_url(server_url)
            raw_ca_cert = self.agent_config.get("ca_cert_path")
            ca_cert_path = raw_ca_cert if raw_ca_cert is not None else SERVER_CERT_PATH
            self.sync_client = AgentSyncClient(
                server_url=server_url,
                device_id=int(self.agent_config["device_id"]),
                agent_token=str(self.agent_config["agent_token"]),
                ca_cert_path=ca_cert_path,
                local_cache=self.local_cache,
                policy_enforcer=self.policy_enforcer,
            )
            self.policy_enforcer.sync_client = self.sync_client
        else:
            self.sync_client = None

        # 7. Máy chủ giao tiếp IPC cục bộ (127.0.0.1:49152 + Local Token) và nối ngược về PolicyEnforcer
        self.ipc_server = LocalIPCServer(
            policy_enforcer=self.policy_enforcer,
            sync_client=self.sync_client,
            host=DEFAULT_IPC_HOST,
            port=self.ipc_port,
            token_file_path=self.token_file_path,
        )
        self.policy_enforcer.ipc_server = self.ipc_server

    def start(self):
        """Khởi động toàn bộ luồng nền (IPC, DNS, Heartbeat, WebSocket) và vòng lặp thực thi mỗi 2 giây."""
        logger.info("Đang khởi động các thành phần của OGK-Agent Service...")
        self._stopped_once = False
        self._stop_event.clear()
        self.running = True

        self.initialize_components()

        # Bật các luồng daemon nền
        ipc_thread = threading.Thread(
            target=self._run_ipc_server,
            name="OGK-IPCServer",
            daemon=True,
        )
        ipc_thread.start()

        dns_thread = threading.Thread(
            target=self._run_dns_proxy,
            name="OGK-DNSProxy",
            daemon=True,
        )
        dns_thread.start()

        if self.dns_proxy is not None:
            self.dns_proxy.started_event.wait(timeout=2.0)
            if self.dns_guard is not None:
                if self.dns_proxy.listen_port == 53 and not self.dns_proxy.using_fallback_port:
                    if self.manage_system_dns:
                        self.dns_guard.apply_loopback_dns(
                            ipv6_enabled=self.dns_proxy.ipv6_enabled
                        )
                elif self.dns_proxy.using_fallback_port and (
                    self.manage_system_dns or not self.dry_run
                ):
                    # Nếu không mở được cổng 53 mà máy còn kẹt DNS 127.0.0.1 từ trước -> gỡ ngay để giữ Internet
                    self.dns_guard.recover_if_port53_unavailable()

        if self.sync_client is not None:
            heartbeat_thread = threading.Thread(
                target=self._heartbeat_loop,
                name="OGK-Heartbeat",
                daemon=True,
            )
            heartbeat_thread.start()

            ws_thread = threading.Thread(
                target=self._websocket_loop,
                name="OGK-WebSocket",
                daemon=True,
            )
            ws_thread.start()

        logger.info("OGK-Agent Service đã sẵn sàng — bắt đầu vòng lặp PolicyEnforcer (mỗi 2 giây).")
        try:
            while self.running and not self._stop_event.is_set():
                try:
                    self.policy_enforcer.enforce_cycle()
                except Exception:
                    logger.exception("[PolicyEnforcer] Lỗi trong chu kỳ kiểm tra")
                self._stop_event.wait(2.0)
        finally:
            self.stop()

    def stop(self):
        """Dừng sạch tất cả luồng nền, đóng socket IPC/DNS/WebSocket và lưu số giây đã sử dụng xuống SQLite."""
        self.running = False
        self._stop_event.set()

        with self._stop_lock:
            if self._stopped_once:
                return
            self._stopped_once = True

            logger.info("Đang dừng OGK-Agent Service...")

            if self.sync_client is not None and hasattr(self.sync_client, "stop_websocket"):
                try:
                    self.sync_client.stop_websocket()
                except Exception as exc:
                    logger.debug(f"Lỗi khi dừng WebSocket Client: {exc}")

            if self.ipc_server is not None:
                try:
                    self.ipc_server.stop()
                except Exception as exc:
                    logger.debug(f"Lỗi khi dừng IPC Server: {exc}")

            if self.dns_guard is not None:
                try:
                    self.dns_guard.restore()
                except Exception as exc:
                    logger.debug(f"Lỗi khi khôi phục cấu hình DNS hệ thống: {exc}")

            if self.dns_proxy is not None:
                try:
                    self.dns_proxy.stop()
                except Exception as exc:
                    logger.debug(f"Lỗi khi dừng DNS Proxy: {exc}")

            if self.local_cache is not None and self.counter is not None:
                try:
                    today_str = datetime.now().strftime("%Y-%m-%d")
                    self.local_cache.save_daily_usage(today_str, self.counter.used_seconds_today)
                except Exception as exc:
                    logger.debug(f"Lỗi khi lưu số giây sử dụng lúc tắt Service: {exc}")

            logger.info("OGK-Agent Service đã dừng an toàn.")


if HAS_PYWIN32:

    class OGKWindowsService(win32serviceutil.ServiceFramework):
        """Lớp bọc Windows Service chạy dưới quyền LocalSystem thông qua `pywin32`."""

        _svc_name_ = "OGKAgentService"
        _svc_display_name_ = "OpenGuard Kids Policy Service"
        _svc_description_ = "Dịch vụ nền thực thi chính sách thời gian, ứng dụng (SHA-256), lọc DNS và đồng bộ cho OpenGuard Kids."

        def __init__(self, args):
            win32serviceutil.ServiceFramework.__init__(self, args)
            self.hWaitStop = win32event.CreateEvent(None, 0, 0, None)
            self.runner = OGKServiceRunner()

        def SvcStop(self):
            self.ReportServiceStatus(win32service.SERVICE_STOP_PENDING)
            self.runner.stop()
            win32event.SetEvent(self.hWaitStop)

        def SvcDoRun(self):
            servicemanager.LogMsg(
                servicemanager.EVENTLOG_INFORMATION_TYPE,
                servicemanager.PYS_SERVICE_STARTED,
                (self._svc_name_, ""),
            )
            self.runner.start()


_CONSOLE_CTRL_HANDLER_REF = None


def _register_console_close_handler(target_runner: OGKServiceRunner) -> None:
    """
    Đảm bảo khi người dùng bấm nút [X] đóng cửa sổ PowerShell/CMD trên Windows (CTRL_CLOSE_EVENT),
    `runner.stop()` vẫn kịp khôi phục DNS card mạng gốc trước khi tiến trình kết thúc.
    """
    global _CONSOLE_CTRL_HANDLER_REF
    atexit.register(target_runner.stop)
    if os.name != "nt":
        return
    try:
        import ctypes

        handler_type = ctypes.WINFUNCTYPE(ctypes.c_int, ctypes.c_uint)

        def _on_ctrl_event(ctrl_type: int) -> int:
            # 1=CTRL_BREAK, 2=CTRL_CLOSE (nút X), 5=LOGOFF, 6=SHUTDOWN
            if ctrl_type in (1, 2, 5, 6):
                target_runner.stop()
            return 0

        _CONSOLE_CTRL_HANDLER_REF = handler_type(_on_ctrl_event)
        ctypes.windll.kernel32.SetConsoleCtrlHandler(_CONSOLE_CTRL_HANDLER_REF, 1)
    except Exception:
        pass


if __name__ == "__main__":
    if len(sys.argv) > 1 and sys.argv[1].lower() == "debug":
        dry_run_mode = "--dry-run" in sys.argv[2:]
        manage_dns_mode = True if "--manage-dns" in sys.argv[2:] else None
        runner = OGKServiceRunner(dry_run=dry_run_mode, manage_system_dns=manage_dns_mode)
        _register_console_close_handler(runner)
        try:
            runner.start()
        except KeyboardInterrupt:
            runner.stop()
    elif HAS_PYWIN32 and len(sys.argv) > 1:
        win32serviceutil.HandleCommandLine(OGKWindowsService)
    elif HAS_PYWIN32 and not sys.stdin.isatty():
        servicemanager.Initialize()
        servicemanager.PrepareToHostSingle(OGKWindowsService)
        servicemanager.StartServiceCtrlDispatcher()
    else:
        print("Chạy chế độ debug bằng lệnh: python service/win_service.py debug [--dry-run]")
        if HAS_PYWIN32:
            print(
                "Hoặc quản lý Windows Service: "
                "python service/win_service.py [--startup auto] install | start | stop | remove"
            )
