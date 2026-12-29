"""
FILE: ogk-agent/service/app_controller.py
PHỤ TRÁCH: Quang Minh - Giai đoạn 2 & Giai đoạn 3
MỤC TIÊU: Quét tiến trình định kỳ qua `psutil`, đóng các file thực thi (.exe) nằm trong danh sách cấm
          (theo tên tiến trình lẫn theo mã băm SHA-256 chống đổi tên file .exe)
          và bắn sự kiện sang Tray UI / LocalCache để hiển thị thông báo rõ lý do cho trẻ.
"""

import hashlib
import os
import threading
from collections.abc import Callable

import psutil

SAFE_SYSTEM_EXES = {
    "system",
    "registry",
    "smss.exe",
    "csrss.exe",
    "wininit.exe",
    "services.exe",
    "lsass.exe",
    "svchost.exe",
    "winlogon.exe",
    "explorer.exe",
    "dwm.exe",
    "taskhostw.exe",
    "sihost.exe",
    "runtimebroker.exe",
    "conhost.exe",
    "fontdrvhost.exe",
    "spoolsv.exe",
    "searchindexer.exe",
    "ctfmon.exe",
    "logonui.exe",
    "cmd.exe",
    "powershell.exe",
    "python.exe",
    "pythonw.exe",
    # Các tiến trình hạ tầng mạng, Wi-Fi, bảo mật và giao diện hệ thống Windows 10/11
    "wlanext.exe",
    "dashost.exe",
    "dllhost.exe",
    "wmiprvse.exe",
    "aggregatorhost.exe",
    "msmpeng.exe",
    "nissrv.exe",
    "securityhealthservice.exe",
    "securityhealthsystray.exe",
    "shellexperiencehost.exe",
    "startmenuexperiencehost.exe",
    "searchhost.exe",
    "textinputhost.exe",
    "smartscreen.exe",
    "audiodg.exe",
    "backgroundtaskhost.exe",
    "applicationframehost.exe",
    "systemsettings.exe",
    "netsh.exe",
    "ipconfig.exe",
}

_PROTECTED_SERVICE_ACCOUNTS = (
    "nt authority\\system",
    "nt authority\\local service",
    "nt authority\\network service",
)

_MAX_SHA256_CACHE_SIZE = 1024
_HASH_CHUNK_SIZE = 65536


class AppController:
    def __init__(self, on_app_blocked_callback: Callable[[str, str], None]):
        """
        `on_app_blocked_callback(exe_name, reason)`: Hàm callback gọi sang IPC Server và LocalCache
        để vừa hiển thị popup minh bạch cho trẻ, vừa lưu sự kiện gửi về cho phụ huynh.
        """
        self.on_app_blocked = on_app_blocked_callback
        # Bộ nhớ đệm mã băm theo cặp (đường dẫn chuẩn hóa, thời gian sửa đổi file)
        self._sha256_cache: dict[tuple[str, float], str] = {}
        self._cache_lock = threading.Lock()

    def _get_exe_sha256(self, exe_path: str) -> str | None:
        """
        Tính mã băm SHA-256 của tệp thực thi `.exe` có kèm cache theo `(exe_path, mtime)`
        để tránh đọc lại ổ cứng liên tục mỗi chu kỳ quét 2 giây.
        """
        if not exe_path:
            return None

        try:
            norm_path = os.path.normcase(os.path.abspath(exe_path))
            mtime = os.path.getmtime(norm_path)
        except OSError:
            return None

        cache_key = (norm_path, mtime)
        with self._cache_lock:
            cached_digest = self._sha256_cache.get(cache_key)
            if cached_digest is not None:
                return cached_digest

        hasher = hashlib.sha256()
        try:
            with open(norm_path, "rb") as f:
                while True:
                    chunk = f.read(_HASH_CHUNK_SIZE)
                    if not chunk:
                        break
                    hasher.update(chunk)
        except OSError:
            return None

        digest = hasher.hexdigest().lower()

        with self._cache_lock:
            stale_keys = [
                key for key in self._sha256_cache if key[0] == norm_path and key[1] != mtime
            ]
            for stale_key in stale_keys:
                self._sha256_cache.pop(stale_key, None)

            if len(self._sha256_cache) >= _MAX_SHA256_CACHE_SIZE:
                oldest_key = next(iter(self._sha256_cache))
                self._sha256_cache.pop(oldest_key, None)

            self._sha256_cache[cache_key] = digest

        return digest

    def scan_and_enforce(
        self,
        blacklist_exes: list[str],
        whitelist_exes: list[str],
        is_study_hour: bool = False,
        blacklist_sha256: list[str] | None = None,
    ):
        """
        Duyệt danh sách tiến trình đang chạy và chặn ứng dụng vi phạm:
          1. Kiểm tra tên tiến trình `.exe` trong `blacklist_exes`.
          2. Nếu `blacklist_sha256` không rỗng, lấy `proc.exe()` -> tính SHA-256 -> đối chiếu
             để chặn ngay cả khi trẻ sao chép và đổi tên tệp thực thi (vd: `notepad.exe` -> `game.exe`).
          3. Nếu đang trong giờ học (`is_study_hour == True`) và có `whitelist_exes`,
             chỉ cho phép các ứng dụng học tập trong danh sách trắng hoạt động.
        """
        blacklist = {exe.lower().strip() for exe in (blacklist_exes or []) if exe and exe.strip()}
        whitelist = {exe.lower().strip() for exe in (whitelist_exes or []) if exe and exe.strip()}
        sha256_blacklist = {h.lower().strip() for h in (blacklist_sha256 or []) if h and h.strip()}
        current_pid = os.getpid()

        notified_apps = set()

        for proc in psutil.process_iter(["pid", "name"]):
            try:
                pid = proc.info["pid"]
                raw_name = proc.info["name"]

                if not raw_name:
                    continue

                exe_name = raw_name.lower()

                if pid == current_pid or exe_name in SAFE_SYSTEM_EXES:
                    continue

                block_reason = None
                if exe_name in blacklist:
                    block_reason = "Ứng dụng nằm trong danh sách giới hạn của phụ huynh"
                elif sha256_blacklist:
                    exe_path = None
                    try:
                        exe_path = proc.exe()
                    except (
                        psutil.NoSuchProcess,
                        psutil.AccessDenied,
                        psutil.ZombieProcess,
                        OSError,
                    ):
                        exe_path = None

                    if exe_path:
                        exe_hash = self._get_exe_sha256(exe_path)
                        if exe_hash and exe_hash in sha256_blacklist:
                            block_reason = (
                                "Phát hiện ứng dụng bị giới hạn qua chữ ký tệp thực thi (SHA-256)"
                            )

                if (
                    block_reason is None
                    and is_study_hour
                    and whitelist
                    and exe_name not in whitelist
                ):
                    # Không bao giờ tắt các dịch vụ nền chạy dưới quyền hệ thống (driver Wi-Fi, VPN daemon, Antivirus)
                    is_bg_system_service = False
                    try:
                        proc_user = (proc.username() or "").strip().lower()
                        if proc_user in _PROTECTED_SERVICE_ACCOUNTS:
                            is_bg_system_service = True
                    except (psutil.NoSuchProcess, psutil.AccessDenied, psutil.ZombieProcess):
                        is_bg_system_service = True

                    if not is_bg_system_service:
                        block_reason = "Đang trong giờ học, chỉ cho phép các ứng dụng học tập"

                if block_reason:
                    proc.terminate()
                    try:
                        proc.wait(timeout=1.0)
                    except psutil.TimeoutExpired:
                        try:
                            proc.kill()
                        except psutil.NoSuchProcess:
                            pass

                    if exe_name not in notified_apps:
                        notified_apps.add(exe_name)
                        if self.on_app_blocked:
                            self.on_app_blocked(exe_name, block_reason)

            except (psutil.NoSuchProcess, psutil.AccessDenied, psutil.ZombieProcess):
                continue

    def get_active_foreground_app(self) -> str | None:
        """
        Lấy tên file .exe của cửa sổ đang active trên màn hình (hoặc tiến trình người dùng đang chạy)
        để gửi kèm trong gói tin HeartbeatRequest.
        """
        if os.name == "nt":
            try:
                import ctypes
                from ctypes import wintypes

                hwnd = ctypes.windll.user32.GetForegroundWindow()
                if hwnd:
                    pid = wintypes.DWORD()
                    ctypes.windll.user32.GetWindowThreadProcessId(hwnd, ctypes.byref(pid))
                    if pid.value > 0:
                        proc = psutil.Process(pid.value)
                        name = proc.name()
                        if name:
                            return name.lower()
            except Exception:
                pass
        return None

    def poll_app_lifecycle_events(
        self,
        watched_exes: set[str] | list[str] | None = None,
    ) -> list[dict[str, str]]:
        """
        Bổ sung theo dõi vòng đời mở/đóng ứng dụng chuẩn lược đồ F3 (`app_start` / `app_stop`):
          - So sánh tập tiến trình người dùng hiện chạy với chu kỳ trước đó.
          - Trả về danh sách sự kiện tối thiểu dữ liệu: `{"type": "app_start"|"app_stop", "subject": "<exe>"}`.
        """
        if not hasattr(self, "_seen_running_apps"):
            self._seen_running_apps: set[str] = set()

        watched_norm = (
            {str(x).strip().lower() for x in watched_exes if x} if watched_exes else None
        )
        current_apps: set[str] = set()
        for proc in psutil.process_iter(["name"]):
            try:
                raw = proc.info.get("name")
                if not raw:
                    continue
                exe = str(raw).strip().lower()
                if exe in SAFE_SYSTEM_EXES:
                    continue
                if watched_norm is not None and exe not in watched_norm:
                    continue
                current_apps.add(exe)
            except (psutil.NoSuchProcess, psutil.AccessDenied, psutil.ZombieProcess):
                continue

        events: list[dict[str, str]] = []
        for started in sorted(current_apps - self._seen_running_apps):
            events.append({"type": "app_start", "subject": started})
        for stopped in sorted(self._seen_running_apps - current_apps):
            events.append({"type": "app_stop", "subject": stopped})
        self._seen_running_apps = current_apps
        return events
