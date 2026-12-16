"""
FILE: ogk-agent/tray_ui/main_tray.py
PHỤ TRÁCH: Quang Minh - Giai đoạn 4
MỤC TIÊU: Giao diện khay hệ thống (System Tray) luôn hiển thị công khai trên máy trẻ (NT1 & F5):
            - Vẽ biểu tượng chiếc khiên màu xanh dương bằng `pystray` + `Pillow` (không có chế độ ẩn).
            - Phát thông báo thân thiện ngay khi khởi động (NT1).
            - Luồng nền mỗi 5 giây gọi IPC `GET_STATUS` (kiêm nhịp tim chống lạm dụng F5),
              cập nhật đồng hồ đếm ngược, cảnh báo mốc [10, 5, 1] phút + 60s ân hạn,
              và đẩy các cửa sổ Tkinter (`block_popup`, `request_dialog`, `transparency_window`,
              popup lời nhắn bố mẹ) về luồng chính UI an toàn.
"""
from datetime import datetime
import logging
import os
import queue
import signal
import sys
import threading
import time
import tkinter as tk
from typing import Any, Callable, Dict, List, Optional, Set, Tuple

# Cho phép chạy trực tiếp bằng cả `python tray_ui/main_tray.py` lẫn `python ogk-agent/tray_ui/main_tray.py`
_TRAY_DIR = os.path.dirname(os.path.abspath(__file__))
_AGENT_DIR = os.path.dirname(_TRAY_DIR)
_ROOT_DIR = os.path.dirname(_AGENT_DIR)
for _path in (_AGENT_DIR, _ROOT_DIR):
    if _path not in sys.path:
        sys.path.insert(0, _path)

try:
    sys.stdout.reconfigure(encoding="utf-8")
    sys.stderr.reconfigure(encoding="utf-8")
except Exception:
    pass

from PIL import Image, ImageDraw
import pystray

from tray_ui.ipc_client import TrayIPCClient
from tray_ui.notifications import CountdownNotifier
from tray_ui.views.block_popup import show_block_explanation_popup
from tray_ui.views.request_dialog import show_access_request_dialog
from tray_ui.views.transparency_window import show_transparency_window

logging.basicConfig(
    level=logging.INFO,
    format="[%(asctime)s] [%(levelname)s] [%(name)s] %(message)s",
)
logger = logging.getLogger("OGKTrayUI")

STARTUP_GREETING_MESSAGE = "OpenGuard Kids đã sẵn sàng đồng hành cùng em hôm nay!"
BLOCKABLE_POPUP_EVENT_TYPES = {"APP_BLOCKED", "WEB_BLOCKED"}


def create_shield_icon_image(size: int = 64) -> Image.Image:
    """
    Vẽ biểu tượng chiếc khiên bảo vệ màu xanh dương bằng `Pillow` (RGBA trong suốt):
      - Viền trắng nổi bật trên cả thanh Taskbar sáng lẫn tối của Windows 10/11.
      - Dấu tích trắng ở giữa thể hiện sự đồng hành minh bạch (NT1).
    """
    img = Image.new("RGBA", (size, size), (0, 0, 0, 0))
    draw = ImageDraw.Draw(img)

    outer_shield = [
        (size * 0.50, size * 0.06),
        (size * 0.88, size * 0.18),
        (size * 0.86, size * 0.54),
        (size * 0.50, size * 0.94),
        (size * 0.14, size * 0.54),
        (size * 0.12, size * 0.18),
    ]
    inner_shield = [
        (size * 0.50, size * 0.13),
        (size * 0.81, size * 0.23),
        (size * 0.79, size * 0.52),
        (size * 0.50, size * 0.86),
        (size * 0.21, size * 0.52),
        (size * 0.19, size * 0.23),
    ]

    draw.polygon(outer_shield, fill=(29, 78, 216, 255), outline=(255, 255, 255, 255))
    draw.polygon(inner_shield, fill=(59, 130, 246, 255))

    checkmark = [
        (size * 0.31, size * 0.49),
        (size * 0.45, size * 0.63),
        (size * 0.70, size * 0.36),
    ]
    draw.line(checkmark, fill=(255, 255, 255, 255), width=max(4, size // 11), joint="curve")
    return img


def format_parent_notification(item: Any) -> Tuple[str, str]:
    """
    Chuẩn hóa gói thông báo từ phụ huynh (`pending_ui_notifications`) thành bộ `(title, message)`:
      - Hỗ trợ cả chuỗi `str` lẫn `dict` từ lệnh `ADD_TIME` hoặc `REQUEST_DECISION` (Duyệt / Từ chối).
    """
    if isinstance(item, str):
        return "Tin nhắn từ Bố/Mẹ", item.strip()

    if not isinstance(item, dict):
        return "Tin nhắn từ Bố/Mẹ", str(item)

    status = str(item.get("status", "")).upper()
    req_type = str(item.get("request_type", "")).upper()
    added_min = item.get("added_minutes") or item.get("minutes") or 0
    target_name = item.get("target_name") or ""
    parent_note = (item.get("parent_note") or item.get("note") or "").strip()
    explicit_title = (item.get("title") or "").strip()
    explicit_msg = (item.get("message") or "").strip()

    if status == "APPROVED":
        title = explicit_title or "Bố/Mẹ đã đồng ý yêu cầu của em!"
        if req_type == "UNLOCK_TARGET" and target_name:
            base_msg = f"Bố/Mẹ đã mở chặn '{target_name}' cho em."
        elif int(added_min or 0) > 0:
            base_msg = f"Bố/Mẹ đã cộng thêm +{int(added_min)} phút sử dụng máy hôm nay."
        else:
            base_msg = explicit_msg or "Yêu cầu của em đã được Bố/Mẹ phê duyệt."
    elif status == "REJECTED":
        title = explicit_title or "Phản hồi từ Bố/Mẹ"
        base_msg = explicit_msg or "Bố/Mẹ chưa đồng ý yêu cầu vừa rồi của em."
    elif int(added_min or 0) > 0:
        title = explicit_title or "Tin vui từ Bố/Mẹ!"
        base_msg = explicit_msg or f"Bố/Mẹ vừa thưởng thêm +{int(added_min)} phút sử dụng máy cho em!"
    else:
        title = explicit_title or "Thông báo từ Bố/Mẹ"
        base_msg = explicit_msg or "Bố/Mẹ vừa cập nhật quy tắc sử dụng máy."

    if parent_note and parent_note not in base_msg:
        full_msg = f'{base_msg}\nLời nhắn của bố mẹ: "{parent_note}"'
    else:
        full_msg = base_msg

    return title, full_msg


def _discover_token_candidates() -> List[str]:
    """
    Tìm danh sách đường dẫn `ipc_token.txt` khả dĩ để tránh lệch thư mục làm việc
    khi người dùng khởi chạy `win_service.py` ở thư mục gốc nhưng chạy `main_tray.py` ở `ogk-agent/`.
    """
    env_dir = os.getenv("OGK_AGENT_DATA_DIR")
    if env_dir:
        return [os.path.join(env_dir, "ipc_token.txt")]

    candidates = [
        os.path.abspath(os.path.join(".", "agent_data", "ipc_token.txt")),
        os.path.join(_AGENT_DIR, "agent_data", "ipc_token.txt"),
        os.path.join(_ROOT_DIR, "agent_data", "ipc_token.txt"),
    ]
    unique: List[str] = []
    for path in candidates:
        norm = os.path.normcase(os.path.abspath(path))
        if all(os.path.normcase(os.path.abspath(p)) != norm for p in unique):
            unique.append(path)
    return unique


class OGKTrayApp:
    """
    Ứng dụng khay hệ thống OpenGuard Kids chạy trong phiên người dùng của trẻ:
      - Luồng chính chạy vòng lặp sự kiện `tkinter.Tk` (ẩn cửa sổ gốc, xử lý `self.ui_queue`).
      - `pystray.Icon.run_detached()` chạy biểu tượng khiên xanh dương luôn hiển thị trên System Tray.
      - Luồng daemon `_polling_loop` gọi `GET_STATUS` mỗi 5 giây để cập nhật giờ & nhận sự kiện.
    """

    def __init__(
        self,
        ipc_client: Optional[TrayIPCClient] = None,
        poll_interval_seconds: float = 5.0,
    ):
        self.ipc: TrayIPCClient = ipc_client if ipc_client is not None else self._create_ipc_client()
        self.notifier = CountdownNotifier()
        self.poll_interval_seconds = float(poll_interval_seconds)

        self.ui_queue: "queue.Queue[Callable[[], None]]" = queue.Queue()
        self._stop_event = threading.Event()
        self._status_menu_text: str = "Thời gian còn lại: -- phút"

        # Trạng thái chống bật lặp popup cũ và ghi nhận thay đổi chính sách trong phiên
        self._initial_sync_done: bool = False
        self._seen_event_keys: Set[str] = set()
        self._last_policy_version: Optional[int] = None
        self._last_remaining_minutes: Optional[int] = None
        self.local_change_logs: List[Dict[str, str]] = []

        self.root: Optional[tk.Tk] = None
        self.icon: Optional[pystray.Icon] = None

    def _create_ipc_client(self) -> TrayIPCClient:
        """Khởi tạo `TrayIPCClient` ưu tiên file `ipc_token.txt` mới nhất vừa được Service sinh ra."""
        candidates = _discover_token_candidates()
        existing = [p for p in candidates if os.path.exists(p)]
        if existing:
            newest = max(existing, key=lambda p: os.path.getmtime(p))
            return TrayIPCClient(token_file_path=newest)
        return TrayIPCClient(token_file_path=candidates[0])

    def _refresh_token_path_if_needed(self) -> None:
        """Tự động cập nhật đường dẫn `ipc_token.txt` nếu Service vừa khởi động ở thư mục lân cận."""
        candidates = [p for p in _discover_token_candidates() if os.path.exists(p)]
        if candidates:
            newest = max(candidates, key=lambda p: os.path.getmtime(p))
            self.ipc.token_file_path = newest

    def _enqueue_ui_task(self, task_fn: Callable[[], None]) -> None:
        """Đưa tác vụ mở cửa sổ vào hàng đợi để thực thi an toàn trên luồng chính Tkinter."""
        self.ui_queue.put(task_fn)

    def _process_ui_queue(self) -> None:
        """Tiêu thụ hàng đợi `self.ui_queue` định kỳ mỗi 200ms trên luồng chính Tkinter."""
        while not self.ui_queue.empty():
            try:
                task_fn = self.ui_queue.get_nowait()
            except queue.Empty:
                break
            try:
                task_fn()
            except Exception as exc:
                logger.exception(f"[OGKTrayUI] Lỗi khi mở cửa sổ giao diện: {exc}")

        if self.root is not None and not self._stop_event.is_set():
            try:
                self.root.after(200, self._process_ui_queue)
            except tk.TclError:
                pass

    def _show_balloon(self, title: str, message: str) -> None:
        """
        Hiển thị thông báo bóng bay (Windows Toast/Balloon) từ biểu tượng System Tray:
          - Giới hạn độ dài theo chuẩn `NOTIFYICONDATAW` của Win32 (`szInfoTitle < 64`, `szInfo < 256`)
            để tránh lỗi tràn chuỗi tiếng Việt UTF-16 trên Windows.
        """
        safe_title = (title or "OpenGuard Kids").strip()[:60]
        safe_msg = (message or "").strip()[:240]
        logger.info(f"[BALLOON] {safe_title}: {safe_msg}")
        if self.icon is not None and getattr(self.icon, "visible", False):
            try:
                self.icon.notify(message=safe_msg, title=safe_title)
            except Exception as exc:
                logger.debug(f"[OGKTrayUI] Không thể hiển thị balloon Windows: {exc}")

    def _show_parent_response_popup(self, title: str, message: str) -> None:
        """Hiển thị hộp thoại nhỏ báo tin vui / lời nhắn phản hồi của bố mẹ ngay trên màn hình trẻ."""
        if self.root is None:
            return
        popup = tk.Toplevel(self.root)
        popup.title("OpenGuard Kids — Phản hồi từ Bố/Mẹ")
        popup.configure(bg="#F8FAFC")

        header = tk.Frame(popup, bg="#16A34A", padx=16, pady=10)
        header.pack(fill="x")
        tk.Label(
            header,
            text=title,
            font=("Segoe UI", 11, "bold"),
            fg="#FFFFFF",
            bg="#16A34A",
            anchor="w",
        ).pack(fill="x")

        body = tk.Frame(popup, bg="#F8FAFC", padx=16, pady=14)
        body.pack(fill="both", expand=True)
        tk.Label(
            body,
            text=message,
            font=("Segoe UI", 10),
            fg="#0F172A",
            bg="#F8FAFC",
            justify="left",
            wraplength=410,
            anchor="w",
        ).pack(fill="x")

        tk.Button(
            popup,
            text="Cảm ơn Bố/Mẹ — Đã hiểu",
            command=popup.destroy,
            font=("Segoe UI", 10, "bold"),
            bg="#2563EB",
            fg="#FFFFFF",
            relief="flat",
            padx=16,
            pady=6,
            cursor="hand2",
        ).pack(pady=(0, 12))

        popup.update_idletasks()
        width, height = 450, 220
        pos_x = max(20, (popup.winfo_screenwidth() - width) // 2)
        pos_y = max(20, (popup.winfo_screenheight() - height) // 2)
        popup.geometry(f"{width}x{height}+{pos_x}+{pos_y}")
        popup.resizable(False, False)
        popup.attributes("-topmost", True)
        popup.lift()

    def _open_transparency_view(self, icon=None, item=None) -> None:
        """Mở cửa sổ 3 tab 'Hôm nay em đã dùng gì & Quy tắc minh bạch' trên luồng chính Tkinter."""
        info = self.ipc.send_ipc_command("GET_TRANSPARENCY_INFO")
        logs_snapshot = list(self.local_change_logs)
        self._enqueue_ui_task(
            lambda: show_transparency_window(
                policy_info=info,
                ipc_client=self.ipc,
                local_change_logs=logs_snapshot,
                parent=self.root,
            )
        )

    def _open_request_dialog(self, default_target: Optional[str] = None) -> None:
        """Mở hộp thoại 'Xin thêm giờ / Em nghĩ trang này bị chặn nhầm' trên luồng chính Tkinter."""
        self._enqueue_ui_task(
            lambda: show_access_request_dialog(
                ipc_client=self.ipc,
                default_target=default_target,
                parent=self.root,
            )
        )

    def _build_tray_menu(self) -> pystray.Menu:
        """
        Tạo menu chuột phải gồm đúng 3 mục công khai cho trẻ (không có nút ẩn icon theo NT1 & F5):
          1. Thời gian còn lại: XX phút
          2. Hôm nay em đã dùng gì & Quy tắc minh bạch
          3. Xin thêm giờ / Em nghĩ trang này bị chặn nhầm
        """
        return pystray.Menu(
            pystray.MenuItem(
                lambda item: self._status_menu_text,
                None,
                enabled=False,
            ),
            pystray.MenuItem(
                "Hôm nay em đã dùng gì & Quy tắc minh bạch",
                self._open_transparency_view,
                default=True,
            ),
            pystray.MenuItem(
                "Xin thêm giờ / Em nghĩ trang này bị chặn nhầm",
                lambda icon, item: self._open_request_dialog(),
            ),
        )

    @staticmethod
    def _event_unique_key(event: Dict[str, Any]) -> str:
        """Tạo khóa nhận diện duy nhất cho một sự kiện chặn để không bật lặp lại cùng một popup."""
        idem_key = event.get("idempotency_key")
        if idem_key:
            return str(idem_key)
        return (
            f"{event.get('event_type', '')}|"
            f"{event.get('target_name', '')}|"
            f"{event.get('occurred_at', '')}"
        )

    @staticmethod
    def _is_recent_event(event: Dict[str, Any], max_age_seconds: float = 8.0) -> bool:
        """Kiểm tra sự kiện có vừa mới xảy ra trong vài giây gần đây hay không."""
        raw_ts = event.get("occurred_at")
        if not raw_ts:
            return False
        try:
            dt = datetime.fromisoformat(str(raw_ts))
            return abs((datetime.now() - dt).total_seconds()) <= max_age_seconds
        except ValueError:
            return False

    def _update_tray_label(self, new_menu_text: str) -> None:
        """Cập nhật nhãn dòng đầu tiên của menu chuột phải và tooltip khi rê chuột vào khiên xanh."""
        if new_menu_text == self._status_menu_text:
            return
        self._status_menu_text = new_menu_text
        if self.icon is not None:
            try:
                self.icon.title = f"OpenGuard Kids — {new_menu_text}"[:120]
                self.icon.update_menu()
            except Exception as exc:
                logger.debug(f"[OGKTrayUI] Lỗi cập nhật menu khay hệ thống: {exc}")

    def _poll_status_once(self) -> Dict[str, Any]:
        """
        Thực hiện 1 nhịp hỏi trạng thái `GET_STATUS` qua TCP IPC (gọi mỗi 5 giây):
          1. Cập nhật dòng đồng hồ `"Thời gian còn lại: XX phút"`.
          2. Kiểm tra cảnh báo đếm ngược mốc `[10, 5, 1]` phút + `60s` ân hạn lưu bài.
          3. Phát hiện sự kiện chặn ứng dụng/trang web mới để mở `block_popup.py` trên luồng UI.
          4. Nhận thông báo phản hồi duyệt/từ chối/cộng giờ từ bố mẹ để bật thông báo tức thời.
        """
        status = self.ipc.send_ipc_command("GET_STATUS")
        if not status.get("ok"):
            self._refresh_token_path_if_needed()
            status = self.ipc.send_ipc_command("GET_STATUS")

        if not status.get("ok"):
            self._update_tray_label("Thời gian còn lại: Đang kết nối dịch vụ...")
            return status

        remaining_minutes = int(status.get("remaining_minutes", 0))
        in_grace_period = bool(status.get("in_grace_period", False))
        grace_seconds = int(status.get("grace_seconds_remaining", 0))
        is_emergency_locked = bool(status.get("is_emergency_locked", False))
        policy_version = int(status.get("policy_version", 1))

        # 1. Cập nhật tiêu đề đồng hồ trên System Tray
        if is_emergency_locked:
            label = "Thời gian còn lại: Máy đang tạm khóa bởi Bố/Mẹ"
        elif in_grace_period:
            label = f"Thời gian còn lại: 0 phút (còn {grace_seconds}s lưu bài)"
        else:
            label = f"Thời gian còn lại: {remaining_minutes} phút"
        self._update_tray_label(label)

        # 2. Cảnh báo các mốc [10, 5, 1] phút và mốc 0 phút (bắt đầu 60 giây ân hạn)
        self.notifier.check_and_notify(
            remaining_minutes=remaining_minutes,
            show_balloon_fn=self._show_balloon,
            in_grace_period=in_grace_period,
            grace_seconds_remaining=grace_seconds,
        )

        # 3. Kiểm tra các sự kiện chặn App/Web mới đẩy từ Service sang
        events = list(status.get("recent_blocked_events") or [])
        latest = status.get("latest_blocked_event")
        if not events and isinstance(latest, dict):
            events = [latest]

        if not self._initial_sync_done:
            for ev in events:
                if not isinstance(ev, dict):
                    continue
                key = self._event_unique_key(ev)
                if not self._is_recent_event(ev):
                    self._seen_event_keys.add(key)

        for ev in events:
            if not isinstance(ev, dict):
                continue
            key = self._event_unique_key(ev)
            if key in self._seen_event_keys:
                continue
            self._seen_event_keys.add(key)

            ev_type = str(ev.get("event_type", "")).upper()
            if ev_type == "WEB_WARNING":
                self._show_balloon("Lưu ý khi mở trang web", f"{ev.get('target_name')} · {ev.get('reason')}")
                continue
            if ev_type not in BLOCKABLE_POPUP_EVENT_TYPES:
                continue

            target = str(ev.get("target_name") or "Mục bị giới hạn")
            reason = str(ev.get("reason") or "Đang trong danh sách giới hạn do Bố/Mẹ thiết lập.")
            self._enqueue_ui_task(
                lambda t=target, r=reason, et=ev_type: show_block_explanation_popup(
                    target_name=t,
                    reason=r,
                    on_request_unlock_callback=lambda target_to_unlock=t: self._open_request_dialog(
                        default_target="" if "đã rút gọn" in r else target_to_unlock
                    ),
                    rule_setter="Bố/Mẹ đã thiết lập quy tắc này trên OpenGuard Kids",
                    event_type=et,
                    parent=self.root,
                )
            )

        # 4. Hiển thị phản hồi duyệt / từ chối / thưởng giờ từ bố mẹ qua WebSocket
        raw_notifications = status.get("pending_ui_notifications") or []
        handled_explicit_notif = False
        now_label = datetime.now().strftime("%H:%M:%S %d/%m")
        for notif_item in raw_notifications:
            handled_explicit_notif = True
            notif_title, notif_msg = format_parent_notification(notif_item)
            self.local_change_logs.append(
                {"time": now_label, "action": notif_title, "detail": notif_msg}
            )
            self._show_balloon(notif_title, notif_msg)
            self._enqueue_ui_task(
                lambda tt=notif_title, mm=notif_msg: self._show_parent_response_popup(tt, mm)
            )

        # Dự phòng khi chính sách đổi phiên bản / cộng giờ qua Heartbeat mà không qua WebSocket
        if self._initial_sync_done and self._last_policy_version is not None:
            if policy_version != self._last_policy_version and not handled_explicit_notif:
                delta_min = remaining_minutes - (self._last_remaining_minutes or remaining_minutes)
                if delta_min > 0:
                    msg = f"Bố/Mẹ vừa cập nhật quy tắc (v{policy_version}) — thời gian còn lại tăng thêm +{delta_min} phút!"
                    self._show_balloon("Cập nhật từ Bố/Mẹ", msg)
                    self._enqueue_ui_task(
                        lambda mm=msg: self._show_parent_response_popup("Cập nhật từ Bố/Mẹ", mm)
                    )
                else:
                    msg = f"Bố/Mẹ vừa cập nhật quy tắc sử dụng máy (phiên bản v{policy_version})."
                    self._show_balloon("Quy tắc mới từ Bố/Mẹ", msg)
                self.local_change_logs.append(
                    {"time": now_label, "action": f"Cập nhật quy tắc v{policy_version}", "detail": msg}
                )

        if len(self.local_change_logs) > 30:
            self.local_change_logs = self.local_change_logs[-30:]

        self._initial_sync_done = True
        self._last_policy_version = policy_version
        self._last_remaining_minutes = remaining_minutes
        return status

    def _polling_loop(self) -> None:
        """Luồng nền lặp mỗi 5 giây gọi `_poll_status_once()` cho tới khi ứng dụng dừng."""
        while not self._stop_event.is_set():
            try:
                self._poll_status_once()
            except Exception as exc:
                logger.error(f"[OGKTrayUI] Lỗi trong chu kỳ đồng bộ IPC 5 giây: {exc}")
            self._stop_event.wait(self.poll_interval_seconds)

    def _on_tray_ready(self, icon: pystray.Icon) -> None:
        """Callback ngay khi biểu tượng System Tray vừa gắn lên thanh Taskbar của Windows."""
        icon.visible = True
        time.sleep(0.3)
        self._show_balloon("OpenGuard Kids", STARTUP_GREETING_MESSAGE)

    def stop(self) -> None:
        """Dừng sạch luồng polling, gỡ biểu tượng System Tray và thoát vòng lặp Tkinter."""
        if self._stop_event.is_set():
            return
        self._stop_event.set()

        if self.icon is not None:
            try:
                self.icon.stop()
            except Exception:
                pass

        if self.root is not None:
            try:
                self.root.after(0, self.root.quit)
            except Exception:
                pass

    def run(self) -> None:
        """
        Khởi chạy toàn bộ ứng dụng Tray UI:
          1. Tạo `tk.Tk()` ẩn trên luồng chính để quản lý tất cả hộp thoại giao diện trẻ em.
          2. Chạy `pystray.Icon` ở chế độ `run_detached` (luôn hiển thị khiên xanh dương).
          3. Bật luồng polling IPC mỗi 5 giây và chạy `self.root.mainloop()`.
        """
        logger.info("[OGK-TrayUI] Đang khởi động biểu tượng minh bạch OpenGuard Kids trên System Tray...")
        self._stop_event.clear()

        self.root = tk.Tk()
        self.root.withdraw()

        self.icon = pystray.Icon(
            name="OpenGuardKidsTray",
            icon=create_shield_icon_image(64),
            title="OpenGuard Kids — Thời gian còn lại: -- phút",
            menu=self._build_tray_menu(),
        )
        self.icon.run_detached(setup=self._on_tray_ready)

        poll_thread = threading.Thread(
            target=self._polling_loop,
            name="OGK-TrayIPCPoller",
            daemon=True,
        )
        poll_thread.start()

        # Cho phép bấm Ctrl + C trên Terminal để đóng sạch Tray UI khi chạy kiểm thử (Test 4)
        def _handle_sigint(signum, frame):
            logger.info("[OGK-TrayUI] Nhận tín hiệu dừng, đang đóng Tray UI...")
            self.stop()

        try:
            signal.signal(signal.SIGINT, _handle_sigint)
        except ValueError:
            pass

        self.root.after(200, self._process_ui_queue)
        try:
            self.root.mainloop()
        finally:
            self.stop()
            try:
                self.root.destroy()
            except Exception:
                pass


if __name__ == "__main__":
    app = OGKTrayApp()
    app.run()
