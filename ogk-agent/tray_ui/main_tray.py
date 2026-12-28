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

import logging
import os
import queue
import signal
import sys
import threading
import time
import tkinter as tk
from collections.abc import Callable
from datetime import datetime
from typing import Any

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

# Bật Per-Monitor DPI Awareness trên Windows để chữ & viền Tkinter hiển thị sắc nét (không mờ)
if sys.platform == "win32":
    try:
        import ctypes

        ctypes.windll.shcore.SetProcessDpiAwareness(2)
    except Exception:
        try:
            import ctypes

            ctypes.windll.user32.SetProcessDPIAware()
        except Exception:
            pass

import pystray
from PIL import Image, ImageDraw

from tray_ui.ipc_client import TrayIPCClient
from tray_ui.notifications import CountdownNotifier
from tray_ui.views import theme
from tray_ui.views.block_popup import show_block_explanation_popup
from tray_ui.views.home_window import show_child_home_window
from tray_ui.views.request_dialog import show_access_request_dialog
from tray_ui.views.transparency_window import show_transparency_window

logging.basicConfig(
    level=logging.INFO,
    format="[%(asctime)s] [%(levelname)s] [%(name)s] %(message)s",
)
logger = logging.getLogger("OGKTrayUI")

STARTUP_GREETING_MESSAGE = "OpenGuard Kids đã sẵn sàng đồng hành cùng em hôm nay!"
BLOCKABLE_POPUP_EVENT_TYPES = {"APP_BLOCKED", "WEB_BLOCKED"}


def create_shield_icon_image(size: int = 64, has_badge: bool = False) -> Image.Image:
    """
    Vẽ biểu tượng chiếc khiên Calm Teal chống răng cưa 2x (đồng bộ mark.svg Máy Cha):
      - Khi `has_badge=True`: vẽ thêm chấm đỏ (#E11D48) viền trắng ở góc trên phải
        để trẻ nhận biết ngay có phản hồi mới từ Bố/Mẹ hoặc yêu cầu đang chờ duyệt.
    """
    return theme.draw_shield_pil(size=size, fill=theme.BRAND, has_badge=has_badge)


def format_parent_notification(item: Any) -> tuple[str, str]:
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
        base_msg = (
            explicit_msg or f"Bố/Mẹ vừa thưởng thêm +{int(added_min)} phút sử dụng máy cho em!"
        )
    else:
        title = explicit_title or "Thông báo từ Bố/Mẹ"
        base_msg = explicit_msg or "Bố/Mẹ vừa cập nhật quy tắc sử dụng máy."

    if parent_note and parent_note not in base_msg:
        full_msg = f'{base_msg}\nLời nhắn của bố mẹ: "{parent_note}"'
    else:
        full_msg = base_msg

    return title, full_msg


def _discover_token_candidates() -> list[str]:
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
    unique: list[str] = []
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
        ipc_client: TrayIPCClient | None = None,
        poll_interval_seconds: float = 5.0,
    ):
        self.ipc: TrayIPCClient = (
            ipc_client if ipc_client is not None else self._create_ipc_client()
        )
        self.notifier = CountdownNotifier()
        self.poll_interval_seconds = float(poll_interval_seconds)

        self.ui_queue: queue.Queue[Callable[[], None]] = queue.Queue()
        self._stop_event = threading.Event()
        self._status_menu_text: str = "Thời gian còn lại: -- phút"

        # Trạng thái chống bật lặp popup cũ và ghi nhận thay đổi chính sách trong phiên
        self._seen_event_keys: set[str] = set()
        self._last_policy_version: int | None = None
        self._last_remaining_minutes: int | None = None
        self._unread_parent_updates: int = 0
        self._pending_child_requests: int = 0
        self._icon_has_badge: bool = False
        self.local_change_logs: list[dict[str, str]] = []

        self.root: tk.Tk | None = None
        self.icon: pystray.Icon | None = None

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
            except Exception:
                logger.exception("[OGKTrayUI] Lỗi khi mở cửa sổ giao diện")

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

    def _refresh_tray_badge(self) -> None:
        """Cập nhật chấm đỏ thông báo trên biểu tượng khiên Calm Teal khi có yêu cầu / phản hồi mới."""
        should_badge = (self._unread_parent_updates > 0) or (self._pending_child_requests > 0)
        if self.icon is not None and should_badge != self._icon_has_badge:
            self._icon_has_badge = should_badge
            try:
                self.icon.icon = create_shield_icon_image(64, has_badge=should_badge)
            except Exception:
                pass
        if self.icon is not None:
            try:
                self.icon.update_menu()
            except Exception:
                pass

    def _request_menu_label(self) -> str:
        if self._unread_parent_updates > 0:
            return f"● Có {self._unread_parent_updates} phản hồi mới từ Bố/Mẹ — Xin thêm giờ"
        if self._pending_child_requests > 0:
            return f"● Đang chờ Bố/Mẹ duyệt ({self._pending_child_requests}) — Xin thêm giờ"
        return "Xin thêm giờ / Em nghĩ trang này bị chặn nhầm"

    def _on_child_request_submitted(self, payload: dict[str, Any]) -> None:
        self._pending_child_requests += 1
        self._refresh_tray_badge()
        self._show_balloon(
            "Đã gửi yêu cầu cho Bố/Mẹ",
            "Yêu cầu của em đã chuyển sang Máy Cha. Chờ bố mẹ trả lời trong giây lát nhé!",
        )

    def _show_parent_response_popup(self, title: str, message: str) -> None:
        """Hiển thị hộp thoại phản hồi của bố mẹ chuẩn Quiet Clarity · Inter & Rounded 2x."""
        if self.root is None:
            return
        theme.register_bundled_fonts()
        popup = tk.Toplevel(self.root)
        popup.title("OpenGuard Kids — Phản hồi từ Bố/Mẹ")
        popup.configure(bg=theme.BG)
        theme.apply_ogk_window_icon(popup)

        is_rejected = "chưa đồng ý" in message.lower() or "từ chối" in title.lower()
        accent = theme.WARN if is_rejected else theme.SAFE
        badge_bg = theme.WARN_SOFT if is_rejected else theme.SAFE_SOFT
        badge_fg = theme.WARN_TEXT if is_rejected else theme.SAFE_TEXT
        badge_border = theme.WARN_BORDER if is_rejected else theme.SAFE_BORDER
        quote_bg = "#FFFDF7" if is_rejected else "#F2FBF8"
        icon_kind = "info" if is_rejected else "check"

        def _acknowledge() -> None:
            self._unread_parent_updates = 0
            self._refresh_tray_badge()
            try:
                popup.destroy()
            except tk.TclError:
                pass

        popup.protocol("WM_DELETE_WINDOW", _acknowledge)
        popup.bind("<Escape>", lambda _e: _acknowledge())

        theme.build_header_strip(
            popup,
            badge_text="Phản hồi NT3",
            title=title,
            subtitle="Phản hồi trực tiếp từ Bố/Mẹ.",
            accent_color=accent,
            badge_bg=badge_bg,
            badge_fg=badge_fg,
            badge_border=badge_border,
            icon_kind=icon_kind,
        )

        footer = theme.build_footer_bar(popup)
        theme.make_button(
            footer,
            text="Cảm ơn Bố/Mẹ",
            command=_acknowledge,
            variant="primary",
            padx=20,
            pady=9,
        ).pack(side="right")

        body = tk.Frame(popup, bg=theme.BG, padx=22, pady=18)
        body.pack(side="top", fill="both", expand=True)

        quote_card = theme.RoundedCard(
            body,
            bg_card=quote_bg,
            border_color=badge_border,
            canvas_bg=theme.BG,
            radius_css=12,
            pad_x_css=16,
            pad_y_css=14,
            left_accent=accent,
        )
        quote_card.pack(fill="x")
        theme.CrispText(
            quote_card.body,
            message,
            size=13,
            weight="regular",
            color=theme.TEXT,
            bg=quote_bg,
            max_width_css=385,
        ).pack(anchor="w")

        theme.fit_and_center_window(
            popup,
            min_width=450,
            min_height=230,
            max_width=490,
            topmost=True,
            resizable=False,
        )

    def _open_home_window(self, icon=None, item=None) -> None:
        """Mở cửa sổ Trang chủ Máy Con chuẩn Quiet Clarity · Calm Teal."""
        badge_total = self._unread_parent_updates + self._pending_child_requests
        self._unread_parent_updates = 0
        self._refresh_tray_badge()
        self._enqueue_ui_task(
            lambda count=badge_total: show_child_home_window(
                ipc_client=self.ipc,
                parent=self.root,
                pending_or_unread_count=count,
                on_request_submitted=self._on_child_request_submitted,
            )
        )

    def _open_transparency_view(self, icon=None, item=None) -> None:
        """Mở cửa sổ 3 tab 'Hôm nay em đã dùng gì & Quy tắc minh bạch' trên luồng chính Tkinter."""
        self._unread_parent_updates = 0
        self._refresh_tray_badge()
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

    def _open_request_dialog(self, default_target: str | None = None) -> None:
        """Mở hộp thoại 'Xin thêm giờ / Em nghĩ trang này bị chặn nhầm' trên luồng chính Tkinter."""
        self._enqueue_ui_task(
            lambda: show_access_request_dialog(
                ipc_client=self.ipc,
                default_target=default_target,
                parent=self.root,
                on_submitted_callback=self._on_child_request_submitted,
            )
        )

    def _build_tray_menu(self) -> pystray.Menu:
        """
        Tạo menu chuột phải gồm đúng 3 mục công khai cho trẻ (không có nút ẩn icon theo NT1 & F5):
          1. Thời gian còn lại: XX phút
          2. Hôm nay em đã dùng gì & Quy tắc minh bạch
          3. Xin thêm giờ / Em nghĩ trang này bị chặn nhầm (có dấu ● khi đang chờ / có phản hồi mới)
        """
        return pystray.Menu(
            pystray.MenuItem(
                lambda item: self._status_menu_text,
                None,
                enabled=False,
            ),
            pystray.MenuItem(
                "Mở trang chủ OpenGuard Kids",
                self._open_home_window,
                default=True,
            ),
            pystray.MenuItem(
                "Góc minh bạch (Quyền riêng tư & Thời lượng)",
                self._open_transparency_view,
            ),
            pystray.MenuItem(
                lambda item: self._request_menu_label(),
                lambda icon, item: self._open_request_dialog(),
            ),
        )

    @staticmethod
    def _event_unique_key(event: dict[str, Any]) -> str:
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
    def _is_recent_event(event: dict[str, Any], max_age_seconds: float = 8.0) -> bool:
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

    def _poll_status_once(self) -> dict[str, Any]:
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

        if self._last_policy_version is None:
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
                self._show_balloon(
                    "Lưu ý khi mở trang web", f"{ev.get('target_name')} · {ev.get('reason')}"
                )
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
        now_label = datetime.now().strftime("%H:%M:%S %d/%m")
        if raw_notifications:
            self._pending_child_requests = max(0, self._pending_child_requests - len(raw_notifications))
            self._unread_parent_updates += len(raw_notifications)
            self._refresh_tray_badge()
        for notif_item in raw_notifications:
            notif_title, notif_msg = format_parent_notification(notif_item)
            self.local_change_logs.append(
                {"time": now_label, "action": notif_title, "detail": notif_msg}
            )
            self._show_balloon(notif_title, notif_msg)
            self._enqueue_ui_task(
                lambda tt=notif_title, mm=notif_msg: self._show_parent_response_popup(tt, mm)
            )

        # Dự phòng khi chính sách đổi phiên bản / cộng giờ qua Heartbeat mà không qua WebSocket
        if (
            self._last_policy_version is not None
            and policy_version != self._last_policy_version
            and self._last_remaining_minutes is not None
            and not raw_notifications
        ):
            delta_min = remaining_minutes - self._last_remaining_minutes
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
                {
                    "time": now_label,
                    "action": f"Cập nhật quy tắc v{policy_version}",
                    "detail": msg,
                }
            )

        if len(self.local_change_logs) > 30:
            self.local_change_logs = self.local_change_logs[-30:]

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
        logger.info(
            "[OGK-TrayUI] Đang khởi động biểu tượng minh bạch OpenGuard Kids trên System Tray..."
        )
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
