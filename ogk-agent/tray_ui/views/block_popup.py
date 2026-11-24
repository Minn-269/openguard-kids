"""
FILE: ogk-agent/tray_ui/views/block_popup.py
PHỤ TRÁCH: Quang Minh - Giai đoạn 4
MỤC TIÊU: Hộp thoại giải thích minh bạch khi một ứng dụng (.exe) hoặc trang web bị chặn
          theo đúng Nguyên tắc NT4 (trang 2 PDF): nêu rõ tên mục bị chặn, lý do cụ thể
          và người đặt quy tắc (Bố/Mẹ), tuyệt đối không giả báo lỗi mạng.
"""
import inspect
import tkinter as tk
from typing import Callable, Optional, Tuple


def _acquire_window(parent: Optional[tk.Misc], title: str) -> Tuple[tk.Toplevel, Optional[tk.Tk]]:
    """
    Tạo cửa sổ `Toplevel` an toàn:
      - Nếu đã có `parent` hoặc `tk._default_root` (chạy bên trong `OGKTrayApp`), gắn trực tiếp vào đó.
      - Nếu gọi độc lập khi kiểm thử (chưa có `Tk` gốc), tự tạo `Tk` ẩn tạm thời và dọn sạch khi đóng.
    """
    master = parent if parent is not None else getattr(tk, "_default_root", None)
    owned_root: Optional[tk.Tk] = None
    if master is None:
        owned_root = tk.Tk()
        owned_root.withdraw()
        master = owned_root

    win = tk.Toplevel(master)
    win.title(title)
    return win, owned_root


def _center_and_front(win: tk.Toplevel, width: int, height: int) -> None:
    """Căn giữa cửa sổ trên màn hình và nổi lên trên cùng để trẻ nhìn thấy ngay."""
    win.update_idletasks()
    screen_w = win.winfo_screenwidth()
    screen_h = win.winfo_screenheight()
    pos_x = max(20, (screen_w - width) // 2)
    pos_y = max(20, (screen_h - height) // 2)
    win.geometry(f"{width}x{height}+{pos_x}+{pos_y}")
    win.resizable(False, False)
    win.attributes("-topmost", True)
    win.lift()
    try:
        win.focus_force()
    except tk.TclError:
        pass


def _invoke_unlock_callback(callback: Optional[Callable], target_name: str) -> None:
    """Gọi callback mở hộp thoại xin phép, tương thích cả hàm nhận 1 tham số lẫn 0 tham số."""
    if callback is None:
        return
    try:
        sig = inspect.signature(callback)
        positional_params = [
            p
            for p in sig.parameters.values()
            if p.kind in (inspect.Parameter.POSITIONAL_ONLY, inspect.Parameter.POSITIONAL_OR_KEYWORD)
        ]
        has_varargs = any(
            p.kind == inspect.Parameter.VAR_POSITIONAL for p in sig.parameters.values()
        )
        if positional_params or has_varargs:
            callback(target_name)
        else:
            callback()
    except TypeError:
        callback()


def show_block_explanation_popup(
    target_name: str,
    reason: str,
    on_request_unlock_callback: Optional[Callable] = None,
    rule_setter: str = "Bố/Mẹ (Phụ huynh quản lý thiết bị)",
    event_type: str = "APP_BLOCKED",
    parent: Optional[tk.Misc] = None,
) -> tk.Toplevel:
    """
    Hiển thị cửa sổ giải thích minh bạch khi ứng dụng hoặc trang web bị giới hạn (Nguyên tắc NT4):
      - Nêu rõ tên ứng dụng / trang web (`target_name`), người đặt luật (`rule_setter`) và lý do (`reason`).
      - Nút 1: [Đồng thuận (Đã hiểu)] -> đóng hộp thoại.
      - Nút 2: [Xin thêm giờ / Em nghĩ trang này bị chặn nhầm] -> mở `request_dialog.py` điền sẵn `target_name`.
    """
    clean_target = (target_name or "Mục chưa xác định").strip()
    clean_reason = (
        (reason or "").strip()
        or "Mục này đang nằm trong danh sách giới hạn theo quy tắc gia đình."
    )
    is_app = clean_target.lower().endswith(".exe") or str(event_type).upper() == "APP_BLOCKED"
    target_kind_label = "Ứng dụng vừa tạm dừng:" if is_app else "Trang web vừa tạm chặn:"
    request_btn_text = (
        "Xin thêm giờ / Em nghĩ ứng dụng này bị chặn nhầm"
        if is_app
        else "Xin thêm giờ / Em nghĩ trang này bị chặn nhầm"
    )

    win, owned_root = _acquire_window(
        parent,
        "OpenGuard Kids — Giải thích giới hạn minh bạch",
    )
    win.configure(bg="#F8FAFC")

    def _close_popup() -> None:
        try:
            win.destroy()
        finally:
            if owned_root is not None:
                try:
                    owned_root.destroy()
                except tk.TclError:
                    pass

    def _on_request_clicked() -> None:
        _close_popup()
        _invoke_unlock_callback(on_request_unlock_callback, clean_target)

    win.protocol("WM_DELETE_WINDOW", _close_popup)

    # Thanh tiêu đề xanh dương thân thiện (không dùng giao diện đỏ hù dọa trẻ)
    header = tk.Frame(win, bg="#1D4ED8", padx=18, pady=12)
    header.pack(fill="x")
    tk.Label(
        header,
        text="Khiên Bảo Vệ Minh Bạch — OpenGuard Kids",
        font=("Segoe UI", 12, "bold"),
        fg="#FFFFFF",
        bg="#1D4ED8",
        anchor="w",
    ).pack(fill="x")
    tk.Label(
        header,
        text="Thông báo trung thực cho em (đây là quy tắc bảo vệ, KHÔNG phải lỗi mạng)",
        font=("Segoe UI", 9),
        fg="#DBEAFE",
        bg="#1D4ED8",
        anchor="w",
    ).pack(fill="x", pady=(2, 0))

    # Nội dung chi tiết: Mục bị chặn + Ai đặt luật + Lý do cụ thể
    body = tk.Frame(win, bg="#F8FAFC", padx=18, pady=14)
    body.pack(fill="both", expand=True)

    card = tk.Frame(
        body,
        bg="#FFFFFF",
        highlightbackground="#CBD5E1",
        highlightthickness=1,
        padx=14,
        pady=12,
    )
    card.pack(fill="both", expand=True)

    tk.Label(
        card,
        text=target_kind_label,
        font=("Segoe UI", 9, "bold"),
        fg="#475569",
        bg="#FFFFFF",
        anchor="w",
    ).pack(fill="x")
    tk.Label(
        card,
        text=clean_target,
        font=("Segoe UI", 12, "bold"),
        fg="#B91C1C",
        bg="#FFFFFF",
        anchor="w",
    ).pack(fill="x", pady=(1, 8))

    tk.Label(
        card,
        text="Người đặt quy tắc:",
        font=("Segoe UI", 9, "bold"),
        fg="#475569",
        bg="#FFFFFF",
        anchor="w",
    ).pack(fill="x")
    tk.Label(
        card,
        text=rule_setter,
        font=("Segoe UI", 10),
        fg="#0F172A",
        bg="#FFFFFF",
        anchor="w",
    ).pack(fill="x", pady=(1, 8))

    tk.Label(
        card,
        text="Lý do cụ thể:",
        font=("Segoe UI", 9, "bold"),
        fg="#475569",
        bg="#FFFFFF",
        anchor="w",
    ).pack(fill="x")
    tk.Label(
        card,
        text=clean_reason,
        font=("Segoe UI", 10),
        fg="#1E293B",
        bg="#FFFFFF",
        justify="left",
        wraplength=450,
        anchor="w",
    ).pack(fill="x", pady=(1, 6))

    tk.Label(
        body,
        text="Nếu em cần dùng cho việc học hoặc nghĩ mục này bị chặn nhầm, em có thể nhắn cho bố mẹ ở nút bên dưới nhé!",
        font=("Segoe UI", 9, "italic"),
        fg="#334155",
        bg="#F8FAFC",
        justify="left",
        wraplength=480,
        anchor="w",
    ).pack(fill="x", pady=(10, 0))

    # Hàng 2 nút hành động theo đúng yêu cầu NT4
    btn_bar = tk.Frame(win, bg="#F8FAFC", padx=18, pady=12)
    btn_bar.pack(fill="x")

    tk.Button(
        btn_bar,
        text="Đồng thuận (Đã hiểu)",
        command=_close_popup,
        font=("Segoe UI", 10, "bold"),
        bg="#E2E8F0",
        fg="#0F172A",
        activebackground="#CBD5E1",
        relief="flat",
        padx=14,
        pady=7,
        cursor="hand2",
    ).pack(side="left")

    tk.Button(
        btn_bar,
        text=request_btn_text,
        command=_on_request_clicked,
        font=("Segoe UI", 10, "bold"),
        bg="#2563EB",
        fg="#FFFFFF",
        activebackground="#1D4ED8",
        activeforeground="#FFFFFF",
        relief="flat",
        padx=14,
        pady=7,
        cursor="hand2",
    ).pack(side="right")

    _center_and_front(win, 530, 360)

    if owned_root is not None:
        owned_root.mainloop()

    return win
