"""
FILE: ogk-agent/tray_ui/views/block_popup.py
PHỤ TRÁCH: Quang Minh - Giai đoạn 4 (Nâng cấp UI Quiet Clarity · Inter & Rounded 2x)
MỤC TIÊU: Hộp thoại giải thích minh bạch (NT4) tinh gọn, ít chữ, đồng bộ 100% thẩm mỹ
          với Dashboard Máy Cha — luôn hiển thị đầy đủ 2 nút bấm ở mọi mức DPI Windows.
"""

import inspect
import tkinter as tk
from collections.abc import Callable

from tray_ui.views import theme


def _invoke_unlock_callback(callback: Callable | None, target_name: str) -> None:
    """Gọi callback mở hộp thoại xin phép, tương thích cả hàm nhận 1 tham số lẫn 0 tham số."""
    if callback is None:
        return
    try:
        sig = inspect.signature(callback)
        positional_params = [
            p
            for p in sig.parameters.values()
            if p.kind
            in (inspect.Parameter.POSITIONAL_ONLY, inspect.Parameter.POSITIONAL_OR_KEYWORD)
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
    on_request_unlock_callback: Callable | None = None,
    rule_setter: str = "Bố/Mẹ · OpenGuard Kids",
    event_type: str = "APP_BLOCKED",
    parent: tk.Misc | None = None,
) -> tk.Toplevel:
    """
    Hiển thị cửa sổ giải thích minh bạch khi ứng dụng hoặc trang web bị giới hạn (NT4):
      - Bố cục Quiet Clarity tối giản, ít chữ, bo góc mượt, font Inter sắc nét.
      - Đóng gói thanh nút đáy TRƯỚC thân nội dung để 2 nút luôn hiện trọn vẹn 100%.
    """
    clean_target = (target_name or "Mục chưa xác định").strip()
    clean_reason = (reason or "").strip() or "Nằm trong danh sách giới hạn gia đình"
    clean_setter = (rule_setter or "").strip()
    if "Bố/Mẹ" in clean_setter and len(clean_setter) > 32:
        clean_setter = "Bố/Mẹ · OpenGuard Kids"
    elif not clean_setter:
        clean_setter = "Bố/Mẹ · OpenGuard Kids"

    is_app = clean_target.lower().endswith(".exe") or str(event_type).upper() == "APP_BLOCKED"
    title_text = "Ứng dụng tạm dừng" if is_app else "Trang web tạm chặn"

    win, owned_root = theme.acquire_window(parent, "OpenGuard Kids — Thông báo giới hạn")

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
    win.bind("<Escape>", lambda _e: _close_popup())

    # 1. Đầu cửa sổ tối giản với icon khiên mảnh + tiêu đề gọn
    theme.build_header_strip(
        win,
        badge_text="Quy tắc NT4",
        title=title_text,
        subtitle="Quy tắc bảo vệ gia đình, không phải lỗi mạng.",
        accent_color=theme.DANGER,
        badge_bg=theme.DANGER_SOFT,
        badge_fg=theme.DANGER_TEXT,
        badge_border=theme.DANGER_BORDER,
        icon_kind="shield_block",
    )

    # 2. Thanh nút đáy bo góc (pack trước body để tuyệt đối không bao giờ cắt nút)
    footer = theme.build_footer_bar(win)
    theme.make_button(
        footer,
        text="Đã hiểu",
        command=_close_popup,
        variant="outline",
        padx=18,
        pady=9,
    ).pack(side="left", padx=(0, 12))

    theme.make_button(
        footer,
        text="Xin mở / Thêm giờ",
        command=_on_request_clicked,
        variant="primary",
        padx=18,
        pady=9,
    ).pack(side="right")

    # 3. Thân thẻ trắng bo góc 14px tinh gọn
    body = tk.Frame(win, bg=theme.BG, padx=22, pady=18)
    body.pack(side="top", fill="both", expand=True)

    card = theme.RoundedCard(
        body,
        bg_card=theme.SURFACE,
        border_color=theme.BORDER,
        canvas_bg=theme.BG,
        radius_css=14,
        pad_x_css=18,
        pad_y_css=16,
    )
    card.pack(fill="x")
    c = card.body

    # Pill tên miền / ứng dụng monospace nổi bật
    theme.PillBadge(
        c,
        text=clean_target,
        bg_pill=theme.DANGER_SOFT,
        fg=theme.DANGER_TEXT,
        border=theme.DANGER_BORDER,
        canvas_bg=theme.SURFACE,
        size=13,
        weight="bold",
        mono=True,
        pad_x=12,
        pad_y=6,
    ).pack(anchor="w")

    tk.Frame(c, bg=theme.BORDER, height=1).pack(fill="x", pady=(14, 12))

    # Hàng thông tin gọn 2 mục: Lý do & Thiết lập
    row_reason = tk.Frame(c, bg=theme.SURFACE)
    row_reason.pack(fill="x", pady=(0, 10))
    theme.CrispText(row_reason, "Lý do", size=11, weight="medium", color=theme.MUTED, bg=theme.SURFACE).pack(anchor="w")
    theme.CrispText(
        row_reason,
        clean_reason,
        size=13,
        weight="semibold",
        color=theme.TEXT,
        bg=theme.SURFACE,
        max_width_css=390,
    ).pack(anchor="w", pady=(2, 0))

    row_setter = tk.Frame(c, bg=theme.SURFACE)
    row_setter.pack(fill="x")
    theme.CrispText(row_setter, "Thiết lập bởi", size=11, weight="medium", color=theme.MUTED, bg=theme.SURFACE).pack(anchor="w")
    theme.CrispText(
        row_setter,
        clean_setter,
        size=12,
        weight="medium",
        color=theme.TEXT_SEC,
        bg=theme.SURFACE,
        max_width_css=390,
    ).pack(anchor="w", pady=(2, 0))

    # Một dòng gợi ý ngắn gọn bên dưới thẻ
    theme.CrispText(
        body,
        "Cần dùng cho việc học? Bấm “Xin mở / Thêm giờ” để gửi lời nhắn cho bố mẹ.",
        size=11,
        weight="regular",
        color=theme.MUTED,
        bg=theme.BG,
        max_width_css=430,
    ).pack(anchor="w", pady=(12, 0))

    theme.fit_and_center_window(win, min_width=470, min_height=320, max_width=520, topmost=True, resizable=False)

    if owned_root is not None:
        owned_root.mainloop()

    return win
