"""
FILE: ogk-agent/tray_ui/views/home_window.py
MỤC TIÊU: Giao diện chính (Trang chủ Máy Con) chuẩn Quiet Clarity · Calm Teal đồng bộ 1:1
          với Web Dashboard Máy Cha: ít chữ, bo góc mượt, font Inter sắc nét, thanh tiến độ
          thời gian trực quan và dấu chấm đỏ báo trạng thái yêu cầu / phản hồi mới.
"""

from __future__ import annotations

import tkinter as tk
from collections.abc import Callable
from typing import Any

from tray_ui.views import theme
from tray_ui.views.request_dialog import show_access_request_dialog
from tray_ui.views.transparency_window import show_transparency_window


def show_child_home_window(
    ipc_client: Any = None,
    parent: tk.Misc | None = None,
    initial_status: dict[str, Any] | None = None,
    pending_or_unread_count: int = 0,
    on_request_submitted: Callable[[dict[str, Any]], None] | None = None,
    auto_refresh_ms: int = 5000,
) -> tk.Toplevel:
    """
    Mở cửa sổ Trang chủ Máy Con chuẩn Quiet Clarity · Calm Teal:
      - Thanh thương hiệu `[Khiên] OpenGuard Kids` + trạng thái kết nối + pill đỏ (nếu có thông báo).
      - Thẻ Thời gian còn lại hôm nay với thanh tiến độ bo tròn mượt và 3 chỉ số gọn.
      - 2 thẻ hành động bo góc song song: [Xin thêm giờ] (có dấu đỏ) và [Góc minh bạch].
    """
    win, owned_root = theme.acquire_window(parent, "OpenGuard Kids — Trang chủ của con")
    scale = theme.get_dpi_scale(win)

    def _close() -> None:
        try:
            win.destroy()
        finally:
            if owned_root is not None:
                try:
                    owned_root.destroy()
                except tk.TclError:
                    pass

    win.protocol("WM_DELETE_WINDOW", _close)
    win.bind("<Escape>", lambda _e: _close())

    alert_label = (
        f"{pending_or_unread_count} thông báo mới" if pending_or_unread_count > 0 else None
    )
    _brand_bar, status_pill, _alert_pill = theme.build_brand_bar(
        win,
        status_text="Trực tuyến",
        status_kind="safe",
        alert_text=alert_label,
    )

    # Thanh đáy nhỏ gọn (pack trước body để không bao giờ bị cắt)
    footer = theme.build_footer_bar(win)
    theme.CrispText(
        footer,
        "Luôn mở: cổng học tập *.edu.vn · Tổng đài 111",
        size=11,
        weight="regular",
        color=theme.MUTED,
        bg=theme.SURFACE,
    ).pack(side="left")

    body = tk.Frame(win, bg=theme.BG, padx=22, pady=18)
    body.pack(side="top", fill="both", expand=True)

    # =========================================================================
    # 1. THẺ HERO THỜI GIAN CÒN LẠI HÔM NAY
    # =========================================================================
    hero_card = theme.RoundedCard(
        body,
        bg_card=theme.SURFACE,
        border_color=theme.BORDER,
        canvas_bg=theme.BG,
        radius_css=14,
        pad_x_css=20,
        pad_y_css=18,
    )
    hero_card.pack(fill="x", pady=(0, 14))
    hc = hero_card.body

    eyebrow_row = tk.Frame(hc, bg=theme.SURFACE)
    eyebrow_row.pack(fill="x")
    theme.CrispText(
        eyebrow_row,
        "THỜI GIAN CÒN LẠI HÔM NAY",
        size=10,
        weight="semibold",
        color=theme.MUTED,
        bg=theme.SURFACE,
    ).pack(side="left")
    bonus_pill = theme.PillBadge(
        eyebrow_row,
        text="+0 phút thưởng",
        bg_pill=theme.SAFE_SOFT,
        fg=theme.SAFE_TEXT,
        border=theme.SAFE_BORDER,
        canvas_bg=theme.SURFACE,
        size=10,
        pad_x=9,
        pad_y=3,
    )

    big_num_lbl = theme.CrispText(
        hc,
        "— phút",
        size=28,
        weight="bold",
        color=theme.TEXT,
        bg=theme.SURFACE,
    )
    big_num_lbl.pack(anchor="w", pady=(6, 8))

    progress = theme.RoundedProgressBar(hc, width_css=452, height_css=10, canvas_bg=theme.SURFACE)
    progress.pack(anchor="w", pady=(0, 6))

    used_caption = theme.CrispText(
        hc,
        "Đang kết nối với OGK-Agent...",
        size=12,
        weight="regular",
        color=theme.MUTED,
        bg=theme.SURFACE,
    )
    used_caption.pack(anchor="w")

    tk.Frame(hc, bg=theme.BORDER, height=1).pack(fill="x", pady=(14, 12))

    meta_row = tk.Frame(hc, bg=theme.SURFACE)
    meta_row.pack(fill="x")

    def _meta_cell(label: str, default_val: str) -> theme.CrispText:
        col = tk.Frame(meta_row, bg=theme.SURFACE)
        col.pack(side="left", expand=True, fill="x")
        theme.CrispText(col, label, size=10, weight="medium", color=theme.MUTED, bg=theme.SURFACE).pack(anchor="w")
        val = theme.CrispText(col, default_val, size=12, weight="semibold", color=theme.TEXT, bg=theme.SURFACE)
        val.pack(anchor="w", pady=(2, 0))
        return val

    meta_policy = _meta_cell("Chính sách", "v1")
    meta_schedule = _meta_cell("Giờ nghỉ tối", "Chưa đặt")
    meta_filter = _meta_cell("Bảo vệ web", "Đang bật")

    # =========================================================================
    # 2. HAI THẺ HÀNH ĐỘNG BO GÓC SONG SONG
    # =========================================================================
    actions_row = tk.Frame(body, bg=theme.BG)
    actions_row.pack(fill="x")

    def _open_request() -> None:
        if ipc_client is None:
            return
        show_access_request_dialog(
            ipc_client=ipc_client,
            default_target=None,
            parent=win,
            on_submitted_callback=on_request_submitted,
        )

    def _open_transparency() -> None:
        info = None
        if ipc_client is not None and hasattr(ipc_client, "send_ipc_command"):
            info = ipc_client.send_ipc_command("GET_TRANSPARENCY_INFO")
        show_transparency_window(
            policy_info=info,
            ipc_client=ipc_client,
            local_change_logs=[],
            parent=win,
        )

    card_request = theme.RoundedActionCard(
        actions_row,
        title="Xin thêm giờ",
        subtitle="Hoặc báo chặn nhầm",
        icon_kind="message",
        command=_open_request,
        width_css=232,
        height_css=86,
        canvas_bg=theme.BG,
        badge_count=pending_or_unread_count,
    )
    card_request.pack(side="left", padx=(0, theme.px(12, scale)))

    card_transparency = theme.RoundedActionCard(
        actions_row,
        title="Góc minh bạch",
        subtitle="Quyền riêng tư & thời lượng",
        icon_kind="shield_check",
        command=_open_transparency,
        width_css=232,
        height_css=86,
        canvas_bg=theme.BG,
        badge_count=0,
    )
    card_transparency.pack(side="right")

    # =========================================================================
    # 3. CẬP NHẬT TRẠNG THÁI THỰC TẾ TỪ IPC
    # =========================================================================
    def _apply_status(resp: dict[str, Any] | None) -> None:
        if not win.winfo_exists():
            return
        if resp and resp.get("ok"):
            rem = int(resp.get("remaining_minutes", 0) or 0)
            used = int(resp.get("used_minutes_today", 0) or 0)
            bonus = int(resp.get("bonus_minutes_today", 0) or 0)
            total = max(1, used + rem)
            ver = resp.get("policy_version", 1)
            locked = bool(resp.get("is_emergency_locked", False))
            schedule_str = str(resp.get("night_schedule") or "21:30 – 06:30")
            web_on = bool(resp.get("web_filter_enabled", True))

            if locked:
                status_pill.set_badge(
                    "Đang tạm khóa",
                    bg_pill=theme.DANGER_SOFT,
                    fg=theme.DANGER_TEXT,
                    border=theme.DANGER_BORDER,
                    dot_color=theme.DANGER,
                )
                big_num_lbl.set_text("Máy đang nghỉ", color=theme.DANGER)
                progress.set_ratio(1.0, fill_color=theme.DANGER)
                used_caption.set_text("Bố mẹ vừa bật chế độ tạm khóa máy từ xa.")
            else:
                status_pill.set_badge(
                    "Trực tuyến",
                    bg_pill=theme.SAFE_SOFT,
                    fg=theme.SAFE_TEXT,
                    border=theme.SAFE_BORDER,
                    dot_color=theme.SAFE,
                )
                big_num_lbl.set_text(f"{rem} phút", color=theme.TEXT)
                ratio = used / total
                bar_col = theme.DANGER if rem <= 0 else (theme.WARN if rem <= 10 else theme.BRAND)
                progress.set_ratio(ratio, fill_color=bar_col)
                used_caption.set_text(f"Đã dùng {used} / {total} phút hôm nay")

            if bonus > 0:
                bonus_pill.set_badge(f"+{bonus} phút thưởng")
                if not bonus_pill.winfo_ismapped():
                    bonus_pill.pack(side="right")
            else:
                if bonus_pill.winfo_ismapped():
                    bonus_pill.pack_forget()

            meta_policy.set_text(f"Phiên bản v{ver}")
            meta_schedule.set_text(schedule_str)
            meta_filter.set_text("Đang bật" if web_on else "Tắt", color=theme.BRAND_TEXT if web_on else theme.MUTED)
        else:
            status_pill.set_badge(
                "Chưa kết nối",
                bg_pill=theme.WARN_SOFT,
                fg=theme.WARN_TEXT,
                border=theme.WARN_BORDER,
                dot_color=theme.WARN,
            )
            big_num_lbl.set_text("Chưa kết nối", color=theme.WARN)
            progress.set_ratio(0.0, fill_color=theme.WARN)
            used_caption.set_text("Hãy mở scripts\\chay_may_con.bat để khởi động OGK-Agent.")

    def _refresh_loop(schedule_next: bool = True) -> None:
        if not win.winfo_exists():
            return
        if ipc_client is not None and hasattr(ipc_client, "send_ipc_command"):
            resp = ipc_client.send_ipc_command("GET_STATUS")
            _apply_status(resp)
        if schedule_next and auto_refresh_ms > 0 and win.winfo_exists():
            win.after(auto_refresh_ms, lambda: _refresh_loop(True))

    theme.make_button(
        footer,
        text="Làm mới",
        command=lambda: _refresh_loop(False),
        variant="outline",
        padx=14,
        pady=6,
        size=11,
    ).pack(side="right")

    if initial_status is not None:
        _apply_status(initial_status)
    else:
        _refresh_loop(auto_refresh_ms > 0)

    theme.fit_and_center_window(win, min_width=520, min_height=390, max_width=560, topmost=False, resizable=False)

    if owned_root is not None:
        owned_root.mainloop()

    return win
