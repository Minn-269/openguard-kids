"""
FILE: ogk-agent/tray_ui/views/request_dialog.py
PHỤ TRÁCH: Quang Minh - Giai đoạn 4 (Nâng cấp UI Quiet Clarity · Inter & Rounded 2x)
MỤC TIÊU: Hộp thoại đối thoại 2 chiều (NT3) tinh gọn: 3 thẻ chọn bo góc chống răng cưa,
          3 chip gợi ý nhanh 1 chạm, phông Inter mượt và nút bấm luôn hiển thị đủ 100%.
"""

import threading
import tkinter as tk
from collections.abc import Callable
from tkinter import messagebox
from typing import Any

from tray_ui.views import theme

CHOICE_MORE_15 = "MORE_15"
CHOICE_MORE_30 = "MORE_30"
CHOICE_UNLOCK_TARGET = "UNLOCK_TARGET"


def build_access_request_payload(
    choice_code: str,
    child_reason: str,
    target_name: str | None = None,
) -> dict[str, Any]:
    """Kiểm tra dữ liệu đầu vào và đóng gói payload chuẩn cho IPC `SUBMIT_ACCESS_REQUEST`."""
    clean_reason = (child_reason or "").strip()
    if len(clean_reason) < 3:
        raise ValueError("Em hãy viết lý do ngắn (ít nhất 3 ký tự) để bố mẹ dễ duyệt nhé!")

    clean_target = (target_name or "").strip() or None

    if choice_code == CHOICE_MORE_15:
        return {
            "request_type": "MORE_TIME",
            "requested_minutes": 15,
            "target_name": None,
            "child_reason": clean_reason,
        }

    if choice_code == CHOICE_MORE_30:
        return {
            "request_type": "MORE_TIME",
            "requested_minutes": 30,
            "target_name": None,
            "child_reason": clean_reason,
        }

    if choice_code == CHOICE_UNLOCK_TARGET:
        if not clean_target:
            raise ValueError(
                "Em hãy nhập tên trang web hoặc ứng dụng (ví dụ: wikipedia.org) bị chặn nhầm nhé!"
            )
        return {
            "request_type": "UNLOCK_TARGET",
            "requested_minutes": 0,
            "target_name": clean_target,
            "child_reason": clean_reason,
        }

    raise ValueError("Loại yêu cầu không hợp lệ.")


def show_access_request_dialog(
    ipc_client,
    default_target: str | None = None,
    parent: tk.Misc | None = None,
    on_submitted_callback: Callable[[dict[str, Any]], None] | None = None,
) -> tk.Toplevel:
    """
    Hộp thoại gửi yêu cầu cho Bố/Mẹ chuẩn Quiet Clarity · Calm Teal:
      - 3 thẻ chọn bo góc chống răng cưa thay thế hoàn toàn nút Radio vuông kiểu cũ.
      - Ô nhập liệu dùng font Inter nạp riêng, chip gợi ý tròn mềm và 2 nút bo góc sắc nét.
    """
    win, owned_root = theme.acquire_window(parent, "OpenGuard Kids — Gửi yêu cầu cho Bố/Mẹ")
    font_family = theme.register_bundled_fonts()

    def _close_dialog() -> None:
        try:
            win.destroy()
        finally:
            if owned_root is not None:
                try:
                    owned_root.destroy()
                except tk.TclError:
                    pass

    win.protocol("WM_DELETE_WINDOW", _close_dialog)
    win.bind("<Escape>", lambda _e: _close_dialog())

    initial_choice = (
        CHOICE_UNLOCK_TARGET if (default_target and str(default_target).strip()) else CHOICE_MORE_15
    )
    choice_var = tk.StringVar(master=win, value=initial_choice)
    target_var = tk.StringVar(master=win, value=(default_target or "").strip())

    # 1. Header gọn gàng
    theme.build_header_strip(
        win,
        badge_text="Đối thoại NT3",
        title="Gửi yêu cầu cho Bố/Mẹ",
        subtitle="Bố mẹ sẽ nhận thông báo ngay trên máy chủ.",
        accent_color=theme.BRAND,
        badge_bg=theme.BRAND_SOFT,
        badge_fg=theme.BRAND_TEXT,
        badge_border=theme.BRAND_BORDER,
        icon_kind="message",
    )

    # 2. Footer nút bo góc đóng gói trước nội dung
    footer = theme.build_footer_bar(win)
    btn_cancel = theme.make_button(
        footer,
        text="Đóng",
        command=_close_dialog,
        variant="outline",
        padx=18,
        pady=9,
    )
    btn_cancel.pack(side="left")

    btn_submit = theme.make_button(
        footer,
        text="Gửi yêu cầu",
        command=None,
        variant="primary",
        padx=20,
        pady=9,
    )
    btn_submit.pack(side="right")

    # 3. Nội dung chính thoáng mắt
    body = tk.Frame(win, bg=theme.BG, padx=22, pady=16)
    body.pack(side="top", fill="both", expand=True)

    target_section = tk.Frame(body, bg=theme.BG)

    def _sync_target_visibility(val: str | None = None) -> None:
        active = val if val is not None else choice_var.get()
        if active == CHOICE_UNLOCK_TARGET:
            target_entry.configure(state="normal", bg=theme.SURFACE, fg=theme.TEXT)
            target_card._border_color = theme.BRAND
            target_card._last_size = (0, 0)
            target_card._redraw()
        else:
            target_entry.configure(state="disabled", disabledbackground=theme.SUBTLE, disabledforeground=theme.MUTED)
            target_card._border_color = theme.BORDER
            target_card._last_size = (0, 0)
            target_card._redraw()

    # Nhóm 3 thẻ chọn bo góc
    radio_group = theme.RadioCardGroup(
        body,
        options=[
            (CHOICE_MORE_15, "Xin thêm +15 phút", "Hoàn thành nốt bài tập đang làm"),
            (CHOICE_MORE_30, "Xin thêm +30 phút", "Cần thêm thời gian học hoặc ôn bài"),
            (CHOICE_UNLOCK_TARGET, "Báo chặn nhầm trang / ứng dụng", "Nhờ bố mẹ kiểm tra và mở lại"),
        ],
        variable=choice_var,
        on_select=_sync_target_visibility,
        width_css=450,
        canvas_bg=theme.BG,
    )
    radio_group.pack(fill="x", pady=(0, 12))

    # Ô tên trang web / ứng dụng bo góc
    target_section.pack(fill="x", pady=(0, 12))
    theme.CrispText(
        target_section,
        "Trang web hoặc ứng dụng (khi báo chặn nhầm)",
        size=11,
        weight="semibold",
        color=theme.TEXT_SEC,
        bg=theme.BG,
    ).pack(anchor="w", pady=(0, 5))

    target_card = theme.RoundedCard(
        target_section,
        bg_card=theme.SURFACE,
        border_color=theme.BRAND if initial_choice == CHOICE_UNLOCK_TARGET else theme.BORDER,
        canvas_bg=theme.BG,
        radius_css=10,
        pad_x_css=12,
        pad_y_css=7,
    )
    target_card.pack(fill="x")
    target_entry = tk.Entry(
        target_card.body,
        textvariable=target_var,
        font=(theme.MONO_FAMILY, 10),
        fg=theme.TEXT,
        bg=theme.SURFACE,
        relief="flat",
        bd=0,
        insertbackground=theme.BRAND,
    )
    target_entry.pack(fill="x")

    # Mục lý do + 3 chip tròn gợi ý nhanh
    theme.CrispText(
        body,
        "Lý do gửi bố mẹ",
        size=11,
        weight="semibold",
        color=theme.TEXT_SEC,
        bg=theme.BG,
    ).pack(anchor="w", pady=(0, 6))

    chips_row = tk.Frame(body, bg=theme.BG)
    chips_row.pack(fill="x", pady=(0, 8))

    def _fill_quick_reason(snippet: str) -> None:
        reason_text.delete("1.0", "end")
        reason_text.insert("1.0", snippet)
        reason_text.focus_set()

    for chip_label, full_text in (
        ("Làm bài tập", "Con xin thêm 15 phút để làm nốt bài tập Toán ạ."),
        ("Tra cứu học", "Trang này con dùng để tra cứu tài liệu học trên lớp ạ."),
        ("Nộp bài LMS", "Con cần mở trang này để nộp bài tập trên LMS ạ."),
    ):
        theme.make_button(
            chips_row,
            text=chip_label,
            command=lambda s=full_text: _fill_quick_reason(s),
            variant="chip",
            padx=12,
            pady=5,
            size=11,
        ).pack(side="left", padx=(0, 6))

    reason_card = theme.RoundedCard(
        body,
        bg_card=theme.SURFACE,
        border_color=theme.BORDER_STRONG,
        canvas_bg=theme.BG,
        radius_css=10,
        pad_x_css=12,
        pad_y_css=8,
    )
    reason_card.pack(fill="x")
    reason_text = tk.Text(
        reason_card.body,
        height=3,
        font=(font_family, 10),
        fg=theme.TEXT,
        bg=theme.SURFACE,
        wrap="word",
        relief="flat",
        bd=0,
        insertbackground=theme.BRAND,
    )
    reason_text.pack(fill="x")

    status_lbl = theme.CrispText(
        body,
        "",
        size=11,
        weight="medium",
        color=theme.BRAND_TEXT,
        bg=theme.BG,
    )
    status_lbl.pack(anchor="w", pady=(6, 0))

    _sync_target_visibility(initial_choice)

    def _set_submitting(busy: bool, msg: str = "") -> None:
        btn_submit.configure(
            state="disabled" if busy else "normal",
            text="Đang gửi..." if busy else "Gửi yêu cầu",
        )
        btn_cancel.configure(state="disabled" if busy else "normal")
        status_lbl.set_text(msg)

    def _on_submit() -> None:
        try:
            payload = build_access_request_payload(
                choice_code=choice_var.get(),
                child_reason=reason_text.get("1.0", "end"),
                target_name=target_var.get(),
            )
        except ValueError as err:
            messagebox.showwarning("Thiếu thông tin", str(err), parent=win)
            return

        _set_submitting(True, "Đang chuyển lời nhắn tới Bố/Mẹ...")

        def _worker() -> None:
            resp = ipc_client.send_ipc_command("SUBMIT_ACCESS_REQUEST", payload)

            def _finish_on_ui() -> None:
                if not win.winfo_exists():
                    return
                if resp and resp.get("ok"):
                    if on_submitted_callback is not None:
                        try:
                            on_submitted_callback(payload)
                        except Exception:
                            pass
                    messagebox.showinfo(
                        "Đã gửi cho Bố/Mẹ",
                        "Yêu cầu của em đã được gửi thành công.\nKhi bố mẹ duyệt, máy sẽ tự cập nhật ngay!",
                        parent=win,
                    )
                    _close_dialog()
                else:
                    err_detail = (
                        (resp or {}).get("error")
                        or "Không gửi được lúc này. Em kiểm tra kết nối và thử lại nhé!"
                    )
                    _set_submitting(False, "")
                    messagebox.showerror("Chưa gửi được", str(err_detail), parent=win)

            try:
                win.after(0, _finish_on_ui)
            except tk.TclError:
                pass

        threading.Thread(target=_worker, name="OGK-SubmitRequest", daemon=True).start()

    btn_submit._command = _on_submit
    reason_text.bind("<Control-Return>", lambda _e: (_on_submit(), "break")[1])

    theme.fit_and_center_window(win, min_width=494, min_height=500, max_width=530, topmost=True, resizable=False)

    if owned_root is not None:
        owned_root.mainloop()

    return win
