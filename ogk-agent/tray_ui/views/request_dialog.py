"""
FILE: ogk-agent/tray_ui/views/request_dialog.py
PHỤ TRÁCH: Quang Minh - Giai đoạn 4
MỤC TIÊU: Hộp thoại để trẻ chủ động gửi yêu cầu 'Xin thêm 15 phút', 'Xin thêm 30 phút'
          hoặc 'Em nghĩ trang/ứng dụng này bị chặn nhầm' kèm lý do gửi tới bố mẹ (Nguyên tắc NT3).
"""
import threading
import tkinter as tk
from tkinter import messagebox
from typing import Any, Dict, Optional, Tuple


CHOICE_MORE_15 = "MORE_15"
CHOICE_MORE_30 = "MORE_30"
CHOICE_UNLOCK_TARGET = "UNLOCK_TARGET"


def build_access_request_payload(
    choice_code: str,
    child_reason: str,
    target_name: Optional[str] = None,
) -> Dict[str, Any]:
    """
    Kiểm tra dữ liệu đầu vào của trẻ và đóng gói payload chuẩn cho IPC `SUBMIT_ACCESS_REQUEST`:
      - Ném `ValueError` kèm thông báo tiếng Việt thân thiện nếu thiếu lý do (< 3 ký tự)
        hoặc thiếu tên trang web/ứng dụng khi chọn báo chặn nhầm.
    """
    clean_reason = (child_reason or "").strip()
    if len(clean_reason) < 3:
        raise ValueError(
            "Em hãy viết lý do rõ ràng (ít nhất 3 ký tự) để bố mẹ dễ hiểu và duyệt nhé!"
        )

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
                "Em hãy nhập tên trang web hoặc ứng dụng (ví dụ: notepad.exe, wikipedia.org) mà em nghĩ bị chặn nhầm nhé!"
            )
        return {
            "request_type": "UNLOCK_TARGET",
            "requested_minutes": 0,
            "target_name": clean_target,
            "child_reason": clean_reason,
        }

    raise ValueError("Loại yêu cầu không hợp lệ.")


def _acquire_window(parent: Optional[tk.Misc], title: str) -> Tuple[tk.Toplevel, Optional[tk.Tk]]:
    """Tạo `Toplevel` gắn với `Tk` gốc hiện tại hoặc tự tạo `Tk` ẩn nếu chạy độc lập."""
    master = parent if parent is not None else getattr(tk, "_default_root", None)
    owned_root: Optional[tk.Tk] = None
    if master is None:
        owned_root = tk.Tk()
        owned_root.withdraw()
        master = owned_root

    win = tk.Toplevel(master)
    win.title(title)
    return win, owned_root


def show_access_request_dialog(
    ipc_client,
    default_target: Optional[str] = None,
    parent: Optional[tk.Misc] = None,
) -> tk.Toplevel:
    """
    Hiển thị hộp thoại tương tác 2 chiều để trẻ gửi yêu cầu cho bố mẹ (Nguyên tắc NT3):
      - Cho phép chọn 1 trong 3 mục: `Xin thêm 15 phút`, `Xin thêm 30 phút`,
        hoặc `Em nghĩ trang/ứng dụng này bị chặn nhầm`.
      - Bắt buộc nhập lý do tối thiểu 3 ký tự.
      - Gửi `ipc_client.send_ipc_command("SUBMIT_ACCESS_REQUEST", payload)` trên luồng phụ
        để không làm đơ cửa sổ giao diện của trẻ.
    """
    win, owned_root = _acquire_window(
        parent,
        "OpenGuard Kids — Gửi lời nhắn xin phép bố mẹ",
    )
    win.configure(bg="#F8FAFC")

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

    # Nếu được mở từ `block_popup.py` có kèm `default_target`, tự động chọn sẵn mục báo chặn nhầm
    initial_choice = (
        CHOICE_UNLOCK_TARGET
        if (default_target and str(default_target).strip())
        else CHOICE_MORE_15
    )
    choice_var = tk.StringVar(master=win, value=initial_choice)
    target_var = tk.StringVar(master=win, value=(default_target or "").strip())
    status_var = tk.StringVar(master=win, value="")

    header = tk.Frame(win, bg="#2563EB", padx=18, pady=12)
    header.pack(fill="x")
    tk.Label(
        header,
        text="Gửi Yêu Cầu Cho Bố Mẹ",
        font=("Segoe UI", 12, "bold"),
        fg="#FFFFFF",
        bg="#2563EB",
        anchor="w",
    ).pack(fill="x")
    tk.Label(
        header,
        text="Em hãy chọn điều muốn xin phép và viết lý do thật rõ ràng nhé!",
        font=("Segoe UI", 9),
        fg="#DBEAFE",
        bg="#2563EB",
        anchor="w",
    ).pack(fill="x", pady=(2, 0))

    body = tk.Frame(win, bg="#F8FAFC", padx=18, pady=14)
    body.pack(fill="both", expand=True)

    # Bước 1: Chọn 1 trong 3 loại yêu cầu
    tk.Label(
        body,
        text="1. Em muốn xin bố mẹ điều gì?",
        font=("Segoe UI", 10, "bold"),
        fg="#0F172A",
        bg="#F8FAFC",
        anchor="w",
    ).pack(fill="x", pady=(0, 6))

    options_frame = tk.Frame(
        body,
        bg="#FFFFFF",
        highlightbackground="#CBD5E1",
        highlightthickness=1,
        padx=12,
        pady=8,
    )
    options_frame.pack(fill="x")

    target_entry_frame = tk.Frame(body, bg="#F8FAFC")
    tk.Label(
        target_entry_frame,
        text="Tên trang web hoặc ứng dụng cần mở chặn:",
        font=("Segoe UI", 9, "bold"),
        fg="#334155",
        bg="#F8FAFC",
        anchor="w",
    ).pack(fill="x", pady=(8, 3))
    target_entry = tk.Entry(
        target_entry_frame,
        textvariable=target_var,
        font=("Segoe UI", 10),
        relief="solid",
        bd=1,
    )
    target_entry.pack(fill="x", ipady=4)

    def _sync_target_field() -> None:
        if choice_var.get() == CHOICE_UNLOCK_TARGET:
            target_entry.configure(state="normal", bg="#FFFFFF")
        else:
            target_entry.configure(state="disabled", disabledbackground="#F1F5F9")

    radio_items = [
        (CHOICE_MORE_15, "Xin thêm 15 phút"),
        (CHOICE_MORE_30, "Xin thêm 30 phút"),
        (CHOICE_UNLOCK_TARGET, "Em nghĩ trang/ứng dụng này bị chặn nhầm"),
    ]
    for code, label_text in radio_items:
        tk.Radiobutton(
            options_frame,
            text=label_text,
            variable=choice_var,
            value=code,
            command=_sync_target_field,
            font=("Segoe UI", 10),
            fg="#1E293B",
            bg="#FFFFFF",
            activebackground="#FFFFFF",
            anchor="w",
            cursor="hand2",
        ).pack(fill="x", pady=2)

    target_entry_frame.pack(fill="x")
    _sync_target_field()

    # Bước 2: Ô nhập lý do bắt buộc (tối thiểu 3 ký tự)
    tk.Label(
        body,
        text="2. Lý do của em (tối thiểu 3 ký tự):",
        font=("Segoe UI", 10, "bold"),
        fg="#0F172A",
        bg="#F8FAFC",
        anchor="w",
    ).pack(fill="x", pady=(12, 4))

    tk.Label(
        body,
        text='Ví dụ: "Con cần thêm 15 phút để nộp bài tập Toán trên LMS"',
        font=("Segoe UI", 9, "italic"),
        fg="#64748B",
        bg="#F8FAFC",
        anchor="w",
    ).pack(fill="x", pady=(0, 4))

    reason_text = tk.Text(
        body,
        height=3,
        font=("Segoe UI", 10),
        relief="solid",
        bd=1,
        wrap="word",
        padx=6,
        pady=6,
    )
    reason_text.pack(fill="x")

    status_label = tk.Label(
        body,
        textvariable=status_var,
        font=("Segoe UI", 9),
        fg="#2563EB",
        bg="#F8FAFC",
        anchor="w",
    )
    status_label.pack(fill="x", pady=(6, 0))

    # Thanh nút dưới cùng
    btn_bar = tk.Frame(win, bg="#F8FAFC", padx=18, pady=12)
    btn_bar.pack(fill="x")

    cancel_btn = tk.Button(
        btn_bar,
        text="Đóng",
        command=_close_dialog,
        font=("Segoe UI", 10),
        bg="#E2E8F0",
        fg="#0F172A",
        relief="flat",
        padx=14,
        pady=7,
        cursor="hand2",
    )
    cancel_btn.pack(side="left")

    submit_btn = tk.Button(
        btn_bar,
        text="Gửi cho bố mẹ",
        font=("Segoe UI", 10, "bold"),
        bg="#16A34A",
        fg="#FFFFFF",
        activebackground="#15803D",
        activeforeground="#FFFFFF",
        relief="flat",
        padx=18,
        pady=7,
        cursor="hand2",
    )
    submit_btn.pack(side="right")

    def _on_submit() -> None:
        raw_reason = reason_text.get("1.0", "end").strip()
        try:
            payload = build_access_request_payload(
                choice_code=choice_var.get(),
                child_reason=raw_reason,
                target_name=target_var.get(),
            )
        except ValueError as err:
            messagebox.showwarning("Em kiểm tra lại nhé", str(err), parent=win)
            return

        if ipc_client is None:
            messagebox.showerror(
                "Chưa kết nối dịch vụ",
                "Không tìm thấy kết nối IPC tới dịch vụ OpenGuard Kids trên máy.",
                parent=win,
            )
            return

        submit_btn.configure(state="disabled")
        cancel_btn.configure(state="disabled")
        status_var.set("Đang gửi lời nhắn của em tới điện thoại bố mẹ...")

        def _worker() -> None:
            resp = ipc_client.send_ipc_command("SUBMIT_ACCESS_REQUEST", payload)

            def _finish_on_ui() -> None:
                if not win.winfo_exists():
                    return
                if resp.get("ok"):
                    messagebox.showinfo(
                        "Đã gửi thành công",
                        "Đã gửi yêu cầu, em chờ bố mẹ trả lời nhé!",
                        parent=win,
                    )
                    _close_dialog()
                else:
                    submit_btn.configure(state="normal")
                    cancel_btn.configure(state="normal")
                    status_var.set("")
                    err_msg = resp.get("error") or "Chưa gửi được yêu cầu lúc này."
                    messagebox.showwarning(
                        "Chưa gửi được yêu cầu",
                        f"{err_msg}\n\nEm có thể thử lại sau ít phút hoặc nói trực tiếp với bố mẹ nhé!",
                        parent=win,
                    )

            try:
                win.after(0, _finish_on_ui)
            except tk.TclError:
                pass

        threading.Thread(target=_worker, name="OGK-SubmitRequest", daemon=True).start()

    submit_btn.configure(command=_on_submit)

    win.update_idletasks()
    width, height = 520, 445
    pos_x = max(20, (win.winfo_screenwidth() - width) // 2)
    pos_y = max(20, (win.winfo_screenheight() - height) // 2)
    win.geometry(f"{width}x{height}+{pos_x}+{pos_y}")
    win.resizable(False, False)
    win.attributes("-topmost", True)
    win.lift()
    try:
        reason_text.focus_force()
    except tk.TclError:
        pass

    if owned_root is not None:
        owned_root.mainloop()

    return win
