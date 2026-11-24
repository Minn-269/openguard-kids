"""
FILE: ogk-agent/tray_ui/views/transparency_window.py
PHỤ TRÁCH: Quang Minh - Giai đoạn 4
MỤC TIÊU: Màn hình minh bạch (Transparency View) viết bằng ngôn ngữ đơn giản, thân thiện
          cho học sinh cấp 1, chia làm 3 tab rõ ràng theo Nguyên tắc NT1, NT5, NT6 & F3:
            1. Ứng dụng này ghi nhận gì về em?
            2. Hôm nay em đã dùng gì?
            3. Nhật ký thay đổi luật của bố mẹ
"""
from datetime import datetime
import tkinter as tk
from tkinter import ttk
from typing import Any, Dict, List, Optional, Tuple


DEFAULT_PERMANENT_ALLOWLIST: List[str] = [
    "tongdai111.vn (Tổng đài Quốc gia Bảo vệ Trẻ em 111)",
    "baovetreem.gov.vn (Cục Trẻ em)",
    "moet.gov.vn (Bộ Giáo dục và Đào tạo)",
    "hcmus.edu.vn & toàn bộ cổng trường học *.edu.vn",
    "Các cổng thông tin cơ quan nhà nước *.gov.vn",
]

DAY_NAMES_VI: Dict[str, str] = {
    "mon": "Thứ Hai",
    "tue": "Thứ Ba",
    "wed": "Thứ Tư",
    "thu": "Thứ Năm",
    "fri": "Thứ Sáu",
    "sat": "Thứ Bảy",
    "sun": "Chủ Nhật",
}


def format_blocked_schedule_vi(blocked_hours: Optional[Dict[str, Any]]) -> str:
    """Chuyển cấu trúc `blocked_hours` trong Policy sang chuỗi tiếng Việt dễ đọc cho trẻ."""
    if not isinstance(blocked_hours, dict) or not blocked_hours:
        return "Hiện bố mẹ chưa đặt khung giờ nghỉ cố định trong tuần."

    lines: List[str] = []
    for key in ("mon", "tue", "wed", "thu", "fri", "sat", "sun"):
        slots = blocked_hours.get(key) or []
        if not slots:
            continue
        formatted_slots: List[str] = []
        for slot in slots:
            if isinstance(slot, dict):
                start, end = slot.get("start"), slot.get("end")
            else:
                start, end = getattr(slot, "start", None), getattr(slot, "end", None)
            if start and end:
                formatted_slots.append(f"{start} – {end}")
        if formatted_slots:
            lines.append(f"• {DAY_NAMES_VI[key]}: {', '.join(formatted_slots)}")

    if not lines:
        return "Hiện bố mẹ chưa đặt khung giờ nghỉ cố định trong tuần."
    return "\n".join(lines)


def _resolve_transparency_data(
    policy_info: Any,
    ipc_client: Any = None,
) -> Tuple[Dict[str, Any], Any]:
    """
    Hỗ trợ linh hoạt cả 2 cách gọi:
      - `show_transparency_window(policy_info_dict)` (truyền sẵn dict từ `GET_TRANSPARENCY_INFO`).
      - `show_transparency_window(ipc_client=...)` hoặc truyền `TrayIPCClient` vào tham số đầu.
    """
    if hasattr(policy_info, "send_ipc_command") and ipc_client is None:
        ipc_client = policy_info
        policy_info = None

    if isinstance(policy_info, dict) and policy_info:
        return policy_info, ipc_client

    if ipc_client is not None and hasattr(ipc_client, "send_ipc_command"):
        resp = ipc_client.send_ipc_command("GET_TRANSPARENCY_INFO")
        if isinstance(resp, dict):
            return resp, ipc_client

    return {}, ipc_client


def _acquire_window(parent: Optional[tk.Misc], title: str) -> Tuple[tk.Toplevel, Optional[tk.Tk]]:
    """Tạo `Toplevel` an toàn trên luồng chính Tkinter hoặc tự tạo `Tk` ẩn nếu chạy độc lập."""
    master = parent if parent is not None else getattr(tk, "_default_root", None)
    owned_root: Optional[tk.Tk] = None
    if master is None:
        owned_root = tk.Tk()
        owned_root.withdraw()
        master = owned_root

    win = tk.Toplevel(master)
    win.title(title)
    return win, owned_root


def show_transparency_window(
    policy_info: Any = None,
    ipc_client: Any = None,
    local_change_logs: Optional[List[Dict[str, Any]]] = None,
    parent: Optional[tk.Misc] = None,
) -> tk.Toplevel:
    """
    Hiển thị cửa sổ Minh bạch gồm 3 tab rõ ràng dành cho trẻ (Nguyên tắc NT1, NT5, NT6 & F3):
      - Tab 1: Ứng dụng này ghi nhận gì về em?
      - Tab 2: Hôm nay em đã dùng gì?
      - Tab 3: Nhật ký thay đổi luật của bố mẹ
    """
    data, resolved_ipc = _resolve_transparency_data(policy_info, ipc_client)

    win, owned_root = _acquire_window(
        parent,
        "OpenGuard Kids — Hôm nay em đã dùng gì & Quy tắc minh bạch",
    )
    win.configure(bg="#F8FAFC")

    def _close_window() -> None:
        try:
            win.destroy()
        finally:
            if owned_root is not None:
                try:
                    owned_root.destroy()
                except tk.TclError:
                    pass

    win.protocol("WM_DELETE_WINDOW", _close_window)

    # Tiêu đề trên cùng
    header = tk.Frame(win, bg="#1D4ED8", padx=20, pady=12)
    header.pack(fill="x")
    tk.Label(
        header,
        text="Góc Minh Bạch Của Em — OpenGuard Kids",
        font=("Segoe UI", 13, "bold"),
        fg="#FFFFFF",
        bg="#1D4ED8",
        anchor="w",
    ).pack(fill="x")
    tk.Label(
        header,
        text="Mọi quy tắc trên máy đều rõ ràng để em và bố mẹ cùng hiểu và tôn trọng nhau!",
        font=("Segoe UI", 9),
        fg="#DBEAFE",
        bg="#1D4ED8",
        anchor="w",
    ).pack(fill="x", pady=(2, 0))

    style = ttk.Style(win)
    try:
        style.configure("TNotebook.Tab", font=("Segoe UI", 10, "bold"), padding=(12, 6))
    except tk.TclError:
        pass

    notebook = ttk.Notebook(win)
    notebook.pack(fill="both", expand=True, padx=16, pady=(12, 8))

    tab_privacy = tk.Frame(notebook, bg="#F8FAFC", padx=14, pady=12)
    tab_usage = tk.Frame(notebook, bg="#F8FAFC", padx=14, pady=12)
    tab_changelog = tk.Frame(notebook, bg="#F8FAFC", padx=14, pady=12)

    notebook.add(tab_privacy, text="1. Ứng dụng này ghi nhận gì về em?")
    notebook.add(tab_usage, text="2. Hôm nay em đã dùng gì?")
    notebook.add(tab_changelog, text="3. Nhật ký thay đổi luật của bố mẹ")

    def _render_tabs(info: Dict[str, Any]) -> None:
        for frame in (tab_privacy, tab_usage, tab_changelog):
            for child in frame.winfo_children():
                child.destroy()

        managed_by = info.get("managed_by") or {}
        quota = info.get("quota") or {}
        restrictions = info.get("restrictions") or {}

        # =====================================================================
        # TAB 1: ỨNG DỤNG NÀY GHI NHẬN GÌ VỀ EM? (NT1 & F3)
        # =====================================================================
        mgr_role = managed_by.get("role", "Bố/Mẹ (Phụ huynh quản lý thiết bị)")
        connected = bool(managed_by.get("server_connected", False))
        conn_text = (
            "Đang kết nối với bảng điều khiển của Bố/Mẹ"
            if connected
            else "Đang hoạt động ở chế độ cục bộ trên máy"
        )
        last_sync = managed_by.get("last_server_sync_at") or "Chưa đồng bộ trong phiên này"

        mgr_card = tk.Frame(
            tab_privacy,
            bg="#EFF6FF",
            highlightbackground="#BFDBFE",
            highlightthickness=1,
            padx=12,
            pady=9,
        )
        mgr_card.pack(fill="x", pady=(0, 10))
        tk.Label(
            mgr_card,
            text=f"Ai đang đồng hành cùng em: {mgr_role}",
            font=("Segoe UI", 10, "bold"),
            fg="#1E3A8A",
            bg="#EFF6FF",
            anchor="w",
        ).pack(fill="x")
        tk.Label(
            mgr_card,
            text=f"Trạng thái kết nối: {conn_text}  •  Đồng bộ gần nhất: {last_sync}",
            font=("Segoe UI", 9),
            fg="#1E40AF",
            bg="#EFF6FF",
            anchor="w",
        ).pack(fill="x", pady=(2, 0))

        yes_card = tk.Frame(
            tab_privacy,
            bg="#FFFFFF",
            highlightbackground="#CBD5E1",
            highlightthickness=1,
            padx=14,
            pady=10,
        )
        yes_card.pack(fill="x", pady=(0, 10))
        tk.Label(
            yes_card,
            text="Những thông tin ứng dụng CÓ ghi nhận:",
            font=("Segoe UI", 10, "bold"),
            fg="#15803D",
            bg="#FFFFFF",
            anchor="w",
        ).pack(fill="x", pady=(0, 4))
        for line in (
            "• Tổng số phút em sử dụng máy tính trong ngày (tự tạm ngưng tính giờ khi em rời máy quá 5 phút).",
            "• Tên ứng dụng (ví dụ: notepad.exe) hoặc tên trang web chính (ví dụ: tiktok.com) khi bị tạm chặn.",
            "• Lời nhắn khi em bấm 'Xin thêm giờ' hoặc 'Em nghĩ trang này bị chặn nhầm' gửi cho bố mẹ.",
        ):
            tk.Label(
                yes_card,
                text=line,
                font=("Segoe UI", 9),
                fg="#1E293B",
                bg="#FFFFFF",
                justify="left",
                wraplength=630,
                anchor="w",
            ).pack(fill="x", pady=1)

        no_card = tk.Frame(
            tab_privacy,
            bg="#FEF2F2",
            highlightbackground="#FECACA",
            highlightthickness=1,
            padx=14,
            pady=10,
        )
        no_card.pack(fill="x")
        tk.Label(
            no_card,
            text="Cam kết riêng tư — Những điều ứng dụng KHÔNG BAO GIỜ làm:",
            font=("Segoe UI", 10, "bold"),
            fg="#B91C1C",
            bg="#FEF2F2",
            anchor="w",
        ).pack(fill="x", pady=(0, 4))
        for line in (
            "• KHÔNG chụp ảnh màn hình hay quay video màn hình của em.",
            "• KHÔNG đọc tin nhắn, cuộc trò chuyện, email hay tệp bài tập cá nhân của em.",
            "• KHÔNG ghi lại phím gõ bàn phím (không có keylogger) và KHÔNG thu thập mật khẩu.",
            "• KHÔNG lưu đường dẫn chi tiết (URL đầy đủ) hay từ khóa em tìm kiếm học tập.",
        ):
            tk.Label(
                no_card,
                text=line,
                font=("Segoe UI", 9, "bold" if "KHÔNG" in line else "normal"),
                fg="#7F1D1D",
                bg="#FEF2F2",
                justify="left",
                wraplength=630,
                anchor="w",
            ).pack(fill="x", pady=1)

        # =====================================================================
        # TAB 2: HÔM NAY EM ĐÃ DÙNG GÌ? (NT1, NT6 & F2)
        # =====================================================================
        used_min = int(quota.get("used_minutes_today", 0))
        rem_min = int(quota.get("remaining_minutes", 0))
        weekday_q = int(quota.get("weekday_quota_minutes", 120))
        weekend_q = int(quota.get("weekend_quota_minutes", 180))
        bonus_min = int(quota.get("bonus_minutes_today", 0))

        summary_card = tk.Frame(
            tab_usage,
            bg="#EFF6FF",
            highlightbackground="#BFDBFE",
            highlightthickness=1,
            padx=14,
            pady=10,
        )
        summary_card.pack(fill="x", pady=(0, 8))

        tk.Label(
            summary_card,
            text=f"Hôm nay em đã dùng: {used_min} phút   |   Thời gian còn lại: {rem_min} phút",
            font=("Segoe UI", 11, "bold"),
            fg="#1D4ED8",
            bg="#EFF6FF",
            anchor="w",
        ).pack(fill="x")
        tk.Label(
            summary_card,
            text=(
                f"Hạn mức ngày thường: {weekday_q} phút  •  Cuối tuần: {weekend_q} phút  "
                f"•  Bố mẹ thưởng thêm hôm nay: +{bonus_min} phút"
            ),
            font=("Segoe UI", 9),
            fg="#1E3A8A",
            bg="#EFF6FF",
            anchor="w",
        ).pack(fill="x", pady=(3, 0))

        schedule_str = format_blocked_schedule_vi(quota.get("blocked_hours"))
        sched_card = tk.Frame(
            tab_usage,
            bg="#FFFFFF",
            highlightbackground="#CBD5E1",
            highlightthickness=1,
            padx=12,
            pady=8,
        )
        sched_card.pack(fill="x", pady=(0, 8))
        tk.Label(
            sched_card,
            text="Khung giờ nghỉ ngơi trong tuần:",
            font=("Segoe UI", 9, "bold"),
            fg="#0F172A",
            bg="#FFFFFF",
            anchor="w",
        ).pack(fill="x")
        tk.Label(
            sched_card,
            text=schedule_str,
            font=("Segoe UI", 9),
            fg="#334155",
            bg="#FFFFFF",
            justify="left",
            anchor="w",
        ).pack(fill="x", pady=(2, 0))

        app_bl = restrictions.get("app_blacklist") or []
        sha_count = int(restrictions.get("app_blacklist_sha256_count", 0))
        dns_bl = restrictions.get("dns_blacklist") or []
        safe_search = bool(restrictions.get("safe_search_enabled", True))

        app_bl_text = ", ".join(app_bl) if app_bl else "Không có ứng dụng nào bị chặn theo tên"
        if sha_count > 0:
            app_bl_text += f" (+{sha_count} chữ ký tệp SHA-256)"
        dns_bl_text = ", ".join(dns_bl) if dns_bl else "Không có trang web nào trong danh sách giới hạn"

        lists_card = tk.Frame(
            tab_usage,
            bg="#FFFFFF",
            highlightbackground="#CBD5E1",
            highlightthickness=1,
            padx=12,
            pady=8,
        )
        lists_card.pack(fill="x", pady=(0, 8))
        tk.Label(
            lists_card,
            text=f"Ứng dụng đang tạm giới hạn: {app_bl_text}",
            font=("Segoe UI", 9),
            fg="#1E293B",
            bg="#FFFFFF",
            justify="left",
            wraplength=630,
            anchor="w",
        ).pack(fill="x", pady=1)
        tk.Label(
            lists_card,
            text=f"Trang web đang tạm giới hạn: {dns_bl_text}",
            font=("Segoe UI", 9),
            fg="#1E293B",
            bg="#FFFFFF",
            justify="left",
            wraplength=630,
            anchor="w",
        ).pack(fill="x", pady=1)
        tk.Label(
            lists_card,
            text=f"Chế độ Tìm kiếm An toàn (SafeSearch): {'Đang bật' if safe_search else 'Đang tắt'}",
            font=("Segoe UI", 9, "bold"),
            fg="#0369A1",
            bg="#FFFFFF",
            anchor="w",
        ).pack(fill="x", pady=1)

        allow_domains = info.get("permanent_allowlist_domains") or DEFAULT_PERMANENT_ALLOWLIST
        allow_card = tk.Frame(
            tab_usage,
            bg="#F0FDF4",
            highlightbackground="#BBF7D0",
            highlightthickness=1,
            padx=12,
            pady=8,
        )
        allow_card.pack(fill="x")
        tk.Label(
            allow_card,
            text="Các trang trường học & trợ giúp LUÔN ĐƯỢC MỞ (Nguyên tắc NT6):",
            font=("Segoe UI", 9, "bold"),
            fg="#166534",
            bg="#F0FDF4",
            anchor="w",
        ).pack(fill="x")
        tk.Label(
            allow_card,
            text=" • ".join(str(d) for d in allow_domains),
            font=("Segoe UI", 9),
            fg="#14532D",
            bg="#F0FDF4",
            justify="left",
            wraplength=630,
            anchor="w",
        ).pack(fill="x", pady=(2, 0))

        # =====================================================================
        # TAB 3: NHẬT KÝ THAY ĐỔI LUẬT CỦA BỐ MẸ (Minh bạch hai chiều NT5)
        # =====================================================================
        tk.Label(
            tab_changelog,
            text="Mỗi khi bố mẹ cập nhật giờ dùng máy, gỡ chặn hay trả lời yêu cầu của em, nhật ký sẽ hiển thị rõ tại đây:",
            font=("Segoe UI", 9),
            fg="#334155",
            bg="#F8FAFC",
            anchor="w",
        ).pack(fill="x", pady=(0, 8))

        tree_container = tk.Frame(tab_changelog, bg="#FFFFFF")
        tree_container.pack(fill="both", expand=True)

        columns = ("time", "action", "detail")
        tree = ttk.Treeview(tree_container, columns=columns, show="headings", height=10)
        tree.heading("time", text="Thời gian")
        tree.heading("action", text="Thay đổi từ bố mẹ")
        tree.heading("detail", text="Chi tiết / Lời nhắn cho em")
        tree.column("time", width=135, anchor="w", stretch=False)
        tree.column("action", width=185, anchor="w", stretch=False)
        tree.column("detail", width=330, anchor="w", stretch=True)

        scrollbar = ttk.Scrollbar(tree_container, orient="vertical", command=tree.yview)
        tree.configure(yscrollcommand=scrollbar.set)
        tree.pack(side="left", fill="both", expand=True)
        scrollbar.pack(side="right", fill="y")

        combined_logs: List[Dict[str, Any]] = []
        seen_signatures = set()
        for src_list in (info.get("policy_change_history") or [], local_change_logs or []):
            for entry in src_list:
                if not isinstance(entry, dict):
                    continue
                sig = (
                    str(entry.get("time", "")),
                    str(entry.get("action", "")),
                    str(entry.get("detail", "")),
                )
                if sig not in seen_signatures:
                    seen_signatures.add(sig)
                    combined_logs.append(entry)

        if not combined_logs:
            policy_ver = int(quota.get("policy_version", 1))
            now_label = last_sync if last_sync != "Chưa đồng bộ trong phiên này" else datetime.now().strftime("%H:%M:%S")
            combined_logs.append(
                {
                    "time": now_label,
                    "action": f"Áp dụng quy tắc v{policy_ver}",
                    "detail": (
                        f"Hạn mức {weekday_q}p (ngày thường) / {weekend_q}p (cuối tuần), "
                        f"phút thưởng hôm nay: +{bonus_min}p."
                    ),
                }
            )

        for item in reversed(combined_logs):
            tree.insert(
                "",
                "end",
                values=(
                    item.get("time", ""),
                    item.get("action", "Cập nhật chính sách"),
                    item.get("detail", ""),
                ),
            )

    _render_tabs(data)

    # Thanh nút dưới cùng (Làm mới dữ liệu + Đóng)
    footer = tk.Frame(win, bg="#F8FAFC", padx=16, pady=10)
    footer.pack(fill="x")

    if resolved_ipc is not None and hasattr(resolved_ipc, "send_ipc_command"):

        def _refresh() -> None:
            latest, _ = _resolve_transparency_data(None, resolved_ipc)
            if latest:
                _render_tabs(latest)

        tk.Button(
            footer,
            text="Làm mới thông tin",
            command=_refresh,
            font=("Segoe UI", 9, "bold"),
            bg="#DBEAFE",
            fg="#1D4ED8",
            relief="flat",
            padx=12,
            pady=6,
            cursor="hand2",
        ).pack(side="left")

    tk.Button(
        footer,
        text="Đã hiểu — Đóng cửa sổ",
        command=_close_window,
        font=("Segoe UI", 10, "bold"),
        bg="#2563EB",
        fg="#FFFFFF",
        activebackground="#1D4ED8",
        activeforeground="#FFFFFF",
        relief="flat",
        padx=16,
        pady=6,
        cursor="hand2",
    ).pack(side="right")

    win.update_idletasks()
    width, height = 710, 520
    pos_x = max(20, (win.winfo_screenwidth() - width) // 2)
    pos_y = max(20, (win.winfo_screenheight() - height) // 2)
    win.geometry(f"{width}x{height}+{pos_x}+{pos_y}")
    win.resizable(True, True)
    win.lift()
    try:
        win.focus_force()
    except tk.TclError:
        pass

    if owned_root is not None:
        owned_root.mainloop()

    return win
