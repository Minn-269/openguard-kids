"""
FILE: ogk-agent/tray_ui/views/transparency_window.py
PHỤ TRÁCH: Quang Minh - Giai đoạn 4 & Giai đoạn 5 (Đồng bộ NT5 từ Server qua IPC)
MỤC TIÊU: Màn hình minh bạch (Transparency View) viết bằng ngôn ngữ đơn giản, thân thiện
          cho học sinh cấp 1, chia làm 3 tab rõ ràng theo Nguyên tắc NT1, NT5, NT6 & F3:
            1. Ứng dụng này ghi nhận gì về em?
            2. Hôm nay em đã dùng gì? (kèm thống kê 7 ngày, Top 10 App & Web từ `/reports/{device_id}/summary`)
            3. Nhật ký thay đổi luật của bố mẹ (đồng bộ trực tiếp với `/audit` của Server theo NT5)
"""

import threading
import tkinter as tk
from datetime import datetime
from tkinter import ttk
from typing import Any

DEFAULT_PERMANENT_ALLOWLIST: list[str] = [
    "tongdai111.vn (Tổng đài Quốc gia Bảo vệ Trẻ em 111)",
    "baovetreem.gov.vn (Cục Trẻ em)",
    "moet.gov.vn (Bộ Giáo dục và Đào tạo)",
    "hcmus.edu.vn & toàn bộ cổng trường học *.edu.vn",
    "Các cổng thông tin cơ quan nhà nước *.gov.vn",
]

DAY_NAMES_VI: dict[str, str] = {
    "mon": "Thứ Hai",
    "tue": "Thứ Ba",
    "wed": "Thứ Tư",
    "thu": "Thứ Năm",
    "fri": "Thứ Sáu",
    "sat": "Thứ Bảy",
    "sun": "Chủ Nhật",
}

AUDIT_ACTION_LABELS_VI: dict[str, str] = {
    "UPDATE_POLICY": "Bố mẹ cập nhật quy tắc dùng máy",
    "UPDATE_QUOTA": "Bố mẹ điều chỉnh hạn mức giờ",
    "CREATE_ENROLL_CODE": "Bố mẹ tạo mã ghép nối thiết bị",
    "ENROLL_VERIFIED": "Thiết bị đã kết nối với gia đình",
    "ADD_TIME": "Bố mẹ thưởng thêm thời gian",
    "APPROVE_MORE_TIME": "Bố mẹ đồng ý cho thêm giờ",
    "APPROVE_REQUEST": "Bố mẹ đồng ý yêu cầu của em",
    "REJECT_REQUEST": "Bố mẹ phản hồi yêu cầu của em",
    "REQUEST_DECISION": "Bố mẹ trả lời lời nhắn của em",
    "LOCK_NOW": "Bố mẹ tạm khóa máy từ xa",
    "UNLOCK_NOW": "Bố mẹ mở khóa máy cho em",
    "PURGE_CHILD_DATA": "Bố mẹ đã xóa toàn bộ lịch sử dữ liệu",
    "AGENT_UNINSTALLED": "Bố mẹ xác thực gỡ ứng dụng",
}


def format_blocked_schedule_vi(blocked_hours: dict[str, Any] | None) -> str:
    """Chuyển cấu trúc `blocked_hours` trong Policy sang chuỗi tiếng Việt dễ đọc cho trẻ."""
    if not isinstance(blocked_hours, dict) or not blocked_hours:
        return "Hiện bố mẹ chưa đặt khung giờ nghỉ cố định trong tuần."

    lines: list[str] = []
    for key in ("mon", "tue", "wed", "thu", "fri", "sat", "sun"):
        slots = blocked_hours.get(key) or []
        if not slots:
            continue
        formatted_slots: list[str] = []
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


def _format_timestamp_vi(raw_ts: Any) -> str:
    """Chuyển chuỗi ISO timestamp từ Server sang dạng gọn dễ đọc (`HH:MM dd/mm/yyyy`)."""
    if not raw_ts:
        return ""
    text = str(raw_ts).strip()
    try:
        dt = datetime.fromisoformat(text.replace("Z", "+00:00"))
        return dt.strftime("%H:%M %d/%m/%Y")
    except ValueError:
        return text[:19]


def _format_ranked_item(item: Any, default_unit: str = "lần") -> str:
    """Định dạng 1 phần tử trong danh sách Top 10 ứng dụng / tên miền từ báo cáo Server."""
    if isinstance(item, str):
        return item.strip()
    if not isinstance(item, dict):
        return str(item)

    name = (
        item.get("name")
        or item.get("target_name")
        or item.get("domain")
        or item.get("app")
        or "không rõ"
    )
    if "minutes" in item and item["minutes"] is not None:
        return f"{name} ({int(item['minutes'])} phút)"
    if "duration_minutes" in item and item["duration_minutes"] is not None:
        return f"{name} ({int(item['duration_minutes'])} phút)"
    if item.get("duration_seconds"):
        mins = max(1, round(int(item["duration_seconds"]) / 60))
        return f"{name} ({mins} phút)"
    if "count" in item and item["count"] is not None:
        return f"{name} ({int(item['count'])} {default_unit})"
    if "blocked_count" in item and item["blocked_count"] is not None:
        return f"{name} ({int(item['blocked_count'])} lần chặn)"
    return str(name)


def extract_server_report_highlights(report_summary: dict[str, Any] | None) -> dict[str, Any]:
    """
    Trích xuất số liệu tóm tắt từ phản hồi `GET /reports/{device_id}/summary` (NT5)
    để hiển thị nhất quán trên Tab 2 cho trẻ, tương thích linh hoạt với cấu trúc JSON của Server.
    """
    if not isinstance(report_summary, dict) or not report_summary:
        return {
            "has_data": False,
            "weekly_total_minutes": 0,
            "daily_lines": [],
            "top_apps": [],
            "top_domains": [],
            "blocked_total": 0,
        }

    raw_daily = report_summary.get("daily_usage_minutes") or report_summary.get("daily_usage") or []
    daily_lines: list[str] = []
    computed_week_total = 0
    for row in raw_daily[-7:]:
        if isinstance(row, dict):
            date_label = str(row.get("date") or row.get("day") or row.get("label") or "")
            mins = int(row.get("minutes") or row.get("used_minutes") or 0)
            computed_week_total += max(0, mins)
            if date_label:
                daily_lines.append(f"{date_label}: {mins}p")
        elif isinstance(row, (int, float)):
            computed_week_total += max(0, int(row))

    weekly_total = int(
        report_summary.get("weekly_total_minutes")
        or report_summary.get("total_minutes_week")
        or computed_week_total
    )

    raw_apps = (
        report_summary.get("top_apps")
        or report_summary.get("top_10_apps")
        or report_summary.get("top_blocked_apps")
        or []
    )
    top_apps = [_format_ranked_item(a) for a in raw_apps[:10] if a]

    raw_domains = (
        report_summary.get("top_domains")
        or report_summary.get("top_10_domains")
        or report_summary.get("top_blocked_domains")
        or []
    )
    top_domains = [_format_ranked_item(d, default_unit="lần") for d in raw_domains[:10] if d]

    blocked_total = int(
        report_summary.get("total_blocked_week")
        or report_summary.get("blocked_count_week")
        or report_summary.get("total_blocked_today")
        or report_summary.get("blocked_count")
        or 0
    )

    return {
        "has_data": True,
        "weekly_total_minutes": weekly_total,
        "daily_lines": daily_lines,
        "top_apps": top_apps,
        "top_domains": top_domains,
        "blocked_total": blocked_total,
    }


def format_server_audit_entry_for_child(entry: dict[str, Any]) -> dict[str, str]:
    """
    Chuyển 1 bản ghi `AuditLog` từ API `GET /audit` của Server sang dòng nhật ký dễ hiểu
    cho học sinh cấp 1 trên Tab 3, vẫn giữ nguyên thông tin trung thực theo Nguyên tắc NT5.
    """
    raw_action = str(entry.get("action") or "Cập nhật quy tắc").strip()
    friendly_action = AUDIT_ACTION_LABELS_VI.get(raw_action.upper(), raw_action)

    actor = str(entry.get("actor") or "").strip()
    details = str(entry.get("details") or entry.get("detail") or "").strip()
    detail_parts: list[str] = []
    if details:
        detail_parts.append(details)
    if actor:
        detail_parts.append(f"(Thực hiện bởi: {actor})")

    time_str = _format_timestamp_vi(entry.get("created_at") or entry.get("time"))
    return {
        "time": time_str,
        "action": friendly_action,
        "detail": " ".join(detail_parts) if detail_parts else friendly_action,
        "source": "server",
    }


def merge_nt5_audit_logs(
    server_audit_logs: list[dict[str, Any]] | None,
    ipc_history: list[dict[str, Any]] | None,
    local_change_logs: list[dict[str, Any]] | None,
) -> list[dict[str, str]]:
    """
    Gộp và khử trùng lặp nhật ký thay đổi luật từ 3 nguồn (ưu tiên bản ghi chuẩn từ Server `/audit`
    để đảm bảo trẻ xem đúng bộ lịch sử giống hệt phụ huynh theo NT5, bổ sung thêm log cục bộ nếu offline).
    """
    merged: list[dict[str, str]] = []
    seen = set()

    for raw_entry in server_audit_logs or []:
        if not isinstance(raw_entry, dict):
            continue
        formatted = format_server_audit_entry_for_child(raw_entry)
        sig = (formatted["time"], formatted["action"], formatted["detail"])
        if sig not in seen:
            seen.add(sig)
            merged.append(formatted)

    for src_list in (ipc_history or [], local_change_logs or []):
        for entry in reversed(src_list):
            if not isinstance(entry, dict):
                continue
            item = {
                "time": str(entry.get("time", "")),
                "action": str(entry.get("action", "Cập nhật chính sách")),
                "detail": str(entry.get("detail", "")),
                "source": "local",
            }
            sig = (item["time"], item["action"], item["detail"])
            if sig not in seen:
                seen.add(sig)
                merged.append(item)

    return merged


def fetch_nt5_server_data(
    ipc_client: Any = None,
    policy_info: dict[str, Any] | None = None,
    page_size: int = 25,
) -> dict[str, Any]:
    """
    Lấy dữ liệu báo cáo (`/reports/{device_id}/summary`) và Nhật ký kiểm toán (`/audit`)
    thông qua IPC `GET_NT5_SERVER_DATA` để tuân thủ NTFS ACL (Tray UI không đọc `agent_config.json`).
    """
    if isinstance(policy_info, dict) and (
        "server_report_summary" in policy_info or "server_audit_logs" in policy_info
    ):
        return {
            "online": True,
            "report_summary": policy_info.get("server_report_summary"),
            "audit_logs": list(policy_info.get("server_audit_logs") or []),
            "synced_at": policy_info.get("synced_at"),
            "error": None,
        }

    if ipc_client is not None and hasattr(ipc_client, "send_ipc_command"):
        resp = ipc_client.send_ipc_command(
            "GET_NT5_SERVER_DATA",
            {"page": 1, "page_size": int(page_size)},
        )
        if isinstance(resp, dict) and resp.get("ok"):
            return {
                "online": bool(resp.get("online", False)),
                "report_summary": resp.get("report_summary"),
                "audit_logs": list(resp.get("audit_logs") or []),
                "synced_at": resp.get("synced_at"),
                "error": resp.get("error"),
            }
        err = (
            resp.get("error")
            if isinstance(resp, dict)
            else "Không thể gọi IPC GET_NT5_SERVER_DATA."
        )
        return {
            "online": False,
            "report_summary": None,
            "audit_logs": [],
            "synced_at": None,
            "error": err,
        }

    return {
        "online": False,
        "report_summary": None,
        "audit_logs": [],
        "synced_at": None,
        "error": "Đang hiển thị dữ liệu cục bộ trên máy.",
    }


def _resolve_transparency_data(
    policy_info: Any,
    ipc_client: Any = None,
) -> tuple[dict[str, Any], Any]:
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


def _acquire_window(parent: tk.Misc | None, title: str) -> tuple[tk.Toplevel, tk.Tk | None]:
    """Tạo `Toplevel` an toàn trên luồng chính Tkinter hoặc tự tạo `Tk` ẩn nếu chạy độc lập."""
    master = parent if parent is not None else getattr(tk, "_default_root", None)
    owned_root: tk.Tk | None = None
    if master is None:
        owned_root = tk.Tk()
        owned_root.withdraw()
        master = owned_root

    win = tk.Toplevel(master)
    win.title(title)
    return win, owned_root


def _create_scrollable_frame(parent_tab: tk.Frame) -> tk.Frame:
    """Tạo vùng nội dung cuộn dọc mượt mà cho Tab có nhiều thẻ báo cáo."""
    canvas = tk.Canvas(parent_tab, bg="#F8FAFC", highlightthickness=0)
    scrollbar = ttk.Scrollbar(parent_tab, orient="vertical", command=canvas.yview)
    inner = tk.Frame(canvas, bg="#F8FAFC")

    window_id = canvas.create_window((0, 0), window=inner, anchor="nw")

    def _on_inner_configure(_event=None):
        canvas.configure(scrollregion=canvas.bbox("all"))

    def _on_canvas_configure(event):
        canvas.itemconfigure(window_id, width=event.width)

    inner.bind("<Configure>", _on_inner_configure)
    canvas.bind("<Configure>", _on_canvas_configure)
    canvas.configure(yscrollcommand=scrollbar.set)

    canvas.pack(side="left", fill="both", expand=True)
    scrollbar.pack(side="right", fill="y")
    return inner


def show_transparency_window(
    policy_info: Any = None,
    ipc_client: Any = None,
    local_change_logs: list[dict[str, Any]] | None = None,
    parent: tk.Misc | None = None,
    server_report_summary: dict[str, Any] | None = None,
    server_audit_logs: list[dict[str, Any]] | None = None,
) -> tk.Toplevel:
    """
    Hiển thị cửa sổ Minh bạch gồm 3 tab rõ ràng dành cho trẻ (Nguyên tắc NT1, NT5, NT6 & F3):
      - Tab 1: Ứng dụng này ghi nhận gì về em?
      - Tab 2: Hôm nay em đã dùng gì? (kèm thống kê đồng bộ từ `/reports/{device_id}/summary`)
      - Tab 3: Nhật ký thay đổi luật của bố mẹ (đồng bộ trực tiếp từ `/audit`)
    """
    data, resolved_ipc = _resolve_transparency_data(policy_info, ipc_client)

    nt5_state: dict[str, Any] = {
        "loading": bool(
            resolved_ipc is not None and server_report_summary is None and server_audit_logs is None
        ),
        "online": bool(server_report_summary is not None or server_audit_logs is not None),
        "report_summary": server_report_summary,
        "audit_logs": list(server_audit_logs or []),
        "synced_at": None,
        "error": None,
    }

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
        text="Em và bố mẹ luôn xem cùng một bộ số liệu & lịch sử quy tắc như nhau (Nguyên tắc NT5)!",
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
    tab_usage = tk.Frame(notebook, bg="#F8FAFC", padx=10, pady=10)
    tab_changelog = tk.Frame(notebook, bg="#F8FAFC", padx=14, pady=12)

    notebook.add(tab_privacy, text="1. Ứng dụng này ghi nhận gì về em?")
    notebook.add(tab_usage, text="2. Hôm nay em đã dùng gì?")
    notebook.add(tab_changelog, text="3. Nhật ký thay đổi luật của bố mẹ")

    current_info_holder: dict[str, Any] = {"info": data}

    def _render_tabs(info: dict[str, Any], server_data: dict[str, Any]) -> None:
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
        connected = bool(
            managed_by.get("server_connected", False) or server_data.get("online", False)
        )
        conn_text = (
            "Đang kết nối với bảng điều khiển của Bố/Mẹ"
            if connected
            else "Đang hoạt động ở chế độ cục bộ trên máy"
        )
        last_sync = (
            server_data.get("synced_at")
            or managed_by.get("last_server_sync_at")
            or "Chưa đồng bộ trong phiên này"
        )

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
        # TAB 2: HÔM NAY EM ĐÃ DÙNG GÌ? (NT1, NT5, NT6 & F2/F3)
        # =====================================================================
        usage_body = _create_scrollable_frame(tab_usage)

        used_min = int(quota.get("used_minutes_today", 0))
        rem_min = int(quota.get("remaining_minutes", 0))
        weekday_q = int(quota.get("weekday_quota_minutes", 120))
        weekend_q = int(quota.get("weekend_quota_minutes", 180))
        bonus_min = int(quota.get("bonus_minutes_today", 0))

        summary_card = tk.Frame(
            usage_body,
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

        # Thẻ đồng bộ báo cáo NT5 từ Server `/reports/{device_id}/summary`
        report_highlights = extract_server_report_highlights(server_data.get("report_summary"))
        nt5_report_card = tk.Frame(
            usage_body,
            bg="#FFFBEB" if server_data.get("loading") else "#FFFFFF",
            highlightbackground="#93C5FD" if report_highlights["has_data"] else "#CBD5E1",
            highlightthickness=1,
            padx=12,
            pady=8,
        )
        nt5_report_card.pack(fill="x", pady=(0, 8))

        if server_data.get("loading"):
            report_status_text = (
                "Đang đồng bộ báo cáo 7 ngày & Top 10 ứng dụng/trang web từ máy chủ Bố/Mẹ..."
            )
            report_status_color = "#B45309"
        elif report_highlights["has_data"]:
            report_status_text = (
                "Báo cáo đồng bộ cùng bộ số liệu trên điện thoại Bố/Mẹ (Nguyên tắc NT5):"
            )
            report_status_color = "#1D4ED8"
        else:
            note_err = server_data.get("error") or "Chưa kết nối tới máy chủ để tải báo cáo 7 ngày."
            report_status_text = f"Báo cáo máy chủ (NT5): Đang hiển thị chế độ cục bộ — {note_err}"
            report_status_color = "#475569"

        tk.Label(
            nt5_report_card,
            text=report_status_text,
            font=("Segoe UI", 9, "bold"),
            fg=report_status_color,
            bg=nt5_report_card["bg"],
            justify="left",
            wraplength=620,
            anchor="w",
        ).pack(fill="x")

        if report_highlights["has_data"]:
            daily_text = (
                " • ".join(report_highlights["daily_lines"])
                if report_highlights["daily_lines"]
                else "Chưa có dữ liệu từng ngày trong tuần này."
            )
            apps_text = (
                ", ".join(report_highlights["top_apps"])
                if report_highlights["top_apps"]
                else "Chưa có ứng dụng nào được ghi nhận."
            )
            domains_text = (
                ", ".join(report_highlights["top_domains"])
                if report_highlights["top_domains"]
                else "Chưa có trang web nào trong thống kê tuần này."
            )
            for line in (
                (
                    f"• Tổng thời lượng 7 ngày gần nhất: {report_highlights['weekly_total_minutes']} phút "
                    f"(Số lần tạm chặn ghi nhận: {report_highlights['blocked_total']})"
                ),
                f"• Chi tiết 7 ngày: {daily_text}",
                f"• Top ứng dụng (Top 10): {apps_text}",
                f"• Top trang web (Top 10): {domains_text}",
            ):
                tk.Label(
                    nt5_report_card,
                    text=line,
                    font=("Segoe UI", 9),
                    fg="#1E293B",
                    bg="#FFFFFF",
                    justify="left",
                    wraplength=620,
                    anchor="w",
                ).pack(fill="x", pady=1)

        schedule_str = format_blocked_schedule_vi(quota.get("blocked_hours"))
        sched_card = tk.Frame(
            usage_body,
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
        dns_bl_text = (
            ", ".join(dns_bl) if dns_bl else "Không có trang web nào trong danh sách giới hạn"
        )
        web = restrictions.get("web_filter") or {}
        names = {
            "family_dns": "Cloudflare Families",
            "adult": "người lớn",
            "threats": "lừa đảo, mã độc",
            "gambling": "cờ bạc",
            "ai": "AI trên máy",
            "strict": "chỉ mở trang được duyệt",
            "auto_update": "cập nhật danh sách tự động",
        }
        enabled = [value for key, value in names.items() if web.get(key)]
        if enabled:
            dns_bl_text += "\nBảo vệ web · " + ", ".join(enabled)
        if web.get("allowlist"):
            dns_bl_text += "\nĐã được duyệt · " + ", ".join(web["allowlist"])

        lists_card = tk.Frame(
            usage_body,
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
            wraplength=620,
            anchor="w",
        ).pack(fill="x", pady=1)
        tk.Label(
            lists_card,
            text=f"Trang web đang tạm giới hạn: {dns_bl_text}",
            font=("Segoe UI", 9),
            fg="#1E293B",
            bg="#FFFFFF",
            justify="left",
            wraplength=620,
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
            usage_body,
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
            wraplength=620,
            anchor="w",
        ).pack(fill="x", pady=(2, 0))

        # =====================================================================
        # TAB 3: NHẬT KÝ THAY ĐỔI LUẬT CỦA BỐ MẸ (Minh bạch hai chiều NT5)
        # =====================================================================
        if server_data.get("loading"):
            audit_banner_text = "Đang tải Nhật ký kiểm toán từ máy chủ Bố/Mẹ (/audit)..."
            audit_banner_color = "#B45309"
        elif server_data.get("online"):
            audit_banner_text = (
                "Đang hiển thị lịch sử thay đổi luật đồng bộ trực tiếp với trang Nhật ký kiểm toán "
                "của Bố/Mẹ (Nguyên tắc NT5 — công khai hai chiều):"
            )
            audit_banner_color = "#15803D"
        else:
            audit_banner_text = (
                "Mỗi khi bố mẹ cập nhật giờ dùng máy, gỡ chặn hay trả lời yêu cầu của em, "
                "nhật ký sẽ hiển thị rõ tại đây (đang dùng dữ liệu cục bộ):"
            )
            audit_banner_color = "#334155"

        tk.Label(
            tab_changelog,
            text=audit_banner_text,
            font=("Segoe UI", 9, "bold" if server_data.get("online") else "normal"),
            fg=audit_banner_color,
            bg="#F8FAFC",
            justify="left",
            wraplength=640,
            anchor="w",
        ).pack(fill="x", pady=(0, 8))

        tree_container = tk.Frame(tab_changelog, bg="#FFFFFF")
        tree_container.pack(fill="both", expand=True)

        columns = ("time", "action", "detail")
        tree = ttk.Treeview(tree_container, columns=columns, show="headings", height=11)
        tree.heading("time", text="Thời gian")
        tree.heading("action", text="Thay đổi từ bố mẹ")
        tree.heading("detail", text="Chi tiết / Lời nhắn cho em")
        tree.column("time", width=135, anchor="w", stretch=False)
        tree.column("action", width=195, anchor="w", stretch=False)
        tree.column("detail", width=320, anchor="w", stretch=True)

        scrollbar = ttk.Scrollbar(tree_container, orient="vertical", command=tree.yview)
        tree.configure(yscrollcommand=scrollbar.set)
        tree.pack(side="left", fill="both", expand=True)
        scrollbar.pack(side="right", fill="y")

        combined_logs = merge_nt5_audit_logs(
            server_audit_logs=server_data.get("audit_logs"),
            ipc_history=info.get("policy_change_history"),
            local_change_logs=local_change_logs,
        )

        if not combined_logs:
            policy_ver = int(quota.get("policy_version", 1))
            now_label = (
                last_sync
                if last_sync != "Chưa đồng bộ trong phiên này"
                else datetime.now().strftime("%H:%M:%S")
            )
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

        for item in combined_logs:
            tree.insert(
                "",
                "end",
                values=(
                    item.get("time", ""),
                    item.get("action", "Cập nhật chính sách"),
                    item.get("detail", ""),
                ),
            )

    def _start_async_nt5_sync(refresh_local_first: bool = False) -> None:
        if resolved_ipc is None or not hasattr(resolved_ipc, "send_ipc_command"):
            return

        def _worker() -> None:
            latest_info = current_info_holder["info"]
            if refresh_local_first:
                fresh, _ = _resolve_transparency_data(None, resolved_ipc)
                if fresh:
                    latest_info = fresh
            fetched = fetch_nt5_server_data(ipc_client=resolved_ipc)

            def _apply_on_ui() -> None:
                if not win.winfo_exists():
                    return
                current_info_holder["info"] = latest_info
                nt5_state["loading"] = False
                nt5_state["online"] = bool(fetched.get("online", False))
                nt5_state["report_summary"] = fetched.get("report_summary")
                nt5_state["audit_logs"] = list(fetched.get("audit_logs") or [])
                nt5_state["synced_at"] = fetched.get("synced_at")
                nt5_state["error"] = fetched.get("error")
                _render_tabs(current_info_holder["info"], nt5_state)

            try:
                win.after(0, _apply_on_ui)
            except tk.TclError:
                pass

        threading.Thread(target=_worker, name="OGK-NT5Sync", daemon=True).start()

    _render_tabs(data, nt5_state)
    if nt5_state["loading"]:
        _start_async_nt5_sync(refresh_local_first=False)

    # Thanh nút dưới cùng (Làm mới dữ liệu đồng bộ NT5 + Đóng)
    footer = tk.Frame(win, bg="#F8FAFC", padx=16, pady=10)
    footer.pack(fill="x")

    if resolved_ipc is not None and hasattr(resolved_ipc, "send_ipc_command"):

        def _refresh() -> None:
            nt5_state["loading"] = True
            _render_tabs(current_info_holder["info"], nt5_state)
            _start_async_nt5_sync(refresh_local_first=True)

        tk.Button(
            footer,
            text="Làm mới & Đồng bộ NT5",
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
    width, height = 730, 560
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
