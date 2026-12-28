"""
FILE: ogk-agent/tray_ui/views/transparency_window.py
PHỤ TRÁCH: Quang Minh - Giai đoạn 4 & Giai đoạn 5 (Nâng cấp UI Quiet Clarity · Inter & Rounded 2x)
MỤC TIÊU: Màn hình minh bạch (Transparency View) 3 tab đồng bộ 1:1 với Dashboard Máy Cha:
            - Thanh chuyển tab viên thuốc (SegmentedTabs) thay thế hoàn toàn ttk.Notebook cũ.
            - Phông Inter chống răng cưa 2x, ít chữ, thẻ bo góc 2 cột trực quan.
            - Giữ nguyên toàn bộ hàm xử lý đồng bộ NT5 (test_stage5_quan & test_stage5_minh).
"""

import threading
import tkinter as tk
from datetime import datetime
from tkinter import ttk
from typing import Any

from tray_ui.views import theme
from tray_ui.views.request_dialog import show_access_request_dialog

DEFAULT_PERMANENT_ALLOWLIST: list[str] = [
    "tongdai111.vn (Tổng đài Quốc gia Bảo vệ Trẻ em 111)",
    "baovetreem.gov.vn (Cục Trẻ em)",
    "moet.gov.vn (Bộ Giáo dục và Đào tạo)",
    "hcmus.edu.vn & toàn bộ cổng trường học *.edu.vn",
    "Các cổng thông tin cơ quan nhà nước *.gov.vn",
]

DAY_NAMES_VI: dict[str, str] = {
    "mon": "Thứ 2",
    "tue": "Thứ 3",
    "wed": "Thứ 4",
    "thu": "Thứ 5",
    "fri": "Thứ 6",
    "sat": "Thứ 7",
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
    """Chuyển cấu trúc `blocked_hours` trong Policy sang chuỗi ngắn gọn dễ đọc."""
    if not isinstance(blocked_hours, dict) or not blocked_hours:
        return "Chưa đặt khung giờ nghỉ cố định."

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
            lines.append(f"{DAY_NAMES_VI[key]}: {', '.join(formatted_slots)}")

    return "\n".join(lines) if lines else "Chưa đặt khung giờ nghỉ cố định."


def _format_timestamp_vi(raw_ts: Any) -> str:
    """Chuyển chuỗi ISO timestamp từ Server sang dạng gọn (`HH:MM dd/mm/yyyy`)."""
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
    """Trích xuất số liệu tóm tắt từ `GET /reports/{device_id}/summary` (NT5)."""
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
    """Chuyển 1 bản ghi `AuditLog` từ API `GET /audit` sang dòng nhật ký ngắn gọn cho trẻ."""
    raw_action = str(entry.get("action") or "Cập nhật quy tắc").strip()
    friendly_action = AUDIT_ACTION_LABELS_VI.get(raw_action.upper(), raw_action)

    actor = str(entry.get("actor") or "").strip()
    details = str(entry.get("details") or entry.get("detail") or "").strip()
    detail_parts: list[str] = []
    if details:
        detail_parts.append(details)
    if actor:
        detail_parts.append(f"· {actor}")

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
    """Gộp và khử trùng lặp nhật ký thay đổi luật từ Server `/audit` và nhật ký cục bộ (NT5)."""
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
                "time": str(entry.get("time") or entry.get("timestamp") or ""),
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
    """Lấy báo cáo và Audit Log qua IPC `GET_NT5_SERVER_DATA` (tuân thủ NTFS ACL)."""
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


def _create_scrollable_frame(parent_tab: tk.Frame) -> tk.Frame:
    """Vùng cuộn dọc mượt cho nội dung dài."""
    canvas = tk.Canvas(parent_tab, bg=theme.BG, highlightthickness=0, bd=0)
    scrollbar = ttk.Scrollbar(parent_tab, orient="vertical", command=canvas.yview)
    inner = tk.Frame(canvas, bg=theme.BG)

    window_id = canvas.create_window((0, 0), window=inner, anchor="nw")

    def _on_inner_configure(_e=None):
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
    initial_tab: str = "privacy",
) -> tk.Toplevel:
    """
    Cửa sổ Góc minh bạch 3 tab chuẩn Quiet Clarity · Calm Teal:
      - Thanh chuyển tab viên thuốc (SegmentedTabs) giống hệt trang Yêu cầu của Máy Cha.
      - Nội dung cô đọng, phân tầng 2 cột thoáng mắt, chữ Inter chống răng cưa 2x.
    """
    data, resolved_ipc = _resolve_transparency_data(policy_info, ipc_client)

    nt5_state: dict[str, Any] = {
        "loading": bool(
            resolved_ipc is not None and server_report_summary is None and server_audit_logs is None
        ),
        "online": bool(server_report_summary is not None or server_audit_logs is not None),
        "report_summary": server_report_summary,
        "audit_logs": list(server_audit_logs or []),
        "synced_at": data.get("synced_at") or (server_report_summary or {}).get("synced_at"),
        "error": None,
    }

    win, owned_root = theme.acquire_window(parent, "OpenGuard Kids — Góc minh bạch")
    scale = theme.get_dpi_scale(win)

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
    win.bind("<Escape>", lambda _e: _close_window())

    # 1. Đầu cửa sổ tối giản
    theme.build_header_strip(
        win,
        badge_text="Minh bạch NT5",
        title="Góc minh bạch",
        subtitle="Em và bố mẹ luôn xem cùng một bộ số liệu và quy tắc.",
        accent_color=theme.BRAND,
        badge_bg=theme.BRAND_SOFT,
        badge_fg=theme.BRAND_TEXT,
        badge_border=theme.BRAND_BORDER,
        icon_kind="shield_check",
    )

    # 2. Thanh nút đáy gọn gàng (pack trước nội dung)
    footer = theme.build_footer_bar(win)

    # 3. Thân chứa SegmentedTabs + khung tab hiện hành
    shell = tk.Frame(win, bg=theme.BG, padx=22, pady=16)
    shell.pack(side="top", fill="both", expand=True)

    active_tab_key = {"key": initial_tab if initial_tab in ("privacy", "usage", "changelog") else "privacy"}
    tab_frames: dict[str, tk.Frame] = {}

    def _switch_tab(key: str) -> None:
        active_tab_key["key"] = key
        for k, fr in tab_frames.items():
            if k == key:
                fr.pack(fill="both", expand=True)
            else:
                fr.pack_forget()

    seg_tabs = theme.SegmentedTabs(
        shell,
        tabs=[
            ("privacy", "Quyền riêng tư"),
            ("usage", "Hôm nay"),
            ("changelog", "Nhật ký luật"),
        ],
        on_change=_switch_tab,
        canvas_bg=theme.BG,
        initial_key=active_tab_key["key"],
    )
    seg_tabs.pack(anchor="w", pady=(0, 14))

    content_host = tk.Frame(shell, bg=theme.BG)
    content_host.pack(fill="both", expand=True)

    tab_privacy = tk.Frame(content_host, bg=theme.BG)
    tab_usage = tk.Frame(content_host, bg=theme.BG)
    tab_changelog = tk.Frame(content_host, bg=theme.BG)
    tab_frames = {"privacy": tab_privacy, "usage": tab_usage, "changelog": tab_changelog}

    current_info_holder: dict[str, Any] = {"info": data}

    def _render_tabs(info: dict[str, Any], server_data: dict[str, Any]) -> None:
        for fr in (tab_privacy, tab_usage, tab_changelog):
            for child in fr.winfo_children():
                child.destroy()

        managed_by = info.get("managed_by") or {}
        quota = info.get("quota") or {}
        restrictions = info.get("restrictions") or {}

        # =====================================================================
        # TAB 1: QUYỀN RIÊNG TƯ (2 CỘT CÔ ĐỌNG, THOÁNG MẮT)
        # =====================================================================
        connected = bool(managed_by.get("server_connected", False) or server_data.get("online", False))
        last_sync = server_data.get("synced_at") or managed_by.get("last_server_sync_at") or "Chưa đồng bộ"

        conn_bar = tk.Frame(tab_privacy, bg=theme.BG)
        conn_bar.pack(fill="x", pady=(0, 12))
        theme.PillBadge(
            conn_bar,
            text="Đang kết nối với Bố/Mẹ" if connected else "Chế độ cục bộ",
            bg_pill=theme.SAFE_SOFT if connected else theme.WARN_SOFT,
            fg=theme.SAFE_TEXT if connected else theme.WARN_TEXT,
            border=theme.SAFE_BORDER if connected else theme.WARN_BORDER,
            canvas_bg=theme.BG,
            dot_color=theme.SAFE if connected else theme.WARN,
            size=11,
            pad_x=10,
            pad_y=4,
        ).pack(side="left")
        theme.CrispText(
            conn_bar,
            f"Đồng bộ: {last_sync}",
            size=11,
            weight="regular",
            color=theme.MUTED,
            bg=theme.BG,
        ).pack(side="right", pady=(3, 0))

        cols = tk.Frame(tab_privacy, bg=theme.BG)
        cols.pack(fill="both", expand=True)
        cols.columnconfigure(0, weight=1, uniform="priv")
        cols.columnconfigure(1, weight=1, uniform="priv")

        # Cột trái: Có ghi nhận
        yes_card = theme.RoundedCard(
            cols,
            bg_card=theme.SURFACE,
            border_color=theme.BORDER,
            canvas_bg=theme.BG,
            radius_css=14,
            pad_x_css=16,
            pad_y_css=14,
        )
        yes_card.grid(row=0, column=0, sticky="nsew", padx=(0, theme.px(6, scale)))
        yc = yes_card.body
        theme.PillBadge(
            yc,
            text="Có ghi nhận",
            bg_pill=theme.BRAND_SOFT,
            fg=theme.BRAND_TEXT,
            border=theme.BRAND_BORDER,
            canvas_bg=theme.SURFACE,
            size=10,
            pad_x=9,
            pad_y=3,
        ).pack(anchor="w", pady=(0, 10))
        for item in (
            "Tổng phút dùng máy mỗi ngày",
            "Tên ứng dụng / web khi bị chặn",
            "Lời nhắn xin phép gửi bố mẹ",
        ):
            row = tk.Frame(yc, bg=theme.SURFACE)
            row.pack(fill="x", pady=(0, 8))
            theme.CrispText(row, "•", size=13, weight="bold", color=theme.BRAND, bg=theme.SURFACE).pack(side="left", anchor="n", padx=(0, 6))
            theme.CrispText(row, item, size=12, weight="medium", color=theme.TEXT, bg=theme.SURFACE, max_width_css=225).pack(side="left", anchor="w")

        # Cột phải: Cam kết không bao giờ làm
        no_card = theme.RoundedCard(
            cols,
            bg_card="#FFFBFB",
            border_color=theme.DANGER_BORDER,
            canvas_bg=theme.BG,
            radius_css=14,
            pad_x_css=16,
            pad_y_css=14,
        )
        no_card.grid(row=0, column=1, sticky="nsew", padx=(theme.px(6, scale), 0))
        nc = no_card.body
        theme.PillBadge(
            nc,
            text="Không bao giờ làm",
            bg_pill=theme.DANGER_SOFT,
            fg=theme.DANGER_TEXT,
            border=theme.DANGER_BORDER,
            canvas_bg="#FFFBFB",
            size=10,
            pad_x=9,
            pad_y=3,
        ).pack(anchor="w", pady=(0, 10))
        for item in (
            "Không chụp / quay màn hình",
            "Không đọc tin nhắn hay email",
            "Không lưu phím gõ, mật khẩu",
            "Không lưu URL tìm kiếm",
        ):
            row = tk.Frame(nc, bg="#FFFBFB")
            row.pack(fill="x", pady=(0, 8))
            theme.CrispText(row, "×", size=13, weight="bold", color=theme.DANGER, bg="#FFFBFB").pack(side="left", anchor="n", padx=(0, 6))
            theme.CrispText(row, item, size=12, weight="semibold", color=theme.DANGER_TEXT, bg="#FFFBFB", max_width_css=225).pack(side="left", anchor="w")

        # Dải NT6 gọn 1 dòng dưới đáy Tab 1
        nt6_card = theme.RoundedCard(
            tab_privacy,
            bg_card=theme.BRAND_SOFT,
            border_color=theme.BRAND_BORDER,
            canvas_bg=theme.BG,
            radius_css=12,
            pad_x_css=14,
            pad_y_css=10,
        )
        nt6_card.pack(fill="x", pady=(12, 0))
        theme.CrispText(
            nt6_card.body,
            "Luôn mở vĩnh viễn (NT6): cổng trường học *.edu.vn · Tổng đài Trẻ em 111 · Bộ GD&ĐT",
            size=11,
            weight="medium",
            color=theme.BRAND_TEXT,
            bg=theme.BRAND_SOFT,
            max_width_css=540,
        ).pack(anchor="w")

        # =====================================================================
        # TAB 2: HÔM NAY EM DÙNG GÌ? (THANH TIẾN ĐỘ + 2 THẺ QUY TẮC GỌN)
        # =====================================================================
        usage_body = _create_scrollable_frame(tab_usage)

        used_min = int(quota.get("used_minutes_today", 0) or 0)
        rem_min = int(quota.get("remaining_minutes", 0) or 0)
        bonus_min = int(quota.get("bonus_minutes_today", 0) or 0)
        total_min = max(1, used_min + rem_min)

        q_card = theme.RoundedCard(
            usage_body,
            bg_card=theme.SURFACE,
            border_color=theme.BORDER,
            canvas_bg=theme.BG,
            radius_css=14,
            pad_x_css=18,
            pad_y_css=14,
        )
        q_card.pack(fill="x", pady=(0, 12))
        qc = q_card.body

        q_top = tk.Frame(qc, bg=theme.SURFACE)
        q_top.pack(fill="x")
        theme.CrispText(q_top, f"Còn lại {rem_min} phút", size=18, weight="bold", color=theme.TEXT, bg=theme.SURFACE).pack(side="left")
        if bonus_min > 0:
            theme.PillBadge(
                q_top,
                text=f"+{bonus_min} phút thưởng",
                bg_pill=theme.SAFE_SOFT,
                fg=theme.SAFE_TEXT,
                border=theme.SAFE_BORDER,
                canvas_bg=theme.SURFACE,
                size=10,
                pad_x=9,
                pad_y=3,
            ).pack(side="right", pady=(3, 0))

        bar = theme.RoundedProgressBar(qc, width_css=520, height_css=9, canvas_bg=theme.SURFACE)
        bar.set_ratio(used_min / total_min, fill_color=theme.BRAND if rem_min > 10 else theme.WARN)
        bar.pack(anchor="w", pady=(8, 6))

        theme.CrispText(
            qc,
            f"Đã dùng hôm nay: {used_min} / {total_min} phút",
            size=11,
            weight="regular",
            color=theme.MUTED,
            bg=theme.SURFACE,
        ).pack(anchor="w")

        # 2 thẻ quy tắc & báo cáo 7 ngày gọn
        report_hl = extract_server_report_highlights(server_data.get("report_summary"))
        r_card = theme.RoundedCard(
            usage_body,
            bg_card=theme.SURFACE,
            border_color=theme.BORDER,
            canvas_bg=theme.BG,
            radius_css=14,
            pad_x_css=18,
            pad_y_css=14,
        )
        r_card.pack(fill="x", pady=(0, 12))
        rc = r_card.body

        schedule_str = format_blocked_schedule_vi(quota.get("blocked_hours") or restrictions.get("blocked_hours"))
        app_bl = restrictions.get("app_blacklist") or restrictions.get("blocked_apps") or []
        dns_bl = restrictions.get("dns_blacklist") or restrictions.get("blocked_domains") or []

        theme.CrispText(rc, "Quy tắc đang áp dụng", size=13, weight="semibold", color=theme.TEXT, bg=theme.SURFACE).pack(anchor="w", pady=(0, 8))
        for k_lbl, v_lbl in (
            ("Giờ nghỉ", schedule_str.replace("\n", " · ")),
            ("Ứng dụng hạn chế", ", ".join(app_bl) if app_bl else "Không có"),
            ("Trang web hạn chế", ", ".join(dns_bl) if dns_bl else "Bộ lọc an toàn tự động"),
        ):
            rrow = tk.Frame(rc, bg=theme.SURFACE)
            rrow.pack(fill="x", pady=(0, 6))
            theme.CrispText(rrow, k_lbl, size=11, weight="medium", color=theme.MUTED, bg=theme.SURFACE).pack(anchor="w")
            theme.CrispText(rrow, v_lbl, size=12, weight="medium", color=theme.TEXT_SEC, bg=theme.SURFACE, max_width_css=510).pack(anchor="w", pady=(1, 0))

        if report_hl["has_data"] and (report_hl["weekly_total_minutes"] or report_hl["top_apps"] or report_hl["top_domains"]):
            tk.Frame(rc, bg=theme.BORDER, height=1).pack(fill="x", pady=(8, 8))
            theme.CrispText(
                rc,
                f"Tuần qua (đồng bộ NT5): {report_hl['weekly_total_minutes']} phút · {report_hl['blocked_total']} lần chặn",
                size=11,
                weight="semibold",
                color=theme.BRAND_TEXT,
                bg=theme.SURFACE,
            ).pack(anchor="w")

        # =====================================================================
        # TAB 3: NHẬT KÝ THAY ĐỔI LUẬT (TIMELINE SẠCH GIỐNG /audit-view)
        # =====================================================================
        log_body = _create_scrollable_frame(tab_changelog)
        merged_logs = merge_nt5_audit_logs(
            server_audit_logs=server_data.get("audit_logs"),
            ipc_history=info.get("policy_history"),
            local_change_logs=local_change_logs,
        )

        if not merged_logs:
            empty_card = theme.RoundedCard(
                log_body,
                bg_card=theme.SURFACE,
                border_color=theme.BORDER,
                canvas_bg=theme.BG,
                radius_css=14,
                pad_x_css=18,
                pad_y_css=18,
            )
            empty_card.pack(fill="x")
            theme.CrispText(
                empty_card.body,
                "Chưa có thay đổi quy tắc nào trong phiên này.",
                size=12,
                weight="medium",
                color=theme.MUTED,
                bg=theme.SURFACE,
            ).pack(anchor="w")
        else:
            for item in merged_logs[:15]:
                lcard = theme.RoundedCard(
                    log_body,
                    bg_card=theme.SURFACE,
                    border_color=theme.BORDER,
                    canvas_bg=theme.BG,
                    radius_css=12,
                    pad_x_css=14,
                    pad_y_css=10,
                )
                lcard.pack(fill="x", pady=(0, 8))
                top_l = tk.Frame(lcard.body, bg=theme.SURFACE)
                top_l.pack(fill="x")
                theme.CrispText(top_l, item["action"], size=12, weight="semibold", color=theme.TEXT, bg=theme.SURFACE, max_width_css=390).pack(side="left")
                if item.get("time"):
                    theme.CrispText(top_l, item["time"], size=10, weight="medium", color=theme.MUTED, bg=theme.SURFACE).pack(side="right")
                if item.get("detail") and item["detail"] != item["action"]:
                    theme.CrispText(lcard.body, item["detail"], size=11, weight="regular", color=theme.TEXT_SEC, bg=theme.SURFACE, max_width_css=510).pack(anchor="w", pady=(3, 0))

        _switch_tab(active_tab_key["key"])

    def _start_async_nt5_sync(refresh_local_first: bool = False) -> None:
        if resolved_ipc is None or not hasattr(resolved_ipc, "send_ipc_command"):
            return

        def _worker() -> None:
            latest_info = current_info_holder["info"]
            if refresh_local_first:
                refreshed = resolved_ipc.send_ipc_command("GET_TRANSPARENCY_INFO")
                if isinstance(refreshed, dict) and refreshed:
                    latest_info = refreshed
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

    # Thanh nút đáy bo góc gọn 3 nút
    if resolved_ipc is not None and hasattr(resolved_ipc, "send_ipc_command"):
        def _refresh() -> None:
            nt5_state["loading"] = True
            _render_tabs(current_info_holder["info"], nt5_state)
            _start_async_nt5_sync(refresh_local_first=True)

        theme.make_button(footer, text="Làm mới", command=_refresh, variant="subtle", padx=14, pady=8).pack(side="left", padx=(0, 8))
        theme.make_button(
            footer,
            text="Xin thêm giờ",
            command=lambda: show_access_request_dialog(ipc_client=resolved_ipc, parent=win),
            variant="outline",
            padx=14,
            pady=8,
        ).pack(side="left")

    theme.make_button(footer, text="Đóng", command=_close_window, variant="primary", padx=20, pady=8).pack(side="right")

    theme.fit_and_center_window(win, min_width=640, min_height=545, max_width=680, topmost=False, resizable=True)

    if owned_root is not None:
        owned_root.mainloop()

    return win
