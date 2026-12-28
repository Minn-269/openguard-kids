"""
FILE: ogk-server/api/reports.py
PHỤ TRÁCH: Văn Quân - Giai đoạn 5
MỤC TIÊU: Tổng hợp dữ liệu báo cáo minh bạch cho cả Phụ huynh và Trẻ em (NT5 & F3 - Trang 8 PDF):
          - Thời lượng sử dụng theo từng ngày và theo từng tuần (4 tuần gần nhất).
          - Top 10 ứng dụng (.exe) và Top 10 tên miền (website) kèm số lần bị chặn.
          - Danh sách yêu cầu của trẻ (Xin thêm giờ / Báo chặn nhầm).
          - Xuất báo cáo tuần ra tệp CSV chuẩn UTF-8 BOM mở trực tiếp bằng Excel (NÊN CÓ - F3).
"""

import csv
import io
from collections import defaultdict
from datetime import date, datetime, timedelta
from typing import Any

from core.database import get_db
from fastapi import APIRouter, Depends, HTTPException, Query, status
from fastapi.responses import Response
from models.access_request import AccessRequest
from models.device import Device
from models.event import Event
from models.policy import Policy
from sqlalchemy.orm import Session

from api.deps import AuthPrincipal, ensure_device_access, get_current_principal

router = APIRouter()

_WEEKDAY_SHORT_VI = ("T2", "T3", "T4", "T5", "T6", "T7", "CN")

_APP_BLOCK_TYPES = frozenset({"APP_BLOCKED", "blocked_app"})
_WEB_BLOCK_TYPES = frozenset({"WEB_BLOCKED", "blocked_domain"})
_APP_USAGE_TYPES = frozenset({"HEARTBEAT_USAGE", "APP_USAGE", "app_stop", "app_start"})
_DOMAIN_QUERY_TYPES = frozenset({"DOMAIN_QUERY", "domain_query"})
_IGNORED_APP_TARGETS = frozenset(
    {"", "unknown", "windows_session", "system_clock", "desktop", "idle"}
)


def _is_domain_like(target: str) -> bool:
    clean = (target or "").strip().lower()
    if not clean or clean in _IGNORED_APP_TARGETS or clean.endswith(".exe"):
        return False
    return "." in clean


def _compute_report_data(db: Session, device: Device, days: int) -> dict[str, Any]:
    now_utc = datetime.utcnow()
    today_date: date = now_utc.date()
    window_days = max(1, min(90, int(days)))
    # Lấy tối thiểu 28 ngày từ DB để tính luôn biểu đồ theo tuần (4 tuần gần nhất)
    fetch_days = max(window_days, 28)
    start_date_fetch = today_date - timedelta(days=fetch_days - 1)
    cutoff_dt = datetime.combine(start_date_fetch, datetime.min.time())

    events: list[Event] = (
        db.query(Event)
        .filter(Event.device_id == device.id, Event.occurred_at >= cutoff_dt)
        .order_by(Event.occurred_at.asc(), Event.id.asc())
        .all()
    )

    daily_seconds: dict[date, int] = defaultdict(int)
    daily_blocked: dict[date, int] = defaultdict(int)

    # Thống kê trong phạm vi `window_days` người dùng đang chọn
    period_start_date = today_date - timedelta(days=window_days - 1)
    app_stats: dict[str, dict[str, int]] = defaultdict(
        lambda: {"duration_seconds": 0, "used_count": 0, "blocked_count": 0}
    )
    domain_stats: dict[str, dict[str, int]] = defaultdict(
        lambda: {"queried_count": 0, "blocked_count": 0}
    )

    total_blocked_today = 0
    total_blocked_week = 0
    total_blocked_period = 0
    week_start_date = today_date - timedelta(days=6)

    for ev in events:
        ev_dt = ev.occurred_at or now_utc
        ev_date = ev_dt.date()
        ev_type = (ev.event_type or "").strip()
        target = (ev.target_name or "").strip().lower().rstrip(".")
        dur_sec = max(0, int(ev.duration_seconds or 0))

        is_app_block = ev_type in _APP_BLOCK_TYPES
        is_web_block = ev_type in _WEB_BLOCK_TYPES
        is_any_block = is_app_block or is_web_block

        if ev_type in _APP_USAGE_TYPES and dur_sec > 0:
            daily_seconds[ev_date] += dur_sec

        if is_any_block:
            daily_blocked[ev_date] += 1
            if ev_date == today_date:
                total_blocked_today += 1
            if ev_date >= week_start_date:
                total_blocked_week += 1

        if ev_date < period_start_date:
            continue

        if is_any_block:
            total_blocked_period += 1

        if is_app_block:
            if target and target not in _IGNORED_APP_TARGETS:
                app_stats[target]["blocked_count"] += 1
        elif is_web_block:
            if target and target not in _IGNORED_APP_TARGETS:
                domain_stats[target]["blocked_count"] += 1
        elif ev_type in _DOMAIN_QUERY_TYPES:
            if _is_domain_like(target):
                domain_stats[target]["queried_count"] += 1
        elif (
            ev_type in _APP_USAGE_TYPES
            and target
            and target not in _IGNORED_APP_TARGETS
            and not _is_domain_like(target)
        ):
            app_stats[target]["duration_seconds"] += dur_sec
            app_stats[target]["used_count"] += 1

    # Chuỗi thời lượng theo từng ngày trong `window_days`
    daily_usage_minutes: list[dict[str, Any]] = []
    for offset in range(window_days):
        d = period_start_date + timedelta(days=offset)
        mins_from_events = round(daily_seconds.get(d, 0) / 60.0)
        if d == today_date:
            mins = max(mins_from_events, max(0, int(device.used_minutes_today or 0)))
        else:
            mins = mins_from_events
        wd_label = _WEEKDAY_SHORT_VI[d.weekday()]
        daily_usage_minutes.append(
            {
                "date": d.isoformat(),
                "label": f"{wd_label} {d.strftime('%d/%m')}",
                "minutes": mins,
                "used_minutes": mins,
                "blocked_count": int(daily_blocked.get(d, 0)),
            }
        )

    # Chuỗi thời lượng theo từng tuần (4 tuần gần nhất — đáp ứng F3 Trang 8)
    weekly_usage_by_week: list[dict[str, Any]] = []
    for w_idx in range(3, -1, -1):
        w_end = today_date - timedelta(days=w_idx * 7)
        w_start = w_end - timedelta(days=6)
        w_mins = 0
        w_blocks = 0
        for d_off in range(7):
            cur_d = w_start + timedelta(days=d_off)
            m_ev = round(daily_seconds.get(cur_d, 0) / 60.0)
            if cur_d == today_date:
                m_ev = max(m_ev, max(0, int(device.used_minutes_today or 0)))
            w_mins += m_ev
            w_blocks += int(daily_blocked.get(cur_d, 0))
        weekly_usage_by_week.append(
            {
                "week_label": f"{w_start.strftime('%d/%m')}–{w_end.strftime('%d/%m')}",
                "start_date": w_start.isoformat(),
                "end_date": w_end.isoformat(),
                "used_minutes": w_mins,
                "blocked_count": w_blocks,
            }
        )

    weekly_total_minutes = weekly_usage_by_week[-1]["used_minutes"] if weekly_usage_by_week else 0
    period_total_minutes = sum(item["used_minutes"] for item in daily_usage_minutes)
    daily_average_minutes = round(period_total_minutes / float(max(1, len(daily_usage_minutes))), 1)

    # Top 10 ứng dụng (sắp xếp theo tổng phút dùng giảm dần, sau đó tới số lần chặn)
    ranked_apps: list[dict[str, Any]] = []
    for app_name, st in app_stats.items():
        dur_s = int(st["duration_seconds"])
        dur_m = round(dur_s / 60.0) if dur_s > 0 else 0
        if dur_s > 0 and dur_m == 0:
            dur_m = 1
        total_cnt = int(st["used_count"] + st["blocked_count"])
        ranked_apps.append(
            {
                "name": app_name,
                "target_name": app_name,
                "minutes": dur_m if dur_s > 0 else None,
                "duration_minutes": dur_m,
                "duration_seconds": dur_s,
                "used_count": int(st["used_count"]),
                "blocked_count": int(st["blocked_count"]),
                "count": total_cnt,
            }
        )
    ranked_apps.sort(
        key=lambda x: (x["duration_seconds"], x["blocked_count"], x["count"], x["name"]),
        reverse=True,
    )
    top_apps = ranked_apps[:10]
    top_blocked_apps = [
        a
        for a in sorted(ranked_apps, key=lambda x: (x["blocked_count"], x["name"]), reverse=True)
        if a["blocked_count"] > 0
    ][:10]

    # Top 10 tên miền (sắp xếp theo tổng lượt chặn + truy vấn giảm dần)
    ranked_domains: list[dict[str, Any]] = []
    for dom_name, st in domain_stats.items():
        blk_cnt = int(st["blocked_count"])
        qry_cnt = int(st["queried_count"])
        total_cnt = blk_cnt + qry_cnt
        ranked_domains.append(
            {
                "name": dom_name,
                "domain": dom_name,
                "target_name": dom_name,
                "blocked_count": blk_cnt,
                "queried_count": qry_cnt,
                "count": total_cnt,
            }
        )
    ranked_domains.sort(
        key=lambda x: (x["count"], x["blocked_count"], x["name"]),
        reverse=True,
    )
    top_domains = ranked_domains[:10]
    top_blocked_domains = [
        d
        for d in sorted(ranked_domains, key=lambda x: (x["blocked_count"], x["name"]), reverse=True)
        if d["blocked_count"] > 0
    ][:10]

    # Danh sách yêu cầu gần đây của trẻ trên thiết bị này (F3 - Trang 8)
    req_rows = (
        db.query(AccessRequest)
        .filter(AccessRequest.device_id == device.id)
        .order_by(AccessRequest.created_at.desc(), AccessRequest.id.desc())
        .limit(15)
        .all()
    )
    recent_requests = [
        {
            "id": r.id,
            "request_type": r.request_type,
            "requested_minutes": int(r.requested_minutes or 0),
            "target_name": r.target_name,
            "child_reason": r.child_reason,
            "status": r.status,
            "parent_note": r.parent_note,
            "created_at": r.created_at.isoformat() if r.created_at else None,
            "resolved_at": r.resolved_at.isoformat() if r.resolved_at else None,
        }
        for r in req_rows
    ]

    policy = db.query(Policy).filter(Policy.device_id == device.id).first()
    is_weekend = today_date.weekday() >= 5
    if policy is not None:
        today_quota = int(
            (policy.weekend_quota_minutes if is_weekend else policy.weekday_quota_minutes)
            + (policy.bonus_minutes_today or 0)
        )
    else:
        today_quota = 180 if is_weekend else 120

    used_today = daily_usage_minutes[-1]["used_minutes"] if daily_usage_minutes else 0

    return {
        "ok": True,
        "device_id": device.id,
        "child_id": getattr(device, "child_id", None),
        "child_name": device.child_name,
        "device_name": device.device_name,
        "viewer_role": None,
        "period_days": window_days,
        "used_minutes_today": used_today,
        "quota_minutes_today": today_quota,
        "remaining_minutes_today": max(0, today_quota - used_today),
        "weekly_total_minutes": weekly_total_minutes,
        "period_total_minutes": period_total_minutes,
        "daily_average_minutes": daily_average_minutes,
        "total_blocked_today": total_blocked_today,
        "total_blocked_week": total_blocked_week,
        "total_blocked_period": total_blocked_period,
        "daily_usage_minutes": daily_usage_minutes,
        "weekly_usage_by_week": weekly_usage_by_week,
        "top_apps": top_apps,
        "top_domains": top_domains,
        "top_blocked_apps": top_blocked_apps,
        "top_blocked_domains": top_blocked_domains,
        "recent_requests": recent_requests,
        "eye_care_tip_20_20_20": (
            "Quy tắc 20-20-20 bảo vệ mắt cho học sinh tiểu học: Cứ mỗi 20 phút nhìn màn hình, "
            "hãy cho mắt nghỉ 20 giây và nhìn ra xa khoảng 20 feet (~6 mét)."
        ),
        "generated_at": now_utc.isoformat(),
    }


@router.get("/{device_id}/summary")
def get_usage_report_summary(
    device_id: int,
    days: int = Query(7, ge=1, le=90, description="Số ngày thống kê gần nhất (mặc định 7 ngày)"),
    principal: AuthPrincipal = Depends(get_current_principal),
    db: Session = Depends(get_db),
):
    """
    Trả về bộ số liệu thống kê đầy đủ cho cả Dashboard phụ huynh và Màn hình minh bạch của trẻ (NT5):
      - Hỗ trợ đầy đủ 3 vai trò RBAC (`parent`, `child-view`, `admin`) kèm kiểm tra chống IDOR.
      - Bao gồm: thời lượng theo ngày, theo tuần, Top 10 ứng dụng, Top 10 tên miền, tổng lần chặn & yêu cầu của trẻ.
    """
    device = db.get(Device, device_id)
    if device is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Không tìm thấy thiết bị.",
        )
    ensure_device_access(principal, device, write=False)

    summary = _compute_report_data(db, device, days=days)
    summary["viewer_role"] = principal.role
    return summary


@router.get("/{device_id}/export.csv")
def export_usage_report_csv(
    device_id: int,
    days: int = Query(7, ge=1, le=90, description="Số ngày xuất báo cáo CSV (mặc định 7 ngày)"),
    principal: AuthPrincipal = Depends(get_current_principal),
    db: Session = Depends(get_db),
):
    """
    Xuất báo cáo sử dụng tuần/kỳ ra tệp CSV có UTF-8 BOM (mở trực tiếp bằng Microsoft Excel tiếng Việt)
    — đáp ứng mục NÊN CÓ của F3 (Trang 8 PDF).
    """
    device = db.get(Device, device_id)
    if device is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Không tìm thấy thiết bị.",
        )
    ensure_device_access(principal, device, write=False)

    summary = _compute_report_data(db, device, days=days)
    buf = io.StringIO()
    writer = csv.writer(buf)

    writer.writerow(["BÁO CÁO MINH BẠCH SỬ DỤNG MÁY TÍNH — OPENGUARD KIDS"])
    writer.writerow(
        ["Trẻ em", device.child_name, "Thiết bị", f"{device.device_name} (#{device.id})"]
    )
    writer.writerow(
        [
            "Kỳ thống kê (ngày)",
            summary["period_days"],
            "Tổng phút trong kỳ",
            summary["period_total_minutes"],
            "Tổng lần tạm chặn",
            summary["total_blocked_period"],
        ]
    )
    writer.writerow([])

    writer.writerow(["1. THỜI LƯỢNG SỬ DỤNG THEO TỪNG NGÀY"])
    writer.writerow(["Ngày", "Nhãn", "Số phút sử dụng", "Số lần tạm chặn"])
    for row in summary["daily_usage_minutes"]:
        writer.writerow([row["date"], row["label"], row["used_minutes"], row["blocked_count"]])
    writer.writerow([])

    writer.writerow(["2. TỔNG HỢP THEO TUẦN (4 TUẦN GẦN NHẤT)"])
    writer.writerow(["Tuần", "Từ ngày", "Đến ngày", "Tổng phút sử dụng", "Số lần tạm chặn"])
    for w in summary["weekly_usage_by_week"]:
        writer.writerow(
            [w["week_label"], w["start_date"], w["end_date"], w["used_minutes"], w["blocked_count"]]
        )
    writer.writerow([])

    writer.writerow(["3. TOP 10 ỨNG DỤNG (.EXE)"])
    writer.writerow(
        ["Hạng", "Tên ứng dụng", "Thời lượng (phút)", "Số lượt ghi nhận", "Số lần bị chặn"]
    )
    for idx, app_item in enumerate(summary["top_apps"], start=1):
        writer.writerow(
            [
                idx,
                app_item["name"],
                app_item["duration_minutes"],
                app_item["used_count"],
                app_item["blocked_count"],
            ]
        )
    writer.writerow([])

    writer.writerow(["4. TOP 10 TÊN MIỀN (WEBSITE)"])
    writer.writerow(["Hạng", "Tên miền cấp 2/3", "Tổng lượt", "Số lần bị chặn"])
    for idx, dom_item in enumerate(summary["top_domains"], start=1):
        writer.writerow([idx, dom_item["name"], dom_item["count"], dom_item["blocked_count"]])
    writer.writerow([])

    writer.writerow(["5. DANH SÁCH YÊU CẦU TƯƠNG TÁC CỦA TRẺ (NT3)"])
    writer.writerow(
        [
            "Mã YC",
            "Loại yêu cầu",
            "Số phút / Mục tiêu",
            "Lý do của trẻ",
            "Trạng thái",
            "Lời nhắn bố mẹ",
            "Thời điểm tạo",
        ]
    )
    for req_item in summary["recent_requests"]:
        target_or_min = (
            f"+{req_item['requested_minutes']} phút"
            if req_item["request_type"] == "MORE_TIME"
            else (req_item["target_name"] or "")
        )
        writer.writerow(
            [
                req_item["id"],
                req_item["request_type"],
                target_or_min,
                req_item["child_reason"],
                req_item["status"],
                req_item["parent_note"] or "",
                req_item["created_at"] or "",
            ]
        )

    csv_bytes = ("\ufeff" + buf.getvalue()).encode("utf-8")
    filename = f"ogk_report_device_{device.id}_{summary['period_days']}d.csv"
    return Response(
        content=csv_bytes,
        media_type="text/csv; charset=utf-8",
        headers={"Content-Disposition": f'attachment; filename="{filename}"'},
    )
