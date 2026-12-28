"""
FILE: ogk-server/web/routes.py
PHỤ TRÁCH: Văn Quân - Giai đoạn 4
MỤC TIÊU: Kiểm tra phiên đăng nhập Cookie `access_token`, truy vấn danh sách thiết bị kèm trạng thái
          Online/Offline thời gian thực từ `ws_manager` và render giao diện Mobile-first cho Phụ huynh.
"""

import json
from datetime import datetime
from pathlib import Path
from typing import Any

from core.database import get_db
from core.security import decode_parent_jwt
from fastapi import APIRouter, Depends, Request
from fastapi.responses import HTMLResponse, RedirectResponse
from fastapi.templating import Jinja2Templates
from models.access_request import AccessRequest
from models.device import Device
from models.parent import Parent
from models.policy import Policy
from services.ws_manager import ws_manager
from sqlalchemy.orm import Session

router = APIRouter()
templates = Jinja2Templates(directory=Path(__file__).resolve().parent / "templates")


def _get_logged_in_parent(request: Request, db: Session) -> Parent | None:
    """Trích xuất và xác thực phiên đăng nhập phụ huynh từ Cookie `access_token` (hoặc Header Bearer)."""
    raw_token = request.cookies.get("access_token")
    if not raw_token:
        auth_header = request.headers.get("authorization", "")
        if auth_header.lower().startswith("bearer "):
            raw_token = auth_header[7:].strip()

    if not raw_token:
        return None

    clean_token = raw_token.removeprefix("Bearer ").strip()
    payload = decode_parent_jwt(clean_token)
    if not payload or "sub" not in payload:
        return None

    try:
        parent_id = int(payload["sub"])
    except (TypeError, ValueError):
        return None

    return db.get(Parent, parent_id)


def _build_device_cards(db: Session, parent_id: int) -> list[dict[str, Any]]:
    """Tổng hợp danh sách thiết bị của phụ huynh kèm hạn mức hôm nay và trạng thái Online WebSocket."""
    devices = db.query(Device).filter(Device.parent_id == parent_id).order_by(Device.id.asc()).all()
    is_weekend = datetime.now().weekday() >= 5
    cards: list[dict[str, Any]] = []

    for dev in devices:
        policy = db.query(Policy).filter(Policy.device_id == dev.id).first()
        if policy is not None:
            base_quota = int(
                policy.weekend_quota_minutes if is_weekend else policy.weekday_quota_minutes
            )
            bonus_minutes = int(policy.bonus_minutes_today or 0)
            is_locked = bool(policy.is_emergency_locked)
            policy_version = int(policy.version or 1)
        else:
            base_quota = 180 if is_weekend else 120
            bonus_minutes = 0
            is_locked = False
            policy_version = 1

        total_quota = max(0, base_quota + bonus_minutes)
        used_minutes = max(0, int(dev.used_minutes_today or 0))
        remaining_minutes = max(0, total_quota - used_minutes)
        usage_percent = (
            min(100, round((used_minutes * 100.0) / total_quota))
            if total_quota > 0
            else (100 if used_minutes > 0 else 0)
        )

        ws_online = ws_manager.is_online(dev.id)
        if dev.last_heartbeat_at is not None:
            last_heartbeat_str = dev.last_heartbeat_at.strftime("%H:%M:%S %d/%m/%Y")
        else:
            last_heartbeat_str = "Chưa có nhịp đồng bộ"

        cards.append(
            {
                "id": dev.id,
                "child_name": dev.child_name,
                "device_name": dev.device_name,
                "is_enrolled": bool(dev.is_enrolled),
                "enrollment_code": dev.enrollment_code,
                "is_online": ws_online,
                "used_minutes_today": used_minutes,
                "base_quota": base_quota,
                "bonus_minutes_today": bonus_minutes,
                "total_quota": total_quota,
                "remaining_minutes": remaining_minutes,
                "usage_percent": usage_percent,
                "is_emergency_locked": is_locked,
                "policy_version": policy_version,
                "last_heartbeat_str": last_heartbeat_str,
            }
        )

    return cards


def _count_pending_requests(db: Session, parent_id: int) -> int:
    """Đếm số yêu cầu từ con đang ở trạng thái PENDING thuộc phụ huynh này."""
    return (
        db.query(AccessRequest)
        .join(Device, AccessRequest.device_id == Device.id)
        .filter(Device.parent_id == parent_id, AccessRequest.status == "PENDING")
        .count()
    )


@router.get("/", response_class=HTMLResponse)
def dashboard_page(request: Request, db: Session = Depends(get_db)):
    """Trang tổng quan điều khiển thiết bị trên điện thoại phụ huynh."""
    parent = _get_logged_in_parent(request, db)
    if parent is None:
        return RedirectResponse(url="/login", status_code=302)

    device_cards = _build_device_cards(db, parent.id)
    pending_requests_count = _count_pending_requests(db, parent.id)

    return templates.TemplateResponse(
        request=request,
        name="dashboard.html",
        context={
            "parent": parent,
            "devices": device_cards,
            "pending_requests_count": pending_requests_count,
        },
    )


@router.get("/login", response_class=HTMLResponse)
def login_page(request: Request):
    return templates.TemplateResponse(request=request, name="login.html", context={})


@router.get("/policy-editor", response_class=HTMLResponse)
def policy_editor_page(request: Request, db: Session = Depends(get_db)):
    parent = _get_logged_in_parent(request, db)
    if parent is None:
        return RedirectResponse(url="/login", status_code=302)

    devices = db.query(Device).filter(Device.parent_id == parent.id).order_by(Device.id.asc()).all()
    pending_requests_count = _count_pending_requests(db, parent.id)
    # Dùng cùng danh mục với quy tắc mặc định khi ghép nối máy của con.
    catalog = Path(__file__).resolve().parents[2] / "shared" / "domain_categories_200.json"
    try:
        categories = json.loads(catalog.read_text(encoding="utf-8"))["categories"]
    except (OSError, ValueError, KeyError):
        categories = {}
    return templates.TemplateResponse(
        request=request,
        name="policy_editor.html",
        context={
            "parent": parent,
            "devices": devices,
            "domain_categories": categories,
            "pending_requests_count": pending_requests_count,
        },
    )


@router.get("/requests-view", response_class=HTMLResponse)
def requests_page(request: Request, db: Session = Depends(get_db)):
    parent = _get_logged_in_parent(request, db)
    if parent is None:
        return RedirectResponse(url="/login", status_code=302)

    devices = db.query(Device).filter(Device.parent_id == parent.id).order_by(Device.id.asc()).all()
    pending_requests_count = _count_pending_requests(db, parent.id)
    return templates.TemplateResponse(
        request=request,
        name="requests.html",
        context={
            "parent": parent,
            "devices": devices,
            "pending_requests_count": pending_requests_count,
        },
    )


@router.get("/reports-view", response_class=HTMLResponse)
def reports_page(request: Request, db: Session = Depends(get_db)):
    parent = _get_logged_in_parent(request, db)
    if parent is None:
        return RedirectResponse(url="/login", status_code=302)

    devices = db.query(Device).filter(Device.parent_id == parent.id).order_by(Device.id.asc()).all()
    pending_requests_count = _count_pending_requests(db, parent.id)
    return templates.TemplateResponse(
        request=request,
        name="reports.html",
        context={
            "parent": parent,
            "devices": devices,
            "pending_requests_count": pending_requests_count,
        },
    )


@router.get("/audit-view", response_class=HTMLResponse)
def audit_page(request: Request, db: Session = Depends(get_db)):
    parent = _get_logged_in_parent(request, db)
    if parent is None:
        return RedirectResponse(url="/login", status_code=302)

    devices = db.query(Device).filter(Device.parent_id == parent.id).order_by(Device.id.asc()).all()
    pending_requests_count = _count_pending_requests(db, parent.id)
    return templates.TemplateResponse(
        request=request,
        name="audit_log.html",
        context={
            "parent": parent,
            "devices": devices,
            "pending_requests_count": pending_requests_count,
        },
    )


@router.get("/child-demo", response_class=HTMLResponse)
def child_demo_page(request: Request):
    """Trang giả lập máy tính của trẻ trên trình duyệt để test hai chiều trực tiếp với Dashboard."""
    return templates.TemplateResponse(request=request, name="child_demo.html", context={})
