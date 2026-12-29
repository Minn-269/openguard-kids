"""
FILE: ogk-server/api/commands.py
PHỤ TRÁCH: Văn Quân - Giai đoạn 4
MỤC TIÊU: Kênh điều khiển tức thời (< 5s) qua WebSocket và xử lý tương tác hai chiều
          (Khóa/Mở khóa khẩn cấp, Thưởng thêm giờ, Trẻ xin thêm giờ / Báo chặn nhầm NT3,
           Phụ huynh duyệt hoặc từ chối kèm lời nhắn).
"""

import json
import logging
import os
import sys
from datetime import datetime
from typing import Any

from fastapi import (
    APIRouter,
    Depends,
    HTTPException,
    Query,
    Request,
    WebSocket,
    WebSocketDisconnect,
    status,
)
from pydantic import BaseModel, Field
from sqlalchemy.orm import Session

# Đảm bảo import được gói `shared` bất kể chạy Server từ thư mục nào
_ROOT_DIR = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
if _ROOT_DIR not in sys.path:
    sys.path.insert(0, _ROOT_DIR)

from core.database import SessionLocal, get_db
from core.security import verify_password
from models.access_request import AccessRequest
from models.device import Device
from models.parent import Parent
from models.policy import Policy
from services.audit_service import record_audit_log
from services.ws_manager import ws_manager

from api.deps import get_authenticated_device, get_current_parent
from shared.constants import (
    CMD_ADD_TIME,
    CMD_LOCK_NOW,
    CMD_PARENT_PAUSE,
    CMD_REQUEST_DECISION,
    CMD_UNLOCK_NOW,
    PARENT_PAUSE_DEFAULT_MINUTES,
)
from shared.schemas import AccessRequestCreate
from shared.web_policy import approved_host

logger = logging.getLogger("OGKCommandsAPI")

router = APIRouter()


class EmergencyLockRequest(BaseModel):
    """Yêu cầu bật hoặc tắt khóa máy khẩn cấp từ xa của phụ huynh."""

    lock: bool = Field(True, description="True = Khóa máy ngay, False = Mở khóa máy")
    reason: str | None = Field(None, description="Lý do hiển thị minh bạch cho trẻ")


class AddTimeRequest(BaseModel):
    """Yêu cầu cộng thưởng thêm số phút sử dụng trong ngày."""

    minutes: int = Field(15, ge=1, le=720, description="Số phút cộng thêm (VD: 15, 30)")
    parent_note: str | None = Field(None, description="Lời nhắn gửi xuống máy trẻ")


class ParentPauseRequest(BaseModel):
    """Chế độ 'Tạm nghỉ của phụ huynh' — tạm dừng toàn bộ kiểm soát trong N phút (mặc định 120p = 2 giờ, F4)."""

    minutes: int = Field(
        PARENT_PAUSE_DEFAULT_MINUTES,
        ge=0,
        le=240,
        description="Số phút tạm nghỉ (0 = hủy tạm nghỉ ngay, mặc định 120 phút = 2 giờ)",
    )
    reason: str | None = Field(
        None, max_length=256, description="Lý do tạm nghỉ hiển thị minh bạch cho trẻ"
    )


class DecideAccessRequestPayload(BaseModel):
    """Quyết định phê duyệt hoặc từ chối yêu cầu của trẻ từ phía phụ huynh."""

    status: str = Field(..., description="'APPROVED' hoặc 'REJECTED'")
    added_minutes: int | None = Field(
        default=None,
        ge=0,
        le=720,
        description="Số phút duyệt cộng thêm (nếu muốn ghi đè số phút trẻ xin)",
    )
    parent_note: str | None = Field(
        None, max_length=512, description="Lời nhắn của bố mẹ gửi cho con"
    )


def _get_owned_device_or_error(db: Session, device_id: int, current_parent: Parent) -> Device:
    """Truy vấn thiết bị và kiểm tra quyền sở hữu của phụ huynh (chống lỗ hổng IDOR — F5)."""
    device = db.get(Device, device_id)
    if device is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Không tìm thấy thiết bị.",
        )
    if device.parent_id != current_parent.id:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Bạn không có quyền điều khiển thiết bị này.",
        )
    return device


def _get_or_create_policy(db: Session, device_id: int) -> Policy:
    policy = db.query(Policy).filter(Policy.device_id == device_id).first()
    if policy is None:
        policy = Policy(device_id=device_id)
        db.add(policy)
        db.flush()
    return policy


@router.websocket("/ws/{device_id}")
async def agent_websocket_endpoint(websocket: WebSocket, device_id: int):
    """
    Duy trì kênh kết nối WebSocket hai chiều giữa OGK-Server và OGK-Agent:
      1. Xác thực `agent_token` từ Header `X-Agent-Token` hoặc query param `?token=...` trước khi `accept()`.
      2. Nếu không hợp lệ -> đóng kết nối với mã `1008` (Policy Violation).
      3. Đăng ký vào `ws_manager`, ghi `AuditLog` (`WS_CONNECTED`), nhận các gói ACK từ Agent.
      4. Khi ngắt kết nối -> xóa khỏi `ws_manager` và ghi `AuditLog` (`WS_DISCONNECTED`).
    """
    raw_token = (
        websocket.headers.get("x-agent-token") or websocket.query_params.get("token") or ""
    ).strip()

    client_ip = websocket.client.host if websocket.client else None
    device_label = f"Device#{device_id}"

    # Mở phiên DB ngắn hạn để xác thực thiết bị (không giữ DB connection suốt vòng đời WebSocket)
    authenticated = False
    with SessionLocal() as db:
        device = db.get(Device, device_id)
        if (
            device is not None
            and device.is_enrolled
            and bool(device.agent_token_hash)
            and bool(raw_token)
            and verify_password(raw_token, device.agent_token_hash)
        ):
            authenticated = True
            device_label = f"Agent:{device.device_name}"

    if not authenticated:
        await websocket.close(code=1008)
        return

    await ws_manager.connect(device_id, websocket)
    with SessionLocal() as db:
        record_audit_log(
            db=db,
            actor=device_label,
            action="WS_CONNECTED",
            details=f"Thiết bị #{device_id} đã kết nối kênh lệnh khẩn cấp WebSocket.",
            device_id=device_id,
            ip_address=client_ip,
        )

    try:
        while True:
            raw_msg = await websocket.receive_text()
            # Nhận phản hồi ACK từ Agent để duy trì kết nối sống
            if raw_msg:
                logger.debug(f"[WS] Nhận ACK từ thiết bị #{device_id}: {raw_msg[:200]}")
    except WebSocketDisconnect:
        pass
    except Exception as exc:
        logger.debug(f"[WS] Kết nối thiết bị #{device_id} đóng với ngoại lệ: {exc}")
    finally:
        ws_manager.disconnect(device_id, websocket=websocket)
        with SessionLocal() as db:
            record_audit_log(
                db=db,
                actor=device_label,
                action="WS_DISCONNECTED",
                details=f"Thiết bị #{device_id} đã ngắt kết nối kênh WebSocket.",
                device_id=device_id,
                ip_address=client_ip,
            )


@router.post("/{device_id}/emergency-lock")
async def parent_emergency_lock(
    device_id: int,
    payload: EmergencyLockRequest,
    request: Request,
    current_parent: Parent = Depends(get_current_parent),
    db: Session = Depends(get_db),
):
    """Phụ huynh bấm [Khóa máy ngay] hoặc [Mở khóa máy] -> đẩy lệnh tức thời qua WebSocket (< 5s)."""
    device = _get_owned_device_or_error(db, device_id, current_parent)
    policy = _get_or_create_policy(db, device.id)

    old_state = {
        "version": int(policy.version or 1),
        "is_emergency_locked": bool(policy.is_emergency_locked),
    }

    policy.is_emergency_locked = bool(payload.lock)
    policy.version = int(policy.version or 0) + 1
    db.commit()
    db.refresh(policy)

    new_state = {
        "version": int(policy.version),
        "is_emergency_locked": bool(policy.is_emergency_locked),
    }
    client_ip = request.client.host if request.client else None
    action_name = "EMERGENCY_LOCK" if payload.lock else "EMERGENCY_UNLOCK"
    reason_text = (payload.reason or "").strip() or (
        "Phụ huynh đã kích hoạt khóa khẩn cấp từ xa"
        if payload.lock
        else "Phụ huynh đã mở khóa thiết bị từ xa"
    )

    record_audit_log(
        db=db,
        actor=f"Parent:{current_parent.username}",
        action=action_name,
        details=f"{'Khóa khẩn cấp' if payload.lock else 'Mở khóa'} thiết bị #{device.id} ('{device.child_name}')",
        device_id=device.id,
        ip_address=client_ip,
        old_value=json.dumps(old_state, ensure_ascii=False),
        new_value=json.dumps(new_state, ensure_ascii=False),
    )

    ws_cmd = CMD_LOCK_NOW if payload.lock else CMD_UNLOCK_NOW
    ws_params: dict[str, Any] = {
        "reason": reason_text,
        "version": int(policy.version),
    }
    ws_delivered = await ws_manager.send_command(device.id, ws_cmd, ws_params)

    return {
        "ok": True,
        "device_id": device.id,
        "command": ws_cmd,
        "is_emergency_locked": bool(policy.is_emergency_locked),
        "policy_version": int(policy.version),
        "ws_delivered": ws_delivered,
    }


@router.post("/{device_id}/add-time")
async def parent_add_bonus_time(
    device_id: int,
    payload: AddTimeRequest,
    request: Request,
    current_parent: Parent = Depends(get_current_parent),
    db: Session = Depends(get_db),
):
    """Phụ huynh bấm [Thưởng +15 phút] -> cộng phút thưởng và đẩy ngay qua WebSocket (< 5s)."""
    device = _get_owned_device_or_error(db, device_id, current_parent)
    policy = _get_or_create_policy(db, device.id)

    old_bonus = int(policy.bonus_minutes_today or 0)
    old_state = {
        "version": int(policy.version or 1),
        "bonus_minutes_today": old_bonus,
    }

    added_minutes = int(payload.minutes)
    policy.bonus_minutes_today = old_bonus + added_minutes
    policy.version = int(policy.version or 0) + 1
    db.commit()
    db.refresh(policy)

    new_state = {
        "version": int(policy.version),
        "bonus_minutes_today": int(policy.bonus_minutes_today),
    }
    client_ip = request.client.host if request.client else None
    clean_note = (payload.parent_note or "").strip()

    record_audit_log(
        db=db,
        actor=f"Parent:{current_parent.username}",
        action="ADD_BONUS_TIME",
        details=f"Phụ huynh thưởng thêm +{added_minutes} phút cho '{device.child_name}' (tổng thưởng hôm nay: {policy.bonus_minutes_today}p)",
        device_id=device.id,
        ip_address=client_ip,
        old_value=json.dumps(old_state, ensure_ascii=False),
        new_value=json.dumps(new_state, ensure_ascii=False),
    )

    ws_delivered = await ws_manager.send_command(
        device.id,
        CMD_ADD_TIME,
        {
            "added_minutes": added_minutes,
            "bonus_minutes_today": int(policy.bonus_minutes_today),
            "parent_note": clean_note,
            "version": int(policy.version),
        },
    )

    return {
        "ok": True,
        "device_id": device.id,
        "command": CMD_ADD_TIME,
        "added_minutes": added_minutes,
        "bonus_minutes_today": int(policy.bonus_minutes_today),
        "policy_version": int(policy.version),
        "ws_delivered": ws_delivered,
    }


@router.post("/{device_id}/request-access", status_code=status.HTTP_201_CREATED)
def child_request_more_time(
    device_id: int,
    payload: AccessRequestCreate,
    request: Request,
    auth_device: Device = Depends(get_authenticated_device),
    db: Session = Depends(get_db),
):
    """
    Tiếp nhận yêu cầu 'Xin thêm giờ' (`MORE_TIME`) hoặc 'Em nghĩ trang này bị chặn nhầm' (`UNLOCK_TARGET`)
    từ máy trẻ gửi lên (Nguyên tắc tương tác hai chiều NT3).
    """
    if auth_device.id != device_id:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Agent không được gửi yêu cầu thay cho thiết bị khác.",
        )

    req_type = (payload.request_type or "").strip().upper()
    if req_type not in ("MORE_TIME", "UNLOCK_TARGET"):
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="request_type phải là 'MORE_TIME' hoặc 'UNLOCK_TARGET'.",
        )

    clean_target = (payload.target_name or "").strip() or None
    if req_type == "UNLOCK_TARGET" and not clean_target:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Vui lòng cung cấp tên trang web hoặc ứng dụng cần xin mở chặn (target_name).",
        )

    requested_minutes = max(0, int(payload.requested_minutes or 0))
    if req_type == "MORE_TIME" and requested_minutes <= 0:
        requested_minutes = 15

    new_req = AccessRequest(
        device_id=auth_device.id,
        request_type=req_type,
        requested_minutes=requested_minutes,
        target_name=clean_target,
        child_reason=payload.child_reason.strip(),
        status="PENDING",
    )
    db.add(new_req)
    db.commit()
    db.refresh(new_req)

    client_ip = request.client.host if request.client else None
    record_audit_log(
        db=db,
        actor=f"Child:{auth_device.child_name}",
        action="CREATE_ACCESS_REQUEST",
        details=(
            f"Trẻ gửi yêu cầu {req_type} "
            f"({f'+{requested_minutes}p' if req_type == 'MORE_TIME' else clean_target}): {new_req.child_reason}"
        ),
        device_id=auth_device.id,
        ip_address=client_ip,
        new_value=json.dumps(
            {
                "request_id": new_req.id,
                "request_type": req_type,
                "requested_minutes": requested_minutes,
                "target_name": clean_target,
            },
            ensure_ascii=False,
        ),
    )

    return {
        "ok": True,
        "request_id": new_req.id,
        "device_id": new_req.device_id,
        "request_type": new_req.request_type,
        "requested_minutes": new_req.requested_minutes,
        "target_name": new_req.target_name,
        "status": new_req.status,
        "created_at": new_req.created_at.isoformat() if new_req.created_at else None,
    }


@router.get("/requests")
def list_parent_access_requests(
    status_filter: str | None = Query(default=None, alias="status"),
    device_id: int | None = Query(default=None),
    current_parent: Parent = Depends(get_current_parent),
    db: Session = Depends(get_db),
):
    """Trả về danh sách các yêu cầu Xin thêm giờ / Báo chặn nhầm thuộc các thiết bị của phụ huynh."""
    query = (
        db.query(AccessRequest, Device)
        .join(Device, AccessRequest.device_id == Device.id)
        .filter(Device.parent_id == current_parent.id)
    )
    if device_id is not None:
        query = query.filter(AccessRequest.device_id == device_id)
    if status_filter:
        clean_status = status_filter.strip().upper()
        if clean_status in ("PENDING", "APPROVED", "REJECTED"):
            query = query.filter(AccessRequest.status == clean_status)

    rows = query.order_by(AccessRequest.created_at.desc(), AccessRequest.id.desc()).all()
    items: list[dict[str, Any]] = []
    for req_row, dev_row in rows:
        items.append(
            {
                "id": req_row.id,
                "device_id": req_row.device_id,
                "child_name": dev_row.child_name,
                "device_name": dev_row.device_name,
                "device_online": ws_manager.is_online(dev_row.id),
                "request_type": req_row.request_type,
                "requested_minutes": int(req_row.requested_minutes or 0),
                "target_name": req_row.target_name,
                "child_reason": req_row.child_reason,
                "status": req_row.status,
                "parent_note": req_row.parent_note,
                "created_at": req_row.created_at.isoformat() if req_row.created_at else None,
                "resolved_at": req_row.resolved_at.isoformat() if req_row.resolved_at else None,
            }
        )

    return {
        "ok": True,
        "total": len(items),
        "items": items,
    }


@router.post("/requests/{request_id}/decide")
async def parent_decide_request(
    request_id: int,
    payload: DecideAccessRequestPayload,
    request: Request,
    current_parent: Parent = Depends(get_current_parent),
    db: Session = Depends(get_db),
):
    """
    Phụ huynh phê duyệt (`APPROVED`) hoặc từ chối (`REJECTED`) yêu cầu của trẻ kèm lời nhắn:
      - Kiểm tra quyền sở hữu thiết bị (chống IDOR).
      - Nếu `APPROVED` + `MORE_TIME`: cộng phút vào `policy.bonus_minutes_today` và tăng `policy.version`.
      - Nếu `APPROVED` + `UNLOCK_TARGET`: gỡ `target_name` khỏi `dns_blacklist_json` / `app_blacklist_json` và tăng `policy.version`.
      - Đẩy `CMD_REQUEST_DECISION` qua WebSocket xuống máy trẻ tức thời (< 5s) và ghi `AuditLog`.
    """
    req_obj = db.get(AccessRequest, request_id)
    if req_obj is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Không tìm thấy yêu cầu cần xử lý.",
        )

    device = _get_owned_device_or_error(db, req_obj.device_id, current_parent)

    if req_obj.status != "PENDING":
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=f"Yêu cầu này đã được xử lý trước đó (trạng thái: {req_obj.status}).",
        )

    decision = (payload.status or "").strip().upper()
    if decision not in ("APPROVED", "REJECTED"):
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="status phải là 'APPROVED' hoặc 'REJECTED'.",
        )

    policy = _get_or_create_policy(db, device.id)
    old_policy_snapshot = {
        "version": int(policy.version or 1),
        "bonus_minutes_today": int(policy.bonus_minutes_today or 0),
        "dns_blacklist": list(policy.dns_blacklist_json or []),
        "web_filter": policy.web_filter_json or {},
        "app_blacklist": list(policy.app_blacklist_json or []),
    }

    clean_note = (payload.parent_note or "").strip() or None
    req_obj.status = decision
    req_obj.parent_note = clean_note
    req_obj.resolved_at = datetime.utcnow()

    granted_minutes = 0
    if decision == "APPROVED":
        if req_obj.request_type == "MORE_TIME":
            if payload.added_minutes is not None and payload.added_minutes > 0:
                granted_minutes = int(payload.added_minutes)
            else:
                granted_minutes = max(1, int(req_obj.requested_minutes or 15))
            req_obj.requested_minutes = granted_minutes
            policy.bonus_minutes_today = int(policy.bonus_minutes_today or 0) + granted_minutes
            policy.version = int(policy.version or 0) + 1
        elif req_obj.request_type == "UNLOCK_TARGET" and req_obj.target_name:
            clean_target = req_obj.target_name.strip().lower().strip(".")
            dns_list = [
                d
                for d in (policy.dns_blacklist_json or [])
                if str(d).strip().lower().strip(".") != clean_target
            ]
            app_list = [
                a
                for a in (policy.app_blacklist_json or [])
                if str(a).strip().lower() != clean_target
            ]
            policy.dns_blacklist_json = dns_list
            host = approved_host(clean_target)
            if host:
                options = policy.web_filter_json or {}
                approved = options.get("allowlist", [])
                if host not in approved:
                    if len(approved) >= 1000:
                        raise HTTPException(
                            status_code=422, detail="Danh sách cho phép đã đủ 1.000 tên miền."
                        )
                    policy.web_filter_json = {**options, "allowlist": [*approved, host]}
            policy.app_blacklist_json = app_list
            policy.version = int(policy.version or 0) + 1

    db.commit()
    db.refresh(req_obj)
    db.refresh(policy)

    new_policy_snapshot = {
        "version": int(policy.version or 1),
        "bonus_minutes_today": int(policy.bonus_minutes_today or 0),
        "dns_blacklist": list(policy.dns_blacklist_json or []),
        "web_filter": policy.web_filter_json or {},
        "app_blacklist": list(policy.app_blacklist_json or []),
    }

    client_ip = request.client.host if request.client else None
    record_audit_log(
        db=db,
        actor=f"Parent:{current_parent.username}",
        action=f"DECIDE_REQUEST_{decision}",
        details=(
            f"Phụ huynh {decision} yêu cầu #{req_obj.id} ({req_obj.request_type}) "
            f"của '{device.child_name}'"
            + (f" (+{granted_minutes}p)" if granted_minutes > 0 else "")
            + (f" — lời nhắn: '{clean_note}'" if clean_note else "")
        ),
        device_id=device.id,
        ip_address=client_ip,
        old_value=json.dumps(old_policy_snapshot, ensure_ascii=False),
        new_value=json.dumps(new_policy_snapshot, ensure_ascii=False),
    )

    ws_delivered = await ws_manager.send_command(
        device.id,
        CMD_REQUEST_DECISION,
        {
            "request_id": req_obj.id,
            "status": req_obj.status,
            "request_type": req_obj.request_type,
            "added_minutes": granted_minutes,
            "target_name": req_obj.target_name,
            "parent_note": clean_note or "",
            "version": int(policy.version or 1),
        },
    )

    return {
        "ok": True,
        "request_id": req_obj.id,
        "device_id": device.id,
        "status": req_obj.status,
        "request_type": req_obj.request_type,
        "added_minutes": granted_minutes,
        "target_name": req_obj.target_name,
        "parent_note": req_obj.parent_note,
        "policy_version": int(policy.version or 1),
        "ws_delivered": ws_delivered,
    }


@router.post("/{device_id}/parent-pause")
async def parent_pause_controls(
    device_id: int,
    payload: ParentPauseRequest,
    request: Request,
    current_parent: Parent = Depends(get_current_parent),
    db: Session = Depends(get_db),
):
    """
    Chế độ 'Tạm nghỉ của phụ huynh' (F4 — Có thì tốt):
    Tạm dừng toàn bộ kiểm soát thời gian, chặn ứng dụng và lọc web trong tối đa 2 giờ (mặc định 120 phút),
    ghi đầy đủ vào Nhật ký kiểm toán (AuditLog) và đẩy lệnh tức thời qua WebSocket (< 5s).
    """
    device = _get_owned_device_or_error(db, device_id, current_parent)
    minutes = max(0, min(240, int(payload.minutes)))
    clean_reason = (
        (payload.reason or "").strip()
        or (
            f"Phụ huynh bật chế độ tạm nghỉ kiểm soát trong {minutes} phút"
            if minutes > 0
            else "Phụ huynh kết thúc chế độ tạm nghỉ và khôi phục kiểm soát"
        )
    )

    client_ip = request.client.host if request and request.client else None
    action_name = "PARENT_PAUSE_2H" if minutes > 0 else "PARENT_PAUSE_CANCELLED"
    record_audit_log(
        db=db,
        actor=f"Parent:{current_parent.username}",
        action=action_name,
        details=f"{clean_reason} trên thiết bị #{device.id} ('{device.child_name}')",
        device_id=device.id,
        ip_address=client_ip,
        old_value='{"parent_pause_active":false}',
        new_value=json.dumps(
            {"parent_pause_active": minutes > 0, "minutes": minutes, "reason": clean_reason},
            ensure_ascii=False,
        ),
    )

    ws_delivered = await ws_manager.send_command(
        device.id,
        CMD_PARENT_PAUSE,
        {"minutes": minutes, "reason": clean_reason},
    )

    return {
        "ok": True,
        "device_id": device.id,
        "parent_pause_active": minutes > 0,
        "minutes": minutes,
        "reason": clean_reason,
        "ws_delivered": ws_delivered,
    }
