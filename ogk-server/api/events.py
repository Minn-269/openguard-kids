"""
FILE: ogk-server/api/events.py
PHỤ TRÁCH: Sinh viên 2 (Heartbeat Sync) & Sinh viên 1 (Pagination) - Tuần 2 & Tuần 4
MỤC TIÊU: Tiếp nhận gói tin Heartbeat mỗi 60 giây từ Agent và truy xuất danh sách sự kiện có phân trang.
"""
from datetime import datetime, timedelta
import inspect
import os
import sys
from typing import Any, Dict, List, Optional
from urllib.parse import urlparse

from fastapi import APIRouter, Depends, HTTPException, Query, Request, status
from pydantic import Field
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

# Đảm bảo import được gói `shared` bất kể chạy server từ thư mục nào
_ROOT_DIR = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
if _ROOT_DIR not in sys.path:
    sys.path.insert(0, _ROOT_DIR)

from api.deps import get_authenticated_device, get_current_parent
from api.policy import PolicySignedPayload, build_signed_policy_payload
from core.database import get_db
from models.device import Device
from models.event import Event
from models.parent import Parent
from models.policy import Policy
from services.audit_service import record_audit_log
from services.ws_manager import ws_manager
from shared import constants as _shared_constants
from shared.schemas import AgentEventItem, HeartbeatRequest, HeartbeatResponse

CMD_PURGE_CACHE = getattr(_shared_constants, "CMD_PURGE_CACHE", "PURGE_CACHE")

router = APIRouter()

EVENT_RETENTION_DAYS = 90


class AgentEventItemIn(AgentEventItem):
    """Mở rộng AgentEventItem bổ sung `idempotency_key` (tương thích cả trước và sau khi shared/schemas.py cập nhật)."""

    idempotency_key: Optional[str] = Field(
        None,
        description="UUID duy nhất chống trùng lặp khi gửi bù sự kiện offline",
    )


class HeartbeatRequestIn(HeartbeatRequest):
    """Gói tin Heartbeat nhận từ OGK-Agent hỗ trợ `idempotency_key` trong từng sự kiện."""

    events_batch: List[AgentEventItemIn] = Field(default_factory=list)


class HeartbeatResponseOut(HeartbeatResponse):
    """Gói tin phản hồi Heartbeat đảm bảo giữ đầy đủ chữ ký `hmac_signature` và các trường GĐ3 của Policy."""

    latest_policy: Optional[PolicySignedPayload] = None


def _sanitize_target_name(raw_target: str) -> str:
    """
    Thực thi nguyên tắc tối thiểu dữ liệu NT2:
    - Không lưu URL đầy đủ (cắt bỏ http://, https://, đường dẫn /path và query string ?...).
    - Chỉ giữ lại tên miền hoặc tên tệp thực thi `.exe`.
    """
    target = (raw_target or "").strip()
    if not target:
        return "unknown"

    if "://" in target:
        parsed = urlparse(target)
        host = (parsed.hostname or "").strip().lower().rstrip(".")
        if host:
            return host

    # Nếu là đường dẫn tệp thực thi Windows (VD: C:\Windows\System32\notepad.exe)
    if "\\" in target:
        cleaned_path = target.split("?", 1)[0].split("#", 1)[0]
        base = os.path.basename(cleaned_path.replace("\\", "/")).strip()
        return base or "unknown"

    # Nếu có đường dẫn dạng URL thiếu scheme (VD: facebook.com/groups/123) hoặc đường dẫn POSIX (/usr/bin/app)
    if "/" in target:
        cleaned = target.split("?", 1)[0].split("#", 1)[0]
        if cleaned.startswith("/"):
            base = os.path.basename(cleaned).strip()
            return base or "unknown"
        host_part = cleaned.split("/", 1)[0].split(":", 1)[0].strip().lower().rstrip(".")
        return host_part or "unknown"

    cleaned = target.split("?", 1)[0].split("#", 1)[0].strip()
    if cleaned.endswith("."):
        cleaned = cleaned.rstrip(".")
    return cleaned or "unknown"


def _record_events_audit(
    db: Session,
    actor: str,
    action: str,
    details: str,
    device_id: int,
    ip_address: Optional[str] = None,
    old_value: Optional[str] = None,
    new_value: Optional[str] = None,
):
    """Ghi Audit Log tương thích cả trước và sau khi `record_audit_log` được mở rộng thêm IP/old_value/new_value."""
    kwargs: Dict[str, Any] = {
        "db": db,
        "actor": actor,
        "action": action,
        "details": details,
        "device_id": device_id,
    }
    params = inspect.signature(record_audit_log).parameters
    accepts_var_kw = any(p.kind == inspect.Parameter.VAR_KEYWORD for p in params.values())
    if accepts_var_kw or "ip_address" in params:
        kwargs["ip_address"] = ip_address
    if accepts_var_kw or "old_value" in params:
        kwargs["old_value"] = old_value
    if accepts_var_kw or "new_value" in params:
        kwargs["new_value"] = new_value
    record_audit_log(**kwargs)


@router.post("/heartbeat", response_model=HeartbeatResponseOut)
def receive_agent_heartbeat(
    payload: HeartbeatRequestIn,
    device: Device = Depends(get_authenticated_device),
    db: Session = Depends(get_db),
):
    """
    TODO [SV2 - Tuần 2]: Xử lý gói tin Heartbeat (mỗi 60 giây) từ OGK-Agent gửi lên.
    Kiến thức mạng cốt lõi:
      Heartbeat đóng 3 vai trò trong cùng 1 HTTP Request để tiết kiệm tài nguyên mạng:
        (a) Báo hiệu máy trẻ vẫn đang Online (cập nhật `device.last_heartbeat_at` và `used_minutes_today`).
        (b) Đẩy lô sự kiện (`events_batch`) mà Agent đã gom trong 60s qua (hoặc gom lúc mất mạng) vào bảng `events`.
        (c) So sánh `current_policy_version` của Agent với `policy.version` trên Server:
            - Nếu khớp: trả về `policy_updated = False` (không cần truyền lại toàn bộ JSON policy).
            - Nếu lệch: trả về `policy_updated = True` kèm `latest_policy` để Agent cập nhật Local Cache.
    """
    # --- VIẾT CODE CỦA BẠN Ở ĐÂY ---
    if payload.device_id != device.id:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="device_id trong gói tin không khớp với thiết bị đã xác thực.",
        )

    now_utc = datetime.utcnow()

    # Kiểm tra trạng thái thu hồi hoặc hết hạn 15 phút của Access Token (F5 Trang 9)
    if getattr(device, "token_revoked_at", None) is not None:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Thiết bị đã bị thu hồi quyền kết nối.",
        )
    token_exp = getattr(device, "access_token_expires_at", None)
    if token_exp is not None and now_utc > token_exp:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Access token của thiết bị đã hết hạn 15 phút, cần gọi /enroll/refresh.",
        )

    # Bước 1: Cập nhật trạng thái Online & thời lượng đã dùng trong ngày của thiết bị
    device.used_minutes_today = max(0, int(payload.used_minutes_today))
    device.last_heartbeat_at = now_utc
    device.feed_status_json = payload.feed_status.model_dump(exclude_none=True) if payload.feed_status else None

    # Bước 2: Lưu lô sự kiện có kiểm tra `idempotency_key` chống trùng và cắt URL (NT2)
    seen_keys = set()
    for item in payload.events_batch:
        raw_key = getattr(item, "idempotency_key", None)
        idem_key = raw_key.strip() if isinstance(raw_key, str) and raw_key.strip() else None

        if idem_key:
            if idem_key in seen_keys:
                continue
            existing = db.query(Event.id).filter(Event.idempotency_key == idem_key).first()
            if existing is not None:
                seen_keys.add(idem_key)
                continue
            seen_keys.add(idem_key)

        clean_target = _sanitize_target_name(item.target_name)
        new_event = Event(
            device_id=device.id,
            idempotency_key=idem_key,
            event_type=item.event_type,
            target_name=clean_target,
            reason=item.reason,
            duration_seconds=max(0, int(item.duration_seconds or 0)),
            occurred_at=item.occurred_at or now_utc,
        )
        try:
            with db.begin_nested():
                db.add(new_event)
                db.flush()
        except IntegrityError:
            # Phòng ngừa trường hợp 2 request đồng thời gửi trùng idempotency_key
            continue

    # Bước 3: Tự động dọn dữ liệu sự kiện cũ quá 90 ngày (F3 - Trang 8)
    retention_cutoff = now_utc - timedelta(days=EVENT_RETENTION_DAYS)
    db.query(Event).filter(Event.occurred_at < retention_cutoff).delete(synchronize_session=False)

    db.commit()

    # Bước 4: So sánh phiên bản Policy và trả kèm Policy đã ký HMAC nếu có cập nhật
    policy = db.query(Policy).filter(Policy.device_id == device.id).first()
    if policy is not None and int(policy.version or 1) != int(payload.current_policy_version):
        signed_policy = build_signed_policy_payload(policy)
        return HeartbeatResponseOut(
            server_time=now_utc,
            policy_updated=True,
            latest_policy=signed_policy,
        )

    return HeartbeatResponseOut(
        server_time=now_utc,
        policy_updated=False,
        latest_policy=None,
    )


@router.delete("/{device_id}/purge")
async def purge_device_events(
    device_id: int,
    request: Request,
    parent: Parent = Depends(get_current_parent),
    db: Session = Depends(get_db),
):
    """
    Nút 'Xóa toàn bộ dữ liệu của con tôi' (F3 - Trang 8):
    Xác thực quyền sở hữu của phụ huynh (chống IDOR), xóa toàn bộ sự kiện của thiết bị trên Server,
    đồng thời đẩy lệnh `CMD_PURGE_CACHE` qua WebSocket xuống Agent để xóa sạch bộ đệm cục bộ.
    """
    device = db.query(Device).filter(Device.id == device_id).first()
    if device is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Không tìm thấy thiết bị.",
        )
    if device.parent_id != parent.id:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Bạn không có quyền xóa dữ liệu của thiết bị này.",
        )

    deleted_count = (
        db.query(Event)
        .filter(Event.device_id == device_id)
        .delete(synchronize_session=False)
    )
    db.commit()

    agent_cache_purged = False
    cmd_params = {"purged_at": datetime.utcnow().isoformat()}
    try:
        agent_cache_purged = bool(
            await ws_manager.send_command(
                device_id,
                CMD_PURGE_CACHE,
                cmd_params,
            )
        )
        if not agent_cache_purged:
            active_ws = getattr(ws_manager, "active_connections", {}).get(device_id)
            if active_ws is not None:
                await active_ws.send_json(
                    {
                        "command": CMD_PURGE_CACHE,
                        "params": cmd_params,
                        "issued_at": datetime.utcnow().isoformat(),
                    }
                )
                agent_cache_purged = True
    except Exception:
        ws_manager.disconnect(device_id)
        agent_cache_purged = False

    client_ip = request.client.host if request.client else None
    _record_events_audit(
        db=db,
        actor=f"Parent:{parent.username}",
        action="PURGE_CHILD_DATA",
        details=(
            f"Phụ huynh xóa toàn bộ {deleted_count} sự kiện của thiết bị '{device.child_name}' "
            f"(ID={device_id}, agent_ws_purged={agent_cache_purged})"
        ),
        device_id=device.id,
        ip_address=client_ip,
        old_value=f"events_count={deleted_count}",
        new_value="events_count=0",
    )

    return {
        "ok": True,
        "device_id": device_id,
        "deleted_events": deleted_count,
        "agent_cache_purged": agent_cache_purged,
        "message": f"Đã xóa toàn bộ {deleted_count} bản ghi sự kiện trên máy chủ và gửi lệnh xóa bộ đệm xuống thiết bị.",
    }


@router.get("/{device_id}")
def list_device_events(
    device_id: int,
    page: int = Query(1, ge=1),
    page_size: int = Query(20, ge=1, le=100),
    web_only: bool = False,
    parent: Parent = Depends(get_current_parent),
    db: Session = Depends(get_db),
):
    """
    TODO [SV1 - Tuần 4]: Truy vấn lịch sử sự kiện của máy trẻ có áp dụng phân trang (Pagination).
    Yêu cầu cần làm (Mục 3 & Mục 5 trong Đặc tả):
      - Sử dụng `.offset((page - 1) * page_size).limit(page_size)` trong SQLAlchemy.
      - Trả về tổng số bản ghi (`total`), trang hiện tại (`page`), và mảng dữ liệu (`items`).
    """
    # --- VIẾT CODE CỦA BẠN Ở ĐÂY ---
    device = db.query(Device).filter(Device.id == device_id).first()
    if device is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Không tìm thấy thiết bị.",
        )
    if device.parent_id != parent.id:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Bạn không có quyền xem lịch sử sự kiện của thiết bị này.",
        )

    query = db.query(Event).filter(Event.device_id == device_id)
    if web_only:
        query = query.filter(Event.event_type.in_(("WEB_BLOCKED", "WEB_WARNING", "blocked_domain")))
    total = query.count()
    rows = (
        query.order_by(Event.occurred_at.desc(), Event.id.desc())
        .offset((page - 1) * page_size)
        .limit(page_size)
        .all()
    )

    items = [
        {
            "id": row.id,
            "device_id": row.device_id,
            "idempotency_key": row.idempotency_key,
            "event_type": row.event_type,
            "target_name": row.target_name,
            "reason": row.reason,
            "duration_seconds": row.duration_seconds,
            "occurred_at": row.occurred_at.isoformat() if row.occurred_at else None,
        }
        for row in rows
    ]
    return {
        "device_id": device_id,
        "total": total,
        "feed_status": device.feed_status_json,
        "page": page,
        "page_size": page_size,
        "items": items,
    }
