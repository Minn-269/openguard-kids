"""
FILE: ogk-server/api/audit.py
PHỤ TRÁCH: Văn Quân - Giai đoạn 5
MỤC TIÊU: Truy xuất Nhật ký kiểm toán minh bạch (Audit Log) có phân trang, chống IDOR
          và hỗ trợ đầy đủ 3 vai trò RBAC (`parent`, `child-view`, `admin`) theo F4, F5 & NT5:
            - Ghi đầy đủ: Ai (`actor`), lúc nào (`created_at`), từ IP nào (`ip_address`),
              giá trị cũ (`old_value`) và giá trị mới (`new_value`).
            - Trẻ em (`child-view`) được quyền đọc toàn bộ lịch sử thay đổi luật trên thiết bị của mình (NT5).
"""
import math
from typing import Any, Dict, List, Optional

from fastapi import APIRouter, Depends, HTTPException, Query, status
from sqlalchemy import or_
from sqlalchemy.orm import Session

from api.deps import AuthPrincipal, ensure_device_access, get_current_principal
from core.database import get_db
from models.audit_log import AuditLog
from models.device import Device

router = APIRouter()


@router.get("")
def list_audit_logs(
    device_id: Optional[int] = Query(default=None, description="Lọc theo ID thiết bị"),
    action: Optional[str] = Query(default=None, description="Lọc theo mã hành động (VD: UPDATE_POLICY)"),
    page: int = Query(1, ge=1),
    page_size: int = Query(25, ge=1, le=100),
    principal: AuthPrincipal = Depends(get_current_principal),
    db: Session = Depends(get_db),
):
    """
    Truy vấn bảng `audit_logs` sắp xếp mới nhất lên đầu (`ORDER BY created_at DESC, id DESC`) kèm phân trang:
      - `admin`: được xem toàn bộ nhật ký hệ thống hoặc lọc theo `device_id`.
      - `parent`: xem nhật ký của các thiết bị thuộc quyền sở hữu của mình + các sự kiện đăng nhập/tài khoản của chính mình.
      - `child-view`: chỉ được xem nhật ký gắn với đúng `principal.device_id` của máy trẻ (Nguyên tắc minh bạch hai chiều NT5).
    """
    query = db.query(AuditLog)

    if device_id is not None:
        target_device = db.get(Device, device_id)
        if target_device is None:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail="Không tìm thấy thiết bị.",
            )
        ensure_device_access(principal, target_device, write=False)
        query = query.filter(AuditLog.device_id == device_id)
    else:
        if principal.is_child_view:
            query = query.filter(AuditLog.device_id == principal.device_id)
        elif principal.is_parent and principal.parent is not None:
            owned_ids = [
                row[0]
                for row in db.query(Device.id).filter(Device.parent_id == principal.parent.id).all()
            ]
            parent_actor = f"Parent:{principal.username}"
            if owned_ids:
                query = query.filter(
                    or_(
                        AuditLog.device_id.in_(owned_ids),
                        AuditLog.actor == parent_actor,
                    )
                )
            else:
                query = query.filter(AuditLog.actor == parent_actor)
        # Nếu `principal.is_admin` và không truyền `device_id`: giữ nguyên toàn bộ bản ghi

    if action and action.strip():
        query = query.filter(AuditLog.action == action.strip().upper())

    total = query.count()
    total_pages = max(1, int(math.ceil(total / float(page_size)))) if total > 0 else 1

    rows: List[AuditLog] = (
        query.order_by(AuditLog.created_at.desc(), AuditLog.id.desc())
        .offset((page - 1) * page_size)
        .limit(page_size)
        .all()
    )

    items: List[Dict[str, Any]] = [
        {
            "id": row.id,
            "device_id": row.device_id,
            "actor": row.actor,
            "action": row.action,
            "details": row.details,
            "ip_address": row.ip_address,
            "old_value": row.old_value,
            "new_value": row.new_value,
            "created_at": row.created_at.isoformat() if row.created_at else None,
        }
        for row in rows
    ]

    return {
        "ok": True,
        "viewer_role": principal.role,
        "device_id": device_id,
        "total": total,
        "page": page,
        "page_size": page_size,
        "total_pages": total_pages,
        "items": items,
    }
