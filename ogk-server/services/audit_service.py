"""
FILE: ogk-server/services/audit_service.py
PHỤ TRÁCH: Văn Quân - Giai đoạn 3
MỤC TIÊU: Ghi nhận mọi thay đổi chính sách và sự kiện hệ thống vào bảng AuditLog
          kèm đầy đủ IP nguồn, giá trị cũ và giá trị mới theo yêu cầu F4 (Trang 8 PDF).
"""
from typing import Optional
from sqlalchemy.orm import Session
from models.audit_log import AuditLog


def record_audit_log(
    db: Session,
    actor: str,
    action: str,
    details: str,
    device_id: Optional[int] = None,
    ip_address: Optional[str] = None,
    old_value: Optional[str] = None,
    new_value: Optional[str] = None,
):
    """Hàm dùng chung để ghi nhận Nhật ký kiểm toán minh bạch (Ai, lúc nào, từ IP nào, giá trị cũ & mới)."""
    entry = AuditLog(
        device_id=device_id,
        actor=actor,
        action=action,
        details=details,
        ip_address=ip_address,
        old_value=old_value,
        new_value=new_value,
    )
    db.add(entry)
    db.commit()
    return entry
