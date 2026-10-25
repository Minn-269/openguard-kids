"""
FILE: ogk-server/services/audit_service.py
PHỤ TRÁCH: Sinh viên 1 - Tuần 2
MỤC TIÊU: Ghi nhận mọi thay đổi chính sách và sự kiện hệ thống vào bảng AuditLog.
"""
from sqlalchemy.orm import Session
from models.audit_log import AuditLog


def record_audit_log(db: Session, actor: str, action: str, details: str, device_id: int = None):
    """Hàm dùng chung để ghi nhận Nhật ký kiểm toán minh bạch."""
    entry = AuditLog(
        device_id=device_id,
        actor=actor,
        action=action,
        details=details,
    )
    db.add(entry)
    db.commit()
