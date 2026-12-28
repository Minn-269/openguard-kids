from datetime import datetime

from core.database import Base
from sqlalchemy import Column, DateTime, ForeignKey, Integer, String


class AuditLog(Base):
    __tablename__ = "audit_logs"

    id = Column(Integer, primary_key=True, index=True)
    device_id = Column(Integer, ForeignKey("devices.id"), nullable=True, index=True)
    actor = Column(String(64), nullable=False)  # Ví dụ: "Parent:admin" hoặc "Agent:PC-Minh"
    action = Column(String(128), nullable=False)  # Ví dụ: "UPDATE_QUOTA", "APPROVE_MORE_TIME"
    details = Column(String(1024), nullable=False)
    ip_address = Column(String(64), nullable=True)  # IP nguồn thực hiện thao tác (F4)
    old_value = Column(String(1024), nullable=True)  # Cấu hình / giá trị trước khi sửa (F4)
    new_value = Column(String(1024), nullable=True)  # Cấu hình / giá trị sau khi sửa (F4)
    created_at = Column(DateTime, default=datetime.utcnow, index=True)
