from datetime import datetime
from sqlalchemy import Column, Integer, String, DateTime, ForeignKey
from core.database import Base


class AuditLog(Base):
    __tablename__ = "audit_logs"

    id = Column(Integer, primary_key=True, index=True)
    device_id = Column(Integer, ForeignKey("devices.id"), nullable=True, index=True)
    actor = Column(String(64), nullable=False)  # Ví dụ: "Parent:admin" hoặc "Agent:PC-Minh"
    action = Column(String(128), nullable=False)  # Ví dụ: "UPDATE_QUOTA", "APPROVE_MORE_TIME"
    details = Column(String(1024), nullable=False)
    created_at = Column(DateTime, default=datetime.utcnow, index=True)
