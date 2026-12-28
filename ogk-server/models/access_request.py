from datetime import datetime

from core.database import Base
from sqlalchemy import Column, DateTime, ForeignKey, Integer, String


class AccessRequest(Base):
    __tablename__ = "access_requests"

    id = Column(Integer, primary_key=True, index=True)
    device_id = Column(Integer, ForeignKey("devices.id"), index=True, nullable=False)
    request_type = Column(String(32), nullable=False)  # MORE_TIME | UNLOCK_TARGET
    requested_minutes = Column(Integer, default=15)
    target_name = Column(String(256), nullable=True)
    child_reason = Column(String(512), nullable=False)
    status = Column(String(32), default="PENDING")  # PENDING | APPROVED | REJECTED
    parent_note = Column(String(512), nullable=True)
    created_at = Column(DateTime, default=datetime.utcnow)
    resolved_at = Column(DateTime, nullable=True)
