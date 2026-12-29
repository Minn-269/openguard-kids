from datetime import datetime

from core.database import Base
from sqlalchemy import Column, DateTime, ForeignKey, Integer, String


class Event(Base):
    __tablename__ = "events"

    id = Column(Integer, primary_key=True, index=True)
    device_id = Column(Integer, ForeignKey("devices.id"), index=True, nullable=False)
    child_id = Column(Integer, index=True, nullable=True)
    policy_id = Column(Integer, nullable=True)
    idempotency_key = Column(String(64), unique=True, index=True, nullable=True)
    event_type = Column(String(64), index=True, nullable=False)
    target_name = Column(String(256), nullable=False)
    reason = Column(String(512), nullable=False)
    duration_seconds = Column(Integer, default=0)
    occurred_at = Column(DateTime, default=datetime.utcnow, index=True)
