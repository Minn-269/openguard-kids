from datetime import datetime
from sqlalchemy import Column, Integer, String, Boolean, DateTime, ForeignKey
from core.database import Base


class Device(Base):
    __tablename__ = "devices"

    id = Column(Integer, primary_key=True, index=True)
    parent_id = Column(Integer, ForeignKey("parents.id"), nullable=False)
    child_name = Column(String(128), nullable=False)
    device_name = Column(String(128), default="Windows-PC")
    enrollment_code = Column(String(16), unique=True, index=True, nullable=True)
    agent_token_hash = Column(String(256), nullable=True)
    is_enrolled = Column(Boolean, default=False)
    used_minutes_today = Column(Integer, default=0)
    last_heartbeat_at = Column(DateTime, nullable=True)
    created_at = Column(DateTime, default=datetime.utcnow)
