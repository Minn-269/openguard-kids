from datetime import datetime

from core.database import Base
from sqlalchemy import JSON, Boolean, Column, DateTime, ForeignKey, Integer, String


class Device(Base):
    __tablename__ = "devices"

    id = Column(Integer, primary_key=True, index=True)
    parent_id = Column(Integer, ForeignKey("parents.id"), nullable=False, index=True)
    child_id = Column(Integer, index=True, nullable=True)
    child_name = Column(String(128), nullable=False)
    age_group = Column(String(16), default="6-11", nullable=True)
    device_name = Column(String(128), default="Windows-PC")
    device_fingerprint = Column(String(256), nullable=True)
    enrollment_code = Column(String(16), unique=True, index=True, nullable=True)
    enrollment_expires_at = Column(DateTime, nullable=True)
    agent_token_hash = Column(String(256), nullable=True)
    access_token_expires_at = Column(DateTime, nullable=True)
    refresh_token_hash = Column(String(256), nullable=True)
    token_revoked_at = Column(DateTime, nullable=True)
    is_enrolled = Column(Boolean, default=False)
    used_minutes_today = Column(Integer, default=0)
    last_heartbeat_at = Column(DateTime, nullable=True)
    feed_status_json = Column(JSON, nullable=True)
    created_at = Column(DateTime, default=datetime.utcnow)
