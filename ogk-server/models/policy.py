from datetime import datetime

from core.database import Base
from sqlalchemy import JSON, Boolean, Column, DateTime, ForeignKey, Integer


class Policy(Base):
    __tablename__ = "policies"

    id = Column(Integer, primary_key=True, index=True)
    device_id = Column(Integer, ForeignKey("devices.id"), unique=True, nullable=False)
    version = Column(Integer, default=1, nullable=False)
    weekday_quota_minutes = Column(Integer, default=120, nullable=False)
    weekend_quota_minutes = Column(Integer, default=180, nullable=False)
    bonus_minutes_today = Column(Integer, default=0, nullable=False)
    is_emergency_locked = Column(Boolean, default=False, nullable=False)
    blocked_hours_json = Column(JSON, default=dict)
    app_blacklist_json = Column(JSON, default=list)
    app_blacklist_sha256_json = Column(JSON, default=list)
    app_whitelist_json = Column(JSON, default=list)
    app_group_budgets_json = Column(JSON, default=dict)
    dns_blacklist_json = Column(JSON, default=list)
    web_filter_json = Column(JSON, default=dict)
    safe_search_enabled = Column(Boolean, default=True, nullable=False)
    updated_at = Column(DateTime, default=datetime.utcnow, onupdate=datetime.utcnow)
