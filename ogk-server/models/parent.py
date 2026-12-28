from datetime import datetime

from core.database import Base
from sqlalchemy import Column, DateTime, Integer, String


class Parent(Base):
    __tablename__ = "parents"

    id = Column(Integer, primary_key=True, index=True)
    username = Column(String(64), unique=True, index=True, nullable=False)
    password_hash = Column(String(256), nullable=False)
    full_name = Column(String(128), nullable=False)
    created_at = Column(DateTime, default=datetime.utcnow)
