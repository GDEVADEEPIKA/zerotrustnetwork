"""Policy and Protected Resource ORM models."""

from sqlalchemy import Boolean, Column, DateTime, Integer, JSON, String, Text

from backend.extensions import Base
from backend.models.identity import utcnow


class Policy(Base):
    __tablename__ = "policies"

    id = Column(Integer, primary_key=True, autoincrement=True)
    name = Column(String(120), nullable=False, unique=True)
    description = Column(String(255), nullable=False, default="")
    effect = Column(String(16), nullable=False, default="ALLOW")
    priority = Column(Integer, nullable=False, default=100)
    rules_json = Column(JSON, nullable=False, default=dict)
    is_active = Column(Boolean, nullable=False, default=True)
    updated_at = Column(DateTime, nullable=False, default=utcnow, onupdate=utcnow)
    created_at = Column(DateTime, nullable=False, default=utcnow)


class Resource(Base):
    __tablename__ = "resources"

    id = Column(Integer, primary_key=True, autoincrement=True)
    name = Column(String(140), nullable=False)
    slug = Column(String(100), nullable=False, unique=True, index=True)
    category = Column(String(60), nullable=False)
    required_permission = Column(String(100), nullable=False)
    sensitivity_level = Column(String(20), nullable=False, default="LOW")
    min_trust_offset = Column(Integer, nullable=False, default=0)
    description = Column(String(255), nullable=False, default="")
    department = Column(String(50), nullable=False, default="")
    required_trust_score = Column(Integer, nullable=False, default=70)
    content_preview = Column(Text, nullable=False, default="")
    is_active = Column(Boolean, nullable=False, default=True)
    created_at = Column(DateTime, nullable=False, default=utcnow)
