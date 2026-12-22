"""Session, Context Telemetry, Trust History, Audit Log, and Security Event ORM models."""

from sqlalchemy import (
    BigInteger,
    Boolean,
    Column,
    DateTime,
    Float,
    ForeignKey,
    Integer,
    JSON,
    String,
)
from sqlalchemy.orm import relationship

from backend.extensions import Base
from backend.models.identity import utcnow

AutoBigInt = BigInteger().with_variant(Integer, "sqlite")


class UserSession(Base):
    __tablename__ = "sessions"

    id = Column(String(64), primary_key=True)
    user_id = Column(
        Integer, ForeignKey("users.id", ondelete="CASCADE"), nullable=False, index=True
    )
    jti = Column(String(64), nullable=False, unique=True, index=True)
    device_id = Column(Integer, ForeignKey("devices.id", ondelete="SET NULL"), nullable=True)
    device_fingerprint = Column(String(128), nullable=False)
    ip_address = Column(String(64), nullable=False)
    geo_country = Column(String(64), nullable=False, default="IN")
    geo_lat = Column(Float, nullable=False, default=12.9716)
    geo_lon = Column(Float, nullable=False, default=77.5946)
    status = Column(String(32), nullable=False, default="ACTIVE")
    current_trust_score = Column(Integer, nullable=False, default=100)
    step_up_verified_at = Column(DateTime, nullable=True)
    last_totp_verified_at = Column(DateTime, nullable=True)
    created_at = Column(DateTime, nullable=False, default=utcnow)
    last_activity_at = Column(DateTime, nullable=False, default=utcnow)
    expires_at = Column(DateTime, nullable=False)
    termination_reason = Column(String(255), nullable=True)

    user = relationship("User")
    device = relationship("Device")


class ContextEvent(Base):
    __tablename__ = "context_events"

    id = Column(AutoBigInt, primary_key=True, autoincrement=True)
    session_id = Column(
        String(64), ForeignKey("sessions.id", ondelete="SET NULL"), nullable=True, index=True
    )
    user_id = Column(
        Integer, ForeignKey("users.id", ondelete="CASCADE"), nullable=False, index=True
    )
    event_type = Column(String(40), nullable=False)
    ip_address = Column(String(64), nullable=False)
    geo_country = Column(String(64), nullable=False, default="IN")
    geo_lat = Column(Float, nullable=False, default=12.9716)
    geo_lon = Column(Float, nullable=False, default=77.5946)
    device_fingerprint = Column(String(128), nullable=False)
    request_path = Column(String(255), nullable=False, default="")
    created_at = Column(DateTime, nullable=False, default=utcnow, index=True)


class TrustHistory(Base):
    __tablename__ = "trust_history"

    id = Column(AutoBigInt, primary_key=True, autoincrement=True)
    session_id = Column(
        String(64), ForeignKey("sessions.id", ondelete="CASCADE"), nullable=False, index=True
    )
    user_id = Column(
        Integer, ForeignKey("users.id", ondelete="CASCADE"), nullable=False, index=True
    )
    previous_score = Column(Integer, nullable=False)
    new_score = Column(Integer, nullable=False)
    decision = Column(String(24), nullable=False)
    factors_json = Column(JSON, nullable=False, default=list)
    trigger_source = Column(String(40), nullable=False, default="REQUEST")
    created_at = Column(DateTime, nullable=False, default=utcnow, index=True)


class AuditLog(Base):
    __tablename__ = "audit_logs"

    id = Column(AutoBigInt, primary_key=True, autoincrement=True)
    timestamp = Column(DateTime, nullable=False, default=utcnow, index=True)
    user_id = Column(Integer, ForeignKey("users.id", ondelete="SET NULL"), nullable=True)
    username = Column(String(80), nullable=False, default="anonymous", index=True)
    session_id = Column(String(64), nullable=True)
    event_type = Column(String(64), nullable=False)
    resource_slug = Column(String(100), nullable=True)
    decision = Column(String(24), nullable=False, index=True)
    trust_score_before = Column(Integer, nullable=True)
    trust_score_after = Column(Integer, nullable=True)
    trust_delta = Column(Integer, nullable=True)
    ip_address = Column(String(64), nullable=False, default="")
    reason = Column(String(500), nullable=False, default="")
    metadata_json = Column(JSON, nullable=True)


class SecurityEvent(Base):
    __tablename__ = "security_events"

    id = Column(AutoBigInt, primary_key=True, autoincrement=True)
    severity = Column(String(20), nullable=False, default="MEDIUM", index=True)
    event_type = Column(String(64), nullable=False)
    user_id = Column(Integer, ForeignKey("users.id", ondelete="SET NULL"), nullable=True)
    session_id = Column(String(64), nullable=True)
    ip_address = Column(String(64), nullable=False, default="")
    description = Column(String(500), nullable=False)
    resolved = Column(Boolean, nullable=False, default=False)
    created_at = Column(DateTime, nullable=False, default=utcnow, index=True)

    user = relationship("User")


class TrustScoreEvent(Base):
    """One row for every time a user's trust score changed."""

    __tablename__ = "trust_score_events"

    id = Column(AutoBigInt, primary_key=True, autoincrement=True)
    user_id = Column(
        Integer, ForeignKey("users.id", ondelete="CASCADE"), nullable=False, index=True
    )
    resource_slug = Column(String(100), nullable=True)
    event_type = Column(String(40), nullable=False)
    delta = Column(Integer, nullable=False)
    previous_score = Column(Integer, nullable=False)
    new_score = Column(Integer, nullable=False)
    reason = Column(String(500), nullable=False, default="")
    original_ip = Column(String(64), nullable=False, default="")
    attempted_ip = Column(String(64), nullable=False, default="")
    created_at = Column(DateTime, nullable=False, default=utcnow, index=True)

    user = relationship("User")
