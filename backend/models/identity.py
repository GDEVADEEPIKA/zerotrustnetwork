"""Identity, RBAC, MFA, and Device ORM models."""

from datetime import datetime, timezone
from sqlalchemy import (
    Boolean,
    Column,
    DateTime,
    Float,
    ForeignKey,
    Integer,
    String,
    Text,
    UniqueConstraint,
)
from sqlalchemy.orm import relationship

from backend.extensions import Base


def utcnow() -> datetime:
    return datetime.now(timezone.utc).replace(tzinfo=None)


class Role(Base):
    __tablename__ = "roles"

    id = Column(Integer, primary_key=True, autoincrement=True)
    name = Column(String(50), nullable=False, unique=True)
    description = Column(String(255), nullable=False, default="")
    created_at = Column(DateTime, nullable=False, default=utcnow)

    permissions = relationship(
        "Permission",
        secondary="role_permissions",
        back_populates="roles",
        lazy="joined",
    )
    users = relationship("User", back_populates="role", foreign_keys="User.role_id")


class Permission(Base):
    __tablename__ = "permissions"

    id = Column(Integer, primary_key=True, autoincrement=True)
    code = Column(String(100), nullable=False, unique=True)
    description = Column(String(255), nullable=False, default="")
    created_at = Column(DateTime, nullable=False, default=utcnow)

    roles = relationship(
        "Role",
        secondary="role_permissions",
        back_populates="permissions",
    )


class RolePermission(Base):
    __tablename__ = "role_permissions"

    role_id = Column(Integer, ForeignKey("roles.id", ondelete="CASCADE"), primary_key=True)
    permission_id = Column(
        Integer, ForeignKey("permissions.id", ondelete="CASCADE"), primary_key=True
    )


class User(Base):
    __tablename__ = "users"

    id = Column(Integer, primary_key=True, autoincrement=True)
    username = Column(String(80), nullable=False, unique=True, index=True)
    email = Column(String(160), nullable=False, unique=True)
    password_hash = Column(String(255), nullable=False)
    role_id = Column(Integer, ForeignKey("roles.id"), nullable=False)
    is_active = Column(Boolean, nullable=False, default=True)
    is_locked = Column(Boolean, nullable=False, default=False)
    failed_attempts = Column(Integer, nullable=False, default=0)
    locked_until = Column(DateTime, nullable=True)
    normal_hours_start = Column(Integer, nullable=False, default=8)
    normal_hours_end = Column(Integer, nullable=False, default=19)
    baseline_ip = Column(String(64), nullable=False, default="127.0.0.1")
    baseline_country = Column(String(64), nullable=False, default="IN")
    baseline_lat = Column(Float, nullable=False, default=12.9716)
    baseline_lon = Column(Float, nullable=False, default=77.5946)
    created_at = Column(DateTime, nullable=False, default=utcnow)

    # Registration and approval
    full_name = Column(String(160), nullable=False, default="")
    status = Column(String(16), nullable=False, default="APPROVED")  # PENDING/APPROVED/REJECTED/REVOKED
    requested_role_id = Column(Integer, ForeignKey("roles.id"), nullable=True)
    registered_ip = Column(String(64), nullable=False, default="127.0.0.1")
    last_seen_ip = Column(String(64), nullable=True)
    reviewed_by = Column(String(80), nullable=True)
    reviewed_at = Column(DateTime, nullable=True)
    rejection_reason = Column(String(255), nullable=True)
    # Lasting score: only goes down, only an admin can change it
    trust_score = Column(Integer, nullable=False, default=100)

    role = relationship("Role", back_populates="users", lazy="joined", foreign_keys=[role_id])
    requested_role = relationship("Role", foreign_keys=[requested_role_id])
    mfa_secret = relationship(
        "MfaSecret",
        back_populates="user",
        uselist=False,
        cascade="all, delete-orphan",
    )
    devices = relationship("Device", back_populates="user", cascade="all, delete-orphan")


class MfaSecret(Base):
    __tablename__ = "mfa_secrets"

    id = Column(Integer, primary_key=True, autoincrement=True)
    user_id = Column(
        Integer, ForeignKey("users.id", ondelete="CASCADE"), nullable=False, unique=True
    )
    encrypted_secret = Column(Text, nullable=False)
    is_enrolled = Column(Boolean, nullable=False, default=False)
    last_used_step = Column(Integer, nullable=False, default=0)
    enrolled_at = Column(DateTime, nullable=True)
    created_at = Column(DateTime, nullable=False, default=utcnow)

    user = relationship("User", back_populates="mfa_secret")


class Device(Base):
    __tablename__ = "devices"
    __table_args__ = (
        UniqueConstraint("user_id", "fingerprint_hash", name="uq_user_fingerprint"),
    )

    id = Column(Integer, primary_key=True, autoincrement=True)
    user_id = Column(Integer, ForeignKey("users.id", ondelete="CASCADE"), nullable=False)
    fingerprint_hash = Column(String(128), nullable=False, index=True)
    device_name = Column(String(120), nullable=False)
    os_info = Column(String(120), nullable=False, default="Unknown OS")
    is_trusted = Column(Boolean, nullable=False, default=True)
    is_revoked = Column(Boolean, nullable=False, default=False)
    last_seen_at = Column(DateTime, nullable=True)
    created_at = Column(DateTime, nullable=False, default=utcnow)

    user = relationship("User", back_populates="devices")
