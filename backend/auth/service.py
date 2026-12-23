"""Authentication Service: bcrypt passwords, lockout, JWT + server-side sessions, TOTP MFA."""

from datetime import datetime, timedelta, timezone
from typing import Any, Dict, Optional, Tuple
import uuid

import bcrypt
import jwt
from sqlalchemy.orm import Session

from backend.audit.logger import AuditService
from backend.auth.totp import (
    build_provisioning_uri,
    decrypt_totp_secret,
    encrypt_totp_secret,
    generate_qr_data_uri,
    generate_totp_secret,
    verify_totp_with_replay_check,
)
from backend.config import Config, SELF_REGISTER_ROLES
from backend.models.identity import Device, MfaSecret, Role, User, utcnow
from backend.models.telemetry import ContextEvent, UserSession


def hash_password(plain_password: str) -> str:
    salt = bcrypt.gensalt(rounds=12)
    return bcrypt.hashpw(plain_password.encode("utf-8"), salt).decode("utf-8")


def verify_password(plain_password: str, password_hash: str) -> bool:
    try:
        return bcrypt.checkpw(
            plain_password.encode("utf-8"), password_hash.encode("utf-8")
        )
    except ValueError:
        return False


def create_pre_auth_token(user: User) -> str:
    now = datetime.now(timezone.utc)
    payload = {
        "sub": str(user.id),
        "username": user.username,
        "stage": "mfa_pending",
        "jti": str(uuid.uuid4()),
        "iat": int(now.timestamp()),
        "exp": int((now + timedelta(minutes=Config.JWT_PREAUTH_EXPIRES_MINUTES)).timestamp()),
    }
    return jwt.encode(payload, Config.JWT_SECRET_KEY, algorithm=Config.JWT_ALGORITHM)


def create_access_token(user: User, session_id: str, jti: str) -> str:
    now = datetime.now(timezone.utc)
    payload = {
        "sub": str(user.id),
        "username": user.username,
        "role": user.role.name if user.role else "employee",
        "session_id": session_id,
        "jti": jti,
        "stage": "authenticated",
        "iat": int(now.timestamp()),
        "exp": int((now + timedelta(minutes=Config.JWT_ACCESS_EXPIRES_MINUTES)).timestamp()),
    }
    return jwt.encode(payload, Config.JWT_SECRET_KEY, algorithm=Config.JWT_ALGORITHM)


def decode_token(token: str) -> Tuple[Optional[Dict[str, Any]], Optional[str]]:
    try:
        payload = jwt.decode(
            token, Config.JWT_SECRET_KEY, algorithms=[Config.JWT_ALGORITHM]
        )
        return payload, None
    except jwt.ExpiredSignatureError:
        return None, "Token expired."
    except jwt.InvalidTokenError:
        return None, "Invalid token."


class AuthService:
    """Core authentication, lockout, TOTP enrollment/verification, and session creation."""

    @staticmethod
    def _is_user_locked(user: User) -> bool:
        if user.is_locked:
            return True
        if user.locked_until and user.locked_until > utcnow():
            return True
        return False

    @staticmethod
    def _record_failed_attempt(
        db: Session,
        user: Optional[User],
        username: str,
        ip_address: str,
        event_type: str,
        reason: str,
        is_replay: bool = False,
    ) -> bool:
        """Increment failed attempts and lock account at MAX_FAILED_ATTEMPTS."""
        locked_now = False
        if user is not None:
            user.failed_attempts = (user.failed_attempts or 0) + 1
            if user.failed_attempts >= Config.MAX_FAILED_ATTEMPTS:
                user.is_locked = True
                user.locked_until = utcnow() + timedelta(
                    minutes=Config.LOCKOUT_DURATION_MINUTES
                )
                locked_now = True
                AuditService.log_security_event(
                    db,
                    severity="HIGH",
                    event_type="ACCOUNT_LOCKED",
                    user_id=user.id,
                    ip_address=ip_address,
                    description=(
                        f"User '{user.username}' locked after {user.failed_attempts} failed attempts."
                    ),
                )

        if is_replay:
            AuditService.log_security_event(
                db,
                severity="HIGH",
                event_type="TOTP_REPLAY",
                user_id=user.id if user else None,
                ip_address=ip_address,
                description=f"TOTP replay attempt detected for '{username}'.",
            )

        AuditService.log_event(
            db,
            event_type=event_type,
            decision="DENY",
            username=username,
            user_id=user.id if user else None,
            ip_address=ip_address,
            reason=reason,
            metadata={"locked_now": locked_now, "is_replay": is_replay},
        )
        return locked_now

    @staticmethod
    def register_user(
        db: Session,
        *,
        full_name: str,
        username: str,
        email: str,
        password: str,
        requested_role: str,
        context: Dict[str, Any],
    ) -> Tuple[Dict[str, Any], int]:
        """Create a PENDING user access request awaiting administrator approval."""
        ip_address = context.get("ip_address", "")
        if requested_role not in SELF_REGISTER_ROLES:
            return {
                "error": f"Role '{requested_role}' is not allowed for self-registration.",
                "allowed_roles": SELF_REGISTER_ROLES,
            }, 400

        if db.query(User).filter(User.username == username).first():
            return {"error": "Username is already taken."}, 409
        if db.query(User).filter(User.email == email).first():
            return {"error": "Email address is already registered."}, 409

        role = db.query(Role).filter(Role.name == requested_role).first()
        if not role:
            return {"error": f"Role '{requested_role}' does not exist."}, 400

        user = User(
            username=username,
            email=email,
            full_name=full_name,
            password_hash=hash_password(password),
            role_id=role.id,
            requested_role_id=role.id,
            status="PENDING",
            registered_ip=ip_address[:64],
            is_active=False,
            is_locked=False,
            failed_attempts=0,
            normal_hours_start=8,
            normal_hours_end=20,
            baseline_ip=ip_address[:64] or "127.0.0.1",
        )
        db.add(user)
        db.flush()

        AuditService.log_event(
            db,
            event_type="USER_REGISTER_REQUEST",
            decision="STEP-UP",
            username=username,
            user_id=user.id,
            ip_address=ip_address,
            reason=f"Access request submitted for '{full_name}' ({email}) requesting role '{requested_role}'.",
            metadata={"requested_role": requested_role, "full_name": full_name, "email": email},
        )
        AuditService.log_security_event(
            db,
            severity="HIGH",
            event_type="USER_ACCESS_REQUEST",
            user_id=user.id,
            ip_address=ip_address,
            description=(
                f"New access request from {full_name} ({username}, {email}) "
                f"for role '{requested_role}'. Approval required."
            ),
        )
        return {
            "message": "Access request submitted. An administrator must approve your account before you can sign in.",
            "status": "PENDING",
            "user": AuthService.serialize_user(user),
        }, 201

    @staticmethod
    def login_password_step(
        db: Session, username: str, password: str, context: Dict[str, Any]
    ) -> Tuple[Dict[str, Any], int]:
        user = db.query(User).filter(User.username == username).first()
        ip_address = context.get("ip_address", "")

        if not user:
            AuditService.log_event(
                db,
                event_type="LOGIN_FAILED",
                decision="DENY",
                username=username,
                ip_address=ip_address,
                reason="Invalid credentials (unknown user).",
            )
            return {"error": "Invalid username or password."}, 401

        user_status = (user.status or "APPROVED").upper()
        if user_status == "PENDING":
            AuditService.log_event(
                db,
                event_type="LOGIN_BLOCKED_PENDING",
                decision="DENY",
                username=user.username,
                user_id=user.id,
                ip_address=ip_address,
                reason="Login blocked: account is still PENDING admin approval.",
            )
            return {
                "error": "Your access request is still PENDING administrator approval.",
                "status": "PENDING",
            }, 403
        if user_status == "REJECTED":
            reason = user.rejection_reason or "Request rejected by administrator."
            AuditService.log_event(
                db,
                event_type="LOGIN_BLOCKED_REJECTED",
                decision="DENY",
                username=user.username,
                user_id=user.id,
                ip_address=ip_address,
                reason=f"Login blocked: account REJECTED ({reason}).",
            )
            return {
                "error": f"Your access request was REJECTED: {reason}",
                "status": "REJECTED",
            }, 403
        if user_status == "REVOKED":
            reason = user.rejection_reason or "Access revoked by administrator."
            AuditService.log_event(
                db,
                event_type="LOGIN_BLOCKED_REVOKED",
                decision="DENY",
                username=user.username,
                user_id=user.id,
                ip_address=ip_address,
                reason=f"Login blocked: account REVOKED ({reason}).",
            )
            return {
                "error": f"Your account access has been REVOKED: {reason}",
                "status": "REVOKED",
            }, 403

        if not user.is_active:
            AuditService.log_event(
                db,
                event_type="LOGIN_FAILED",
                decision="DENY",
                username=username,
                user_id=user.id,
                ip_address=ip_address,
                reason="Inactive account.",
            )
            return {"error": "Invalid username or password."}, 401

        if AuthService._is_user_locked(user):
            AuditService.log_event(
                db,
                event_type="LOGIN_BLOCKED_LOCKED",
                decision="DENY",
                username=user.username,
                user_id=user.id,
                ip_address=ip_address,
                reason="Account is locked. Admin unlock required.",
            )
            return {
                "error": "Account is locked due to repeated failed attempts. Contact an administrator.",
                "locked": True,
            }, 423

        if not verify_password(password, user.password_hash):
            locked_now = AuthService._record_failed_attempt(
                db,
                user,
                user.username,
                ip_address,
                event_type="LOGIN_FAILED",
                reason="Invalid password.",
            )
            if locked_now:
                return {
                    "error": "Account locked after 5 failed attempts. Contact an administrator.",
                    "locked": True,
                }, 423
            return {"error": "Invalid username or password."}, 401

        # Password verified -> reset failed counter and issue MFA pre-auth token
        user.failed_attempts = 0
        pre_auth_token = create_pre_auth_token(user)

        mfa_record = db.query(MfaSecret).filter(MfaSecret.user_id == user.id).first()
        mfa_enrolled = bool(mfa_record and mfa_record.is_enrolled)

        AuditService.log_event(
            db,
            event_type="LOGIN_PASSWORD_OK",
            decision="STEP_UP",
            username=user.username,
            user_id=user.id,
            ip_address=ip_address,
            reason="Password verified; awaiting TOTP verification.",
            metadata={"mfa_enrolled": mfa_enrolled},
        )

        response: Dict[str, Any] = {
            "status": "MFA_REQUIRED",
            "pre_auth_token": pre_auth_token,
            "mfa_enrolled": mfa_enrolled,
            "username": user.username,
            "role": user.role.name if user.role else "employee",
        }
        # QR / manual key: only until enrolled, unless ALWAYS_SHOW_TOTP_QR=true (demo mode).
        if not mfa_enrolled or Config.ALWAYS_SHOW_TOTP_QR:
            response["enrollment"] = AuthService.prepare_totp_enrollment(
                db, user, always_show=Config.ALWAYS_SHOW_TOTP_QR
            )

        return response, 200

    @staticmethod
    def prepare_totp_enrollment(
        db: Session, user: User, always_show: bool = False
    ) -> Dict[str, Any]:
        """Return or create an encrypted TOTP secret and QR code for first-time enrollment."""
        mfa_record = db.query(MfaSecret).filter(MfaSecret.user_id == user.id).first()
        if mfa_record and mfa_record.is_enrolled and not always_show:
            return {"already_enrolled": True}

        if mfa_record:
            raw_secret = decrypt_totp_secret(mfa_record.encrypted_secret)
        else:
            raw_secret = generate_totp_secret()
            mfa_record = MfaSecret(
                user_id=user.id,
                encrypted_secret=encrypt_totp_secret(raw_secret),
                is_enrolled=False,
                last_used_step=0,
            )
            db.add(mfa_record)
            db.flush()

        uri = build_provisioning_uri(raw_secret, user.username)
        qr_data_uri = generate_qr_data_uri(uri)
        return {
            "already_enrolled": False,
            "qr_code_data_uri": qr_data_uri,
            "provisioning_uri": uri,
            "manual_key": raw_secret,
        }

    @staticmethod
    def verify_totp_and_issue_session(
        db: Session,
        pre_auth_token: str,
        totp_code: str,
        context: Dict[str, Any],
    ) -> Tuple[Dict[str, Any], int]:
        payload, err = decode_token(pre_auth_token)
        if err or not payload or payload.get("stage") != "mfa_pending":
            return {"error": err or "Invalid pre-authentication token."}, 401

        user_id = int(payload["sub"])
        user = db.query(User).filter(User.id == user_id).first()
        ip_address = context.get("ip_address", "")

        if not user or not user.is_active or (user.status or "APPROVED").upper() != "APPROVED":
            return {"error": "User not found, inactive, or not approved."}, 401

        if AuthService._is_user_locked(user):
            return {
                "error": "Account is locked. Contact an administrator.",
                "locked": True,
            }, 423

        mfa_record = db.query(MfaSecret).filter(MfaSecret.user_id == user.id).first()
        if not mfa_record:
            return {"error": "MFA secret not initialized. Enroll TOTP first."}, 400

        raw_secret = decrypt_totp_secret(mfa_record.encrypted_secret)
        is_valid, is_replay, matched_step = verify_totp_with_replay_check(
            raw_secret, totp_code, mfa_record.last_used_step
        )

        if not is_valid:
            reason = (
                "TOTP code replay detected. Wait for the next 30-second code."
                if is_replay
                else "Invalid TOTP verification code."
            )
            locked_now = AuthService._record_failed_attempt(
                db,
                user,
                user.username,
                ip_address,
                event_type="TOTP_FAILED",
                reason=reason,
                is_replay=is_replay,
            )
            if locked_now:
                return {
                    "error": "Account locked after 5 failed attempts.",
                    "locked": True,
                }, 423
            return {"error": reason, "replay_detected": is_replay}, 401

        # TOTP passed
        if not mfa_record.is_enrolled:
            mfa_record.is_enrolled = True
            mfa_record.enrolled_at = utcnow()
        mfa_record.last_used_step = matched_step or mfa_record.last_used_step
        user.failed_attempts = 0

        # Resolve device registration
        device_fp = context.get("device_fingerprint", "unknown-device")
        device = (
            db.query(Device)
            .filter(
                Device.user_id == user.id,
                Device.fingerprint_hash == device_fp,
                Device.is_revoked.is_(False),
            )
            .first()
        )
        if device:
            device.last_seen_at = utcnow()

        # Create server-side session record
        session_id = str(uuid.uuid4())
        jti = str(uuid.uuid4())
        now = utcnow()
        user_session = UserSession(
            id=session_id,
            user_id=user.id,
            jti=jti,
            device_id=device.id if (device and device.is_trusted) else None,
            device_fingerprint=device_fp,
            ip_address=ip_address,
            geo_country=context.get("geo_country", "IN"),
            geo_lat=context.get("geo_lat", 12.9716),
            geo_lon=context.get("geo_lon", 77.5946),
            status="ACTIVE",
            current_trust_score=100,
            step_up_verified_at=None,
            created_at=now,
            last_activity_at=now,
            expires_at=now + timedelta(minutes=Config.JWT_ACCESS_EXPIRES_MINUTES),
        )
        db.add(user_session)
        db.flush()

        # Record context event
        db.add(
            ContextEvent(
                session_id=session_id,
                user_id=user.id,
                event_type="LOGIN",
                ip_address=ip_address,
                geo_country=context.get("geo_country", "IN"),
                geo_lat=context.get("geo_lat", 12.9716),
                geo_lon=context.get("geo_lon", 77.5946),
                device_fingerprint=device_fp,
                request_path=context.get("request_path", "/api/auth/totp/verify"),
            )
        )

        # Evaluate initial trust score if TrustEngine is available
        initial_trust = {"score": 100, "factors": [], "decision": "ALLOW"}
        try:
            from backend.trust_engine.calculator import TrustEngine

            trust_res = TrustEngine.evaluate_session(
                db, user=user, session=user_session, context=context, trigger_source="LOGIN"
            )
            initial_trust = trust_res
        except ImportError:
            pass

        access_token = create_access_token(user, session_id=session_id, jti=jti)

        AuditService.log_event(
            db,
            event_type="LOGIN_SUCCESS",
            decision="ALLOW",
            username=user.username,
            user_id=user.id,
            session_id=session_id,
            trust_score_before=100,
            trust_score_after=user_session.current_trust_score,
            ip_address=ip_address,
            reason="Authenticated via password + TOTP MFA.",
            metadata={"device_trusted": bool(device and device.is_trusted)},
        )

        return {
            "access_token": access_token,
            "token_type": "Bearer",
            "expires_in": Config.JWT_ACCESS_EXPIRES_MINUTES * 60,
            "session": {
                "id": user_session.id,
                "status": user_session.status,
                "trust_score": user_session.current_trust_score,
                "device_fingerprint": user_session.device_fingerprint,
                "ip_address": user_session.ip_address,
            },
            "trust": initial_trust,
            "user": AuthService.serialize_user(user),
        }, 200

    @staticmethod
    def verify_step_up(
        db: Session,
        user: User,
        user_session: UserSession,
        totp_code: str,
        context: Dict[str, Any],
    ) -> Tuple[Dict[str, Any], int]:
        ip_address = context.get("ip_address", "")
        if user_session.status == "TERMINATED":
            return {"error": "Session has been terminated. Please log in again."}, 401

        mfa_record = db.query(MfaSecret).filter(MfaSecret.user_id == user.id).first()
        if not mfa_record or not mfa_record.is_enrolled:
            return {"error": "TOTP MFA is not enrolled for this user."}, 400

        raw_secret = decrypt_totp_secret(mfa_record.encrypted_secret)
        is_valid, is_replay, matched_step = verify_totp_with_replay_check(
            raw_secret, totp_code, mfa_record.last_used_step
        )
        if not is_valid:
            reason = (
                "TOTP replay detected during step-up verification."
                if is_replay
                else "Invalid TOTP code during step-up verification."
            )
            locked_now = AuthService._record_failed_attempt(
                db,
                user,
                user.username,
                ip_address,
                event_type="STEP_UP_FAILED",
                reason=reason,
                is_replay=is_replay,
            )
            return {"error": reason, "locked": locked_now, "replay_detected": is_replay}, (
                423 if locked_now else 401
            )

        mfa_record.last_used_step = matched_step or mfa_record.last_used_step
        user.failed_attempts = 0
        user_session.step_up_verified_at = utcnow()
        user_session.last_activity_at = utcnow()
        if user_session.status in ("STEP_UP_REQUIRED", "RESTRICTED"):
            user_session.status = "ACTIVE"

        AuditService.log_event(
            db,
            event_type="STEP_UP_VERIFIED",
            decision="ALLOW",
            username=user.username,
            user_id=user.id,
            session_id=user_session.id,
            trust_score_before=user_session.current_trust_score,
            trust_score_after=user_session.current_trust_score,
            ip_address=ip_address,
            reason="Fresh TOTP step-up verification succeeded.",
        )

        return {
            "verified": True,
            "session_status": user_session.status,
            "step_up_verified_at": user_session.step_up_verified_at.isoformat() + "Z",
        }, 200

    @staticmethod
    def terminate_session(
        db: Session, user_session: UserSession, reason: str, actor_username: str
    ) -> None:
        if user_session.status != "TERMINATED":
            user_session.status = "TERMINATED"
            user_session.termination_reason = reason[:255]
            AuditService.log_event(
                db,
                event_type="SESSION_TERMINATED",
                decision="DENY",
                username=actor_username,
                user_id=user_session.user_id,
                session_id=user_session.id,
                trust_score_before=user_session.current_trust_score,
                trust_score_after=user_session.current_trust_score,
                ip_address=user_session.ip_address,
                reason=reason,
            )

    @staticmethod
    def serialize_user(user: User) -> Dict[str, Any]:
        perms = [p.code for p in (user.role.permissions if user.role else [])]
        return {
            "id": user.id,
            "username": user.username,
            "email": user.email,
            "full_name": user.full_name or user.username,
            "role": user.role.name if user.role else "employee",
            "requested_role": user.requested_role.name if user.requested_role else None,
            "status": (user.status or "APPROVED").upper(),
            "registered_ip": user.registered_ip,
            "reviewed_at": user.reviewed_at.isoformat() + "Z" if user.reviewed_at else None,
            "rejection_reason": user.rejection_reason,
            "permissions": sorted(perms),
            "is_active": user.is_active,
            "is_locked": user.is_locked,
            "normal_hours_start": user.normal_hours_start,
            "normal_hours_end": user.normal_hours_end,
            "baseline_ip": user.baseline_ip,
            "baseline_country": user.baseline_country,
        }
