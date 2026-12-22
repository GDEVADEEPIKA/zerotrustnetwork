"""Authentication & TOTP MFA REST API endpoints."""

from flask import Blueprint, jsonify, request

from backend.access_rules import DEPARTMENTS, PENDING
from backend.audit.logger import AuditService
from backend.auth.service import AuthService, decode_token, hash_password
from backend.extensions import db_session, rate_limiter
from backend.models.identity import Role, User, utcnow
from backend.models.telemetry import UserSession
from backend.utils.validation import (
    extract_request_context,
    validate_email,
    validate_password_strength,
    validate_totp_code,
    validate_username,
)

auth_bp = Blueprint("auth", __name__, url_prefix="/api/auth")


def _extract_bearer_token() -> str:
    header = request.headers.get("Authorization", "")
    if header.startswith("Bearer "):
        return header[7:].strip()
    return ""


def _network_ip() -> str:
    """The address the request really came from (never a value sent by the browser)."""
    return (request.remote_addr or "127.0.0.1")[:64]


@auth_bp.get("/client-ip")
def client_ip():
    return jsonify({"ip_address": _network_ip()}), 200


@auth_bp.post("/register")
def register():
    """New user asks for access. Nothing works until an admin approves."""
    body = request.get_json(silent=True) or {}
    ip_address = _network_ip()
    allowed, _ = rate_limiter.is_allowed(f"register:{ip_address}", limit=10, window_seconds=60)
    if not allowed:
        return jsonify({"error": "Too many requests. Please wait a minute."}), 429
    if "trust_score" in body:
        return jsonify({"error": "trust_score cannot be set."}), 400

    full_name = str(body.get("full_name", "")).strip()[:160]
    if len(full_name) < 2:
        return jsonify({"error": "Enter your full name."}), 400
    for check, key in (
        (validate_username, "username"),
        (validate_email, "email"),
        (validate_password_strength, "password"),
    ):
        ok, value_or_error = check(body.get(key, ""))
        if not ok:
            return jsonify({"error": value_or_error}), 400
    password = body["password"]
    if password != body.get("confirm_password"):
        return jsonify({"error": "The two passwords do not match."}), 400
    role_name = str(body.get("requested_role", ""))
    if role_name not in DEPARTMENTS:
        return jsonify({"error": "Choose IT, Financial or Technical Support."}), 400

    username = body["username"].strip()
    email = body["email"].strip().lower()
    with db_session() as db:
        if db.query(User).filter((User.username == username) | (User.email == email)).first():
            return jsonify({"error": "That username or email is already used."}), 409
        role = db.query(Role).filter(Role.name == role_name).first()
        user = User(
            username=username,
            email=email,
            full_name=full_name,
            password_hash=hash_password(password),
            role_id=role.id,
            requested_role_id=role.id,
            status=PENDING,
            is_active=False,
            registered_ip=ip_address,
            baseline_ip=ip_address,
        )
        db.add(user)
        db.flush()
        AuditService.log_event(
            db,
            event_type="REGISTRATION_REQUESTED",
            decision="STEP_UP",
            username=username,
            user_id=user.id,
            ip_address=ip_address,
            reason=f"Asked for {DEPARTMENTS[role_name]} access.",
        )
    return jsonify({"status": PENDING, "message": "Request sent. Wait for admin approval."}), 201


@auth_bp.post("/login")
def login():
    body = request.get_json(silent=True) or {}
    context = extract_request_context(request, body)

    ok, username_or_err = validate_username(body.get("username", ""))
    if not ok:
        return jsonify({"error": username_or_err}), 400

    password = body.get("password")
    if not isinstance(password, str) or not password:
        return jsonify({"error": "Password is required."}), 400

    # Rate limit by IP + username
    ip_key = f"login:ip:{context['ip_address']}"
    user_key = f"login:user:{username_or_err}"
    allowed_ip, _ = rate_limiter.is_allowed(ip_key, limit=25, window_seconds=60)
    allowed_user, _ = rate_limiter.is_allowed(user_key, limit=15, window_seconds=60)
    if not allowed_ip or not allowed_user:
        return jsonify({"error": "Too many login requests. Please slow down."}), 429

    with db_session() as db:
        result, status = AuthService.login_password_step(
            db, username_or_err, password, context
        )
        return jsonify(result), status


@auth_bp.post("/totp/enroll")
def totp_enroll():
    body = request.get_json(silent=True) or {}
    pre_auth_token = body.get("pre_auth_token", "")
    payload, err = decode_token(pre_auth_token)
    if err or not payload or payload.get("stage") != "mfa_pending":
        return jsonify({"error": err or "Invalid pre-authentication token."}), 401

    with db_session() as db:
        user = db.query(User).filter(User.id == int(payload["sub"])).first()
        if not user:
            return jsonify({"error": "User not found."}), 404
        enrol = AuthService.prepare_totp_enrollment(db, user)
        return jsonify(enrol), 200


@auth_bp.post("/totp/verify")
def totp_verify():
    body = request.get_json(silent=True) or {}
    context = extract_request_context(request, body)

    pre_auth_token = body.get("pre_auth_token", "")
    ok_code, code_or_err = validate_totp_code(body.get("code", ""))
    if not ok_code:
        return jsonify({"error": code_or_err}), 400

    allowed, _ = rate_limiter.is_allowed(
        f"totp:ip:{context['ip_address']}", limit=20, window_seconds=60
    )
    if not allowed:
        return jsonify({"error": "Too many MFA attempts. Please wait."}), 429

    with db_session() as db:
        result, status = AuthService.verify_totp_and_issue_session(
            db, pre_auth_token, code_or_err, context
        )
        return jsonify(result), status


@auth_bp.post("/step-up")
def step_up_verify():
    body = request.get_json(silent=True) or {}
    context = extract_request_context(request, body)
    token = _extract_bearer_token()
    if not token:
        return jsonify({"error": "Missing Bearer access token."}), 401

    payload, err = decode_token(token)
    if err or not payload or payload.get("stage") != "authenticated":
        return jsonify({"error": err or "Invalid access token."}), 401

    ok_code, code_or_err = validate_totp_code(body.get("code", ""))
    if not ok_code:
        return jsonify({"error": code_or_err}), 400

    with db_session() as db:
        user_session = (
            db.query(UserSession)
            .filter(UserSession.id == payload["session_id"])
            .first()
        )
        user = db.query(User).filter(User.id == int(payload["sub"])).first()
        if not user_session or not user:
            return jsonify({"error": "Session or user not found."}), 404
        if user_session.expires_at < utcnow():
            AuthService.terminate_session(db, user_session, "Session expired.", user.username)
            return jsonify({"error": "Session expired."}), 401

        result, status = AuthService.verify_step_up(
            db, user, user_session, code_or_err, context
        )
        return jsonify(result), status


@auth_bp.post("/logout")
def logout():
    token = _extract_bearer_token()
    if not token:
        return jsonify({"error": "Missing Bearer access token."}), 401

    payload, err = decode_token(token)
    if err or not payload or payload.get("stage") != "authenticated":
        return jsonify({"error": err or "Invalid access token."}), 401

    with db_session() as db:
        user_session = (
            db.query(UserSession)
            .filter(UserSession.id == payload["session_id"])
            .first()
        )
        if user_session:
            AuthService.terminate_session(
                db, user_session, "User logged out.", payload.get("username", "user")
            )
    return jsonify({"message": "Logged out and session revoked."}), 200


@auth_bp.get("/me")
def me():
    token = _extract_bearer_token()
    if not token:
        return jsonify({"error": "Missing Bearer access token."}), 401

    payload, err = decode_token(token)
    if err or not payload or payload.get("stage") != "authenticated":
        return jsonify({"error": err or "Invalid access token."}), 401

    with db_session() as db:
        user_session = (
            db.query(UserSession)
            .filter(UserSession.id == payload["session_id"])
            .first()
        )
        user = db.query(User).filter(User.id == int(payload["sub"])).first()
        if not user_session or not user:
            return jsonify({"error": "Session not found."}), 404
        if user_session.status == "TERMINATED" or user_session.expires_at < utcnow():
            return jsonify({"error": "Session terminated or expired."}), 401

        return jsonify(
            {
                "user": AuthService.serialize_user(user),
                "session": {
                    "id": user_session.id,
                    "status": user_session.status,
                    "trust_score": user_session.current_trust_score,
                    "ip_address": user_session.ip_address,
                    "geo_country": user_session.geo_country,
                    "device_fingerprint": user_session.device_fingerprint,
                    "last_activity_at": user_session.last_activity_at.isoformat() + "Z",
                    "expires_at": user_session.expires_at.isoformat() + "Z",
                },
            }
        ), 200
