"""Authentication & TOTP MFA REST API endpoints."""

from flask import Blueprint, jsonify, request

from backend.auth.service import AuthService, decode_token
from backend.config import ROLE_POLICIES, SELF_REGISTER_ROLES
from backend.extensions import db_session, rate_limiter
from backend.models.identity import Role, User, utcnow
from backend.models.telemetry import UserSession
from backend.utils.validation import (
    extract_request_context,
    validate_email,
    validate_full_name,
    validate_registration_password,
    validate_totp_code,
    validate_username,
)

auth_bp = Blueprint("auth", __name__, url_prefix="/api/auth")


def _extract_bearer_token() -> str:
    header = request.headers.get("Authorization", "")
    if header.startswith("Bearer "):
        return header[7:].strip()
    return ""


@auth_bp.get("/roles")
def list_public_roles():
    """Return allowed roles for anonymous 'Request Access' registration."""
    with db_session() as db:
        roles = (
            db.query(Role)
            .filter(Role.name.in_(SELF_REGISTER_ROLES))
            .order_by(Role.name.asc())
            .all()
        )
        return jsonify(
            {
                "roles": [
                    {
                        "id": r.id,
                        "name": r.name,
                        "label": ROLE_POLICIES.get(r.name, {}).get(
                            "label", r.name.replace("_", " ").title()
                        ),
                        "description": r.description,
                    }
                    for r in roles
                ]
            }
        ), 200


@auth_bp.post("/register")
def register():
    """Public self-registration ('Request Access') creating a PENDING user."""
    body = request.get_json(silent=True) or {}
    context = extract_request_context(request, body)

    allowed_ip, _ = rate_limiter.is_allowed(
        f"register:ip:{context['ip_address']}", limit=20, window_seconds=300
    )
    if not allowed_ip:
        return jsonify({"error": "Too many access requests. Please try again later."}), 429

    ok_name, full_name_or_err = validate_full_name(body.get("full_name", ""))
    if not ok_name:
        return jsonify({"error": full_name_or_err}), 400

    ok_user, username_or_err = validate_username(body.get("username", ""))
    if not ok_user:
        return jsonify({"error": username_or_err}), 400

    ok_email, email_or_err = validate_email(body.get("email", ""))
    if not ok_email:
        return jsonify({"error": email_or_err}), 400

    ok_pw, password_or_err = validate_registration_password(body.get("password", ""))
    if not ok_pw:
        return jsonify({"error": password_or_err}), 400

    confirm_password = body.get("confirm_password", "")
    if not isinstance(confirm_password, str) or confirm_password != password_or_err:
        return jsonify({"error": "Password and confirm password do not match."}), 400

    requested_role = str(body.get("requested_role", "")).strip().lower()
    if not requested_role:
        return jsonify({"error": "Requested role is required."}), 400

    with db_session() as db:
        result, status = AuthService.register_user(
            db,
            full_name=full_name_or_err,
            username=username_or_err,
            email=email_or_err,
            password=password_or_err,
            requested_role=requested_role,
            context=context,
        )
        return jsonify(result), status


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
