"""Admin Management, Monitoring, Policies, Roles, and Thresholds API routes."""

import ipaddress

from flask import Blueprint, g, jsonify, request
from sqlalchemy import desc

from backend.access_rules import (
    ADMIN_ROLE,
    ALL_ROLES,
    APPROVED,
    DEPARTMENTS,
    PENDING,
    REJECTED,
    REVOKED,
    is_low_trust,
)
from backend.audit.logger import AuditService
from backend.auth.service import AuthService, hash_password
from backend.models.identity import Device, MfaSecret, Permission, Role, User, utcnow
from backend.models.policy import Policy, Resource
from backend.models.telemetry import (
    AuditLog,
    SecurityEvent,
    TrustHistory,
    TrustScoreEvent,
    UserSession,
)
from backend.pdp.service import default_pdp
from backend.pep.middleware import ztna_protect
from backend.trust_engine.user_score import (
    LOW_TRUST_ALERT,
    change_score,
    terminate_all_sessions,
)
from backend.utils.validation import (
    validate_email,
    validate_password_strength,
    validate_username,
)

admin_bp = Blueprint("admin", __name__, url_prefix="/api/admin")


def _log(event_type: str, reason: str) -> None:
    AuditService.log_event(
        g.db,
        event_type=event_type,
        decision="ALLOW",
        username=g.current_user.username,
        user_id=g.current_user.id,
        session_id=g.current_session.id,
        ip_address=g.request_context.get("ip_address", ""),
        reason=reason,
    )


def _serialize_user(u: User) -> dict:
    return {
        "id": u.id,
        "full_name": u.full_name or u.username,
        "username": u.username,
        "email": u.email,
        "role": u.role.name if u.role else "",
        "requested_role": u.requested_role.name if u.requested_role else None,
        "status": u.status,
        "rejection_reason": u.rejection_reason,
        "registered_ip": u.registered_ip,
        "last_seen_ip": u.last_seen_ip,
        "trust_score": u.trust_score,
        "low_trust": u.status == APPROVED and is_low_trust(u.trust_score),
        "is_active": u.is_active,
        "is_locked": u.is_locked,
        "failed_attempts": u.failed_attempts,
        "mfa_enrolled": bool(u.mfa_secret and u.mfa_secret.is_enrolled),
    }


def _find_user(user_id: int):
    return g.db.query(User).filter(User.id == user_id).first()


def _not_found():
    return jsonify({"error": "User not found."}), 404


def _is_self(target: User) -> bool:
    return target.id == g.current_user.id


@admin_bp.get("/overview")
@ztna_protect(required_permission="admin:manage")
def overview():
    db = g.db
    active_sessions = (
        db.query(UserSession)
        .filter(UserSession.status != "TERMINATED")
        .order_by(desc(UserSession.last_activity_at))
        .all()
    )
    unresolved_alerts = (
        db.query(SecurityEvent)
        .filter(SecurityEvent.resolved.is_(False))
        .order_by(desc(SecurityEvent.created_at))
        .limit(30)
        .all()
    )
    recent_trust = (
        db.query(TrustHistory)
        .order_by(desc(TrustHistory.created_at), desc(TrustHistory.id))
        .limit(30)
        .all()
    )

    scores = [s.current_trust_score for s in active_sessions]
    avg_trust = round(sum(scores) / len(scores), 1) if scores else 100.0
    locked_users = db.query(User).filter(User.is_locked.is_(True)).count()

    return jsonify(
        {
            "kpis": {
                "active_sessions": len(active_sessions),
                "average_trust_score": avg_trust,
                "unresolved_alerts": len(unresolved_alerts),
                "locked_accounts": locked_users,
            },
            "sessions": [
                {
                    "id": s.id,
                    "username": s.user.username if s.user else "unknown",
                    "role": s.user.role.name if (s.user and s.user.role) else "unknown",
                    "status": s.status,
                    "trust_score": s.current_trust_score,
                    "ip_address": s.ip_address,
                    "geo_country": s.geo_country,
                    "device_fingerprint": s.device_fingerprint,
                    "last_activity_at": s.last_activity_at.isoformat() + "Z",
                }
                for s in active_sessions
            ],
            "alerts": [
                {
                    "id": a.id,
                    "severity": a.severity,
                    "event_type": a.event_type,
                    "username": a.user.username if a.user else "unknown",
                    "ip_address": a.ip_address,
                    "description": a.description,
                    "resolved": a.resolved,
                    "created_at": a.created_at.isoformat() + "Z",
                }
                for a in unresolved_alerts
            ],
            "trust_trends": [
                {
                    "time": t.created_at.strftime("%H:%M:%S"),
                    "score": t.new_score,
                    "decision": t.decision,
                    "trigger_source": t.trigger_source,
                }
                for t in reversed(recent_trust)
            ],
        }
    ), 200


@admin_bp.post("/sessions/<session_id>/revoke")
@ztna_protect(required_permission="admin:manage")
def revoke_session(session_id: str):
    db = g.db
    target = db.query(UserSession).filter(UserSession.id == session_id).first()
    if not target:
        return jsonify({"error": "Session not found."}), 404
    AuthService.terminate_session(
        db,
        target,
        f"Revoked manually by admin '{g.current_user.username}'.",
        g.current_user.username,
    )
    return jsonify({"message": "Session revoked.", "session_id": session_id}), 200


@admin_bp.post("/alerts/<int:alert_id>/resolve")
@ztna_protect(required_permission="admin:manage")
def resolve_alert(alert_id: int):
    db = g.db
    alert = db.query(SecurityEvent).filter(SecurityEvent.id == alert_id).first()
    if not alert:
        return jsonify({"error": "Security alert not found."}), 404
    alert.resolved = True
    AuditService.log_event(
        db,
        event_type="ALERT_RESOLVED",
        decision="ALLOW",
        username=g.current_user.username,
        user_id=g.current_user.id,
        session_id=g.current_session.id,
        ip_address=g.request_context.get("ip_address", ""),
        reason=f"Resolved security alert #{alert_id} ({alert.event_type}).",
    )
    return jsonify({"message": "Alert resolved.", "id": alert_id}), 200


@admin_bp.get("/users")
@ztna_protect(required_permission="admin:manage")
def list_users():
    db = g.db
    users = db.query(User).order_by(User.id.asc()).all()
    return jsonify({"users": [_serialize_user(u) for u in users]}), 200


@admin_bp.post("/users")
@ztna_protect(required_permission="admin:manage")
def create_user():
    db = g.db
    body = request.get_json(silent=True) or {}
    ok_u, username = validate_username(body.get("username", ""))
    ok_e, email = validate_email(body.get("email", ""))
    ok_p, password = validate_password_strength(body.get("password", ""))
    if not ok_u:
        return jsonify({"error": username}), 400
    if not ok_e:
        return jsonify({"error": email}), 400
    if not ok_p:
        return jsonify({"error": password}), 400

    role_name = str(body.get("role", "")).strip().lower()
    role = db.query(Role).filter(Role.name == role_name).first()
    if role_name not in ALL_ROLES or not role:
        return jsonify({"error": "Choose a valid role."}), 400
    if db.query(User).filter((User.username == username) | (User.email == email)).first():
        return jsonify({"error": "Username or email already exists."}), 409

    registered_ip = str(body.get("registered_ip") or g.request_context["ip_address"])[:64]
    user = User(
        username=username,
        email=email,
        full_name=str(body.get("full_name") or username)[:160],
        password_hash=hash_password(password),
        role_id=role.id,
        status=APPROVED,
        registered_ip=registered_ip,
        baseline_ip=registered_ip,
        reviewed_by=g.current_user.username,
        reviewed_at=utcnow(),
    )
    db.add(user)
    db.flush()
    _log("ADMIN_USER_CREATED", f"Created user '{username}' with role '{role.name}'.")
    return jsonify({"message": "User created.", "id": user.id, "username": user.username}), 201


@admin_bp.post("/users/<int:user_id>/unlock")
@ztna_protect(required_permission="admin:manage")
def unlock_user(user_id: int):
    db = g.db
    target = db.query(User).filter(User.id == user_id).first()
    if not target:
        return jsonify({"error": "User not found."}), 404
    target.is_locked = False
    target.failed_attempts = 0
    target.locked_until = None
    AuditService.log_event(
        db,
        event_type="ADMIN_USER_UNLOCKED",
        decision="ALLOW",
        username=g.current_user.username,
        user_id=g.current_user.id,
        session_id=g.current_session.id,
        ip_address=g.request_context.get("ip_address", ""),
        reason=f"Unlocked user '{target.username}'.",
    )
    return jsonify({"message": f"User '{target.username}' unlocked."}), 200


@admin_bp.post("/users/<int:user_id>/reset-mfa")
@ztna_protect(required_permission="admin:manage")
def reset_user_mfa(user_id: int):
    db = g.db
    target = db.query(User).filter(User.id == user_id).first()
    if not target:
        return jsonify({"error": "User not found."}), 404
    mfa = db.query(MfaSecret).filter(MfaSecret.user_id == target.id).first()
    if mfa:
        mfa.is_enrolled = False
        mfa.last_used_step = 0
        mfa.enrolled_at = None
    AuditService.log_event(
        db,
        event_type="ADMIN_MFA_RESET",
        decision="ALLOW",
        username=g.current_user.username,
        user_id=g.current_user.id,
        session_id=g.current_session.id,
        ip_address=g.request_context.get("ip_address", ""),
        reason=f"Reset MFA enrollment for '{target.username}'.",
    )
    return jsonify({"message": f"MFA enrollment reset for '{target.username}'."}), 200


@admin_bp.get("/devices")
@ztna_protect(required_permission="admin:manage")
def list_devices():
    db = g.db
    devices = db.query(Device).order_by(Device.id.asc()).all()
    return jsonify(
        {
            "devices": [
                {
                    "id": d.id,
                    "user_id": d.user_id,
                    "username": d.user.username if d.user else "unknown",
                    "fingerprint_hash": d.fingerprint_hash,
                    "device_name": d.device_name,
                    "os_info": d.os_info,
                    "is_trusted": d.is_trusted,
                    "is_revoked": d.is_revoked,
                    "last_seen_at": d.last_seen_at.isoformat() + "Z" if d.last_seen_at else None,
                }
                for d in devices
            ]
        }
    ), 200


@admin_bp.post("/devices")
@ztna_protect(required_permission="admin:manage")
def register_device():
    db = g.db
    body = request.get_json(silent=True) or {}
    user_id = body.get("user_id")
    fp = str(body.get("fingerprint_hash", "")).strip()
    name = str(body.get("device_name", "")).strip()
    os_info = str(body.get("os_info", "Managed Endpoint")).strip()
    if not user_id or not fp or not name:
        return jsonify({"error": "user_id, fingerprint_hash, and device_name are required."}), 400

    target_user = db.query(User).filter(User.id == int(user_id)).first()
    if not target_user:
        return jsonify({"error": "User not found."}), 404

    existing = (
        db.query(Device)
        .filter(Device.user_id == target_user.id, Device.fingerprint_hash == fp)
        .first()
    )
    if existing:
        existing.device_name = name
        existing.os_info = os_info
        existing.is_trusted = True
        existing.is_revoked = False
        dev = existing
    else:
        dev = Device(
            user_id=target_user.id,
            fingerprint_hash=fp,
            device_name=name,
            os_info=os_info,
            is_trusted=True,
            is_revoked=False,
        )
        db.add(dev)
        db.flush()

    return jsonify({"message": "Device registered.", "id": dev.id}), 201


@admin_bp.patch("/devices/<int:device_id>")
@ztna_protect(required_permission="admin:manage")
def update_device(device_id: int):
    db = g.db
    dev = db.query(Device).filter(Device.id == device_id).first()
    if not dev:
        return jsonify({"error": "Device not found."}), 404
    body = request.get_json(silent=True) or {}
    if "is_trusted" in body:
        dev.is_trusted = bool(body["is_trusted"])
    if "is_revoked" in body:
        dev.is_revoked = bool(body["is_revoked"])
    return jsonify({"message": "Device updated.", "id": dev.id}), 200


@admin_bp.get("/roles")
@ztna_protect(required_permission="admin:manage")
def list_roles():
    db = g.db
    roles = default_pdp.list_roles(db)
    perms = [
        {"id": p.id, "code": p.code, "description": p.description}
        for p in db.query(Permission).order_by(Permission.code.asc()).all()
    ]
    return jsonify({"roles": roles, "permissions": perms}), 200


@admin_bp.put("/roles/<int:role_id>/permissions")
@ztna_protect(required_permission="admin:manage")
def update_role_permissions(role_id: int):
    db = g.db
    body = request.get_json(silent=True) or {}
    codes = body.get("permissions")
    if not isinstance(codes, list):
        return jsonify({"error": "'permissions' array is required."}), 400
    updated = default_pdp.set_role_permissions(db, role_id, [str(c) for c in codes])
    if not updated:
        return jsonify({"error": "Role not found."}), 404
    AuditService.log_event(
        db,
        event_type="ADMIN_RBAC_UPDATED",
        decision="ALLOW",
        username=g.current_user.username,
        user_id=g.current_user.id,
        session_id=g.current_session.id,
        ip_address=g.request_context.get("ip_address", ""),
        reason=f"Updated permissions for role '{updated['name']}'.",
    )
    return jsonify({"role": updated}), 200


@admin_bp.get("/policies")
@ztna_protect(required_permission="admin:manage")
def list_policies():
    db = g.db
    return jsonify(
        {
            "policies": default_pdp.list_policies(db),
            "thresholds": default_pdp.get_thresholds(db),
        }
    ), 200


@admin_bp.post("/policies")
@ztna_protect(required_permission="admin:manage")
def create_policy():
    db = g.db
    body = request.get_json(silent=True) or {}
    name = str(body.get("name", "")).strip()
    if not name or name.startswith("__"):
        return jsonify({"error": "Valid non-reserved policy name is required."}), 400
    if db.query(Policy).filter(Policy.name == name).first():
        return jsonify({"error": "Policy name already exists."}), 409
    rules = body.get("rules_json")
    if not isinstance(rules, dict):
        return jsonify({"error": "rules_json must be a JSON object."}), 400

    pol = Policy(
        name=name,
        description=str(body.get("description", "")).strip(),
        effect=str(body.get("effect", "ALLOW")).upper(),
        priority=int(body.get("priority", 100)),
        rules_json=rules,
        is_active=bool(body.get("is_active", True)),
    )
    db.add(pol)
    db.flush()
    return jsonify({"policy": default_pdp.serialize_policy(pol)}), 201


@admin_bp.put("/policies/<int:policy_id>")
@ztna_protect(required_permission="admin:manage")
def update_policy(policy_id: int):
    db = g.db
    pol = db.query(Policy).filter(Policy.id == policy_id).first()
    if not pol or pol.name == "__trust_thresholds__":
        return jsonify({"error": "Policy not found."}), 404
    body = request.get_json(silent=True) or {}
    if "description" in body:
        pol.description = str(body["description"])
    if "effect" in body and str(body["effect"]).upper() in ("ALLOW", "DENY"):
        pol.effect = str(body["effect"]).upper()
    if "priority" in body:
        pol.priority = int(body["priority"])
    if "rules_json" in body and isinstance(body["rules_json"], dict):
        pol.rules_json = body["rules_json"]
    if "is_active" in body:
        pol.is_active = bool(body["is_active"])
    db.flush()
    return jsonify({"policy": default_pdp.serialize_policy(pol)}), 200


@admin_bp.delete("/policies/<int:policy_id>")
@ztna_protect(required_permission="admin:manage")
def delete_policy(policy_id: int):
    db = g.db
    pol = db.query(Policy).filter(Policy.id == policy_id).first()
    if not pol or pol.name == "__trust_thresholds__":
        return jsonify({"error": "Policy not found."}), 404
    db.delete(pol)
    return jsonify({"message": "Policy deleted."}), 200


@admin_bp.put("/thresholds")
@ztna_protect(required_permission="admin:manage")
def update_thresholds():
    db = g.db
    body = request.get_json(silent=True) or {}
    updated = default_pdp.update_thresholds(db, body)
    AuditService.log_event(
        db,
        event_type="ADMIN_THRESHOLDS_UPDATED",
        decision="ALLOW",
        username=g.current_user.username,
        user_id=g.current_user.id,
        session_id=g.current_session.id,
        ip_address=g.request_context.get("ip_address", ""),
        reason=f"Updated adaptive thresholds: {updated}",
    )
    return jsonify({"thresholds": updated}), 200


# ---------------- Registration requests ----------------

@admin_bp.post("/users/<int:user_id>/approve")
@ztna_protect(required_permission="admin:manage")
def approve_user(user_id: int):
    target = _find_user(user_id)
    if not target:
        return _not_found()
    if target.status not in (PENDING, REJECTED, REVOKED):
        return jsonify({"error": "This user is already approved."}), 409
    if target.requested_role_id and target.status == PENDING:
        target.role_id = target.requested_role_id
    target.status = APPROVED
    target.is_active = True
    target.rejection_reason = None
    target.reviewed_by = g.current_user.username
    target.reviewed_at = utcnow()
    g.db.flush()
    g.db.refresh(target)
    change_score(g.db, target, new_score=100, event_type="APPROVED",
                 reason="Account approved; trust starts at 100.")
    _log("ADMIN_USER_APPROVED", f"Approved '{target.username}' as {target.role.name}.")
    return jsonify({"user": _serialize_user(target)}), 200


@admin_bp.post("/users/<int:user_id>/reject")
@ztna_protect(required_permission="admin:manage")
def reject_user(user_id: int):
    target = _find_user(user_id)
    if not target:
        return _not_found()
    if target.status != PENDING:
        return jsonify({"error": "Only a waiting request can be rejected."}), 409
    body = request.get_json(silent=True) or {}
    target.status = REJECTED
    target.is_active = False
    target.rejection_reason = str(body.get("reason", "")).strip()[:255] or None
    target.reviewed_by = g.current_user.username
    target.reviewed_at = utcnow()
    _log("ADMIN_USER_REJECTED", f"Rejected '{target.username}'.")
    return jsonify({"user": _serialize_user(target)}), 200


# ---------------- Changing a user ----------------

@admin_bp.put("/users/<int:user_id>/role")
@ztna_protect(required_permission="admin:manage")
def change_role(user_id: int):
    target = _find_user(user_id)
    if not target:
        return _not_found()
    if _is_self(target):
        return jsonify({"error": "You cannot change your own role."}), 400
    name = str((request.get_json(silent=True) or {}).get("role", ""))
    role = g.db.query(Role).filter(Role.name == name).first()
    if name not in ALL_ROLES or not role:
        return jsonify({"error": "Choose a valid role."}), 400
    target.role = role
    terminate_all_sessions(g.db, target, "Your role was changed. Please sign in again.",
                           g.current_user.username)
    _log("ADMIN_ROLE_CHANGED", f"Changed '{target.username}' to {name}.")
    return jsonify({"user": _serialize_user(target)}), 200


@admin_bp.post("/users/<int:user_id>/revoke")
@ztna_protect(required_permission="admin:manage")
def revoke_access(user_id: int):
    target = _find_user(user_id)
    if not target:
        return _not_found()
    if _is_self(target):
        return jsonify({"error": "You cannot remove your own access."}), 400
    target.status = REVOKED
    target.is_active = False
    terminate_all_sessions(g.db, target, "Access removed by the admin.", g.current_user.username)
    _log("ADMIN_ACCESS_REVOKED", f"Removed access for '{target.username}'.")
    return jsonify({"user": _serialize_user(target)}), 200


@admin_bp.put("/users/<int:user_id>/active")
@ztna_protect(required_permission="admin:manage")
def set_active(user_id: int):
    target = _find_user(user_id)
    if not target:
        return _not_found()
    if _is_self(target):
        return jsonify({"error": "You cannot switch off your own account."}), 400
    if target.status != APPROVED:
        return jsonify({"error": "Approve this user first."}), 409
    value = (request.get_json(silent=True) or {}).get("is_active")
    if not isinstance(value, bool):
        return jsonify({"error": "is_active must be true or false."}), 400
    target.is_active = value
    if not value:
        terminate_all_sessions(g.db, target, "Account switched off.", g.current_user.username)
    _log("ADMIN_ACTIVE_CHANGED", f"Set '{target.username}' active={value}.")
    return jsonify({"user": _serialize_user(target)}), 200


@admin_bp.post("/users/<int:user_id>/revoke-sessions")
@ztna_protect(required_permission="admin:manage")
def revoke_user_sessions(user_id: int):
    target = _find_user(user_id)
    if not target:
        return _not_found()
    count = terminate_all_sessions(g.db, target, "Signed out by the admin.",
                                   g.current_user.username)
    _log("ADMIN_SESSIONS_REVOKED", f"Signed out '{target.username}' ({count} session(s)).")
    return jsonify({"revoked": count}), 200


@admin_bp.put("/users/<int:user_id>/registered-ip")
@ztna_protect(required_permission="admin:manage")
def set_registered_ip(user_id: int):
    target = _find_user(user_id)
    if not target:
        return _not_found()
    raw = str((request.get_json(silent=True) or {}).get("registered_ip", "")).strip()
    try:
        new_ip = str(ipaddress.ip_address(raw))
    except ValueError:
        return jsonify({"error": "That is not a valid IP address."}), 400
    old_ip = target.registered_ip
    target.registered_ip = new_ip
    target.baseline_ip = new_ip
    _log("ADMIN_IP_CHANGED", f"Registered IP of '{target.username}': {old_ip} -> {new_ip}.")
    return jsonify({"user": _serialize_user(target)}), 200


@admin_bp.put("/users/<int:user_id>/trust-score")
@ztna_protect(required_permission="admin:manage")
def set_trust_score(user_id: int):
    target = _find_user(user_id)
    if not target:
        return _not_found()
    body = request.get_json(silent=True) or {}
    score = body.get("score")
    if type(score) is not int or not 0 <= score <= 100:
        return jsonify({"error": "score must be a whole number from 0 to 100."}), 400
    reason = str(body.get("reason", "")).strip() or "Changed by admin."
    change_score(g.db, target, new_score=score, event_type="ADMIN_ADJUSTMENT",
                 reason=f"{reason} (by {g.current_user.username})")
    _log("ADMIN_TRUST_CHANGED", f"Trust of '{target.username}' set to {score}.")
    return jsonify({"user": _serialize_user(target)}), 200


# ---------------- Monitoring ----------------

@admin_bp.get("/notifications")
@ztna_protect(required_permission="admin:manage")
def notifications():
    """What the bell at the top of the admin screen shows."""
    db = g.db
    items = [
        {
            "kind": "REGISTRATION",
            "id": f"reg-{u.id}",
            "message": f"{u.full_name} is waiting for approval.",
            "created_at": u.created_at.isoformat() + "Z",
        }
        for u in db.query(User).filter(User.status == PENDING).order_by(User.id.desc()).all()
    ]
    alerts = (
        db.query(SecurityEvent)
        .filter(SecurityEvent.event_type == LOW_TRUST_ALERT, SecurityEvent.resolved.is_(False))
        .order_by(desc(SecurityEvent.id))
        .limit(30)
        .all()
    )
    items += [
        {
            "kind": LOW_TRUST_ALERT,
            "id": f"alert-{a.id}",
            "alert_id": a.id,
            "message": a.description,
            "created_at": a.created_at.isoformat() + "Z",
        }
        for a in alerts
    ]
    low = [
        u.id
        for u in db.query(User).filter(User.status == APPROVED).all()
        if is_low_trust(u.trust_score)
    ]
    return jsonify({"items": items, "low_trust_user_ids": low}), 200


@admin_bp.get("/summary")
@ztna_protect(required_permission="admin:manage")
def summary():
    db = g.db
    users = db.query(User).all()
    approved = [u for u in users if u.status == APPROVED]
    resources = db.query(Resource).order_by(Resource.department, Resource.required_trust_score).all()
    requests_ = (
        db.query(AuditLog)
        .filter(AuditLog.event_type == "RESOURCE_ACCESS")
        .order_by(desc(AuditLog.id))
        .limit(20)
        .all()
    )
    return jsonify(
        {
            "counts": {
                "registered": len(users),
                "approved": len(approved),
                "pending": sum(u.status == PENDING for u in users),
                "active_sessions": db.query(UserSession)
                .filter(UserSession.status != "TERMINATED", UserSession.expires_at > utcnow())
                .count(),
                "low_trust": sum(is_low_trust(u.trust_score) for u in approved),
                "blocked_attempts": db.query(AuditLog)
                .filter(AuditLog.event_type == "RESOURCE_ACCESS", AuditLog.decision != "ALLOW")
                .count(),
                "per_role": {
                    name: sum((u.role and u.role.name == name) for u in approved)
                    for name in [*DEPARTMENTS, ADMIN_ROLE]
                },
            },
            "resources": [
                {
                    "name": r.name,
                    "slug": r.slug,
                    "department": r.department,
                    "required_trust_score": r.required_trust_score,
                }
                for r in resources
            ],
            "recent_requests": [AuditService.serialize_log(r) for r in requests_],
        }
    ), 200


@admin_bp.get("/trust-events")
@ztna_protect(required_permission="admin:manage")
def trust_events():
    query = g.db.query(TrustScoreEvent)
    user_id = request.args.get("user_id", type=int)
    if user_id:
        query = query.filter(TrustScoreEvent.user_id == user_id)
    rows = query.order_by(desc(TrustScoreEvent.id)).limit(200).all()
    return jsonify(
        {
            "events": [
                {
                    "id": e.id,
                    "username": e.user.username if e.user else "unknown",
                    "resource_slug": e.resource_slug,
                    "event_type": e.event_type,
                    "delta": e.delta,
                    "previous_score": e.previous_score,
                    "new_score": e.new_score,
                    "reason": e.reason,
                    "original_ip": e.original_ip,
                    "attempted_ip": e.attempted_ip,
                    "created_at": e.created_at.isoformat() + "Z",
                }
                for e in rows
            ]
        }
    ), 200
