"""Admin Management, Monitoring, Policies, Roles, and Thresholds API routes."""

from flask import Blueprint, g, jsonify, request
from sqlalchemy import desc

from backend.audit.logger import AuditService
from backend.auth.service import AuthService, hash_password
from backend.models.identity import Device, MfaSecret, Permission, Role, User, utcnow
from backend.models.policy import Policy
from backend.models.telemetry import SecurityEvent, TrustHistory, UserSession
from backend.pdp.service import default_pdp
from backend.pep.middleware import ztna_protect
from backend.utils.validation import (
    validate_email,
    validate_full_name,
    validate_password_strength,
    validate_username,
)

admin_bp = Blueprint("admin", __name__, url_prefix="/api/admin")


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
    pending_users = db.query(User).filter(User.status == "PENDING").count()

    return jsonify(
        {
            "kpis": {
                "active_sessions": len(active_sessions),
                "average_trust_score": avg_trust,
                "unresolved_alerts": len(unresolved_alerts),
                "locked_accounts": locked_users,
                "pending_requests": pending_users,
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


@admin_bp.get("/notifications")
@ztna_protect(required_permission="admin:manage", evaluate_trust=False)
def notifications():
    """Lightweight feed for the admin notification bar & red alert tick."""
    db = g.db
    unresolved = (
        db.query(SecurityEvent)
        .filter(SecurityEvent.resolved.is_(False))
        .order_by(desc(SecurityEvent.created_at), desc(SecurityEvent.id))
        .limit(20)
        .all()
    )
    pending_users = (
        db.query(User)
        .filter(User.status == "PENDING")
        .order_by(desc(User.created_at))
        .all()
    )
    suspicious_count = sum(
        1 for a in unresolved if a.event_type != "USER_ACCESS_REQUEST"
    )
    unread_count = db.query(SecurityEvent).filter(SecurityEvent.resolved.is_(False)).count()
    return jsonify(
        {
            "unread_count": unread_count,
            "suspicious_count": suspicious_count,
            "pending_users_count": len(pending_users),
            "alerts": [
                {
                    "id": a.id,
                    "severity": a.severity,
                    "event_type": a.event_type,
                    "username": a.user.username if a.user else "unknown",
                    "ip_address": a.ip_address,
                    "description": a.description,
                    "created_at": a.created_at.isoformat() + "Z",
                }
                for a in unresolved
            ],
            "pending_users": [
                {
                    "id": u.id,
                    "username": u.username,
                    "full_name": u.full_name or u.username,
                    "email": u.email,
                    "requested_role": u.requested_role.name if u.requested_role else (u.role.name if u.role else ""),
                    "registered_ip": u.registered_ip,
                    "created_at": u.created_at.isoformat() + "Z",
                }
                for u in pending_users
            ],
        }
    ), 200


@admin_bp.get("/users")
@ztna_protect(required_permission="admin:manage")
def list_users():
    db = g.db
    users = db.query(User).order_by(User.id.asc()).all()
    reviewer_map = {u.id: u.username for u in users}
    items = []
    for u in users:
        items.append(
            {
                "id": u.id,
                "username": u.username,
                "full_name": u.full_name or u.username,
                "email": u.email,
                "role": u.role.name if u.role else "employee",
                "role_id": u.role_id,
                "requested_role": u.requested_role.name if u.requested_role else None,
                "status": (u.status or "APPROVED").upper(),
                "registered_ip": u.registered_ip,
                "reviewed_by_username": reviewer_map.get(u.reviewed_by) if u.reviewed_by else None,
                "reviewed_at": u.reviewed_at.isoformat() + "Z" if u.reviewed_at else None,
                "rejection_reason": u.rejection_reason,
                "password_scheme": "bcrypt (12 rounds)",
                "is_active": u.is_active,
                "is_locked": u.is_locked,
                "failed_attempts": u.failed_attempts,
                "mfa_enrolled": bool(u.mfa_secret and u.mfa_secret.is_enrolled),
                "has_mfa_secret": bool(u.mfa_secret),
                "normal_hours_start": u.normal_hours_start,
                "normal_hours_end": u.normal_hours_end,
                "baseline_ip": u.baseline_ip,
                "baseline_country": u.baseline_country,
                "device_count": len(u.devices),
                "created_at": u.created_at.isoformat() + "Z" if u.created_at else None,
            }
        )
    return jsonify({"users": items}), 200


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

    role_name = str(body.get("role", "employee")).strip().lower()
    role = db.query(Role).filter(Role.name == role_name).first()
    if not role:
        return jsonify({"error": f"Unknown role '{role_name}'."}), 400

    if db.query(User).filter((User.username == username) | (User.email == email)).first():
        return jsonify({"error": "Username or email already exists."}), 409

    raw_full_name = body.get("full_name")
    if raw_full_name:
        ok_fn, fn_val = validate_full_name(raw_full_name)
        if not ok_fn:
            return jsonify({"error": fn_val}), 400
    else:
        fn_val = username

    user = User(
        username=username,
        email=email,
        full_name=fn_val,
        password_hash=hash_password(password),
        role_id=role.id,
        status="APPROVED",
        reviewed_by=g.current_user.id,
        reviewed_at=utcnow(),
        normal_hours_start=int(body.get("normal_hours_start", 8)),
        normal_hours_end=int(body.get("normal_hours_end", 20)),
    )
    db.add(user)
    db.flush()

    AuditService.log_event(
        db,
        event_type="ADMIN_USER_CREATED",
        decision="ALLOW",
        username=g.current_user.username,
        user_id=g.current_user.id,
        session_id=g.current_session.id,
        ip_address=g.request_context.get("ip_address", ""),
        reason=f"Created user '{username}' with role '{role.name}'.",
    )
    return jsonify({"message": "User created.", "id": user.id, "username": user.username}), 201


@admin_bp.post("/users/<int:user_id>/approve")
@ztna_protect(required_permission="admin:manage")
def approve_user(user_id: int):
    db = g.db
    body = request.get_json(silent=True) or {}
    target = db.query(User).filter(User.id == user_id).first()
    if not target:
        return jsonify({"error": "User not found."}), 404

    override_role = str(body.get("role", "")).strip().lower()
    if override_role:
        role = db.query(Role).filter(Role.name == override_role).first()
        if not role:
            return jsonify({"error": f"Unknown role '{override_role}'."}), 400
        target.role_id = role.id

    target.status = "APPROVED"
    target.is_active = True
    target.is_locked = False
    target.failed_attempts = 0
    target.locked_until = None
    target.reviewed_by = g.current_user.id
    target.reviewed_at = utcnow()
    target.rejection_reason = None

    # Create encrypted TOTP secret at approval time (never usable before approval)
    AuthService.prepare_totp_enrollment(db, target)

    # Mark pending access request alert(s) for this user as resolved
    (
        db.query(SecurityEvent)
        .filter(
            SecurityEvent.user_id == target.id,
            SecurityEvent.event_type == "USER_ACCESS_REQUEST",
            SecurityEvent.resolved.is_(False),
        )
        .update({"resolved": True}, synchronize_session=False)
    )

    AuditService.log_event(
        db,
        event_type="ADMIN_USER_APPROVED",
        decision="ALLOW",
        username=g.current_user.username,
        user_id=g.current_user.id,
        session_id=g.current_session.id,
        ip_address=g.request_context.get("ip_address", ""),
        reason=f"Approved user '{target.username}' with role '{target.role.name if target.role else ''}'. TOTP initialized.",
    )
    return jsonify(
        {
            "message": f"User '{target.username}' approved and TOTP secret generated.",
            "user": AuthService.serialize_user(target),
        }
    ), 200


@admin_bp.post("/users/<int:user_id>/reject")
@ztna_protect(required_permission="admin:manage")
def reject_user(user_id: int):
    db = g.db
    body = request.get_json(silent=True) or {}
    reason = str(body.get("reason", "Rejected by administrator.")).strip()[:500]
    target = db.query(User).filter(User.id == user_id).first()
    if not target:
        return jsonify({"error": "User not found."}), 404
    if target.id == g.current_user.id:
        return jsonify({"error": "Cannot reject your own admin account."}), 400

    target.status = "REJECTED"
    target.is_active = False
    target.reviewed_by = g.current_user.id
    target.reviewed_at = utcnow()
    target.rejection_reason = reason

    for sess in db.query(UserSession).filter(UserSession.user_id == target.id, UserSession.status != "TERMINATED").all():
        AuthService.terminate_session(db, sess, f"Account rejected: {reason}", g.current_user.username)

    (
        db.query(SecurityEvent)
        .filter(
            SecurityEvent.user_id == target.id,
            SecurityEvent.event_type == "USER_ACCESS_REQUEST",
            SecurityEvent.resolved.is_(False),
        )
        .update({"resolved": True}, synchronize_session=False)
    )

    AuditService.log_event(
        db,
        event_type="ADMIN_USER_REJECTED",
        decision="DENY",
        username=g.current_user.username,
        user_id=g.current_user.id,
        session_id=g.current_session.id,
        ip_address=g.request_context.get("ip_address", ""),
        reason=f"Rejected user '{target.username}': {reason}",
    )
    return jsonify({"message": f"User '{target.username}' rejected."}), 200


@admin_bp.post("/users/<int:user_id>/revoke")
@ztna_protect(required_permission="admin:manage")
def revoke_user(user_id: int):
    db = g.db
    body = request.get_json(silent=True) or {}
    reason = str(body.get("reason", "Access revoked by administrator.")).strip()[:500]
    target = db.query(User).filter(User.id == user_id).first()
    if not target:
        return jsonify({"error": "User not found."}), 404
    if target.id == g.current_user.id:
        return jsonify({"error": "Cannot revoke your own admin account."}), 400

    target.status = "REVOKED"
    target.is_active = False
    target.reviewed_by = g.current_user.id
    target.reviewed_at = utcnow()
    target.rejection_reason = reason

    for sess in db.query(UserSession).filter(UserSession.user_id == target.id, UserSession.status != "TERMINATED").all():
        AuthService.terminate_session(db, sess, f"Account revoked: {reason}", g.current_user.username)

    AuditService.log_event(
        db,
        event_type="ADMIN_USER_REVOKED",
        decision="DENY",
        username=g.current_user.username,
        user_id=g.current_user.id,
        session_id=g.current_session.id,
        ip_address=g.request_context.get("ip_address", ""),
        reason=f"Revoked user '{target.username}': {reason}",
    )
    return jsonify({"message": f"User '{target.username}' revoked."}), 200


@admin_bp.post("/users/<int:user_id>/reset-password")
@ztna_protect(required_permission="admin:manage")
def reset_user_password(user_id: int):
    """Securely reset a member's password (hashed with bcrypt — never stored in plaintext)."""
    db = g.db
    body = request.get_json(silent=True) or {}
    ok_p, password = validate_password_strength(body.get("new_password", ""))
    if not ok_p:
        return jsonify({"error": password}), 400

    target = db.query(User).filter(User.id == user_id).first()
    if not target:
        return jsonify({"error": "User not found."}), 404

    target.password_hash = hash_password(password)
    target.is_locked = False
    target.failed_attempts = 0
    target.locked_until = None

    AuditService.log_event(
        db,
        event_type="ADMIN_PASSWORD_RESET",
        decision="ALLOW",
        username=g.current_user.username,
        user_id=g.current_user.id,
        session_id=g.current_session.id,
        ip_address=g.request_context.get("ip_address", ""),
        reason=f"Admin reset bcrypt password for user '{target.username}'.",
    )
    return jsonify({"message": f"Password updated for '{target.username}'."}), 200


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
    if not pol or pol.name in ("__trust_thresholds__", "__role_policies__"):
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
    if not pol or pol.name in ("__trust_thresholds__", "__role_policies__"):
        return jsonify({"error": "Policy not found."}), 404
    db.delete(pol)
    return jsonify({"message": "Policy deleted."}), 200


@admin_bp.get("/role-policies")
@ztna_protect(required_permission="admin:manage")
def get_role_policies():
    db = g.db
    return jsonify(
        {
            "role_policies": default_pdp.get_role_policies(db),
            "trust_formula": default_pdp.get_trust_formula_spec(),
        }
    ), 200


@admin_bp.put("/role-policies/<role_name>")
@ztna_protect(required_permission="admin:manage")
def update_role_policy(role_name: str):
    db = g.db
    clean_role = role_name.strip().lower()
    body = request.get_json(silent=True) or {}
    updated = default_pdp.update_role_policy(db, clean_role, body)
    AuditService.log_event(
        db,
        event_type="ROLE_POLICY_UPDATED",
        decision="ALLOW",
        username=g.current_user.username,
        user_id=g.current_user.id,
        session_id=g.current_session.id,
        ip_address=g.request_context.get("ip_address", ""),
        reason=(
            f"Updated policy for role '{clean_role}': allow={updated['allow_threshold']}, "
            f"step_up={updated['step_up_threshold']}, stop={updated['stop_threshold']}."
        ),
    )
    return jsonify({"role": clean_role, "policy": updated}), 200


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
