"""Protected Resource & User Dashboard REST API routes."""

from datetime import timedelta

from flask import Blueprint, g, jsonify

from backend.access_controller.controller import ResourceAccessController
from backend.access_rules import ADMIN_ROLE, UNREGISTERED_IP
from backend.audit.logger import AuditService
from backend.config import Config
from backend.models.policy import Resource
from backend.models.telemetry import AuditLog, TrustScoreEvent
from backend.pep.middleware import ztna_protect
from backend.utils.validation import validate_slug

resource_bp = Blueprint("resources", __name__, url_prefix="/api/resources")


@resource_bp.get("")
@ztna_protect()
def list_resources():
    """Everything the user dashboard needs. Only the user's own department is listed."""
    db = g.db
    user = g.current_user
    session = g.current_session
    role = user.role.name if user.role else ""
    ip_address = g.request_context["ip_address"]

    query = db.query(Resource).filter(Resource.is_active.is_(True))
    if role != ADMIN_ROLE:
        query = query.filter(Resource.department == role)

    items = []
    for res in query.order_by(Resource.department, Resource.required_trust_score).all():
        allowed = user.trust_score >= res.required_trust_score and ip_address == user.registered_ip
        items.append(
            {
                "name": res.name,
                "slug": res.slug,
                "department": res.department,
                "required_trust_score": res.required_trust_score,
                "allowed": allowed,
            }
        )

    activity = (
        db.query(AuditLog)
        .filter(AuditLog.user_id == user.id)
        .order_by(AuditLog.id.desc())
        .limit(10)
        .all()
    )
    mismatches = (
        db.query(TrustScoreEvent)
        .filter(TrustScoreEvent.user_id == user.id, TrustScoreEvent.event_type == UNREGISTERED_IP)
        .count()
    )
    last_code = session.last_totp_verified_at
    next_code = (
        last_code + timedelta(minutes=Config.TOTP_REVALIDATION_MINUTES) if last_code else None
    )

    return jsonify(
        {
            "resources": items,
            "me": {
                "full_name": user.full_name or user.username,
                "role": role,
                "trust_score": user.trust_score,
                "registered_ip": user.registered_ip,
                "current_ip": ip_address,
                "ip_ok": ip_address == user.registered_ip,
                "ip_mismatch_count": mismatches,
                "last_totp_verified_at": last_code.isoformat() + "Z" if last_code else None,
                "next_totp_due_at": next_code.isoformat() + "Z" if next_code else None,
            },
            "activity": [AuditService.serialize_log(row) for row in activity],
        }
    ), 200


@resource_bp.post("/<slug>/access")
@ztna_protect(evaluate_trust=False)
def access_resource(slug: str):
    ok, clean_slug = validate_slug(slug)
    if not ok:
        return jsonify({"error": clean_slug}), 400

    db = g.db
    resource = (
        db.query(Resource)
        .filter(Resource.slug == clean_slug, Resource.is_active.is_(True))
        .first()
    )
    if not resource:
        return jsonify({"error": "Protected resource not found."}), 404

    result, status_code = ResourceAccessController.request_resource_access(
        db,
        user=g.current_user,
        session=g.current_session,
        resource=resource,
        context=g.request_context,
    )
    return jsonify(result), status_code
