"""Protected Resource & User Dashboard REST API routes."""

from flask import Blueprint, g, jsonify

from backend.access_controller.controller import ResourceAccessController
from backend.models.identity import Device
from backend.models.policy import Resource
from backend.models.telemetry import TrustHistory
from backend.pdp.service import default_pdp
from backend.pep.middleware import ztna_protect
from backend.trust_engine.calculator import TrustEngine
from backend.utils.validation import validate_slug

resource_bp = Blueprint("resources", __name__, url_prefix="/api/resources")


@resource_bp.get("")
@ztna_protect()
def list_resources():
    db = g.db
    user = g.current_user
    session = g.current_session
    context = g.request_context
    thresholds = default_pdp.get_thresholds(db)
    trust_result = TrustEngine.evaluate_session(
        db,
        user=user,
        session=session,
        context=context,
        thresholds=thresholds,
        trigger_source="DASHBOARD_VIEW",
        record_history=False,
    )

    user_perms = {p.code for p in (user.role.permissions if user.role else [])}
    resources = (
        db.query(Resource)
        .filter(Resource.is_active.is_(True))
        .order_by(Resource.min_trust_offset.asc(), Resource.id.asc())
        .all()
    )
    allow_base = int(thresholds.get("allow_threshold", 70))

    items = []
    for res in resources:
        pdp_ctx = dict(context)
        pdp_ctx["device_trusted"] = trust_result["device_trusted"]
        pdp_dec = default_pdp.evaluate_access(db, user=user, resource=res, context=pdp_ctx)
        eff_threshold = min(
            98,
            max(
                allow_base + int(res.min_trust_offset or 0),
                int(pdp_dec.required_min_trust or 0),
            ),
        )
        items.append(
            {
                "id": res.id,
                "name": res.name,
                "slug": res.slug,
                "category": res.category,
                "sensitivity_level": res.sensitivity_level,
                "required_permission": res.required_permission,
                "min_trust_offset": res.min_trust_offset,
                "effective_threshold": eff_threshold,
                "description": res.description,
                "rbac_allowed": res.required_permission in user_perms,
                "policy_allowed": pdp_dec.allowed,
                "policy_reason": pdp_dec.reason,
            }
        )

    devices = (
        db.query(Device)
        .filter(Device.user_id == user.id)
        .order_by(Device.id.asc())
        .all()
    )
    recent_history = (
        db.query(TrustHistory)
        .filter(TrustHistory.session_id == session.id)
        .order_by(TrustHistory.id.desc())
        .limit(12)
        .all()
    )

    return jsonify(
        {
            "resources": items,
            "trust": trust_result,
            "thresholds": thresholds,
            "session": {
                "id": session.id,
                "status": session.status,
                "trust_score": session.current_trust_score,
                "ip_address": session.ip_address,
                "geo_country": session.geo_country,
                "device_fingerprint": session.device_fingerprint,
                "last_activity_at": session.last_activity_at.isoformat() + "Z",
            },
            "devices": [
                {
                    "id": d.id,
                    "device_name": d.device_name,
                    "fingerprint_hash": d.fingerprint_hash,
                    "os_info": d.os_info,
                    "is_trusted": d.is_trusted,
                    "is_revoked": d.is_revoked,
                }
                for d in devices
            ],
            "trust_history": [
                {
                    "score": h.new_score,
                    "decision": h.decision,
                    "trigger_source": h.trigger_source,
                    "created_at": h.created_at.isoformat() + "Z",
                }
                for h in reversed(recent_history)
            ],
        }
    ), 200


@resource_bp.post("/<slug>/access")
@ztna_protect()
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
