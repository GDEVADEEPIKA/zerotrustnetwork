"""Continuous Session Heartbeat & Status REST API routes."""

from flask import Blueprint, g, jsonify

from backend.pep.middleware import ztna_protect
from backend.session_manager.manager import ContinuousSessionManager

session_bp = Blueprint("session", __name__, url_prefix="/api/session")


@session_bp.post("/heartbeat")
@ztna_protect(evaluate_trust=False, check_anomalies=False)
def heartbeat():
    result = ContinuousSessionManager.process_heartbeat(
        g.db,
        user=g.current_user,
        session=g.current_session,
        context=g.request_context,
    )
    status_code = 401 if result["session_status"] == "TERMINATED" else 200
    return jsonify(result), status_code


@session_bp.get("/status")
@ztna_protect()
def session_status():
    s = g.current_session
    return jsonify(
        {
            "session": {
                "id": s.id,
                "status": s.status,
                "trust_score": s.current_trust_score,
                "ip_address": s.ip_address,
                "geo_country": s.geo_country,
                "device_fingerprint": s.device_fingerprint,
                "last_activity_at": s.last_activity_at.isoformat() + "Z",
                "expires_at": s.expires_at.isoformat() + "Z",
            },
            "trust": g.trust_result,
        }
    ), 200
