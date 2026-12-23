"""Centralized Audit Log Query & Export REST API routes."""

from flask import Blueprint, Response, g, jsonify, request

from backend.audit.logger import AuditService
from backend.models.identity import User
from backend.pep.middleware import ztna_protect

audit_bp = Blueprint("audit", __name__, url_prefix="/api/audit")


@audit_bp.get("/logs")
@ztna_protect(required_permission="admin:manage")
def list_audit_logs():
    limit = request.args.get("limit", default=300, type=int) or 300
    only_suspicious = (request.args.get("only_suspicious") or "").lower() in ("1", "true", "yes")
    rows = AuditService.query_logs(
        g.db,
        username=request.args.get("username"),
        event_type=request.args.get("event_type"),
        decision=request.args.get("decision"),
        search=request.args.get("search"),
        limit=limit,
    )
    # Enrich with full_name and role for every user so admin sees everyone's full identity
    users = g.db.query(User).all()
    user_map = {
        u.id: {
            "full_name": u.full_name or u.username,
            "role": u.role.name if u.role else "unknown",
            "status": (u.status or "APPROVED").upper(),
        }
        for u in users
    }
    suspicious_events = {
        "LOGIN_FAILED",
        "TOTP_FAILED",
        "STEP_UP_FAILED",
        "PRIVILEGE_MISUSE",
        "SESSION_RESTRICTED",
        "SESSION_TERMINATED",
        "TRUST_THRESHOLD_STOP",
        "LOGIN_BLOCKED_PENDING",
        "LOGIN_BLOCKED_REJECTED",
        "LOGIN_BLOCKED_REVOKED",
        "LOGIN_BLOCKED_LOCKED",
    }
    enriched = []
    for r in rows:
        meta = user_map.get(r.get("user_id"))
        r["full_name"] = meta["full_name"] if meta else r.get("username", "anonymous")
        r["role"] = meta["role"] if meta else "anonymous"
        r["is_suspicious"] = (
            r.get("event_type") in suspicious_events
            or r.get("decision") == "DENY"
            or (r.get("trust_delta") is not None and r.get("trust_delta") < 0)
        )
        if only_suspicious and not r["is_suspicious"]:
            continue
        enriched.append(r)

    return jsonify({"logs": enriched, "count": len(enriched)}), 200


@audit_bp.get("/export")
@ztna_protect(required_permission="admin:manage")
def export_audit_logs():
    fmt = (request.args.get("format") or "csv").lower()
    rows = AuditService.query_logs(
        g.db,
        username=request.args.get("username"),
        event_type=request.args.get("event_type"),
        decision=request.args.get("decision"),
        search=request.args.get("search"),
        limit=1000,
    )
    if fmt == "json":
        payload = AuditService.export_json(rows)
        return Response(
            payload,
            mimetype="application/json",
            headers={"Content-Disposition": "attachment; filename=ztna_audit_logs.json"},
        )
    csv_data = AuditService.export_csv(rows)
    return Response(
        csv_data,
        mimetype="text/csv",
        headers={"Content-Disposition": "attachment; filename=ztna_audit_logs.csv"},
    )
