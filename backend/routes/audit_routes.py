"""Centralized Audit Log Query & Export REST API routes."""

from flask import Blueprint, Response, g, jsonify, request

from backend.audit.logger import AuditService
from backend.pep.middleware import ztna_protect

audit_bp = Blueprint("audit", __name__, url_prefix="/api/audit")


@audit_bp.get("/logs")
@ztna_protect(required_permission="admin:manage")
def list_audit_logs():
    limit = request.args.get("limit", default=200, type=int) or 200
    rows = AuditService.query_logs(
        g.db,
        username=request.args.get("username"),
        event_type=request.args.get("event_type"),
        decision=request.args.get("decision"),
        search=request.args.get("search"),
        limit=limit,
    )
    return jsonify({"logs": rows, "count": len(rows)}), 200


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
