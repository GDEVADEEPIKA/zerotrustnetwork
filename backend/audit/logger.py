"""Centralized Audit & Security Event Logging Service.

Strictly sanitizes metadata so passwords, TOTP secrets/codes, and JWT tokens
are NEVER written to audit logs.
"""

import csv
import io
import json
from typing import Any, Dict, List, Optional

from sqlalchemy import desc
from sqlalchemy.orm import Session

from backend.models.telemetry import AuditLog, SecurityEvent

SENSITIVE_KEY_MARKERS = (
    "password",
    "secret",
    "totp",
    "token",
    "jwt",
    "authorization",
    "bearer",
    "credential",
    "private_key",
)


def sanitize_metadata(data: Any) -> Any:
    """Recursively redact sensitive fields before persisting audit metadata."""
    if isinstance(data, dict):
        cleaned = {}
        for k, v in data.items():
            key_lower = str(k).lower()
            if any(marker in key_lower for marker in SENSITIVE_KEY_MARKERS):
                cleaned[k] = "[REDACTED]"
            else:
                cleaned[k] = sanitize_metadata(v)
        return cleaned
    if isinstance(data, list):
        return [sanitize_metadata(item) for item in data]
    if isinstance(data, str) and data.lower().startswith("bearer "):
        return "[REDACTED]"
    return data


class AuditService:
    """Provides sanitized audit logging, security alerting, querying, and export."""

    @staticmethod
    def log_event(
        db: Session,
        *,
        event_type: str,
        decision: str,
        username: str = "anonymous",
        user_id: Optional[int] = None,
        session_id: Optional[str] = None,
        resource_slug: Optional[str] = None,
        trust_score_before: Optional[int] = None,
        trust_score_after: Optional[int] = None,
        ip_address: str = "",
        reason: str = "",
        metadata: Optional[Dict[str, Any]] = None,
    ) -> AuditLog:
        trust_delta = None
        if trust_score_before is not None and trust_score_after is not None:
            trust_delta = trust_score_after - trust_score_before

        entry = AuditLog(
            user_id=user_id,
            username=username or "anonymous",
            session_id=session_id,
            event_type=event_type[:64],
            resource_slug=resource_slug[:100] if resource_slug else None,
            decision=decision[:24],
            trust_score_before=trust_score_before,
            trust_score_after=trust_score_after,
            trust_delta=trust_delta,
            ip_address=(ip_address or "")[:64],
            reason=(reason or "")[:500],
            metadata_json=sanitize_metadata(metadata) if metadata else None,
        )
        db.add(entry)
        db.flush()
        return entry

    @staticmethod
    def log_security_event(
        db: Session,
        *,
        severity: str,
        event_type: str,
        description: str,
        user_id: Optional[int] = None,
        session_id: Optional[str] = None,
        ip_address: str = "",
    ) -> SecurityEvent:
        alert = SecurityEvent(
            severity=severity.upper()[:20],
            event_type=event_type[:64],
            user_id=user_id,
            session_id=session_id,
            ip_address=(ip_address or "")[:64],
            description=description[:500],
        )
        db.add(alert)
        db.flush()
        return alert

    @staticmethod
    def query_logs(
        db: Session,
        *,
        username: Optional[str] = None,
        event_type: Optional[str] = None,
        decision: Optional[str] = None,
        search: Optional[str] = None,
        limit: int = 200,
    ) -> List[Dict[str, Any]]:
        q = db.query(AuditLog)
        if username:
            q = q.filter(AuditLog.username.ilike(f"%{username.strip()}%"))
        if event_type:
            q = q.filter(AuditLog.event_type == event_type.strip())
        if decision:
            q = q.filter(AuditLog.decision == decision.strip().upper())
        if search:
            term = f"%{search.strip()}%"
            q = q.filter(
                (AuditLog.username.ilike(term))
                | (AuditLog.event_type.ilike(term))
                | (AuditLog.reason.ilike(term))
                | (AuditLog.resource_slug.ilike(term))
            )

        rows = q.order_by(desc(AuditLog.timestamp), desc(AuditLog.id)).limit(min(limit, 1000)).all()
        return [AuditService.serialize_log(r) for r in rows]

    @staticmethod
    def serialize_log(row: AuditLog) -> Dict[str, Any]:
        return {
            "id": row.id,
            "timestamp": row.timestamp.isoformat() + "Z" if row.timestamp else None,
            "user_id": row.user_id,
            "username": row.username,
            "session_id": row.session_id,
            "event_type": row.event_type,
            "resource_slug": row.resource_slug,
            "decision": row.decision,
            "trust_score_before": row.trust_score_before,
            "trust_score_after": row.trust_score_after,
            "trust_delta": row.trust_delta,
            "ip_address": row.ip_address,
            "reason": row.reason,
            "metadata": row.metadata_json or {},
        }

    @staticmethod
    def export_csv(rows: List[Dict[str, Any]]) -> str:
        output = io.StringIO()
        fieldnames = [
            "id",
            "timestamp",
            "username",
            "event_type",
            "resource_slug",
            "decision",
            "trust_score_before",
            "trust_score_after",
            "trust_delta",
            "ip_address",
            "reason",
        ]
        writer = csv.DictWriter(output, fieldnames=fieldnames)
        writer.writeheader()
        for row in rows:
            writer.writerow({k: row.get(k, "") for k in fieldnames})
        return output.getvalue()

    @staticmethod
    def export_json(rows: List[Dict[str, Any]]) -> str:
        return json.dumps(rows, indent=2)
