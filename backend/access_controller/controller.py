"""Handles "open this resource". The rules themselves are in backend/access_rules.py."""

from typing import Any, Dict, Tuple
from sqlalchemy.orm import Session

from backend.access_rules import ADMIN_ROLE, UNREGISTERED_IP, PENALTY, decide, totp_expired
from backend.audit.logger import AuditService
from backend.config import Config
from backend.models.identity import User, utcnow
from backend.models.policy import Resource
from backend.models.telemetry import UserSession
from backend.pdp.service import default_pdp
from backend.trust_engine.user_score import change_score

PENALTY_TEXT = {
    UNREGISTERED_IP: "request from an unregistered IP address",
    "UNAUTHORIZED_ROLE_ACCESS": "tried to open another department's resource",
}


class ResourceAccessController:
    @staticmethod
    def request_resource_access(
        db: Session,
        *,
        user: User,
        session: UserSession,
        resource: Resource,
        context: Dict[str, Any],
    ) -> Tuple[Dict[str, Any], int]:
        role = user.role.name if user.role else ""
        ip_address = context.get("ip_address", "")
        score_before = user.trust_score

        result = decide(
            role=role,
            status=user.status,
            is_active=user.is_active,
            totp_is_expired=totp_expired(
                session.last_totp_verified_at, utcnow(), Config.TOTP_REVALIDATION_MINUTES
            ),
            registered_ip=user.registered_ip,
            request_ip=ip_address,
            department=resource.department,
            required_score=resource.required_trust_score,
            trust_score=score_before,
        )
        decision, reason_code, message = result.decision, result.reason_code, result.message

        # The session monitor noticed something unusual (for example a new device)
        if decision == "ALLOW" and session.status == "RESTRICTED":
            decision, reason_code = "STEP_UP", "UNUSUAL_ACTIVITY"
            message = "Unusual activity noticed. Enter a new 6-digit code to continue."

        # Extra rules the admin added on the Policies screen can only block, never allow
        if decision == "ALLOW":
            extra = default_pdp.evaluate_access(
                db, user=user, resource=resource, context=context, action="read"
            )
            needed = int(extra.required_min_trust or 0)
            if not extra.allowed or score_before < needed:
                decision, reason_code = "DENY", "ADMIN_POLICY"
                message = extra.reason if not extra.allowed else (
                    f"Blocked by an admin policy: needs trust {needed}."
                )

        for index, penalty in enumerate(result.penalties):
            change_score(
                db,
                user,
                new_score=score_before - PENALTY * (index + 1),
                event_type=penalty,
                reason=f"{PENALTY_TEXT[penalty]} ({resource.name})",
                resource_slug=resource.slug,
                attempted_ip=ip_address,
                session_id=session.id,
            )
        if result.penalties and user.trust_score <= Config.REVOKE_SESSION_AT_SCORE:
            decision = "REVOKE_SESSION"

        AuditService.log_event(
            db,
            event_type="RESOURCE_ACCESS",
            decision=decision,
            username=user.username,
            user_id=user.id,
            session_id=session.id,
            resource_slug=resource.slug,
            trust_score_before=score_before,
            trust_score_after=user.trust_score,
            ip_address=ip_address,
            reason=message,
            metadata={"reason_code": reason_code, "registered_ip": user.registered_ip},
        )

        payload: Dict[str, Any] = {
            "decision": decision,
            "access_granted": decision == "ALLOW",
            "reason_code": reason_code,
            "reason": message,
            "trust_score": user.trust_score,
            "resource": {
                "name": resource.name,
                "slug": resource.slug,
                "department": resource.department,
                "required_trust_score": resource.required_trust_score,
            },
            "step_up_required": decision == "STEP_UP",
            "is_admin": role == ADMIN_ROLE,
        }
        if decision == "ALLOW":
            payload["resource"]["content_preview"] = resource.content_preview
            return payload, 200
        return payload, 403
