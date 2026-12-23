"""Resource Access Controller: combines PDP, Trust Engine, sensitivity levels, and Step-Up."""

from datetime import timedelta
from typing import Any, Dict, Tuple
from sqlalchemy.orm import Session

from backend.audit.logger import AuditService
from backend.auth.service import AuthService
from backend.models.identity import User, utcnow
from backend.models.policy import Resource
from backend.models.telemetry import UserSession
from backend.pdp.service import default_pdp
from backend.trust_engine.calculator import TrustEngine


class ResourceAccessController:
    """Enforces adaptive access decisions per protected resource."""

    @staticmethod
    def request_resource_access(
        db: Session,
        *,
        user: User,
        session: UserSession,
        resource: Resource,
        context: Dict[str, Any],
    ) -> Tuple[Dict[str, Any], int]:
        thresholds = default_pdp.get_thresholds(db)
        trust_result = TrustEngine.evaluate_session(
            db,
            user=user,
            session=session,
            context=context,
            thresholds=thresholds,
            trigger_source="RESOURCE_REQUEST",
        )

        # Pass device_trusted from TrustEngine into PDP context
        pdp_context = dict(context)
        pdp_context["device_trusted"] = trust_result["device_trusted"]

        pdp_decision = default_pdp.evaluate_access(
            db,
            user=user,
            resource=resource,
            context=pdp_context,
            action="read",
        )

        role_name = user.role.name if user.role else "employee"
        role_policy = default_pdp.get_role_policy(db, role_name)
        allow_base = int(thresholds.get("allow_threshold", 70))
        step_up_floor = int(thresholds.get("step_up_threshold", 40))
        stop_floor = int(role_policy.get("stop_threshold", thresholds.get("terminate_threshold", 20)))
        freshness_sec = int(thresholds.get("step_up_freshness_seconds", 300))

        effective_allow_threshold = min(
            98,
            max(
                allow_base + int(resource.min_trust_offset or 0),
                int(pdp_decision.required_min_trust or 0),
            ),
        )

        score = trust_result["score"]
        now = utcnow()
        step_up_fresh = bool(
            session.step_up_verified_at
            and (now - session.step_up_verified_at) <= timedelta(seconds=freshness_sec)
        )

        # Enforce hard per-role stop limit: immediately terminate session & notify admin
        stopped_by_policy = False
        if score < stop_floor:
            stop_msg = (
                f"Process stopped by '{role_name}' policy: trust score ({score}) "
                f"is below stop limit ({stop_floor}). Admin notified."
            )
            AuthService.terminate_session(db, session, stop_msg, user.username)
            AuditService.log_security_event(
                db,
                severity="CRITICAL",
                event_type="TRUST_THRESHOLD_STOP",
                user_id=user.id,
                session_id=session.id,
                ip_address=context.get("ip_address", ""),
                description=stop_msg,
            )
            final_decision = "DENY"
            reason = stop_msg
            stopped_by_policy = True
        # Decision resolution
        elif not pdp_decision.allowed:
            final_decision = "DENY"
            reason = pdp_decision.reason
            if not pdp_decision.rbac_passed:
                AuditService.log_event(
                    db,
                    event_type="PRIVILEGE_MISUSE",
                    decision="DENY",
                    username=user.username,
                    user_id=user.id,
                    session_id=session.id,
                    resource_slug=resource.slug,
                    trust_score_before=trust_result["previous_score"],
                    trust_score_after=score,
                    ip_address=context.get("ip_address", ""),
                    reason=reason,
                )
        elif session.status == "RESTRICTED":
            final_decision = "STEP-UP" if score >= step_up_floor else "DENY"
            reason = (
                "Session is currently restricted; step-up TOTP verification required."
                if final_decision == "STEP-UP"
                else "Restricted session trust score is below minimum threshold."
            )
        elif score < step_up_floor:
            final_decision = "DENY"
            reason = (
                f"Trust score ({score}) is below minimum threshold ({step_up_floor}) "
                f"for '{resource.name}'."
            )
        elif score < effective_allow_threshold:
            if step_up_fresh and session.status == "ACTIVE":
                final_decision = "ALLOW"
                reason = (
                    f"Access allowed via recent TOTP step-up verification "
                    f"(trust={score}, resource threshold={effective_allow_threshold})."
                )
            else:
                final_decision = "STEP-UP"
                session.status = "STEP_UP_REQUIRED"
                reason = (
                    f"Trust score ({score}) is below '{resource.sensitivity_level}' resource "
                    f"threshold ({effective_allow_threshold}). Fresh TOTP step-up required."
                )
        else:
            final_decision = "ALLOW"
            reason = (
                f"Access granted: RBAC, policies, and trust score ({score} >= "
                f"{effective_allow_threshold}) satisfied."
            )

        AuditService.log_event(
            db,
            event_type="RESOURCE_ACCESS",
            decision=final_decision,
            username=user.username,
            user_id=user.id,
            session_id=session.id,
            resource_slug=resource.slug,
            trust_score_before=trust_result["previous_score"],
            trust_score_after=score,
            ip_address=context.get("ip_address", ""),
            reason=reason,
            metadata={
                "sensitivity": resource.sensitivity_level,
                "effective_threshold": effective_allow_threshold,
                "matched_policies": pdp_decision.matched_policies,
            },
        )

        payload: Dict[str, Any] = {
            "decision": final_decision,
            "access_granted": final_decision == "ALLOW",
            "reason": reason,
            "effective_threshold": effective_allow_threshold,
            "step_up_floor": step_up_floor,
            "resource": {
                "id": resource.id,
                "name": resource.name,
                "slug": resource.slug,
                "category": resource.category,
                "sensitivity_level": resource.sensitivity_level,
                "required_permission": resource.required_permission,
                "min_trust_offset": resource.min_trust_offset,
            },
            "trust": trust_result,
            "session_status": session.status,
            "session_terminated": stopped_by_policy,
            "stopped_by_policy": stopped_by_policy,
            "stop_threshold": stop_floor,
            "matched_policies": pdp_decision.matched_policies,
        }

        if final_decision == "ALLOW":
            payload["resource"]["content_preview"] = resource.content_preview
            return payload, 200
        return payload, 403
