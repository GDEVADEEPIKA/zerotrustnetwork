"""Continuous Monitoring & Session Manager for active session verification."""

from datetime import timedelta
from typing import Any, Dict
from sqlalchemy.orm import Session

from backend.audit.logger import AuditService
from backend.auth.service import AuthService
from backend.models.identity import User, utcnow
from backend.models.telemetry import AuditLog, ContextEvent, UserSession
from backend.pdp.service import default_pdp
from backend.trust_engine.calculator import TrustEngine


class ContinuousSessionManager:
    """Monitors active sessions via heartbeats and every protected request."""

    @staticmethod
    def check_request_anomalies(
        db: Session,
        *,
        user: User,
        session: UserSession,
        context: Dict[str, Any],
        thresholds: Dict[str, int],
    ) -> Dict[str, Any]:
        """Detect mid-session hijack (IP/device shift) and enforce restrict -> terminate."""
        cur_ip = context.get("ip_address", session.ip_address)
        cur_fp = context.get("device_fingerprint", session.device_fingerprint)

        ip_changed = cur_ip != session.ip_address
        fp_changed = cur_fp != session.device_fingerprint

        if ip_changed or fp_changed:
            detail = (
                f"Mid-session context shift detected for '{user.username}': "
                f"bound=({session.ip_address}, {session.device_fingerprint}) vs "
                f"observed=({cur_ip}, {cur_fp})."
            )
            if session.status == "RESTRICTED" or (ip_changed and fp_changed):
                # If already restricted or simultaneous IP + device swap, escalate:
                # First occurrence restricts; second occurrence (or already restricted) terminates
                if session.status == "RESTRICTED":
                    AuthService.terminate_session(
                        db, session, f"Session hijack confirmed: {detail}", user.username
                    )
                    AuditService.log_security_event(
                        db,
                        severity="CRITICAL",
                        event_type="SESSION_HIJACK",
                        user_id=user.id,
                        session_id=session.id,
                        ip_address=cur_ip,
                        description=f"Terminated hijacked session: {detail}",
                    )
                    return {"terminated": True, "restricted": True, "reason": detail}

                session.status = "RESTRICTED"
                AuditService.log_security_event(
                    db,
                    severity="HIGH",
                    event_type="SESSION_HIJACK",
                    user_id=user.id,
                    session_id=session.id,
                    ip_address=cur_ip,
                    description=f"Restricted session on hijack indicator: {detail}",
                )
                AuditService.log_event(
                    db,
                    event_type="SESSION_RESTRICTED",
                    decision="DENY",
                    username=user.username,
                    user_id=user.id,
                    session_id=session.id,
                    trust_score_before=session.current_trust_score,
                    trust_score_after=session.current_trust_score,
                    ip_address=cur_ip,
                    reason=detail,
                )
                return {"terminated": False, "restricted": True, "reason": detail}

            # Single attribute shift -> restrict first
            session.status = "RESTRICTED"
            AuditService.log_security_event(
                db,
                severity="HIGH",
                event_type="SESSION_HIJACK",
                user_id=user.id,
                session_id=session.id,
                ip_address=cur_ip,
                description=f"Restricted session on context shift: {detail}",
            )
            return {"terminated": False, "restricted": True, "reason": detail}

        return {"terminated": False, "restricted": session.status == "RESTRICTED", "reason": ""}

    @staticmethod
    def handle_privilege_misuse(
        db: Session,
        *,
        user: User,
        session: UserSession,
        context: Dict[str, Any],
    ) -> None:
        """Lower trust and restrict/terminate session on repeated privilege misuse."""
        ten_min_ago = utcnow() - timedelta(minutes=10)
        misuse_count = (
            db.query(AuditLog)
            .filter(
                AuditLog.user_id == user.id,
                AuditLog.timestamp >= ten_min_ago,
                AuditLog.event_type == "PRIVILEGE_MISUSE",
            )
            .count()
        )
        thresholds = default_pdp.get_thresholds(db)
        TrustEngine.evaluate_session(
            db,
            user=user,
            session=session,
            context=context,
            thresholds=thresholds,
            trigger_source="PRIVILEGE_MISUSE",
        )
        if misuse_count >= 4:
            AuthService.terminate_session(
                db,
                session,
                f"Terminated due to repeated privilege misuse ({misuse_count} attempts).",
                user.username,
            )
            AuditService.log_security_event(
                db,
                severity="CRITICAL",
                event_type="PRIVILEGE_MISUSE",
                user_id=user.id,
                session_id=session.id,
                ip_address=context.get("ip_address", ""),
                description=f"Session terminated after {misuse_count} privilege misuse probes.",
            )
        elif misuse_count >= 2 and session.status != "TERMINATED":
            session.status = "RESTRICTED"
            AuditService.log_security_event(
                db,
                severity="HIGH",
                event_type="PRIVILEGE_MISUSE",
                user_id=user.id,
                session_id=session.id,
                ip_address=context.get("ip_address", ""),
                description=f"Session restricted after {misuse_count} unauthorized endpoint probes.",
            )

    @staticmethod
    def process_heartbeat(
        db: Session,
        *,
        user: User,
        session: UserSession,
        context: Dict[str, Any],
    ) -> Dict[str, Any]:
        """Process ~15s frontend heartbeat and continuously re-evaluate trust & session state."""
        now = utcnow()
        thresholds = default_pdp.get_thresholds(db)

        anomaly = ContinuousSessionManager.check_request_anomalies(
            db, user=user, session=session, context=context, thresholds=thresholds
        )
        trust_result = TrustEngine.evaluate_session(
            db,
            user=user,
            session=session,
            context=context,
            thresholds=thresholds,
            trigger_source="HEARTBEAT",
        )

        db.add(
            ContextEvent(
                session_id=session.id,
                user_id=user.id,
                event_type="HEARTBEAT",
                ip_address=context["ip_address"],
                geo_country=context["geo_country"],
                geo_lat=context["geo_lat"],
                geo_lon=context["geo_lon"],
                device_fingerprint=context["device_fingerprint"],
                request_path="/api/session/heartbeat",
            )
        )
        db.flush()

        if anomaly.get("terminated"):
            return {
                "session_status": "TERMINATED",
                "action_required": "TERMINATED",
                "reason": anomaly["reason"],
                "trust": trust_result,
            }

        score = trust_result["score"]
        role_name = user.role.name if user.role else "employee"
        role_policy = default_pdp.get_role_policy(db, role_name)
        allow_th = int(role_policy.get("allow_threshold", thresholds.get("allow_threshold", 70)))
        step_up_th = int(role_policy.get("step_up_threshold", thresholds.get("step_up_threshold", 40)))
        term_th = int(role_policy.get("stop_threshold", thresholds.get("terminate_threshold", 20)))
        freshness_sec = int(thresholds.get("step_up_freshness_seconds", 300))

        if trust_result.get("impossible_travel"):
            AuditService.log_security_event(
                db,
                severity="CRITICAL",
                event_type="IMPOSSIBLE_TRAVEL",
                user_id=user.id,
                session_id=session.id,
                ip_address=context["ip_address"],
                description=f"Impossible travel detected during heartbeat for '{user.username}'.",
            )

        action_required = "NONE"
        reason = "Session healthy."

        if score < term_th:
            stop_msg = (
                f"Process stopped by '{role_name}' policy: trust score ({score}) "
                f"dropped below stop limit ({term_th}). Admin notified."
            )
            AuthService.terminate_session(db, session, stop_msg, user.username)
            AuditService.log_event(
                db,
                event_type="TRUST_THRESHOLD_STOP",
                decision="DENY",
                username=user.username,
                user_id=user.id,
                session_id=session.id,
                trust_score_before=trust_result["previous_score"],
                trust_score_after=score,
                ip_address=context["ip_address"],
                reason=stop_msg,
            )
            AuditService.log_security_event(
                db,
                severity="CRITICAL",
                event_type="TRUST_THRESHOLD_STOP",
                user_id=user.id,
                session_id=session.id,
                ip_address=context["ip_address"],
                description=stop_msg,
            )
            return {
                "session_status": "TERMINATED",
                "action_required": "TERMINATED",
                "stopped_by_policy": True,
                "reason": stop_msg,
                "trust": trust_result,
            }
        elif score < step_up_th:
            if session.status == "RESTRICTED":
                AuthService.terminate_session(
                    db,
                    session,
                    f"Persistent low trust ({score} < {step_up_th}) while restricted.",
                    user.username,
                )
                return {
                    "session_status": "TERMINATED",
                    "action_required": "TERMINATED",
                    "reason": f"Restricted session terminated (trust={score}).",
                    "trust": trust_result,
                }
            session.status = "RESTRICTED"
            action_required = "STEP_UP"
            reason = f"Trust dropped below {step_up_th} ({score}); session restricted."
        elif score < allow_th:
            step_up_fresh = bool(
                session.step_up_verified_at
                and (now - session.step_up_verified_at) <= timedelta(seconds=freshness_sec)
            )
            if anomaly.get("restricted"):
                action_required = "STEP_UP"
                reason = anomaly["reason"]
            elif not step_up_fresh:
                session.status = "STEP_UP_REQUIRED"
                action_required = "STEP_UP"
                reason = f"Trust score ({score}) below {allow_th}; step-up authentication required."
            else:
                action_required = "NONE"
                reason = "Trust moderate; recent step-up verification active."
        else:
            if not anomaly.get("restricted") and session.status != "TERMINATED":
                session.status = "ACTIVE"

        session.last_activity_at = now
        return {
            "session_status": session.status,
            "action_required": action_required,
            "reason": reason,
            "trust": trust_result,
        }
