"""Policy Enforcement Point (PEP): intercepts every protected HTTP request."""

from functools import wraps
from typing import Optional

from flask import g, jsonify, request

from backend.access_rules import APPROVED, totp_expired
from backend.audit.logger import AuditService
from backend.auth.service import AuthService, decode_token
from backend.config import Config
from backend.extensions import db_session
from backend.models.identity import User, utcnow
from backend.models.telemetry import ContextEvent, UserSession
from backend.pdp.service import default_pdp
from backend.trust_engine.calculator import TrustEngine
from backend.utils.validation import extract_request_context


def ztna_protect(
    required_permission: Optional[str] = None,
    evaluate_trust: bool = True,
    check_anomalies: bool = True,
):
    """PEP decorator enforcing continuous authentication, session validity, and RBAC."""

    def decorator(fn):
        @wraps(fn)
        def wrapper(*args, **kwargs):
            auth_header = request.headers.get("Authorization", "")
            if not auth_header.startswith("Bearer "):
                return jsonify({"error": "Authentication required (Bearer token missing)."}), 401

            token = auth_header[7:].strip()
            payload, err = decode_token(token)
            if err or not payload or payload.get("stage") != "authenticated":
                return jsonify({"error": err or "Invalid access token."}), 401

            body = request.get_json(silent=True) or {}
            context = extract_request_context(request, body)
            if "trust_score" in body:
                return jsonify({"error": "trust_score cannot be set by a request."}), 400

            with db_session() as db:
                user_session = (
                    db.query(UserSession)
                    .filter(UserSession.id == payload.get("session_id"))
                    .first()
                )
                user = (
                    db.query(User)
                    .filter(User.id == int(payload["sub"]))
                    .first()
                )
                if not user_session or not user or not user.is_active or user.status != APPROVED:
                    return jsonify({"error": "Invalid session or inactive user."}), 401

                if user.is_locked:
                    AuthService.terminate_session(
                        db, user_session, "User account locked.", user.username
                    )
                    return jsonify({"error": "Account is locked.", "decision": "DENY"}), 403

                if user_session.jti != payload.get("jti"):
                    return jsonify({"error": "Token identifier mismatch.", "decision": "DENY"}), 401

                if user_session.status == "TERMINATED":
                    return jsonify(
                        {
                            "error": user_session.termination_reason or "Session terminated.",
                            "decision": "DENY",
                            "session_terminated": True,
                        }
                    ), 401

                now = utcnow()
                thresholds = default_pdp.get_thresholds(db)
                idle_limit = int(thresholds.get("session_idle_terminate_seconds", 900))
                idle_sec = (now - user_session.last_activity_at).total_seconds()
                if user_session.expires_at < now or idle_sec > idle_limit:
                    AuthService.terminate_session(
                        db, user_session, "Session expired or idle timeout exceeded.", user.username
                    )
                    return jsonify(
                        {
                            "error": "Session expired or idle timeout exceeded.",
                            "decision": "DENY",
                            "session_terminated": True,
                        }
                    ), 401

                user.last_seen_ip = context["ip_address"]

                # Continuous authentication: stored in the database, so a page
                # refresh or a second tab cannot skip it.
                if totp_expired(
                    user_session.last_totp_verified_at, now, Config.TOTP_REVALIDATION_MINUTES
                ):
                    user_session.last_activity_at = now
                    AuditService.log_event(
                        db,
                        event_type="TOTP_REVALIDATION_REQUIRED",
                        decision="STEP_UP",
                        username=user.username,
                        user_id=user.id,
                        session_id=user_session.id,
                        ip_address=context["ip_address"],
                        reason=f"Code check needed for {request.path}.",
                    )
                    return jsonify(
                        {
                            "error": "Enter a new 6-digit code to continue.",
                            "decision": "STEP_UP",
                            "reason_code": "CODE_EXPIRED",
                            "step_up_required": True,
                        }
                    ), 403

                # Continuous Session Manager check (hijack / privilege misuse) if available
                if check_anomalies:
                    try:
                        from backend.session_manager.manager import ContinuousSessionManager

                        cont_status = ContinuousSessionManager.check_request_anomalies(
                            db, user=user, session=user_session, context=context, thresholds=thresholds,
                            ip_checked_by_rules=request.path.startswith("/api/resources"),
                        )
                        if cont_status.get("terminated"):
                            return jsonify(
                                {
                                    "error": cont_status["reason"],
                                    "decision": "DENY",
                                    "session_terminated": True,
                                }
                            ), 401
                    except ImportError:
                        pass

                # Evaluate live trust score on every protected request
                trust_result = None
                if evaluate_trust:
                    trust_result = TrustEngine.evaluate_session(
                        db,
                        user=user,
                        session=user_session,
                        context=context,
                        thresholds=thresholds,
                        trigger_source="PEP_REQUEST",
                        record_history=False,
                    )
                    # Record request context event after trust evaluation so prior geo/rate history is clean
                    db.add(
                        ContextEvent(
                            session_id=user_session.id,
                            user_id=user.id,
                            event_type="RESOURCE_REQUEST",
                            ip_address=context["ip_address"],
                            geo_country=context["geo_country"],
                            geo_lat=context["geo_lat"],
                            geo_lon=context["geo_lon"],
                            device_fingerprint=context["device_fingerprint"],
                            request_path=context["request_path"],
                        )
                    )
                    db.flush()

                # Endpoint-level RBAC check (e.g. admin:manage)
                if required_permission:
                    user_perms = {p.code for p in (user.role.permissions if user.role else [])}
                    if required_permission not in user_perms:
                        AuditService.log_event(
                            db,
                            event_type="PRIVILEGE_MISUSE",
                            decision="DENY",
                            username=user.username,
                            user_id=user.id,
                            session_id=user_session.id,
                            trust_score_before=user_session.current_trust_score,
                            trust_score_after=user_session.current_trust_score,
                            ip_address=context["ip_address"],
                            reason=(
                                f"Unauthorized attempt on endpoint '{request.path}' "
                                f"requiring '{required_permission}'."
                            ),
                        )
                        try:
                            from backend.session_manager.manager import ContinuousSessionManager

                            ContinuousSessionManager.handle_privilege_misuse(
                                db, user=user, session=user_session, context=context
                            )
                        except ImportError:
                            pass
                        return jsonify(
                            {
                                "error": f"Forbidden: missing permission '{required_permission}'.",
                                "decision": "DENY",
                            }
                        ), 403

                user_session.last_activity_at = now
                g.db = db
                g.current_user = user
                g.current_session = user_session
                g.request_context = context
                g.trust_result = trust_result

                return fn(*args, **kwargs)

        return wrapper

    return decorator
