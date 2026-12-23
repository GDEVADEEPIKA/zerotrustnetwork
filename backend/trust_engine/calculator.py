"""Dynamic Trust Engine computing 0-100 context-aware trust scores with explainability."""

from datetime import timedelta
import math
from typing import Any, Dict, List, Optional
from sqlalchemy.orm import Session

from backend.config import DEFAULT_THRESHOLDS, TRUST_WEIGHTS
from backend.models.identity import Device, User, utcnow
from backend.models.telemetry import AuditLog, ContextEvent, SecurityEvent, TrustHistory, UserSession


def haversine_km(lat1: float, lon1: float, lat2: float, lon2: float) -> float:
    """Compute great-circle distance in kilometers between two lat/lon coordinates."""
    r = 6371.0
    phi1, phi2 = math.radians(lat1), math.radians(lat2)
    d_phi = math.radians(lat2 - lat1)
    d_lambda = math.radians(lon2 - lon1)
    a = (
        math.sin(d_phi / 2) ** 2
        + math.cos(phi1) * math.cos(phi2) * math.sin(d_lambda / 2) ** 2
    )
    return 2 * r * math.atan2(math.sqrt(a), math.sqrt(1 - a))


def _hour_in_range(hour: int, start: int, end: int) -> bool:
    if start <= end:
        return start <= hour <= end
    return hour >= start or hour <= end


class TrustEngine:
    """Computes dynamic trust score (0-100) and per-factor breakdown."""

    @staticmethod
    def evaluate_session(
        db: Session,
        *,
        user: User,
        session: UserSession,
        context: Dict[str, Any],
        thresholds: Optional[Dict[str, int]] = None,
        trigger_source: str = "REQUEST",
        record_history: bool = True,
    ) -> Dict[str, Any]:
        now = utcnow()
        weights = TRUST_WEIGHTS
        th = thresholds or DEFAULT_THRESHOLDS

        previous_score = session.current_trust_score
        score = int(weights["base_score"])
        factors: List[Dict[str, Any]] = []

        # 1. Device Trust (-25 if unregistered/unknown/revoked)
        fp = context.get("device_fingerprint", session.device_fingerprint)
        device = (
            db.query(Device)
            .filter(
                Device.user_id == user.id,
                Device.fingerprint_hash == fp,
                Device.is_trusted.is_(True),
                Device.is_revoked.is_(False),
            )
            .first()
        )
        device_trusted = device is not None
        if not device_trusted:
            pen = int(weights["unregistered_device"])
            score -= pen
            factors.append(
                {
                    "key": "unregistered_device",
                    "label": "Unregistered / Unknown Device",
                    "penalty": -pen,
                    "active": True,
                    "detail": f"Device fingerprint '{fp}' is not registered as trusted.",
                }
            )
        else:
            factors.append(
                {
                    "key": "unregistered_device",
                    "label": "Registered Trusted Device",
                    "penalty": 0,
                    "active": False,
                    "detail": f"Verified device '{device.device_name}'.",
                }
            )

        # 2. IP / Location & Impossible Travel (-15 or -40)
        cur_ip = context.get("ip_address", session.ip_address)
        cur_country = context.get("geo_country", session.geo_country)
        cur_lat = float(context.get("geo_lat", session.geo_lat))
        cur_lon = float(context.get("geo_lon", session.geo_lon))

        # Check recent context event for travel velocity
        prev_evt = (
            db.query(ContextEvent)
            .filter(ContextEvent.user_id == user.id)
            .order_by(ContextEvent.created_at.desc(), ContextEvent.id.desc())
            .first()
        )
        impossible_travel = False
        travel_detail = ""
        if prev_evt:
            dist_km = haversine_km(prev_evt.geo_lat, prev_evt.geo_lon, cur_lat, cur_lon)
            elapsed_hours = max(
                (now - prev_evt.created_at).total_seconds() / 3600.0, 1.0 / 60.0
            )
            speed_kmh = dist_km / elapsed_hours
            if dist_km > 250.0 and speed_kmh > float(weights["impossible_travel_speed_kmh"]):
                impossible_travel = True
                travel_detail = (
                    f"Moved {dist_km:.0f} km from {prev_evt.geo_country} to {cur_country} "
                    f"at ~{speed_kmh:.0f} km/h."
                )

        if impossible_travel:
            pen = int(weights["impossible_travel"])
            score -= pen
            factors.append(
                {
                    "key": "impossible_travel",
                    "label": "Impossible Travel Detected",
                    "penalty": -pen,
                    "active": True,
                    "detail": travel_detail,
                }
            )
        elif cur_ip != user.baseline_ip or cur_country != user.baseline_country:
            pen = int(weights["new_ip_location"])
            score -= pen
            factors.append(
                {
                    "key": "new_ip_location",
                    "label": "New IP / Location vs Baseline",
                    "penalty": -pen,
                    "active": True,
                    "detail": (
                        f"Current {cur_ip} ({cur_country}) differs from baseline "
                        f"{user.baseline_ip} ({user.baseline_country})."
                    ),
                }
            )
        else:
            factors.append(
                {
                    "key": "location_baseline",
                    "label": "Baseline IP & Location",
                    "penalty": 0,
                    "active": False,
                    "detail": f"Matches baseline {user.baseline_ip} ({user.baseline_country}).",
                }
            )

        # 3. Access outside user's normal/allowed hours (-10)
        cur_hour = int(context.get("hour", now.hour))
        if not _hour_in_range(cur_hour, user.normal_hours_start, user.normal_hours_end):
            pen = int(weights["outside_allowed_hours"])
            score -= pen
            factors.append(
                {
                    "key": "outside_allowed_hours",
                    "label": "Outside Normal Working Hours",
                    "penalty": -pen,
                    "active": True,
                    "detail": (
                        f"Hour {cur_hour:02d}:00 is outside user baseline "
                        f"{user.normal_hours_start:02d}:00-{user.normal_hours_end:02d}:00."
                    ),
                }
            )
        else:
            factors.append(
                {
                    "key": "outside_allowed_hours",
                    "label": "Within Normal Working Hours",
                    "penalty": 0,
                    "active": False,
                    "detail": f"Hour {cur_hour:02d}:00 is within allowed window.",
                }
            )

        # 4. Failed login / TOTP attempts in last 15 min (-5 each, max -20)
        window_15m = now - timedelta(minutes=int(weights["failed_attempt_window_minutes"]))
        failed_count = (
            db.query(AuditLog)
            .filter(
                AuditLog.user_id == user.id,
                AuditLog.timestamp >= window_15m,
                AuditLog.event_type.in_(["LOGIN_FAILED", "TOTP_FAILED", "STEP_UP_FAILED"]),
            )
            .count()
        )
        failed_pen = min(
            failed_count * int(weights["failed_attempt_each"]),
            int(weights["failed_attempt_max"]),
        )
        score -= failed_pen
        factors.append(
            {
                "key": "failed_attempts",
                "label": "Recent Failed Auth / TOTP Attempts",
                "penalty": -failed_pen,
                "active": failed_pen > 0,
                "detail": (
                    f"{failed_count} failed attempt(s) in last 15 minutes."
                    if failed_count
                    else "No recent authentication failures."
                ),
            }
        )

        # 5. Behaviour Anomaly (up to -30: rate spike, repeated denials, unusual pattern)
        one_min_ago = now - timedelta(minutes=1)
        recent_req_count = (
            db.query(ContextEvent)
            .filter(
                ContextEvent.user_id == user.id,
                ContextEvent.created_at >= one_min_ago,
            )
            .count()
        )
        ten_min_ago = now - timedelta(minutes=10)
        recent_denials = (
            db.query(AuditLog)
            .filter(
                AuditLog.user_id == user.id,
                AuditLog.timestamp >= ten_min_ago,
                AuditLog.decision == "DENY",
            )
            .count()
        )
        privilege_misuse_count = (
            db.query(AuditLog)
            .filter(
                AuditLog.user_id == user.id,
                AuditLog.timestamp >= ten_min_ago,
                AuditLog.event_type == "PRIVILEGE_MISUSE",
            )
            .count()
        )

        behav_pen = 0
        behav_notes: List[str] = []
        if recent_req_count >= int(weights["behaviour_rate_limit_per_min"]):
            behav_pen += int(weights["behaviour_rate_spike"])
            behav_notes.append(f"rate spike ({recent_req_count} req/min)")
        if recent_denials >= int(weights["behaviour_denials_threshold"]):
            behav_pen += int(weights["behaviour_repeated_denials"])
            behav_notes.append(f"repeated denials ({recent_denials} in 10m)")
        if privilege_misuse_count >= 1 or context.get("unusual_pattern"):
            behav_pen += int(weights["behaviour_unusual_pattern"])
            behav_notes.append("unusual/privileged resource pattern")

        behav_pen = min(behav_pen, int(weights["behaviour_max"]))
        score -= behav_pen
        factors.append(
            {
                "key": "behaviour_anomaly",
                "label": "Behaviour Anomaly Analysis",
                "penalty": -behav_pen,
                "active": behav_pen > 0,
                "detail": (
                    ", ".join(behav_notes)
                    if behav_notes
                    else "Normal request rate and resource access pattern."
                ),
            }
        )

        # 6. Session Activity (up to -20: idle too long, token reused from another device/IP)
        idle_seconds = max(0.0, (now - session.last_activity_at).total_seconds())
        token_reused = (
            fp != session.device_fingerprint or cur_ip != session.ip_address
        )
        sess_pen = 0
        sess_notes: List[str] = []
        if idle_seconds > float(weights["session_idle_warn_seconds"]):
            sess_pen += int(weights["session_idle"])
            sess_notes.append(f"idle {int(idle_seconds)}s")
        if token_reused:
            sess_pen += int(weights["session_token_reuse"])
            sess_notes.append(
                f"token context mismatch (bound={session.ip_address}/{session.device_fingerprint}, "
                f"observed={cur_ip}/{fp})"
            )
        sess_pen = min(sess_pen, int(weights["session_activity_max"]))
        score -= sess_pen
        factors.append(
            {
                "key": "session_activity",
                "label": "Session Activity & Token Binding",
                "penalty": -sess_pen,
                "active": sess_pen > 0,
                "detail": (
                    "; ".join(sess_notes)
                    if sess_notes
                    else "Active session bound cleanly to device and IP."
                ),
            }
        )

        # Clamp to 0..100
        final_score = max(0, min(100, score))

        role_name = user.role.name if user.role else "employee"
        role_policy = None
        try:
            from backend.pdp.service import default_pdp

            role_policy = default_pdp.get_role_policy(db, role_name)
        except Exception:
            role_policy = None

        allow_th = int(th.get("allow_threshold", 70))
        step_up_th = int(th.get("step_up_threshold", 40))
        stop_th = int(
            role_policy.get("stop_threshold", th.get("terminate_threshold", 20))
            if role_policy
            else th.get("terminate_threshold", 20)
        )
        if final_score >= allow_th:
            decision = "ALLOW"
        elif final_score >= step_up_th:
            decision = "STEP-UP"
        else:
            decision = "DENY"

        # Detect suspicious active factors and emit deduped SecurityEvent for admin red badge
        active_factors = [f for f in factors if f.get("active") and f.get("penalty", 0) < 0]
        if active_factors and trigger_source not in ("TEST_DRY_RUN",):
            recent_cutoff = now - timedelta(seconds=60)
            if final_score < stop_th:
                sev = "CRITICAL"
                evt_type = "TRUST_BELOW_STOP_LIMIT"
            elif impossible_travel or token_reused or final_score < step_up_th:
                sev = "HIGH"
                evt_type = "SUSPICIOUS_ACTIVITY"
            else:
                sev = "MEDIUM"
                evt_type = "TRUST_SCORE_DROP"

            # Avoid spamming duplicate unresolved alerts for the same session & event type within 60s
            existing_alert = (
                db.query(SecurityEvent)
                .filter(
                    SecurityEvent.session_id == session.id,
                    SecurityEvent.event_type == evt_type,
                    SecurityEvent.resolved.is_(False),
                    SecurityEvent.created_at >= recent_cutoff,
                )
                .first()
            )
            if not existing_alert and (
                final_score < previous_score or final_score < stop_th or impossible_travel or token_reused
            ):
                summary = ", ".join(
                    f"{f['label']} ({f['penalty']})" for f in active_factors[:4]
                )
                db.add(
                    SecurityEvent(
                        severity=sev,
                        event_type=evt_type,
                        user_id=user.id,
                        session_id=session.id,
                        ip_address=cur_ip[:64],
                        description=(
                            f"[{role_name}] {user.username} trust dropped "
                            f"{previous_score} → {final_score} (stop limit: {stop_th}): {summary}"
                        )[:500],
                    )
                )

        # If score dropped below allow threshold compared to previous, invalidate old step-up grace
        if final_score < allow_th and previous_score >= allow_th:
            session.step_up_verified_at = None

        session.current_trust_score = final_score

        if record_history:
            db.add(
                TrustHistory(
                    session_id=session.id,
                    user_id=user.id,
                    previous_score=previous_score,
                    new_score=final_score,
                    decision=decision,
                    factors_json=factors,
                    trigger_source=trigger_source,
                )
            )
            db.flush()

        return {
            "score": final_score,
            "previous_score": previous_score,
            "decision": decision,
            "stop_threshold": stop_th,
            "below_stop_limit": final_score < stop_th,
            "device_trusted": device_trusted,
            "impossible_travel": impossible_travel,
            "token_reused": token_reused,
            "factors": factors,
        }
