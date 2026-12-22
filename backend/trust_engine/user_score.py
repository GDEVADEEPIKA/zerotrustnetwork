"""Saves changes to a user's lasting trust score and tells the admin."""

from sqlalchemy.orm import Session

from backend.access_rules import (
    DEPARTMENTS,
    RESOURCES,
    UNREGISTERED_IP,
    crossed_minimums,
    is_low_trust,
)
from backend.audit.logger import AuditService
from backend.config import Config
from backend.models.identity import User
from backend.models.telemetry import SecurityEvent, TrustScoreEvent, UserSession

LOW_TRUST_ALERT = "LOW_TRUST"


def terminate_all_sessions(db: Session, user: User, reason: str, actor: str) -> int:
    from backend.auth.service import AuthService

    sessions = (
        db.query(UserSession)
        .filter(UserSession.user_id == user.id, UserSession.status != "TERMINATED")
        .all()
    )
    for item in sessions:
        AuthService.terminate_session(db, item, reason, actor)
    return len(sessions)


def change_score(
    db: Session,
    user: User,
    *,
    new_score: int,
    event_type: str,
    reason: str,
    resource_slug: str | None = None,
    attempted_ip: str = "",
    session_id: str | None = None,
) -> None:
    """The only function that writes users.trust_score."""
    old_score = user.trust_score
    new_score = max(0, min(100, int(new_score)))
    user.trust_score = new_score
    db.add(
        TrustScoreEvent(
            user_id=user.id,
            resource_slug=resource_slug,
            event_type=event_type,
            delta=new_score - old_score,
            previous_score=old_score,
            new_score=new_score,
            reason=reason[:500],
            original_ip=user.registered_ip,
            attempted_ip=attempted_ip,
        )
    )
    if new_score < old_score:
        AuditService.log_security_event(
            db,
            severity="HIGH" if event_type == UNREGISTERED_IP else "MEDIUM",
            event_type=event_type,
            user_id=user.id,
            session_id=session_id,
            ip_address=attempted_ip,
            description=f"{user.username}: {reason}",
        )

    # Notification for the admin when the score falls below a resource minimum
    crossed = crossed_minimums(old_score, new_score)
    if crossed:
        role = user.role.name if user.role else ""
        blocked = [r[0] for r in RESOURCES if r[2] == role and new_score < r[3]]
        text = f"{user.username} ({DEPARTMENTS.get(role, role)}) trust is now {new_score}."
        if blocked:
            text += " Can no longer open: " + ", ".join(blocked) + "."
        AuditService.log_security_event(
            db,
            severity="CRITICAL",
            event_type=LOW_TRUST_ALERT,
            user_id=user.id,
            session_id=session_id,
            ip_address=attempted_ip,
            description=text,
        )
    elif not is_low_trust(new_score):
        db.query(SecurityEvent).filter(
            SecurityEvent.user_id == user.id, SecurityEvent.event_type == LOW_TRUST_ALERT
        ).update({"resolved": True})

    if new_score < old_score and new_score <= Config.REVOKE_SESSION_AT_SCORE:
        terminate_all_sessions(db, user, "Trust score too low.", user.username)
    db.flush()
