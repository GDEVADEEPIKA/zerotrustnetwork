"""Unit tests for the Dynamic Trust Engine weights, caps, clamping, and explainability."""

from datetime import timedelta

from backend.extensions import db_session
from backend.models.identity import User, utcnow
from backend.models.telemetry import AuditLog, ContextEvent, UserSession
from backend.trust_engine.calculator import TrustEngine


def _make_session(db, user: User, fp: str = "fp-alice-laptop", ip: str = "127.0.0.1"):
    now = utcnow()
    s = UserSession(
        id=f"sess-{user.username}-{now.timestamp()}",
        user_id=user.id,
        jti=f"jti-{user.username}-{now.timestamp()}",
        device_fingerprint=fp,
        ip_address=ip,
        geo_country=user.baseline_country,
        geo_lat=user.baseline_lat,
        geo_lon=user.baseline_lon,
        status="ACTIVE",
        current_trust_score=100,
        created_at=now,
        last_activity_at=now,
        expires_at=now + timedelta(minutes=15),
    )
    db.add(s)
    db.flush()
    return s


def test_clean_baseline_score_is_100(app_ctx):
    with db_session() as db:
        alice = db.query(User).filter(User.username == "alice").first()
        sess = _make_session(db, alice)
        res = TrustEngine.evaluate_session(
            db,
            user=alice,
            session=sess,
            context={
                "device_fingerprint": "fp-alice-laptop",
                "ip_address": "127.0.0.1",
                "geo_country": "IN",
                "geo_lat": 12.9716,
                "geo_lon": 77.5946,
                "hour": 12,
            },
        )
        assert res["score"] == 100
        assert res["decision"] == "ALLOW"
        assert res["device_trusted"] is True
        assert all(not f["active"] for f in res["factors"])


def test_unregistered_device_new_ip_and_off_hours_penalties(app_ctx):
    with db_session() as db:
        alice = db.query(User).filter(User.username == "alice").first()
        sess = _make_session(db, alice, fp="unknown-fp", ip="103.21.58.19")
        res = TrustEngine.evaluate_session(
            db,
            user=alice,
            session=sess,
            context={
                "device_fingerprint": "unknown-fp",
                "ip_address": "103.21.58.19",
                "geo_country": "IN",
                "geo_lat": 12.9716,
                "geo_lon": 77.5946,
                "hour": 23,  # outside 08-20
            },
        )
        # 100 - 25 (unregistered) - 15 (new IP) - 10 (off-hours) = 50 -> STEP-UP
        assert res["score"] == 50
        assert res["decision"] == "STEP-UP"


def test_impossible_travel_penalty_40(app_ctx):
    with db_session() as db:
        alice = db.query(User).filter(User.username == "alice").first()
        sess = _make_session(db, alice, fp="fp-alice-laptop", ip="127.0.0.1")
        db.add(
            ContextEvent(
                session_id=sess.id,
                user_id=alice.id,
                event_type="LOGIN",
                ip_address="127.0.0.1",
                geo_country="IN",
                geo_lat=12.9716,
                geo_lon=77.5946,
                device_fingerprint="fp-alice-laptop",
                request_path="/api/auth/totp/verify",
            )
        )
        db.flush()

        res = TrustEngine.evaluate_session(
            db,
            user=alice,
            session=sess,
            context={
                "device_fingerprint": "fp-alice-laptop",
                "ip_address": "127.0.0.1",
                "geo_country": "US",
                "geo_lat": 40.7128,
                "geo_lon": -74.0060,
                "hour": 12,
            },
        )
        # 100 - 40 (impossible travel replaces -15) = 60 -> STEP-UP
        assert res["impossible_travel"] is True
        assert res["score"] == 60
        assert res["decision"] == "STEP-UP"


def test_failed_attempts_capped_at_20(app_ctx):
    with db_session() as db:
        alice = db.query(User).filter(User.username == "alice").first()
        sess = _make_session(db, alice)
        for _ in range(6):
            db.add(
                AuditLog(
                    user_id=alice.id,
                    username=alice.username,
                    event_type="LOGIN_FAILED",
                    decision="DENY",
                )
            )
        db.flush()

        res = TrustEngine.evaluate_session(
            db,
            user=alice,
            session=sess,
            context={
                "device_fingerprint": "fp-alice-laptop",
                "ip_address": "127.0.0.1",
                "geo_country": "IN",
                "geo_lat": 12.9716,
                "geo_lon": 77.5946,
                "hour": 12,
            },
        )
        # 6 * 5 = 30, capped at -20 for failed_attempts (plus -10 repeated denials behaviour = 70)
        failed_factor = next(f for f in res["factors"] if f["key"] == "failed_attempts")
        assert failed_factor["penalty"] == -20
        assert res["score"] == 70


def test_behaviour_and_session_reuse_clamped_to_zero_floor(app_ctx):
    with db_session() as db:
        alice = db.query(User).filter(User.username == "alice").first()
        sess = _make_session(db, alice, fp="fp-alice-laptop", ip="127.0.0.1")
        sess.last_activity_at = utcnow() - timedelta(seconds=500)

        for _ in range(26):
            db.add(
                ContextEvent(
                    session_id=sess.id,
                    user_id=alice.id,
                    event_type="RESOURCE_REQUEST",
                    ip_address="127.0.0.1",
                    geo_country="IN",
                    geo_lat=12.9716,
                    geo_lon=77.5946,
                    device_fingerprint="fp-alice-laptop",
                    request_path="/api/resources",
                )
            )
        for _ in range(4):
            db.add(
                AuditLog(
                    user_id=alice.id,
                    username=alice.username,
                    event_type="PRIVILEGE_MISUSE",
                    decision="DENY",
                )
            )
        db.flush()

        res = TrustEngine.evaluate_session(
            db,
            user=alice,
            session=sess,
            context={
                "device_fingerprint": "attacker-fp",
                "ip_address": "198.51.100.44",
                "geo_country": "US",
                "geo_lat": 40.7128,
                "geo_lon": -74.0060,
                "hour": 23,
            },
        )
        # Total penalties exceed 100 => clamped at 0 -> DENY
        assert res["score"] == 0
        assert res["decision"] == "DENY"
