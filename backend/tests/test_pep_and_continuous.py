"""Integration tests for PEP, Adaptive Decisions, Step-Up, Heartbeat, Lockout, Audit, and Simulation."""

import pyotp

from backend.audit.logger import sanitize_metadata
from backend.extensions import db_session, rate_limiter
from backend.models.identity import User
from backend.seed import DEMO_TOTP_SEEDS
from backend.tests.conftest import login_demo_user


def test_pep_blocks_missing_or_revoked_tokens(app_ctx):
    _app, client = app_ctx
    r_no_auth = client.get("/api/resources")
    assert r_no_auth.status_code == 401

    token, _ = login_demo_user(client, "alice", "fp-alice-laptop")
    assert client.get(
        "/api/resources",
        headers={"Authorization": f"Bearer {token}", "X-Device-Fingerprint": "fp-alice-laptop"},
    ).status_code == 200

    # Instant server-side revocation on logout
    assert client.post(
        "/api/auth/logout",
        headers={"Authorization": f"Bearer {token}"},
    ).status_code == 200

    r_after = client.get(
        "/api/resources",
        headers={"Authorization": f"Bearer {token}", "X-Device-Fingerprint": "fp-alice-laptop"},
    )
    assert r_after.status_code == 401


def test_adaptive_step_up_and_recovery_flow(app_ctx):
    _app, client = app_ctx
    # Login bob from an unregistered device -> initial score = 75
    token, _ = login_demo_user(client, "bob", "unregistered-laptop", hour=12)

    # Bob requests HIGH resource (q4-revenue-forecast: effective threshold = 80) -> STEP-UP (75 < 80)
    r_step = client.post(
        "/api/resources/q4-revenue-forecast/access",
        headers={
            "Authorization": f"Bearer {token}",
            "X-Device-Fingerprint": "unregistered-laptop",
            "X-Simulated-Hour": "12",
        },
    )
    assert r_step.status_code == 403
    assert r_step.get_json()["decision"] == "STEP-UP"

    # Complete step-up using next valid TOTP step
    totp = pyotp.TOTP(DEMO_TOTP_SEEDS["bob"])
    import time
    next_code = totp.at((int(time.time() // 30) + 1) * 30)
    r_su = client.post(
        "/api/auth/step-up",
        json={"code": next_code},
        headers={
            "Authorization": f"Bearer {token}",
            "X-Device-Fingerprint": "unregistered-laptop",
            "X-Simulated-Hour": "12",
        },
    )
    assert r_su.status_code == 200, r_su.get_json()

    # Retry access -> ALLOW now that step-up is fresh
    r_ok = client.post(
        "/api/resources/q4-revenue-forecast/access",
        headers={
            "Authorization": f"Bearer {token}",
            "X-Device-Fingerprint": "unregistered-laptop",
            "X-Simulated-Hour": "12",
        },
    )
    assert r_ok.status_code == 200
    assert r_ok.get_json()["decision"] == "ALLOW"
    assert "content_preview" in r_ok.get_json()["resource"]


def test_lockout_and_admin_unlock(app_ctx):
    _app, client = app_ctx
    admin_token, _ = login_demo_user(client, "admin", "fp-admin-workstation", hour=12)

    for i in range(5):
        resp = client.post(
            "/api/auth/login",
            json={"username": "alice", "password": f"Wrong{i}!"},
        )
    assert resp.status_code == 423
    assert resp.get_json()["locked"] is True

    with db_session() as db:
        alice = db.query(User).filter(User.username == "alice").first()
        alice_id = alice.id

    rate_limiter.reset()
    unlock = client.post(
        f"/api/admin/users/{alice_id}/unlock",
        headers={
            "Authorization": f"Bearer {admin_token}",
            "X-Device-Fingerprint": "fp-admin-workstation",
            "X-Simulated-Hour": "12",
        },
    )
    assert unlock.status_code == 200

    login_ok = client.post(
        "/api/auth/login",
        json={"username": "alice", "password": "Demo@1234"},
    )
    assert login_ok.status_code == 200


def test_audit_sanitization_never_leaks_secrets():
    raw = {
        "username": "alice",
        "password": "my-secret-password",
        "totp_secret": "ABCDEF",
        "access_token": "jwt.xyz",
        "nested": {"authorization": "Bearer secret123", "ip": "127.0.0.1"},
    }
    clean = sanitize_metadata(raw)
    assert clean["password"] == "[REDACTED]"
    assert clean["totp_secret"] == "[REDACTED]"
    assert clean["access_token"] == "[REDACTED]"
    assert clean["nested"]["authorization"] == "[REDACTED]"
    assert clean["nested"]["ip"] == "127.0.0.1"


def test_attack_simulation_harness_full_suite(app_ctx):
    _app, client = app_ctx
    admin_token, _ = login_demo_user(client, "admin", "fp-admin-workstation", hour=12)
    res = client.post(
        "/api/simulation/run",
        json={},
        headers={
            "Authorization": f"Bearer {admin_token}",
            "X-Device-Fingerprint": "fp-admin-workstation",
            "X-Simulated-Hour": "12",
        },
    )
    assert res.status_code == 200, res.get_json()
    report = res.get_json()
    assert len(report["scenarios"]) == 6
    assert report["summary"]["ztna_on"]["detection_rate_pct"] == 100.0
    assert report["summary"]["ztna_on"]["blocking_rate_pct"] == 100.0
    assert report["summary"]["ztna_on"]["false_positive_rate_pct"] == 0.0


def test_step_up_stays_valid_when_trust_score_fluctuates(app_ctx):
    """A score dipping, recovering and dipping again must not re-prompt for TOTP."""
    import time

    _app, client = app_ctx
    token, _ = login_demo_user(client, "bob", "unregistered-laptop", hour=12)

    def heartbeat(hour):
        r = client.post(
            "/api/session/heartbeat",
            headers={
                "Authorization": f"Bearer {token}",
                "X-Device-Fingerprint": "unregistered-laptop",
                "X-Simulated-Hour": str(hour),
            },
        )
        assert r.status_code == 200, r.get_json()
        return r.get_json()["action_required"]

    assert heartbeat(3) == "STEP_UP"  # 75 - 10 (off-hours) = 65

    code = pyotp.TOTP(DEMO_TOTP_SEEDS["bob"]).at((int(time.time() // 30) + 1) * 30)
    r = client.post(
        "/api/auth/step-up",
        json={"code": code},
        headers={
            "Authorization": f"Bearer {token}",
            "X-Device-Fingerprint": "unregistered-laptop",
        },
    )
    assert r.status_code == 200, r.get_json()

    assert heartbeat(3) == "NONE"
    assert heartbeat(12) == "NONE"  # recovers to 75
    assert heartbeat(3) == "NONE"  # dips again: verification still counts
