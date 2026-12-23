"""Tests for public registration, approval workflow, per-role trust stops, and notifications."""

import pyotp

from backend.auth.totp import decrypt_totp_secret
from backend.extensions import db_session
from backend.models.identity import MfaSecret, User
from backend.models.telemetry import SecurityEvent
from backend.tests.conftest import login_demo_user


def _register_payload(**overrides):
    data = {
        "full_name": "Priya Sharma",
        "username": "priya.dev",
        "email": "priya@ztna.local",
        "requested_role": "developer",
        "password": "Strong@123",
        "confirm_password": "Strong@123",
    }
    data.update(overrides)
    return data


def test_public_roles_list(app_ctx):
    _app, client = app_ctx
    res = client.get("/api/auth/roles")
    assert res.status_code == 200
    names = {r["name"] for r in res.get_json()["roles"]}
    assert {"it_developer", "technical_support", "developer", "test"}.issubset(names)
    assert "admin" not in names


def test_registration_validation_and_approval_flow(app_ctx):
    _app, client = app_ctx
    admin_token, _ = login_demo_user(client, "admin", "fp-admin-workstation", hour=12)
    admin_hdrs = {
        "Authorization": f"Bearer {admin_token}",
        "X-Device-Fingerprint": "fp-admin-workstation",
        "X-Simulated-Hour": "12",
    }

    # Reject disallowed role
    r_bad_role = client.post("/api/auth/register", json=_register_payload(requested_role="admin"))
    assert r_bad_role.status_code == 400

    # Reject mismatched password confirmation
    r_mismatch = client.post("/api/auth/register", json=_register_payload(confirm_password="Other@123"))
    assert r_mismatch.status_code == 400

    # Reject weak password
    r_weak = client.post(
        "/api/auth/register",
        json=_register_payload(password="weakpass", confirm_password="weakpass"),
    )
    assert r_weak.status_code == 400

    # Valid registration -> PENDING
    r_ok = client.post("/api/auth/register", json=_register_payload())
    assert r_ok.status_code == 201, r_ok.get_json()
    body = r_ok.get_json()
    assert body["status"] == "PENDING"
    user_id = body["user"]["id"]

    # Duplicate username/email blocked
    assert client.post("/api/auth/register", json=_register_payload()).status_code == 409

    # Pending user cannot log in
    r_pending = client.post(
        "/api/auth/login",
        json={"username": "priya.dev", "password": "Strong@123"},
    )
    assert r_pending.status_code == 403
    assert r_pending.get_json()["status"] == "PENDING"

    # Admin sees red notification alert for pending request
    r_notif = client.get("/api/admin/notifications", headers=admin_hdrs)
    assert r_notif.status_code == 200
    assert r_notif.get_json()["pending_users_count"] == 1
    assert r_notif.get_json()["unread_count"] >= 1

    # Admin approves -> APPROVED + encrypted TOTP secret generated
    r_app = client.post(f"/api/admin/users/{user_id}/approve", json={}, headers=admin_hdrs)
    assert r_app.status_code == 200, r_app.get_json()
    assert r_app.get_json()["user"]["status"] == "APPROVED"

    with db_session() as db:
        u = db.query(User).filter(User.id == user_id).first()
        assert u.status == "APPROVED"
        assert u.is_active is True
        assert u.reviewed_by is not None
        assert u.reviewed_at is not None
        mfa = db.query(MfaSecret).filter(MfaSecret.user_id == user_id).first()
        assert mfa is not None
        raw_secret = decrypt_totp_secret(mfa.encrypted_secret)

    # Approved user can now sign in with password + TOTP
    r_l1 = client.post(
        "/api/auth/login",
        json={"username": "priya.dev", "password": "Strong@123"},
    )
    assert r_l1.status_code == 200
    pre = r_l1.get_json()["pre_auth_token"]
    code = pyotp.TOTP(raw_secret).now()
    r_l2 = client.post("/api/auth/totp/verify", json={"pre_auth_token": pre, "code": code})
    assert r_l2.status_code == 200, r_l2.get_json()

    # Admin users list exposes approval metadata but never plaintext password
    r_users = client.get("/api/admin/users", headers=admin_hdrs)
    assert r_users.status_code == 200
    priya_row = next(u for u in r_users.get_json()["users"] if u["username"] == "priya.dev")
    assert "password" not in priya_row
    assert "password_hash" not in priya_row
    assert priya_row["password_scheme"].startswith("bcrypt")


def test_role_policy_stop_threshold_terminates_and_notifies_admin(app_ctx):
    _app, client = app_ctx
    admin_token, _ = login_demo_user(client, "admin", "fp-admin-workstation", hour=12)
    admin_hdrs = {
        "Authorization": f"Bearer {admin_token}",
        "X-Device-Fingerprint": "fp-admin-workstation",
        "X-Simulated-Hour": "12",
    }

    # Fetch role policies & trust formula
    r_rp = client.get("/api/admin/role-policies", headers=admin_hdrs)
    assert r_rp.status_code == 200
    assert "developer" in r_rp.get_json()["role_policies"]
    assert "formula" in r_rp.get_json()["trust_formula"]

    # Raise employee stop_threshold to 80 for deterministic stop test
    r_upd = client.put(
        "/api/admin/role-policies/employee",
        json={"allow_threshold": 90, "step_up_threshold": 85, "stop_threshold": 80},
        headers=admin_hdrs,
    )
    assert r_upd.status_code == 200

    # Login alice cleanly (score=100), then hit resource from unregistered device (score=75 < 80)
    alice_token, _ = login_demo_user(client, "alice", "fp-alice-laptop", hour=12)
    r_stop = client.post(
        "/api/resources/company-handbook/access",
        headers={
            "Authorization": f"Bearer {alice_token}",
            "X-Device-Fingerprint": "unregistered-byod-device",
            "X-Simulated-Hour": "12",
        },
    )
    assert r_stop.status_code == 403
    payload = r_stop.get_json()
    assert payload["stopped_by_policy"] is True
    assert payload["session_terminated"] is True

    # Verify CRITICAL SecurityEvent created for admin
    with db_session() as db:
        evt = (
            db.query(SecurityEvent)
            .filter(SecurityEvent.event_type == "TRUST_THRESHOLD_STOP")
            .first()
        )
        assert evt is not None
        assert evt.severity == "CRITICAL"

    # Admin audit logs contain enriched activities across users
    r_logs = client.get("/api/audit/logs?only_suspicious=true", headers=admin_hdrs)
    assert r_logs.status_code == 200
    assert r_logs.get_json()["count"] >= 1
    assert all(row["is_suspicious"] for row in r_logs.get_json()["logs"])


def test_admin_reject_revoke_and_password_reset(app_ctx):
    _app, client = app_ctx
    admin_token, _ = login_demo_user(client, "admin", "fp-admin-workstation", hour=12)
    admin_hdrs = {
        "Authorization": f"Bearer {admin_token}",
        "X-Device-Fingerprint": "fp-admin-workstation",
        "X-Simulated-Hour": "12",
    }

    r_reg = client.post(
        "/api/auth/register",
        json=_register_payload(
            full_name="Test User",
            username="qa.user",
            email="qa@ztna.local",
            requested_role="test",
        ),
    )
    uid = r_reg.get_json()["user"]["id"]

    # Reject
    assert client.post(
        f"/api/admin/users/{uid}/reject",
        json={"reason": "Missing ticket"},
        headers=admin_hdrs,
    ).status_code == 200
    assert client.post(
        "/api/auth/login",
        json={"username": "qa.user", "password": "Strong@123"},
    ).status_code == 403

    # Approve then reset password then revoke
    assert client.post(f"/api/admin/users/{uid}/approve", json={}, headers=admin_hdrs).status_code == 200
    assert client.post(
        f"/api/admin/users/{uid}/reset-password",
        json={"new_password": "NewStrong@456"},
        headers=admin_hdrs,
    ).status_code == 200
    assert client.post(
        "/api/auth/login",
        json={"username": "qa.user", "password": "NewStrong@456"},
    ).status_code == 200

    assert client.post(
        f"/api/admin/users/{uid}/revoke",
        json={"reason": "Left team"},
        headers=admin_hdrs,
    ).status_code == 200
    r_rev = client.post(
        "/api/auth/login",
        json={"username": "qa.user", "password": "NewStrong@456"},
    )
    assert r_rev.status_code == 403
    assert r_rev.get_json()["status"] == "REVOKED"
