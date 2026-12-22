"""End-to-end tests: registration, approval, resources, trust score, IP and 30-minute code."""

from datetime import timedelta
import time

import pyotp

from backend.access_rules import RESOURCES
from backend.auth.totp import decrypt_totp_secret
from backend.extensions import db_session
from backend.models.identity import MfaSecret, User, utcnow
from backend.models.telemetry import AuditLog, TrustScoreEvent, UserSession
from backend.seed import DEMO_TOTP_SEEDS
from backend.tests.conftest import login_demo_user

OTHER_IP = {"X-Simulated-IP": "203.0.113.9"}


def headers(token, username="alice", extra=None):
    return {"Authorization": f"Bearer {token}",
            "X-Device-Fingerprint": f"fp-{username}-laptop" if username != "admin"
            else "fp-admin-workstation", **(extra or {})}


def open_resource(client, token, slug, username="alice", extra=None):
    return client.post(f"/api/resources/{slug}/access", headers=headers(token, username, extra))


def user_row(username):
    with db_session() as db:
        u = db.query(User).filter(User.username == username).first()
        return {"id": u.id, "trust": u.trust_score, "ip": u.registered_ip, "status": u.status}


def register(client, username="newbie", role="financial_support"):
    return client.post("/api/auth/register", json={
        "full_name": "New Person", "username": username, "email": f"{username}@x.test",
        "password": "Str0ngPass!", "confirm_password": "Str0ngPass!",
        "requested_role": role, "registered_ip": "6.6.6.6"})


def login(client, username, password="Str0ngPass!"):
    return client.post("/api/auth/login", json={"username": username, "password": password})


def test_register_then_approve(app_ctx):
    _app, client = app_ctx
    assert register(client).status_code == 201
    row = user_row("newbie")
    assert row["status"] == "PENDING" and row["ip"] == "127.0.0.1"  # browser value ignored
    blocked = login(client, "newbie")
    assert blocked.status_code == 403 and "pending" in blocked.get_json()["error"].lower()

    admin, _ = login_demo_user(client, "admin", "fp-admin-workstation")
    res = client.post(f"/api/admin/users/{row['id']}/approve", headers=headers(admin, "admin"))
    assert res.status_code == 200, res.get_json()
    assert user_row("newbie")["trust"] == 100

    first = login(client, "newbie").get_json()
    with db_session() as db:
        secret = decrypt_totp_secret(
            db.query(MfaSecret).filter(MfaSecret.user_id == row["id"]).first().encrypted_secret)
    ok = client.post("/api/auth/totp/verify", json={
        "pre_auth_token": first["pre_auth_token"], "code": pyotp.TOTP(secret).now()})
    assert ok.status_code == 200, ok.get_json()


def test_rejected_user_cannot_login(app_ctx):
    _app, client = app_ctx
    register(client)
    admin, _ = login_demo_user(client, "admin", "fp-admin-workstation")
    uid = user_row("newbie")["id"]
    client.post(f"/api/admin/users/{uid}/reject", json={"reason": "Unknown person"},
                headers=headers(admin, "admin"))
    res = login(client, "newbie")
    assert res.status_code == 403 and "rejected" in res.get_json()["error"].lower()


def test_department_resources_and_admin_all(app_ctx):
    _app, client = app_ctx
    for username, dept in (("alice", "it_support"), ("bob", "financial_support"),
                           ("carol", "technical_support")):
        token, _ = login_demo_user(client, username, f"fp-{username}-laptop")
        listed = client.get("/api/resources", headers=headers(token, username)).get_json()
        assert {r["department"] for r in listed["resources"]} == {dept}
        for _n, slug, d, _s, _p in RESOURCES:
            if d == dept:
                assert open_resource(client, token, slug, username).status_code == 200
    admin, _ = login_demo_user(client, "admin", "fp-admin-workstation")
    for _n, slug, _d, _s, _p in RESOURCES:
        assert open_resource(client, admin, slug, "admin").status_code == 200


def test_penalties_add_up_never_recover_and_alert_admin(app_ctx):
    _app, client = app_ctx
    token, _ = login_demo_user(client, "alice", "fp-alice-laptop")

    assert open_resource(client, token, "fin-payroll").status_code == 403
    assert user_row("alice")["trust"] == 90
    open_resource(client, token, "it-network-inventory", extra=OTHER_IP)
    assert user_row("alice")["trust"] == 80
    assert user_row("alice")["ip"] == "127.0.0.1"  # never overwritten

    assert open_resource(client, token, "it-network-inventory").status_code == 200
    assert user_row("alice")["trust"] == 80

    open_resource(client, token, "fin-payroll", extra=OTHER_IP)  # both at once
    assert user_row("alice")["trust"] == 60
    with db_session() as db:
        assert db.query(TrustScoreEvent).count() == 4
        assert db.query(AuditLog).filter(AuditLog.event_type == "RESOURCE_ACCESS").count() == 4

    admin, _ = login_demo_user(client, "admin", "fp-admin-workstation")
    note = client.get("/api/admin/notifications", headers=headers(admin, "admin")).get_json()
    assert user_row("alice")["id"] in note["low_trust_user_ids"]
    assert any(i["kind"] == "LOW_TRUST" for i in note["items"])


def test_users_cannot_use_admin_or_set_trust(app_ctx):
    _app, client = app_ctx
    token, _ = login_demo_user(client, "alice", "fp-alice-laptop")
    res = client.post("/api/resources/it-network-inventory/access",
                      json={"trust_score": 100}, headers=headers(token))
    assert res.status_code == 400
    uid = user_row("alice")["id"]
    res = client.put(f"/api/admin/users/{uid}/role", json={"role": "admin"}, headers=headers(token))
    assert res.status_code == 403


def test_code_needed_again_after_30_minutes(app_ctx):
    _app, client = app_ctx
    token, _ = login_demo_user(client, "alice", "fp-alice-laptop")
    with db_session() as db:
        db.query(UserSession).update(
            {"last_totp_verified_at": utcnow() - timedelta(minutes=31)})

    for _ in range(2):  # a refresh does not help
        res = client.get("/api/resources", headers=headers(token))
        assert res.status_code == 403 and res.get_json()["step_up_required"]

    code = pyotp.TOTP(DEMO_TOTP_SEEDS["alice"]).at((int(time.time() // 30) + 1) * 30)
    assert client.post("/api/auth/step-up", json={"code": code},
                       headers=headers(token)).status_code == 200
    assert client.get("/api/resources", headers=headers(token)).status_code == 200
