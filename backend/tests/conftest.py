"""Pytest fixtures providing isolated temporary databases and authenticated test clients."""

import os
import secrets

import pyotp
import pytest

from backend.app import create_app
from backend.extensions import rate_limiter
from backend.seed import DEMO_TOTP_SEEDS, seed_database

# Kept in the environment so a second import of this module sees the same value.
TEST_PASSWORD = os.environ.setdefault("ZTNA_TEST_PASSWORD", secrets.token_urlsafe(12))


@pytest.fixture()
def app_ctx(tmp_path):
    db_file = tmp_path / "test_ztna.db"
    db_url = f"sqlite:///{db_file.as_posix()}"
    rate_limiter.reset()
    seed_database(database_url=db_url, password=TEST_PASSWORD)
    app = create_app({"TESTING": True, "DATABASE_URL": db_url})
    client = app.test_client()
    yield app, client
    rate_limiter.reset()


def login_demo_user(client, username: str, device_fp: str, hour: int = 12):
    """Helper to complete Password + TOTP MFA and return (access_token, login_response)."""
    r1 = client.post(
        "/api/auth/login",
        json={"username": username, "password": TEST_PASSWORD},
        headers={"X-Device-Fingerprint": device_fp, "X-Simulated-Hour": str(hour)},
    )
    assert r1.status_code == 200, r1.get_json()
    pre_token = r1.get_json()["pre_auth_token"]
    code = pyotp.TOTP(DEMO_TOTP_SEEDS[username]).now()
    r2 = client.post(
        "/api/auth/totp/verify",
        json={"pre_auth_token": pre_token, "code": code},
        headers={"X-Device-Fingerprint": device_fp, "X-Simulated-Hour": str(hour)},
    )
    assert r2.status_code == 200, r2.get_json()
    data = r2.get_json()
    return data["access_token"], data
