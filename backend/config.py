"""Centralized configuration for the ZTNA Framework, including Trust Engine weights."""

import base64
import hashlib
import os
from pathlib import Path
from dotenv import load_dotenv

BASE_DIR = Path(__file__).resolve().parent
load_dotenv(BASE_DIR / ".env")


def _derive_dev_fernet_key(seed_text: str) -> str:
    digest = hashlib.sha256(seed_text.encode("utf-8")).digest()
    return base64.urlsafe_b64encode(digest).decode("utf-8")


# Exact Trust Score factor penalties and thresholds (configurable here and via admin UI)
TRUST_WEIGHTS = {
    "base_score": 100,
    "unregistered_device": 25,
    "new_ip_location": 15,
    "impossible_travel": 40,
    "impossible_travel_speed_kmh": 900.0,
    "outside_allowed_hours": 10,
    "failed_attempt_each": 5,
    "failed_attempt_max": 20,
    "failed_attempt_window_minutes": 15,
    "behaviour_rate_spike": 15,
    "behaviour_repeated_denials": 10,
    "behaviour_unusual_pattern": 5,
    "behaviour_max": 30,
    "behaviour_rate_limit_per_min": 25,
    "behaviour_denials_threshold": 3,
    "session_idle": 10,
    "session_token_reuse": 20,
    "session_activity_max": 20,
    "session_idle_warn_seconds": 300,
}

DEFAULT_THRESHOLDS = {
    "allow_threshold": 70,
    "step_up_threshold": 40,
    "step_up_freshness_seconds": 300,
    "session_idle_terminate_seconds": 900,
    "restrict_threshold": 40,
    "terminate_threshold": 20,
}


class Config:
    """Application configuration loaded from environment variables."""

    FLASK_ENV = os.getenv("FLASK_ENV", "development")
    TESTING = os.getenv("TESTING", "false").lower() == "true"
    HTTPS_ENABLED = os.getenv("HTTPS_ENABLED", "false").lower() == "true"
    # false (default): the QR/secret is shown only until the first successful TOTP code,
    # which binds the account to one authenticator. true: show it on every login (demo only).
    ALWAYS_SHOW_TOTP_QR = os.getenv("ALWAYS_SHOW_TOTP_QR", "false").lower() == "true"

    # Ask for a new 6-digit code after this many minutes
    TOTP_REVALIDATION_MINUTES = float(os.getenv("TOTP_REVALIDATION_MINUTES", "30"))
    # Demo only: lets the screen pretend to come from another IP address
    ALLOW_IP_SIMULATION = os.getenv(
        "ALLOW_IP_SIMULATION", str(FLASK_ENV == "development")
    ).lower() == "true"
    # Log the user out everywhere once trust falls to this score
    REVOKE_SESSION_AT_SCORE = int(os.getenv("REVOKE_SESSION_AT_SCORE", "0"))

    # Database
    DB_BACKEND = os.getenv("DB_BACKEND", "sqlite").lower()
    SQLITE_PATH = os.getenv("SQLITE_PATH", str(BASE_DIR / "ztna_dev.db"))
    MYSQL_HOST = os.getenv("MYSQL_HOST", "127.0.0.1")
    MYSQL_PORT = int(os.getenv("MYSQL_PORT", "3306"))
    MYSQL_USER = os.getenv("MYSQL_USER", "ztna_user")
    MYSQL_PASSWORD = os.getenv("MYSQL_PASSWORD", "")
    MYSQL_DB = os.getenv("MYSQL_DB", "ztna_db")

    @classmethod
    def get_database_url(cls) -> str:
        explicit = os.getenv("DATABASE_URL")
        if explicit:
            return explicit
        if cls.DB_BACKEND == "mysql":
            return (
                f"mysql+pymysql://{cls.MYSQL_USER}:{cls.MYSQL_PASSWORD}"
                f"@{cls.MYSQL_HOST}:{cls.MYSQL_PORT}/{cls.MYSQL_DB}?charset=utf8mb4"
            )
        sqlite_file = Path(cls.SQLITE_PATH)
        if not sqlite_file.is_absolute():
            sqlite_file = BASE_DIR / sqlite_file
        return f"sqlite:///{sqlite_file.as_posix()}"

    # JWT & Auth
    JWT_SECRET_KEY = os.getenv(
        "JWT_SECRET_KEY",
        "dev-only-insecure-jwt-secret-change-in-env-32bytes",
    )
    JWT_ALGORITHM = "HS256"
    # A login must outlive the code re-check, otherwise the re-check never happens
    JWT_ACCESS_EXPIRES_MINUTES = max(
        int(os.getenv("JWT_ACCESS_EXPIRES_MINUTES", "480")),
        int(TOTP_REVALIDATION_MINUTES) + 15,
    )
    JWT_PREAUTH_EXPIRES_MINUTES = 5

    # MFA (Fernet key for encrypting TOTP secrets at rest)
    MFA_ENCRYPTION_KEY = os.getenv("MFA_ENCRYPTION_KEY") or _derive_dev_fernet_key(
        "ztna-dev-mfa-encryption-seed"
    )
    TOTP_ISSUER_NAME = os.getenv("TOTP_ISSUER_NAME", "ZTNA-ZeroTrust")
    TOTP_VALID_WINDOW = int(os.getenv("TOTP_VALID_WINDOW", "1"))

    # Lockout & Continuous Auth
    MAX_FAILED_ATTEMPTS = int(os.getenv("MAX_FAILED_ATTEMPTS", "5"))
    LOCKOUT_DURATION_MINUTES = int(os.getenv("LOCKOUT_DURATION_MINUTES", "30"))
    HEARTBEAT_INTERVAL_SECONDS = int(os.getenv("HEARTBEAT_INTERVAL_SECONDS", "15"))

    # CORS whitelist
    CORS_ORIGINS = [
        origin.strip()
        for origin in os.getenv(
            "CORS_ORIGINS", "http://localhost:5173,http://127.0.0.1:5173"
        ).split(",")
        if origin.strip()
    ]
