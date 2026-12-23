"""Strict input validation and request-context extraction helpers."""

from datetime import datetime, timezone
import re
from typing import Any, Dict, Optional, Tuple

USERNAME_RE = re.compile(r"^[a-zA-Z0-9_.-]{3,64}$")
EMAIL_RE = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")
TOTP_CODE_RE = re.compile(r"^\d{6}$")
SLUG_RE = re.compile(r"^[a-z0-9_-]{2,80}$")


def validate_username(username: Any) -> Tuple[bool, str]:
    if not isinstance(username, str) or not USERNAME_RE.match(username.strip()):
        return False, "Username must be 3-64 alphanumeric/._- characters."
    return True, username.strip()


def validate_email(email: Any) -> Tuple[bool, str]:
    if not isinstance(email, str) or len(email.strip()) > 160 or not EMAIL_RE.match(email.strip()):
        return False, "Invalid email format."
    return True, email.strip().lower()


def validate_full_name(name: Any) -> Tuple[bool, str]:
    if not isinstance(name, str):
        return False, "Full name is required."
    clean = " ".join(name.strip().split())
    if len(clean) < 2 or len(clean) > 120:
        return False, "Full name must be between 2 and 120 characters."
    return True, clean


def validate_password_strength(password: Any) -> Tuple[bool, str]:
    if not isinstance(password, str) or len(password) < 8 or len(password) > 128:
        return False, "Password must be between 8 and 128 characters."
    return True, password


def validate_registration_password(password: Any) -> Tuple[bool, str]:
    """Strict password policy for self-registration requests."""
    if not isinstance(password, str) or len(password) < 8 or len(password) > 128:
        return False, "Password must be between 8 and 128 characters."
    if not re.search(r"[A-Z]", password):
        return False, "Password must include at least one uppercase letter."
    if not re.search(r"[a-z]", password):
        return False, "Password must include at least one lowercase letter."
    if not re.search(r"\d", password):
        return False, "Password must include at least one number."
    if not re.search(r"[^A-Za-z0-9]", password):
        return False, "Password must include at least one special character."
    return True, password


def validate_totp_code(code: Any) -> Tuple[bool, str]:
    if not isinstance(code, str) or not TOTP_CODE_RE.match(code.strip()):
        return False, "TOTP code must be a 6-digit numeric string."
    return True, code.strip()


def validate_slug(slug: Any) -> Tuple[bool, str]:
    if not isinstance(slug, str) or not SLUG_RE.match(slug.strip()):
        return False, "Invalid identifier format."
    return True, slug.strip()


def _safe_float(value: Any, low: float, high: float, default: Optional[float]) -> Optional[float]:
    if value is None or value == "":
        return default
    try:
        num = float(value)
    except (TypeError, ValueError):
        return default
    if num < low or num > high:
        return default
    return num


def _safe_int(value: Any, low: int, high: int, default: Optional[int]) -> Optional[int]:
    if value is None or value == "":
        return default
    try:
        num = int(value)
    except (TypeError, ValueError):
        return default
    if num < low or num > high:
        return default
    return num


def extract_request_context(req, body: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    """Extract sanitized contextual telemetry from headers, body, and network metadata."""
    body = body or {}
    ctx_payload = body.get("context") if isinstance(body.get("context"), dict) else {}

    ip_address = (
        ctx_payload.get("ip_address")
        or req.headers.get("X-Simulated-IP")
        or req.headers.get("X-Forwarded-For", "").split(",")[0].strip()
        or req.remote_addr
        or "127.0.0.1"
    )[:64]

    device_fingerprint = str(
        ctx_payload.get("device_fingerprint")
        or body.get("device_fingerprint")
        or req.headers.get("X-Device-Fingerprint")
        or "unknown-device"
    ).strip()[:128]

    geo_country = str(
        ctx_payload.get("geo_country")
        or req.headers.get("X-Simulated-Country")
        or "IN"
    ).strip()[:64]

    geo_lat = _safe_float(
        ctx_payload.get("geo_lat") or req.headers.get("X-Simulated-Lat"),
        -90.0,
        90.0,
        12.9716,
    )
    geo_lon = _safe_float(
        ctx_payload.get("geo_lon") or req.headers.get("X-Simulated-Lon"),
        -180.0,
        180.0,
        77.5946,
    )

    simulated_hour = _safe_int(
        ctx_payload.get("hour")
        if ctx_payload.get("hour") is not None
        else req.headers.get("X-Simulated-Hour"),
        0,
        23,
        None,
    )
    current_hour = (
        simulated_hour
        if simulated_hour is not None
        else datetime.now(timezone.utc).astimezone().hour
    )

    return {
        "ip_address": ip_address,
        "device_fingerprint": device_fingerprint or "unknown-device",
        "geo_country": geo_country or "IN",
        "geo_lat": geo_lat if geo_lat is not None else 12.9716,
        "geo_lon": geo_lon if geo_lon is not None else 77.5946,
        "hour": current_hour,
        "request_path": req.path[:255],
    }
