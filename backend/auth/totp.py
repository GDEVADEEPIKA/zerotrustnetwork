"""RFC 6238 TOTP MFA utilities with Fernet secret encryption, QR generation, and replay prevention."""

import base64
import io
import time
from typing import Optional, Tuple

from cryptography.fernet import Fernet
import pyotp
import qrcode

from backend.config import Config


def _get_fernet() -> Fernet:
    key = Config.MFA_ENCRYPTION_KEY
    key_bytes = key.encode("utf-8") if isinstance(key, str) else key
    return Fernet(key_bytes)


def encrypt_totp_secret(raw_secret: str) -> str:
    """Encrypt a base32 TOTP secret before storing in mfa_secrets."""
    return _get_fernet().encrypt(raw_secret.encode("utf-8")).decode("utf-8")


def decrypt_totp_secret(encrypted_secret: str) -> str:
    """Decrypt a stored base32 TOTP secret."""
    return _get_fernet().decrypt(encrypted_secret.encode("utf-8")).decode("utf-8")


def generate_totp_secret() -> str:
    """Generate a random RFC 6238 base32 secret."""
    return pyotp.random_base32()


def build_provisioning_uri(secret: str, username: str) -> str:
    """Build otpauth:// URI for authenticator app enrollment."""
    return pyotp.totp.TOTP(secret).provisioning_uri(
        name=username, issuer_name=Config.TOTP_ISSUER_NAME
    )


def generate_qr_data_uri(provisioning_uri: str) -> str:
    """Render QR code PNG as a base64 data URI."""
    qr = qrcode.QRCode(version=1, box_size=6, border=2)
    qr.add_data(provisioning_uri)
    qr.make(fit=True)
    img = qr.make_image(fill_color="black", back_color="white")
    buffer = io.BytesIO()
    img.save(buffer, format="PNG")
    encoded = base64.b64encode(buffer.getvalue()).decode("ascii")
    return f"data:image/png;base64,{encoded}"


def verify_totp_with_replay_check(
    secret: str,
    code: str,
    last_used_step: int,
    valid_window: Optional[int] = None,
    now_ts: Optional[float] = None,
) -> Tuple[bool, bool, Optional[int]]:
    """Verify TOTP code within +/- valid_window steps and prevent replay.

    Returns:
        (is_valid, is_replay, matched_step)
    """
    window = Config.TOTP_VALID_WINDOW if valid_window is None else valid_window
    timestamp = time.time() if now_ts is None else now_ts
    totp = pyotp.TOTP(secret)
    current_step = int(timestamp // totp.interval)

    for offset in (0, -1, 1) if window >= 1 else (0,):
        if abs(offset) > window:
            continue
        candidate_step = current_step + offset
        expected = totp.at(candidate_step * totp.interval)
        if pyotp.utils.strings_equal(str(code).strip(), str(expected)):
            if candidate_step <= (last_used_step or 0):
                return False, True, candidate_step
            return True, False, candidate_step

    return False, False, None
