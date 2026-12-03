"""Общие примитивы безопасности: хеширование паролей, токены, заголовки."""
from __future__ import annotations

import hashlib
import hmac
import secrets

_ITERATIONS = 210_000


def hash_password(password: str) -> str:
    """PBKDF2-HMAC-SHA256 с индивидуальной солью (рекомендация OWASP для PBKDF2)."""
    salt = secrets.token_bytes(16)
    digest = hashlib.pbkdf2_hmac("sha256", password.encode(), salt, _ITERATIONS)
    return f"pbkdf2_sha256${_ITERATIONS}${salt.hex()}${digest.hex()}"


def verify_password(password: str, stored: str) -> bool:
    try:
        _, iterations, salt, digest = stored.split("$")
        check = hashlib.pbkdf2_hmac("sha256", password.encode(), bytes.fromhex(salt), int(iterations))
    except (ValueError, AttributeError):
        return False
    return hmac.compare_digest(check.hex(), digest)


def new_token() -> str:
    return secrets.token_urlsafe(32)


def same(a: str | None, b: str | None) -> bool:
    """Сравнение секретов за постоянное время."""
    return bool(a) and bool(b) and hmac.compare_digest(a.encode(), b.encode())


SECURITY_HEADERS = {
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "DENY",
    "Referrer-Policy": "same-origin",
    "Content-Security-Policy": ("default-src 'self'; img-src 'self' data:; style-src 'self' 'unsafe-inline'; "
                                "script-src 'self'; frame-ancestors 'none'; base-uri 'self'; form-action 'self'"),
}
