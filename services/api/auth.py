"""PBKDF2 password hashing, JWT issuance/verification, and RBAC decorators."""

from __future__ import annotations

import hashlib
import hmac
import secrets
from datetime import datetime, timedelta, timezone
from functools import wraps
from typing import Any, Callable

import jwt
from flask import jsonify, request

ROLE_RANK = {"viewer": 1, "analyst": 2, "admin": 3}


def hash_password(password: str, salt: str | None = None) -> str:
    """Hash a password with PBKDF2-HMAC-SHA256 (stored as salt$hex)."""
    salt = salt or secrets.token_hex(16)
    dk = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt.encode("utf-8"), 120_000)
    return f"{salt}${dk.hex()}"


def verify_password(password: str, stored: str) -> bool:
    """Constant-time verification against a stored salt$hex hash."""
    if "$" not in stored:
        return False
    salt, expected = stored.split("$", 1)
    candidate = hash_password(password, salt).split("$", 1)[1]
    return hmac.compare_digest(candidate, expected)


def create_access_token(user: dict[str, Any], secret: str, hours: int = 12) -> str:
    """Create a signed HS256 JWT containing user identity and role."""
    now = datetime.now(timezone.utc)
    payload = {
        "sub": str(user["id"]),
        "email": user["email"],
        "name": user["name"],
        "role": user["role"],
        "iat": int(now.timestamp()),
        "exp": int((now + timedelta(hours=hours)).timestamp()),
    }
    return jwt.encode(payload, secret, algorithm="HS256")


def decode_access_token(token: str, secret: str) -> dict[str, Any] | None:
    try:
        return jwt.decode(token, secret, algorithms=["HS256"])
    except jwt.PyJWTError:
        return None


def extract_bearer_token() -> str | None:
    auth = request.headers.get("Authorization", "")
    if auth.lower().startswith("bearer "):
        return auth[7:].strip()
    # Allow SSE EventSource clients to pass JWT via query param.
    q_token = request.args.get("token")
    if q_token:
        return q_token.strip()
    return None


def require_auth(secret: str, min_role: str = "viewer") -> Callable[..., Any]:
    """Flask decorator enforcing valid JWT and minimum RBAC role."""

    def decorator(fn: Callable[..., Any]) -> Callable[..., Any]:
        @wraps(fn)
        def wrapper(*args: Any, **kwargs: Any) -> Any:
            token = extract_bearer_token()
            if not token:
                return jsonify({"error": "Authentication required"}), 401
            claims = decode_access_token(token, secret)
            if not claims:
                return jsonify({"error": "Invalid or expired token"}), 401
            user_role = claims.get("role", "viewer")
            if ROLE_RANK.get(user_role, 0) < ROLE_RANK.get(min_role, 1):
                return jsonify({"error": f"Requires role >= {min_role}"}), 403
            request.current_user = claims  # type: ignore[attr-defined]
            return fn(*args, **kwargs)

        return wrapper

    return decorator


def require_sensor_key(expected_key: str) -> Callable[..., Any]:
    """Authenticate sensor/lab ingest calls using X-Sensor-Key header."""

    def decorator(fn: Callable[..., Any]) -> Callable[..., Any]:
        @wraps(fn)
        def wrapper(*args: Any, **kwargs: Any) -> Any:
            provided = request.headers.get("X-Sensor-Key", "")
            if not provided or not hmac.compare_digest(provided, expected_key):
                return jsonify({"error": "Invalid or missing X-Sensor-Key"}), 401
            return fn(*args, **kwargs)

        return wrapper

    return decorator
