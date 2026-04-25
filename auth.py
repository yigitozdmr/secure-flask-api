"""
auth.py — JWT issuance & validation, bcrypt helpers, token blacklist.

Design decisions
────────────────
• Tokens are HS256-signed JWTs containing `sub` (username), `role`, `jti`
  (a unique token ID used for blacklisting) and standard `iat` / `exp` claims.
• The blacklist is stored in-memory as a set of jti strings.  In a production
  system this would live in Redis so all API workers share the same state and
  entries expire automatically.
• SECRET_KEY defaults to a hard-coded development value; set the environment
  variable SECRET_KEY to override in production.
"""

import os
import uuid
import datetime
from functools import wraps

import jwt
from flask import request, jsonify, g
from flask_bcrypt import Bcrypt

# ── Configuration ─────────────────────────────────────────────────────────────

SECRET_KEY: str = os.getenv("SECRET_KEY", "dev-secret-change-me-in-production!")
ALGORITHM: str  = "HS256"
TOKEN_TTL: int  = 60 * 60          # 1 hour (seconds)

# Lazy-initialised Bcrypt instance (attached to the Flask app in app.py)
bcrypt = Bcrypt()

# In-memory token blacklist  {jti: str → expiry: datetime}
# Storing the expiry lets a background job (not implemented here) prune entries.
_blacklist: dict[str, datetime.datetime] = {}


# ── Password helpers ──────────────────────────────────────────────────────────

def hash_password(plain: str) -> str:
    """Return a bcrypt hash of *plain*.  The hash encodes its own salt."""
    return bcrypt.generate_password_hash(plain).decode("utf-8")


def verify_password(plain: str, hashed: str) -> bool:
    """Return True when *plain* matches *hashed*."""
    return bcrypt.check_password_hash(hashed, plain)


# ── JWT helpers ───────────────────────────────────────────────────────────────

def issue_token(username: str, role: str) -> str:
    """
    Create and sign a JWT for the given user.

    Payload fields
    ──────────────
    sub  — subject (username)
    role — 'user' or 'admin'
    jti  — unique token id (UUID4), used for blacklisting
    iat  — issued-at timestamp
    exp  — expiry timestamp
    """
    now = datetime.datetime.now(tz=datetime.timezone.utc)
    payload = {
        "sub":  username,
        "role": role,
        "jti":  str(uuid.uuid4()),
        "iat":  now,
        "exp":  now + datetime.timedelta(seconds=TOKEN_TTL),
    }
    return jwt.encode(payload, SECRET_KEY, algorithm=ALGORITHM)


def decode_token(token: str) -> dict:
    """
    Decode and verify *token*.

    Raises
    ──────
    jwt.ExpiredSignatureError   — token has passed its `exp` claim
    jwt.InvalidTokenError       — signature bad or malformed token
    ValueError                  — token jti is on the blacklist
    """
    payload = jwt.decode(token, SECRET_KEY, algorithms=[ALGORITHM])
    if payload["jti"] in _blacklist:
        raise ValueError("Token has been revoked")
    return payload


# ── Blacklist ─────────────────────────────────────────────────────────────────

def revoke_token(jti: str, exp: datetime.datetime) -> None:
    """Add a token's jti to the blacklist."""
    _blacklist[jti] = exp


def is_revoked(jti: str) -> bool:
    return jti in _blacklist


# ── Decorators ────────────────────────────────────────────────────────────────

def _extract_bearer() -> str | None:
    """Pull the raw token string from the Authorization header."""
    header = request.headers.get("Authorization", "")
    if header.startswith("Bearer "):
        return header[len("Bearer "):]
    return None


def login_required(f):
    """
    Decorator — protects a route so only authenticated callers may access it.

    On success the decoded payload is stored in Flask's `g` object:
        g.current_user  → {"sub": "alice", "role": "user", "jti": "...", ...}
    """
    @wraps(f)
    def wrapper(*args, **kwargs):
        from middleware import log_unauthorized   # local import avoids circular dep

        token = _extract_bearer()
        if not token:
            log_unauthorized("Missing Bearer token", request.path)
            return jsonify({"error": "Authentication token required"}), 401

        try:
            g.current_user = decode_token(token)
        except jwt.ExpiredSignatureError:
            log_unauthorized("Expired token", request.path)
            return jsonify({"error": "Token has expired — please log in again"}), 401
        except (jwt.InvalidTokenError, ValueError) as exc:
            log_unauthorized(f"Invalid/revoked token: {exc}", request.path)
            return jsonify({"error": str(exc)}), 401

        return f(*args, **kwargs)
    return wrapper


def admin_required(f):
    """
    Decorator — stacks on top of `login_required`.
    Rejects callers whose role is not 'admin' with 403 Forbidden.
    """
    @wraps(f)
    @login_required
    def wrapper(*args, **kwargs):
        from middleware import log_unauthorized   # local import avoids circular dep

        if g.current_user.get("role") != "admin":
            log_unauthorized(
                f"Privilege escalation attempt by '{g.current_user.get('sub')}'",
                request.path,
            )
            return jsonify({"error": "Admin privileges required"}), 403

        return f(*args, **kwargs)
    return wrapper
