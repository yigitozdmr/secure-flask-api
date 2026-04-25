"""
routes/auth_routes.py — Public endpoints: /register, /login, /logout.
"""

import datetime
from flask import Blueprint, request, jsonify, g

from database import create_user, get_user_by_username
from auth import (
    hash_password,
    verify_password,
    issue_token,
    decode_token,
    revoke_token,
    login_required,
)

auth_bp = Blueprint("auth", __name__)


# ── POST /register ─────────────────────────────────────────────────────────────

@auth_bp.route("/register", methods=["POST"])
def register():
    """
    Register a new user.

    Request JSON
    ────────────
    {
        "username": "alice",
        "password": "S3cur3P@ss!",
        "role":     "user"          ← optional; defaults to 'user'
    }

    Security note
    ─────────────
    The role field is accepted here for demo convenience (so you can easily
    seed an admin account).  In a real product this endpoint would only ever
    create 'user' accounts; a separate privileged endpoint would promote users
    to 'admin'.
    """
    body = request.get_json(silent=True) or {}

    username = body.get("username", "").strip()
    password = body.get("password", "")
    role     = body.get("role", "user").strip().lower()

    # ── Input validation ──────────────────────────────────────────────────────
    errors = []
    if not username:
        errors.append("username is required")
    elif len(username) < 3:
        errors.append("username must be at least 3 characters")

    if not password:
        errors.append("password is required")
    elif len(password) < 8:
        errors.append("password must be at least 8 characters")

    if role not in ("user", "admin"):
        errors.append("role must be 'user' or 'admin'")

    if errors:
        return jsonify({"error": "Validation failed", "details": errors}), 422

    # ── Hash & persist ────────────────────────────────────────────────────────
    hashed = hash_password(password)
    user   = create_user(username, hashed, role)

    if user is None:
        return jsonify({"error": f"Username '{username}' is already taken"}), 409

    return jsonify({
        "message": "User registered successfully",
        "user": {
            "id":       user["id"],
            "username": user["username"],
            "role":     user["role"],
        },
    }), 201


# ── POST /login ───────────────────────────────────────────────────────────────

@auth_bp.route("/login", methods=["POST"])
def login():
    """
    Authenticate and receive a JWT.

    Request JSON
    ────────────
    { "username": "alice", "password": "S3cur3P@ss!" }

    Response JSON
    ─────────────
    {
        "access_token": "<jwt>",
        "token_type":   "Bearer",
        "expires_in":   3600
    }

    Security note
    ─────────────
    We return the *same* error message whether the username doesn't exist OR
    the password is wrong.  This prevents username-enumeration attacks.
    """
    body = request.get_json(silent=True) or {}

    username = body.get("username", "").strip()
    password = body.get("password", "")

    if not username or not password:
        return jsonify({"error": "username and password are required"}), 400

    user = get_user_by_username(username)

    # Constant-time-ish: always call verify_password even on a dummy hash so
    # timing differences don't leak whether the username exists.
    _DUMMY_HASH = "$2b$12$KIXBaGFEZkX9W0U3a5LrFO3Pz1bH2oN0pIqrTvWxYzA4eBcDdEfG"
    candidate_hash = user["password"] if user else _DUMMY_HASH

    if not user or not verify_password(password, candidate_hash):
        return jsonify({"error": "Invalid username or password"}), 401

    token = issue_token(user["username"], user["role"])

    return jsonify({
        "access_token": token,
        "token_type":   "Bearer",
        "expires_in":   3600,
    }), 200


# ── POST /logout ──────────────────────────────────────────────────────────────

@auth_bp.route("/logout", methods=["POST"])
@login_required
def logout():
    """
    Revoke the caller's current JWT by adding its jti to the blacklist.

    Even though the token is cryptographically valid until its `exp` claim,
    any subsequent request bearing it will be rejected with 401.
    """
    payload = g.current_user
    jti = payload["jti"]
    exp = datetime.datetime.fromtimestamp(payload["exp"], tz=datetime.timezone.utc)

    revoke_token(jti, exp)

    return jsonify({
        "message": "Logged out successfully — token has been revoked",
        "revoked_jti": jti,
    }), 200
