"""
routes/user_routes.py — Protected endpoints requiring authentication.

Access matrix
─────────────
GET  /profile        → user OR admin
GET  /users          → admin only  (bonus: list all users)
DELETE /user/<id>    → admin only
"""

from flask import Blueprint, jsonify, g

from auth import login_required, admin_required
from database import get_user_by_id, delete_user_by_id, list_users

user_bp = Blueprint("users", __name__)


# ── GET /profile ──────────────────────────────────────────────────────────────

@user_bp.route("/profile", methods=["GET"])
@login_required
def profile():
    """
    Return the authenticated user's own profile.
    Accessible by BOTH 'user' and 'admin' roles.
    """
    caller = g.current_user                        # set by @login_required
    user   = get_user_by_id(                        # look up fresh DB record
        _resolve_id_for_username(caller["sub"])
    )

    if not user:
        return jsonify({"error": "User record not found"}), 404

    return jsonify({
        "profile": {
            "id":       user["id"],
            "username": user["username"],
            "role":     user["role"],
        }
    }), 200


# ── GET /users ─────────────────────────────────────────────────────────────────

@user_bp.route("/users", methods=["GET"])
@admin_required
def get_all_users():
    """
    Return a list of all registered users (passwords excluded).
    Accessible by 'admin' only.
    """
    users = list_users()          # already strips password column
    return jsonify({"users": users, "count": len(users)}), 200


# ── DELETE /user/<id> ─────────────────────────────────────────────────────────

@user_bp.route("/user/<int:user_id>", methods=["DELETE"])
@admin_required
def delete_user(user_id: int):
    """
    Permanently delete a user by ID.
    Accessible by 'admin' only.

    Guards
    ──────
    • Admins cannot delete themselves (prevents accidental lock-out).
    • Returns 404 when the target user does not exist.
    """
    caller    = g.current_user
    caller_id = _resolve_id_for_username(caller["sub"])

    # Self-deletion guard
    if caller_id == user_id:
        return jsonify({"error": "Admins cannot delete their own account"}), 403

    target = get_user_by_id(user_id)
    if not target:
        return jsonify({"error": f"User with id={user_id} not found"}), 404

    deleted = delete_user_by_id(user_id)
    if not deleted:
        return jsonify({"error": "Deletion failed — please try again"}), 500

    return jsonify({
        "message":  f"User '{target['username']}' (id={user_id}) deleted successfully",
        "deleted_by": caller["sub"],
    }), 200


# ── Internal helpers ──────────────────────────────────────────────────────────

def _resolve_id_for_username(username: str) -> int | None:
    """Fetch the numeric PK for *username* (avoids joining in routes)."""
    from database import get_user_by_username
    user = get_user_by_username(username)
    return user["id"] if user else None
