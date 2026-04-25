"""
database.py — SQLite initialisation and helper layer.
All user records are stored in a single `users` table.
"""

import sqlite3
import os

DB_PATH = os.path.join(os.path.dirname(__file__), "users.db")


def get_connection() -> sqlite3.Connection:
    """Return a connection with row_factory so rows behave like dicts."""
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    return conn


def init_db() -> None:
    """Create the users table if it does not already exist."""
    with get_connection() as conn:
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS users (
                id       INTEGER PRIMARY KEY AUTOINCREMENT,
                username TEXT    NOT NULL UNIQUE,
                password TEXT    NOT NULL,          -- bcrypt hash, never plain-text
                role     TEXT    NOT NULL DEFAULT 'user'
                                 CHECK(role IN ('user', 'admin'))
            )
            """
        )
        conn.commit()


# ── CRUD helpers ──────────────────────────────────────────────────────────────

def create_user(username: str, hashed_password: str, role: str = "user") -> dict | None:
    """
    Insert a new user.  Returns the created row or None if the
    username already exists (UNIQUE constraint violation).
    """
    try:
        with get_connection() as conn:
            conn.execute(
                "INSERT INTO users (username, password, role) VALUES (?, ?, ?)",
                (username, hashed_password, role),
            )
            conn.commit()
        return get_user_by_username(username)
    except sqlite3.IntegrityError:
        return None


def get_user_by_username(username: str) -> dict | None:
    """Fetch a single user row by username."""
    with get_connection() as conn:
        row = conn.execute(
            "SELECT * FROM users WHERE username = ?", (username,)
        ).fetchone()
    return dict(row) if row else None


def get_user_by_id(user_id: int) -> dict | None:
    """Fetch a single user row by primary key."""
    with get_connection() as conn:
        row = conn.execute(
            "SELECT * FROM users WHERE id = ?", (user_id,)
        ).fetchone()
    return dict(row) if row else None


def delete_user_by_id(user_id: int) -> bool:
    """Delete a user. Returns True when a row was actually removed."""
    with get_connection() as conn:
        cursor = conn.execute("DELETE FROM users WHERE id = ?", (user_id,))
        conn.commit()
    return cursor.rowcount > 0


def list_users() -> list[dict]:
    """Return all users (passwords included — callers must strip before responding)."""
    with get_connection() as conn:
        rows = conn.execute("SELECT id, username, role FROM users").fetchall()
    return [dict(r) for r in rows]
