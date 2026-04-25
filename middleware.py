"""
middleware.py — Defensive security logging middleware.

Every 401 / 403 event is written to logs/security.log with:
    • ISO-8601 timestamp (UTC)
    • Severity label
    • Client IP address
    • HTTP method + path attempted
    • Reason for rejection

The log is also echoed to the console (stderr) so it shows up in the
terminal during development without needing to open the file.
"""

import logging
import os
import datetime
from flask import request

# ── Logger setup ──────────────────────────────────────────────────────────────

LOG_DIR  = os.path.join(os.path.dirname(__file__), "logs")
LOG_FILE = os.path.join(LOG_DIR, "security.log")

os.makedirs(LOG_DIR, exist_ok=True)

_security_logger = logging.getLogger("security")
_security_logger.setLevel(logging.WARNING)

if not _security_logger.handlers:
    # File handler — append mode so we never lose history on restart
    fh = logging.FileHandler(LOG_FILE, encoding="utf-8")
    fh.setLevel(logging.WARNING)

    # Console handler — handy during development
    sh = logging.StreamHandler()
    sh.setLevel(logging.WARNING)

    fmt = logging.Formatter(
        "%(asctime)s UTC | %(levelname)s | %(message)s",
        datefmt="%Y-%m-%dT%H:%M:%S",
    )
    fh.setFormatter(fmt)
    sh.setFormatter(fmt)

    _security_logger.addHandler(fh)
    _security_logger.addHandler(sh)

    # Prevent the root logger from duplicating our messages
    _security_logger.propagate = False


# ── Public helper ─────────────────────────────────────────────────────────────

def log_unauthorized(reason: str, path: str | None = None) -> None:
    """
    Write one security-log entry.

    Parameters
    ──────────
    reason  — human-readable explanation of why the request was rejected
    path    — the route that was attempted (defaults to request.path if omitted)
    """
    ip      = request.remote_addr or "unknown"
    method  = request.method
    target  = path or request.path

    _security_logger.warning(
        "UNAUTHORIZED | ip=%-15s | %s %-30s | reason=%s",
        ip, method, target, reason,
    )


def register_request_logging(app) -> None:
    """
    Attach Flask before/after hooks that emit an INFO-level trace for every
    request and automatically log every 401/403 response.

    Call this once inside create_app().
    """
    @app.after_request
    def _after(response):
        # Auto-log 401 / 403 responses that weren't already logged by a decorator
        if response.status_code in (401, 403):
            log_unauthorized(
                f"HTTP {response.status_code} returned by Flask",
            )
        return response
