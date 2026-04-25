"""
app.py — Flask application factory.

Run with:
    python app.py                    # development server (port 5000)
    SECRET_KEY=prod-secret python app.py

Or with Gunicorn:
    gunicorn -w 4 "app:create_app()"
"""

import os
from flask import Flask, jsonify

from database import init_db
from auth import bcrypt
from middleware import register_request_logging
from routes.auth_routes import auth_bp
from routes.user_routes import user_bp


def create_app(config: dict | None = None) -> Flask:
    """
    Application factory.  Accepts an optional *config* dict so unit tests
    can inject test-specific settings without touching environment variables.
    """
    app = Flask(__name__)

    # ── Configuration ─────────────────────────────────────────────────────────
    app.config["SECRET_KEY"]  = os.getenv("SECRET_KEY", "dev-secret-change-me-in-production!")
    app.config["BCRYPT_LOG_ROUNDS"] = 12    # work factor; increase for production

    if config:
        app.config.update(config)

    # ── Extensions ────────────────────────────────────────────────────────────
    bcrypt.init_app(app)

    # ── Database ──────────────────────────────────────────────────────────────
    with app.app_context():
        init_db()

    # ── Middleware ────────────────────────────────────────────────────────────
    register_request_logging(app)

    # ── Blueprints ────────────────────────────────────────────────────────────
    app.register_blueprint(auth_bp)     # /register  /login  /logout
    app.register_blueprint(user_bp)     # /profile   /users  /user/<id>

    # ── Health-check (public) ─────────────────────────────────────────────────
    @app.route("/health", methods=["GET"])
    def health():
        return jsonify({"status": "ok", "service": "secure-api"}), 200

    # ── Global error handlers ─────────────────────────────────────────────────
    @app.errorhandler(404)
    def not_found(e):
        return jsonify({"error": "Endpoint not found"}), 404

    @app.errorhandler(405)
    def method_not_allowed(e):
        return jsonify({"error": "Method not allowed"}), 405

    @app.errorhandler(500)
    def internal_error(e):
        return jsonify({"error": "Internal server error"}), 500

    return app


if __name__ == "__main__":
    application = create_app()
    application.run(
        host="0.0.0.0",
        port=int(os.getenv("PORT", 5000)),
        debug=os.getenv("FLASK_DEBUG", "false").lower() == "true",
    )
