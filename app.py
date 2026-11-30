"""
CanaryGuard Main Application Entry Point (`app.py`)
===================================================
Starts the CanaryGuard local Flask API server strictly bound to `127.0.0.1`
(localhost) by default and initializes the dedicated protected sandbox.

Usage:
    python app.py
"""

from __future__ import annotations

import atexit
import logging

from flask import Flask

import config
from core.controller import CanaryGuardController
from dashboard.routes import dashboard_bp


def create_app(controller: CanaryGuardController | None = None) -> Flask:
    """Flask application factory for CanaryGuard."""
    app = Flask(__name__)

    # Reduce noisy HTTP GET /api/status polling logs in terminal
    werkzeug_logger = logging.getLogger("werkzeug")
    werkzeug_logger.setLevel(logging.WARNING)

    guard_controller = controller or CanaryGuardController(auto_init_if_missing=True)
    app.config["CANARY_CONTROLLER"] = guard_controller
    app.register_blueprint(dashboard_bp)

    atexit.register(guard_controller.shutdown)
    return app


def main() -> None:
    app = create_app()
    ctrl: CanaryGuardController = app.config["CANARY_CONTROLLER"]
    ctrl.start_monitoring()

    print("=" * 68)
    print("  CanaryGuard: Real-Time Linux File-System Threat Detection")
    print("=" * 68)
    print(f"  Protected Sandbox : {ctrl.protected_dir}")
    print(f"  Backup Storage    : {ctrl.backups_dir}")
    print(f"  SQLite Database   : {ctrl.db.db_path}")
    print(f"  Flask API URL     : http://{config.FLASK_HOST}:{config.FLASK_PORT}")
    print("  Next.js Dashboard : http://127.0.0.1:3100")
    print("  Safety Mode       : Localhost-only (127.0.0.1), Sandbox-confined")
    print("=" * 68)

    app.run(
        host=config.FLASK_HOST,
        port=config.FLASK_PORT,
        debug=False,
        use_reloader=False,
    )


if __name__ == "__main__":
    main()
