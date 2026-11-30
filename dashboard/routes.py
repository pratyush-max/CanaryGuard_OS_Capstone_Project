"""
Flask Dashboard Routes (`dashboard/routes.py`)
==============================================
Exposes the HTML dashboard and JSON API endpoints for controlling and observing
CanaryGuard on `127.0.0.1`.
"""

from __future__ import annotations

from flask import Blueprint, current_app, jsonify, request

import config
from core.controller import CanaryGuardController
from core.folder_setup import SandboxViolationError


dashboard_bp = Blueprint("dashboard", __name__)


def _get_controller() -> CanaryGuardController:
    return current_app.config["CANARY_CONTROLLER"]


@dashboard_bp.route("/", methods=["GET"])
def index():
    """Return service metadata for the CanaryGuard Flask API."""
    return jsonify(
        {
            "ok": True,
            "service": "CanaryGuard Flask API",
            "dashboard_url": "http://127.0.0.1:3100",
            "status_endpoint": "/api/status",
        }
    )


@dashboard_bp.route("/api/status", methods=["GET"])
def api_status():
    """Return full real-time state for dashboard polling."""
    ctrl = _get_controller()
    return jsonify({"ok": True, "data": ctrl.get_dashboard_state()})


@dashboard_bp.route("/api/initialize", methods=["POST"])
def api_initialize():
    """Initialize or reset the dedicated protected test folder."""
    ctrl = _get_controller()
    try:
        payload = request.get_json(silent=True) or {}
        sample_count = int(payload.get("sample_count", config.DEFAULT_SAMPLE_FILE_COUNT))
        sample_count = max(20, min(500, sample_count))
        res = ctrl.initialize_environment(sample_count=sample_count)
        return jsonify(
            {
                "ok": True,
                "message": (
                    f"Initialized protected test folder with {res['sample_files_created']} sample files "
                    f"and {res['canary_files_deployed']} canary decoy files."
                ),
                "result": res,
            }
        )
    except (SandboxViolationError, OSError, ValueError, TypeError) as exc:
        return jsonify({"ok": False, "error": str(exc)}), 400


@dashboard_bp.route("/api/monitor/start", methods=["POST"])
def api_monitor_start():
    """Start real-time Watchdog (`inotify`) monitoring."""
    ctrl = _get_controller()
    res = ctrl.start_monitoring()
    return jsonify({"ok": True, "message": res["message"], "result": res})


@dashboard_bp.route("/api/monitor/stop", methods=["POST"])
def api_monitor_stop():
    """Stop real-time Watchdog monitoring."""
    ctrl = _get_controller()
    res = ctrl.stop_monitoring()
    return jsonify({"ok": True, "message": res["message"], "result": res})


@dashboard_bp.route("/api/backup", methods=["POST"])
def api_create_backup():
    """Create a clean backup snapshot and compute original SHA-256 hashes."""
    ctrl = _get_controller()
    try:
        res = ctrl.create_backup()
        return jsonify(
            {
                "ok": True,
                "message": f"Backup created successfully ({res['total_backed_up']} files hashed with SHA-256).",
                "result": res,
            }
        )
    except (SandboxViolationError, FileNotFoundError, OSError) as exc:
        return jsonify({"ok": False, "error": str(exc)}), 400


@dashboard_bp.route("/api/restore", methods=["POST"])
def api_restore_files():
    """Restore damaged files from backup and verify SHA-256 integrity."""
    ctrl = _get_controller()
    try:
        res = ctrl.restore_files()
        if res["status"] == "Recovery completed":
            msg = (
                f"Recovery completed: {res['verified_count']}/{res['total_backed_up']} files "
                f"restored and verified ({res['verification_rate']}% SHA-256 match)."
            )
            return jsonify({"ok": True, "message": msg, "result": res})
        return jsonify(
            {
                "ok": False,
                "error": res.get("error") or "Some files failed SHA-256 verification.",
                "result": res,
            }
        ), 400
    except (SandboxViolationError, OSError) as exc:
        return jsonify({"ok": False, "error": str(exc)}), 400


@dashboard_bp.route("/api/simulate/normal", methods=["POST"])
def api_simulate_normal():
    """Perform a normal single-file edit to show zero false-positive alerts."""
    ctrl = _get_controller()
    try:
        res = ctrl.run_normal_activity_test()
        return jsonify({"ok": True, "message": res["message"], "result": res})
    except (SandboxViolationError, FileNotFoundError, OSError) as exc:
        return jsonify({"ok": False, "error": str(exc)}), 400


@dashboard_bp.route("/api/simulate/attack", methods=["POST"])
def api_simulate_attack():
    """Launch the safe mock attack simulator subprocess."""
    ctrl = _get_controller()
    payload = request.get_json(silent=True) or {}
    try:
        max_files = int(payload.get("max_files", config.SIM_DEFAULT_MAX_FILES))
        delay = float(payload.get("delay_seconds", config.SIM_DEFAULT_DELAY_SECONDS))
    except (ValueError, TypeError):
        return jsonify({"ok": False, "error": "Invalid max_files or delay_seconds parameter."}), 400
    max_files = max(5, min(200, max_files))
    delay = max(0.005, min(2.0, delay))

    res = ctrl.run_attack_simulation(max_files=max_files, delay_seconds=delay)
    if not res.get("started"):
        return jsonify({"ok": False, "error": res.get("error", "Could not start simulator.")}), 409
    return jsonify(
        {
            "ok": True,
            "message": f"Launched safe mock simulator subprocess (PID {res['pid']}).",
            "result": res,
        }
    )


@dashboard_bp.route("/api/process/resume", methods=["POST"])
def api_process_resume():
    """Send SIGCONT to resume the paused mock simulator process."""
    ctrl = _get_controller()
    res = ctrl.resume_process()
    if not res.get("resumed"):
        return jsonify({"ok": False, "error": res.get("error", "No paused process to resume.")}), 400
    return jsonify(
        {
            "ok": True,
            "message": f"Sent SIGCONT to PID {res['pid']} ({res['process_name']}).",
            "result": res,
        }
    )


@dashboard_bp.route("/api/process/kill", methods=["POST"])
def api_process_kill():
    """Send SIGKILL to terminate the tracked simulator ONLY when confirmed=True."""
    ctrl = _get_controller()
    payload = request.get_json(silent=True) or {}
    confirmed = bool(payload.get("confirmed", False))
    try:
        res = ctrl.kill_process(confirmed=confirmed)
        if not res.get("killed"):
            return jsonify({"ok": False, "error": res.get("error", "No active process to kill.")}), 400
        return jsonify(
            {
                "ok": True,
                "message": f"Sent SIGKILL to PID {res['pid']} and reaped child process.",
                "result": res,
            }
        )
    except PermissionError as exc:
        return jsonify({"ok": False, "error": str(exc)}), 403
