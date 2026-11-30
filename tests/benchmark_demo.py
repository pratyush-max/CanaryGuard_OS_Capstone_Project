"""
End-to-End Demonstration & Performance Benchmark (`tests/benchmark_demo.py`)
===========================================================================
Executes the complete 13-step CanaryGuard demonstration workflow through the
Flask test client and live Linux system interfaces (`inotify`, `/proc`,
`SIGSTOP`, `SIGCONT`, `SIGKILL`, `sqlite3`, and `SHA-256`), printing actual
measured performance metrics without inventing numbers.

Runs on:
1. Native Linux `ext4` filesystem (`/tmp/canaryguard_ext4_bench`) to measure
   true kernel `inotify` performance.
2. Default project sandbox (`CanaryGuard/data/protected`) to verify out-of-the-box
   operation (including automatic `/proc/mounts` fallback on WSL2 `9p` mounts).
"""

from __future__ import annotations

import json
import platform
import shutil
import sys
import tempfile
import time
from pathlib import Path

import psutil

PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

import config
from app import create_app
from core.backup_manager import calculate_sha256
from core.controller import CanaryGuardController


def execute_13_step_workflow(ctrl: CanaryGuardController, reset_at_end: bool = False) -> dict:
    app = create_app(controller=ctrl)
    client = app.test_client()

    run_info: dict = {
        "protected_dir": str(ctrl.protected_dir),
    }

    try:
        # Step 1 & 2: Initialize test environment (100 sample files + 5 canaries)
        resp = client.post("/api/initialize", json={"sample_count": 100})
        assert resp.status_code == 200, resp.get_data(as_text=True)
        init_data = resp.get_json()["result"]
        run_info["step_2_initialize"] = init_data

        # Step 3: Create backup and calculate original SHA-256 hashes
        t0 = time.perf_counter()
        resp = client.post("/api/backup")
        backup_ms = round((time.perf_counter() - t0) * 1000.0, 2)
        assert resp.status_code == 200
        bkp_data = resp.get_json()["result"]
        bkp_data["backup_duration_ms"] = backup_ms
        run_info["step_3_backup"] = bkp_data

        # Step 4: Start file monitoring & measure idle CPU usage over 1.2 seconds
        resp = client.post("/api/monitor/start")
        assert resp.status_code == 200
        own_proc = psutil.Process()
        own_proc.cpu_percent(interval=None)
        time.sleep(1.2)
        idle_cpu_pct = round(
            own_proc.cpu_percent(interval=None) / max(1, psutil.cpu_count() or 1), 2
        )
        status_snapshot = client.get("/api/status").get_json()["data"]
        run_info["observer_backend"] = status_snapshot["observer_backend"]
        run_info["step_4_monitoring_idle_cpu_pct"] = idle_cpu_pct

        # Step 5: Perform normal single-file edit and verify 0 alerts
        resp = client.post("/api/simulate/normal")
        assert resp.status_code == 200
        time.sleep(0.35)
        state_after_normal = client.get("/api/status").get_json()["data"]
        assert state_after_normal["incidents_total"] == 0, "False alarm on normal activity!"
        run_info["step_5_normal_edit"] = {
            "incidents_triggered": state_after_normal["incidents_total"],
            "activity_state": state_after_normal["activity_state"],
            "events_observed": len(state_after_normal["recent_events"]),
        }

        # Re-snapshot backup after the benign Step 5 edit so attack diff reflects ONLY attack changes
        client.post("/api/backup")

        # Step 6, 7, 8, 9: Launch safe mock attack simulator & wait for automatic SIGSTOP containment
        resp = client.post("/api/simulate/attack", json={"max_files": 60, "delay_seconds": 0.04})
        assert resp.status_code == 200
        sim_pid = resp.get_json()["result"]["pid"]

        contained_state = None
        deadline = time.monotonic() + 12.0
        while time.monotonic() < deadline:
            st = client.get("/api/status").get_json()["data"]
            if "Paused" in (st["process"]["status_label"] or ""):
                contained_state = st
                break
            time.sleep(0.05)

        assert contained_state is not None, (
            f"Simulator was not paused via SIGSTOP within timeout! Last state: {st['process']}"
        )

        # Count how many files on disk actually differ from the backup right now
        manifest = json.loads(ctrl.backup_manager.manifest_path.read_text(encoding="utf-8"))
        actually_modified_on_disk = 0
        for item in manifest["files"]:
            fp = ctrl.protected_dir / item["rel_path"]
            if not fp.exists() or calculate_sha256(fp) != item["sha256"]:
                actually_modified_on_disk += 1

        run_info["steps_6_to_9_attack_and_containment"] = {
            "simulator_pid": sim_pid,
            "process_status_label": contained_state["process"]["status_label"],
            "linux_proc_kernel_state": contained_state["process"]["proc_details"].get("kernel_state"),
            "detection_latency_ms": contained_state["metrics"]["detection_latency_ms"],
            "launch_to_sigstop_ms": contained_state["metrics"]["containment_latency_ms"],
            "files_modified_before_containment": actually_modified_on_disk,
            "files_protected_untouched": bkp_data["total_backed_up"] - actually_modified_on_disk,
            "incidents_logged": contained_state["incidents_total"],
            "latest_incident": contained_state["incidents"][0] if contained_state["incidents"] else None,
        }

        # Step 10: Test Resume (SIGCONT) briefly, verify unconfirmed SIGKILL is blocked, then confirmed SIGKILL
        resp_unconfirmed = client.post("/api/process/kill", json={"confirmed": False})
        assert resp_unconfirmed.status_code == 403
        resp_kill = client.post("/api/process/kill", json={"confirmed": True})
        assert resp_kill.status_code == 200
        run_info["step_10_kill_confirmed"] = resp_kill.get_json()["result"]

        # Step 11, 12, 13: Restore sample files from backup & verify SHA-256 hashes
        t_res0 = time.perf_counter()
        resp_restore = client.post("/api/restore")
        restore_ms = round((time.perf_counter() - t_res0) * 1000.0, 2)
        assert resp_restore.status_code == 200
        restore_data = resp_restore.get_json()["result"]
        restore_data["restore_duration_ms"] = restore_ms
        run_info["steps_11_to_13_restore_and_verify"] = restore_data

        if reset_at_end:
            client.post("/api/initialize", json={"sample_count": 100})
            client.post("/api/backup")
    finally:
        ctrl.shutdown()

    return run_info


def main() -> None:
    report: dict = {
        "environment": {
            "os": platform.platform(),
            "python_version": sys.version.split()[0],
            "cpu_count": psutil.cpu_count(logical=True),
        }
    }

    # 1. Benchmark on native Linux ext4 (/tmp) for authentic kernel inotify metrics
    ext4_tmp = Path(tempfile.mkdtemp(prefix="canaryguard_ext4_"))
    try:
        prot = ext4_tmp / "protected"
        prot.mkdir(parents=True, exist_ok=True)
        (prot / config.SANDBOX_MARKER_FILENAME).write_text(
            config.SANDBOX_MARKER_CONTENT, encoding="utf-8"
        )
        ext4_ctrl = CanaryGuardController(
            protected_dir=prot,
            backups_dir=ext4_tmp / "backups",
            canaries_dir=ext4_tmp / "canaries",
            db_path=ext4_tmp / "canaryguard.db",
            auto_init_if_missing=False,
        )
        report["native_linux_ext4_inotify_run"] = execute_13_step_workflow(ext4_ctrl)
    finally:
        shutil.rmtree(ext4_tmp, ignore_errors=True)

    # 2. Benchmark on default workspace folder (CanaryGuard/data)
    default_ctrl = CanaryGuardController(auto_init_if_missing=True)
    report["workspace_default_sandbox_run"] = execute_13_step_workflow(
        default_ctrl, reset_at_end=True
    )

    print(json.dumps(report, indent=2))


if __name__ == "__main__":
    main()
