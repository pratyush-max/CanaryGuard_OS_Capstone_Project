"""
CanaryGuard Service Controller (`core/controller.py`)
=====================================================
Integrates all subsystems (Protected Folder Setup, Canary Manager, Backup
Manager, Watchdog Producer, Event Consumer Queue, Multi-Factor Anomaly Detector,
Entropy Analyzer, Process Containment Manager, and SQLite Database) behind a
clean, beginner-friendly API used by both the Flask dashboard and test suites.
"""

from __future__ import annotations

import queue
import time
from pathlib import Path
from typing import Any

import config
from core.anomaly_detector import AnomalyDetector
from core.backup_manager import BackupManager
from core.canary_manager import CanaryManager
from core.entropy_analyzer import EntropyAnalyzer
from core.event_processor import EventProcessor
from core.file_monitor import FileEventRecord, FileMonitor
from core.folder_setup import (
    count_protected_files,
    initialize_protected_folder,
)
from core.process_manager import ProcessManager
from core.resource_monitor import ResourceMonitor
from database.db_manager import DatabaseManager
from simulator.normal_activity import perform_normal_file_edit


class CanaryGuardController:
    """Central facade orchestrating all CanaryGuard operations safely."""

    def __init__(
        self,
        protected_dir: Path | None = None,
        backups_dir: Path | None = None,
        canaries_dir: Path | None = None,
        db_path: Path | None = None,
        auto_init_if_missing: bool = True,
    ) -> None:
        self.protected_dir = (
            Path(protected_dir) if protected_dir else config.PROTECTED_DIR
        ).resolve()
        self.backups_dir = (
            Path(backups_dir) if backups_dir else config.BACKUPS_DIR
        ).resolve()
        self.canaries_dir = (
            Path(canaries_dir) if canaries_dir else config.CANARIES_DIR
        ).resolve()

        self.db = DatabaseManager(db_path=db_path)
        self.canary_manager = CanaryManager(
            db_manager=self.db,
            protected_dir=self.protected_dir,
            canaries_dir=self.canaries_dir,
        )
        self.backup_manager = BackupManager(
            protected_dir=self.protected_dir,
            backups_dir=self.backups_dir,
            db_manager=self.db,
        )
        self.entropy_analyzer = EntropyAnalyzer()
        self.anomaly_detector = AnomalyDetector()
        self.process_manager = ProcessManager(protected_dir=self.protected_dir)
        self.resource_monitor = ResourceMonitor()

        self.event_queue: queue.Queue[FileEventRecord] = queue.Queue(
            maxsize=config.EVENT_QUEUE_MAXSIZE
        )
        self.file_monitor = FileMonitor(
            event_queue=self.event_queue,
            protected_dir=self.protected_dir,
        )
        self.event_processor = EventProcessor(
            event_queue=self.event_queue,
            db_manager=self.db,
            canary_manager=self.canary_manager,
            entropy_analyzer=self.entropy_analyzer,
            anomaly_detector=self.anomaly_detector,
            process_manager=self.process_manager,
            protected_dir=self.protected_dir,
        )

        # Cache expensive directory walk / canary SHA-256 checks between file events
        self._fs_cache_ts: float = 0.0
        self._fs_cache_event_marker: tuple[int, str] = (-1, "")
        self._cached_canary_summary: dict[str, Any] | None = None
        self._cached_counts: dict[str, int] | None = None

        # Feature A: On first launch, create dedicated test folder & 100 sample files
        marker = self.protected_dir / config.SANDBOX_MARKER_FILENAME
        if auto_init_if_missing and not marker.exists():
            self.initialize_environment()

    # ------------------------------------------------------------------
    # Lifecycle & Control Actions
    # ------------------------------------------------------------------
    def initialize_environment(
        self,
        sample_count: int = config.DEFAULT_SAMPLE_FILE_COUNT,
        clear_incident_history: bool = True,
    ) -> dict[str, Any]:
        """
        Initialize or reset the dedicated protected test folder with 100 harmless
        sample files + 5 canary decoy files. Suppresses internal monitoring events
        during reset so file creation does not trigger false alerts.
        """
        was_monitoring = self.file_monitor.is_running
        if was_monitoring:
            self.file_monitor.stop()
        self.process_manager.cleanup()
        self.event_processor.set_suppress_events(True)
        try:
            setup_res = initialize_protected_folder(
                protected_dir=self.protected_dir,
                sample_count=sample_count,
            )
            canaries = self.canary_manager.deploy_canaries()
            if clear_incident_history:
                self.db.clear_incidents()
            self.event_processor.reset_telemetry()
            self.event_processor.drain_queue()
        finally:
            self._cached_canary_summary = None
            self._cached_counts = None
            self.event_processor.set_suppress_events(False)
            if was_monitoring:
                self.file_monitor.start()

        return {
            **setup_res,
            "canary_files_deployed": len(canaries),
            "total_monitored_files": setup_res["sample_files_created"] + len(canaries),
        }

    def start_monitoring(self) -> dict[str, Any]:
        """Start both the consumer worker thread and Watchdog `inotify` observer."""
        self.event_processor.start()
        self.file_monitor.start()
        return {
            "monitoring": self.file_monitor.is_running,
            "protected_dir": str(self.protected_dir),
            "message": "Real-time Linux file-system monitoring started.",
        }

    def stop_monitoring(self) -> dict[str, Any]:
        """Stop the Watchdog observer cleanly."""
        self.file_monitor.stop()
        return {
            "monitoring": False,
            "message": "Real-time file-system monitoring paused.",
        }

    def create_backup(self) -> dict[str, Any]:
        """Create a separate snapshot backup and calculate SHA-256 manifest."""
        return self.backup_manager.create_backup()

    def restore_files(self) -> dict[str, Any]:
        """
        Restore protected files from backup and verify SHA-256 integrity without
        self-triggering Watchdog modification alerts.
        """
        was_monitoring = self.file_monitor.is_running
        if was_monitoring:
            self.file_monitor.stop()
        self.event_processor.set_suppress_events(True)
        try:
            result = self.backup_manager.restore_backup()
            self.event_processor.drain_queue()
            self.anomaly_detector.reset()
            self.entropy_analyzer.clear_cache()
            self.event_processor.set_activity_state(result["status"])
        finally:
            self._cached_canary_summary = None
            self._cached_counts = None
            self.event_processor.set_suppress_events(False)
            if was_monitoring:
                self.file_monitor.start()
        return result

    def run_normal_activity_test(self) -> dict[str, Any]:
        """Perform a harmless single-file edit to demonstrate zero false alarms."""
        res = perform_normal_file_edit(protected_dir=self.protected_dir)
        self.event_processor.set_activity_state("Normal activity")
        return res

    def run_attack_simulation(
        self,
        max_files: int = config.SIM_DEFAULT_MAX_FILES,
        delay_seconds: float = config.SIM_DEFAULT_DELAY_SECONDS,
    ) -> dict[str, Any]:
        """Launch the safe mock attack simulator as a tracked subprocess."""
        # Reset detector wave metrics for a clean measurement on this simulation run
        self.anomaly_detector.reset()
        with self.event_processor._lock:
            self.event_processor._last_detection_latency_ms = None
            self.event_processor._files_modified_before_containment = None
            self.event_processor._files_modified_in_current_attack.clear()
            self.event_processor._attack_first_event_mono = None
            self.event_processor._activity_state = "Normal activity"

        return self.process_manager.launch_mock_attack(
            max_files=max_files,
            delay_seconds=delay_seconds,
        )

    def resume_process(self) -> dict[str, Any]:
        """Resume the paused simulator process via `SIGCONT`."""
        self.anomaly_detector.reset()
        res = self.process_manager.resume_tracked_process()
        if res.get("resumed") and res.get("pid"):
            self.db.update_containment_status_for_pid(
                int(res["pid"]), "Resumed via SIGCONT (User Action)"
            )
            self.event_processor.set_activity_state("Suspicious activity")
        return res

    def kill_process(self, confirmed: bool = False) -> dict[str, Any]:
        """Terminate the tracked simulator process via `SIGKILL` (requires confirmation)."""
        res = self.process_manager.kill_tracked_process(confirmed=confirmed)
        if res.get("killed") and res.get("pid"):
            self.db.update_containment_status_for_pid(
                int(res["pid"]), "Terminated via SIGKILL (User Confirmed)"
            )
            self.event_processor.set_activity_state("Suspicious activity")
        return res

    # ------------------------------------------------------------------
    # Unified State Snapshot for Dashboard Polling
    # ------------------------------------------------------------------
    def get_dashboard_state(self) -> dict[str, Any]:
        """Collect complete system state for the web dashboard."""
        telemetry = self.event_processor.get_live_telemetry()
        recent_ev = telemetry["recent_events"]
        latest_marker = (
            len(recent_ev),
            recent_ev[0]["timestamp"] if recent_ev else "",
        )
        now_mono = time.monotonic()

        if (
            self._cached_canary_summary is None
            or self._cached_counts is None
            or latest_marker != self._fs_cache_event_marker
            or (now_mono - self._fs_cache_ts) > 5.0
        ):
            self._cached_canary_summary = self.canary_manager.verify_and_refresh_status()
            self._cached_counts = count_protected_files(
                protected_dir=self.protected_dir,
                canary_paths=self.canary_manager.get_canary_paths_set(),
            )
            self._fs_cache_ts = now_mono
            self._fs_cache_event_marker = latest_marker

        canary_summary = self._cached_canary_summary
        counts = self._cached_counts
        proc_status = self.process_manager.get_process_status()
        backup_status = self.backup_manager.get_status()
        incidents = self.db.get_recent_incidents(limit=30)
        total_incidents = self.db.get_incident_count()

        monitoring_on = self.file_monitor.is_running
        overall_banner = telemetry["activity_state"]
        if not monitoring_on and overall_banner == "Normal activity":
            overall_banner = "Monitoring Stopped"
        elif monitoring_on and overall_banner == "Normal activity":
            overall_banner = "Monitoring (Normal activity)"

        return {
            "monitoring_active": monitoring_on,
            "observer_backend": self.file_monitor.backend_label,
            "system_banner": overall_banner,
            "activity_state": telemetry["activity_state"],
            "protected_folder": {
                "path": str(self.protected_dir),
                "exists": self.protected_dir.exists(),
                "total_monitored_files": counts["total_monitored_files"],
                "sample_files": counts["sample_files"],
                "canary_files_present": counts["canary_files_present"],
            },
            "canaries": canary_summary,
            "incidents_total": total_incidents,
            "incidents": incidents,
            "process": proc_status,
            "resources": self.resource_monitor.get_system_and_daemon_resources(
                protected_dir=self.protected_dir,
                backups_dir=self.backups_dir,
                fs_type=self.file_monitor.fs_type,
            ),
            "recent_events": telemetry["recent_events"],
            "recent_entropy": telemetry["recent_entropy"],
            "metrics": {
                "detection_latency_ms": telemetry["detection_latency_ms"],
                "containment_latency_ms": proc_status.get("containment_latency_ms"),
                "files_modified_before_containment": telemetry["files_modified_before_containment"],
                "queue_depth": telemetry["queue_depth"],
            },
            "backup": backup_status,
            "thresholds": {
                "burst_window_seconds": config.BURST_WINDOW_SECONDS,
                "burst_file_threshold": config.BURST_FILE_THRESHOLD,
                "high_entropy_threshold": config.HIGH_ENTROPY_THRESHOLD,
            },
        }

    def shutdown(self) -> None:
        """Gracefully stop threads and terminate any active child simulator."""
        self.file_monitor.stop()
        self.event_processor.stop()
        self.process_manager.cleanup()
