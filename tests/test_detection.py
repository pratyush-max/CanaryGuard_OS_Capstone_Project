"""
Automated Tests for Detection, Canaries, Process Containment & SQLite (`tests/test_detection.py`)
=================================================================================================
Covers:
- Normal activity NOT triggering a critical alert.
- Single high-entropy file NOT triggering a critical alert on its own.
- Suspicious file modification bursts triggering an alert.
- Canary decoy modification/deletion triggering an immediate alert.
- Safe process pause (`SIGSTOP`), `/proc` state check, resume (`SIGCONT`), and
  explicit confirmation requirement for `SIGKILL`.
- Parameterized SQLite incident insertion and retrieval.
"""

from __future__ import annotations

import os
import tempfile
import time
import unittest
from pathlib import Path

import psutil

import config
from core.anomaly_detector import AnomalyDetector
from core.canary_manager import CanaryManager
from core.folder_setup import initialize_protected_folder
from core.process_manager import ProcessManager
from database.db_manager import DatabaseManager


class TestDetectionContainmentAndDatabase(unittest.TestCase):
    def setUp(self) -> None:
        self.temp_dir = tempfile.TemporaryDirectory()
        self.base = Path(self.temp_dir.name)
        self.protected = self.base / "protected"
        self.canaries_dir = self.base / "canaries"
        self.db_path = self.base / "test_canaryguard.db"

        self.protected.mkdir(parents=True, exist_ok=True)
        (self.protected / config.SANDBOX_MARKER_FILENAME).write_text(
            config.SANDBOX_MARKER_CONTENT, encoding="utf-8"
        )
        initialize_protected_folder(protected_dir=self.protected, sample_count=30)

        self.db = DatabaseManager(db_path=self.db_path)
        self.canary_mgr = CanaryManager(
            db_manager=self.db,
            protected_dir=self.protected,
            canaries_dir=self.canaries_dir,
        )
        self.canary_mgr.deploy_canaries()

    def tearDown(self) -> None:
        self.temp_dir.cleanup()

    def test_normal_activity_does_not_trigger_alert(self) -> None:
        """Editing 1 or 2 normal sample files must NOT trigger a suspicious alert."""
        detector = AnomalyDetector(burst_window_seconds=3.0, burst_file_threshold=8)
        decision1 = detector.evaluate_event(
            event_type="modified",
            file_path=str(self.protected / "sample_001.txt"),
            monotonic_ts=100.0,
            is_canary=False,
            entropy=4.35,
        )
        self.assertFalse(decision1.is_suspicious)
        self.assertEqual(decision1.severity, "NORMAL")

        decision2 = detector.evaluate_event(
            event_type="modified",
            file_path=str(self.protected / "docs/sample_002.csv"),
            monotonic_ts=101.2,
            is_canary=False,
            entropy=4.50,
        )
        self.assertFalse(decision2.is_suspicious)

    def test_high_entropy_alone_does_not_trigger_critical_alert(self) -> None:
        """Saving a single high-entropy file (like a .zip) must NOT trigger an attack alert."""
        detector = AnomalyDetector(burst_window_seconds=3.0, burst_file_threshold=8)
        decision = detector.evaluate_event(
            event_type="created",
            file_path=str(self.protected / "archive.zip"),
            monotonic_ts=200.0,
            is_canary=False,
            entropy=7.92,
        )
        self.assertFalse(decision.is_suspicious)
        self.assertFalse(decision.should_contain_process)
        self.assertEqual(decision.severity, "INFO")

    def test_suspicious_burst_triggers_alert(self) -> None:
        """Modifying >=8 distinct files within 2 seconds must trigger a CRITICAL burst alert."""
        detector = AnomalyDetector(burst_window_seconds=3.0, burst_file_threshold=8)
        last_decision = None
        for i in range(1, 9):
            last_decision = detector.evaluate_event(
                event_type="modified",
                file_path=str(self.protected / f"sample_{i:03d}.txt"),
                monotonic_ts=300.0 + (i * 0.1),
                is_canary=False,
                entropy=7.85,
            )
        assert last_decision is not None
        self.assertTrue(last_decision.is_suspicious)
        self.assertEqual(last_decision.severity, "CRITICAL")
        self.assertTrue(any("8 files modified" in r for r in last_decision.reasons))
        self.assertTrue(any("high entropy" in r for r in last_decision.reasons))

    def test_canary_modification_triggers_immediate_alert(self) -> None:
        """Touching a single registered canary decoy file must trigger an immediate CRITICAL alert."""
        detector = AnomalyDetector(burst_window_seconds=3.0, burst_file_threshold=8)
        canary_records = self.db.get_canary_files()
        self.assertEqual(len(canary_records), len(config.CANARY_FILE_SPECS))

        first_canary = canary_records[0]["file_path"]
        self.assertTrue(self.canary_mgr.is_canary_path(first_canary))

        decision = detector.evaluate_event(
            event_type="modified",
            file_path=first_canary,
            monotonic_ts=400.0,
            is_canary=True,
            entropy=4.6,
        )
        self.assertTrue(decision.is_suspicious)
        self.assertTrue(decision.canary_hit)
        self.assertEqual(decision.severity, "CRITICAL")
        self.assertIn("canary decoy file", decision.formatted_reason.lower())

    def test_safe_process_pause_resume_and_confirmed_kill(self) -> None:
        """Launch mock simulator, pause with SIGSTOP, verify stopped state, resume with SIGCONT, and kill."""
        pm = ProcessManager(protected_dir=self.protected)
        try:
            launch = pm.launch_mock_attack(max_files=25, delay_seconds=0.15)
            self.assertTrue(launch["started"])
            pid = launch["pid"]
            self.assertIsNotNone(pid)

            time.sleep(0.1)
            pause_res = pm.pause_tracked_process()
            self.assertTrue(pause_res["contained"])

            # Verify OS process is genuinely stopped (`stopped` in psutil / `T` in /proc)
            time.sleep(0.05)
            proc = psutil.Process(pid)
            self.assertEqual(proc.status(), psutil.STATUS_STOPPED)

            # Verify SIGKILL is blocked without explicit confirmation
            with self.assertRaises(PermissionError):
                pm.kill_tracked_process(confirmed=False)

            # Resume via SIGCONT
            resume_res = pm.resume_tracked_process()
            self.assertTrue(resume_res["resumed"])
            time.sleep(0.05)
            self.assertNotEqual(proc.status(), psutil.STATUS_STOPPED)

            # Terminate via confirmed SIGKILL
            kill_res = pm.kill_tracked_process(confirmed=True)
            self.assertTrue(kill_res["killed"])
            self.assertFalse(psutil.pid_exists(pid) and proc.is_running())
        finally:
            pm.cleanup()

    def test_sqlite_incident_insertion_and_retrieval(self) -> None:
        """Verify parameterized SQLite incident logging handles special characters and updates cleanly."""
        tricky_path = "docs/weird'file;--DROP_TABLE.txt"
        inc_id = self.db.log_incident(
            event_type="modified",
            file_path=tricky_path,
            severity="CRITICAL",
            detection_reason="8 files modified within 0.35 seconds | Canary touched.",
            process_pid=os.getpid(),
            process_name="python3",
            attribution_type="Confirmed (Tracked Simulator)",
            entropy=7.84,
            containment_status="Paused via SIGSTOP",
        )
        self.assertGreater(inc_id, 0)

        incidents = self.db.get_recent_incidents(limit=10)
        self.assertEqual(len(incidents), 1)
        self.assertEqual(incidents[0]["file_path"], tricky_path)
        self.assertAlmostEqual(incidents[0]["entropy"], 7.84, places=2)

        self.db.mark_incidents_recovered("Restored & Verified (35/35 SHA-256 OK)")
        updated = self.db.get_recent_incidents(limit=10)
        self.assertIn("Restored & Verified", updated[0]["recovery_status"])

    def test_end_to_end_inotify_producer_consumer_pipeline(self) -> None:
        """Verify live Watchdog (inotify) -> Queue -> EventProcessor pipeline catches canary edit."""
        import queue
        from core.entropy_analyzer import EntropyAnalyzer
        from core.event_processor import EventProcessor
        from core.file_monitor import FileMonitor

        ev_q: queue.Queue = queue.Queue()
        detector = AnomalyDetector(burst_window_seconds=3.0, burst_file_threshold=8)
        pm = ProcessManager(protected_dir=self.protected)
        processor = EventProcessor(
            event_queue=ev_q,
            db_manager=self.db,
            canary_manager=self.canary_mgr,
            entropy_analyzer=EntropyAnalyzer(),
            anomaly_detector=detector,
            process_manager=pm,
            protected_dir=self.protected,
        )
        monitor = FileMonitor(event_queue=ev_q, protected_dir=self.protected)

        processor.start()
        monitor.start()
        try:
            time.sleep(0.15)
            canary_path = Path(self.db.get_canary_files()[0]["file_path"])
            canary_path.write_text("TAMPERED_CANARY_CONTENT\n", encoding="utf-8")

            deadline = time.monotonic() + 3.0
            while time.monotonic() < deadline and self.db.get_incident_count() == 0:
                time.sleep(0.05)

            self.assertGreaterEqual(self.db.get_incident_count(), 1)
            latest = self.db.get_recent_incidents(limit=1)[0]
            self.assertIn("canary", latest["detection_reason"].lower())
        finally:
            monitor.stop()
            processor.stop()
            pm.cleanup()


if __name__ == "__main__":
    unittest.main()
