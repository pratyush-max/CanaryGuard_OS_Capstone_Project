"""
Automated API, Resource Telemetry, Edge-Case & Reliability Tests
(`tests/test_api_and_resources.py`)
==================================================================
Covers Rubric Phase 4 reliability cases:
- Valid and invalid API payloads (HTTP 400 validation)
- Missing backup snapshot restoration handling
- Corrupted backup snapshot SHA-256 mismatch detection
- Duplicate event debouncing in EventProcessor
- System memory (RSS/VMS) & daemon resource telemetry via ResourceMonitor
- Unconfirmed SIGKILL rejection (HTTP 403)
"""

from __future__ import annotations

import queue
import tempfile
import unittest
from pathlib import Path

import config
from app import create_app
from core.anomaly_detector import AnomalyDetector
from core.backup_manager import BackupManager
from core.canary_manager import CanaryManager
from core.controller import CanaryGuardController
from core.entropy_analyzer import EntropyAnalyzer
from core.event_processor import EventProcessor
from core.file_monitor import FileEventRecord
from core.folder_setup import initialize_protected_folder
from core.process_manager import ProcessManager
from database.db_manager import DatabaseManager


class TestApiEdgeCasesAndResourceMonitoring(unittest.TestCase):
    def setUp(self) -> None:
        self.temp_dir = tempfile.TemporaryDirectory()
        self.base = Path(self.temp_dir.name)
        self.protected = self.base / "protected"
        self.backups = self.base / "backups"
        self.canaries = self.base / "canaries"
        self.db_path = self.base / "api_test.db"

        self.protected.mkdir(parents=True, exist_ok=True)
        (self.protected / config.SANDBOX_MARKER_FILENAME).write_text(
            config.SANDBOX_MARKER_CONTENT, encoding="utf-8"
        )

        self.ctrl = CanaryGuardController(
            protected_dir=self.protected,
            backups_dir=self.backups,
            canaries_dir=self.canaries,
            db_path=self.db_path,
            auto_init_if_missing=False,
        )
        self.app = create_app(controller=self.ctrl)
        self.client = self.app.test_client()

    def tearDown(self) -> None:
        self.ctrl.shutdown()
        self.temp_dir.cleanup()

    def test_invalid_api_inputs_return_400(self) -> None:
        """Invalid parameter types on /api/initialize and /api/simulate/attack must return HTTP 400."""
        r1 = self.client.post("/api/initialize", json={"sample_count": "not-an-int"})
        self.assertEqual(r1.status_code, 400)
        self.assertFalse(r1.get_json()["ok"])

        r2 = self.client.post("/api/simulate/attack", json={"delay_seconds": "invalid"})
        self.assertEqual(r2.status_code, 400)
        self.assertFalse(r2.get_json()["ok"])

    def test_missing_backup_returns_recovery_failed_400(self) -> None:
        """Restoring when no snapshot exists must cleanly return HTTP 400 with Recovery failed."""
        r = self.client.post("/api/restore")
        self.assertEqual(r.status_code, 400)
        body = r.get_json()
        self.assertFalse(body["ok"])
        self.assertEqual(body["result"]["status"], "Recovery failed")

    def test_corrupted_backup_snapshot_fails_sha256_verification(self) -> None:
        """Tampering with a snapshot file must be detected by post-restore SHA-256 verification."""
        initialize_protected_folder(protected_dir=self.protected, sample_count=10)
        mgr = BackupManager(protected_dir=self.protected, backups_dir=self.backups)
        bkp = mgr.create_backup()
        self.assertEqual(bkp["total_backed_up"], 10)

        # Corrupt one snapshot file directly inside backups/snapshot/
        snapshot_files = [p for p in mgr.snapshot_dir.rglob("*") if p.is_file()]
        self.assertGreater(len(snapshot_files), 0)
        snapshot_files[0].write_bytes(b"TAMPERED_SNAPSHOT_BYTES")

        res = mgr.restore_backup()
        self.assertEqual(res["status"], "Recovery failed")
        self.assertEqual(res["failed_count"], 1)
        self.assertLess(res["verification_rate"], 100.0)

    def test_duplicate_modify_events_debounced_within_window(self) -> None:
        """Duplicate modified events for the same path within <50ms should be coalesced."""
        db = DatabaseManager(db_path=self.db_path)
        canary_mgr = CanaryManager(db, protected_dir=self.protected, canaries_dir=self.canaries)
        initialize_protected_folder(protected_dir=self.protected, sample_count=5)
        target_file = str((self.protected / "sample_001.txt").resolve())

        ev_q: queue.Queue[FileEventRecord] = queue.Queue()
        processor = EventProcessor(
            event_queue=ev_q,
            db_manager=db,
            canary_manager=canary_mgr,
            entropy_analyzer=EntropyAnalyzer(),
            anomaly_detector=AnomalyDetector(),
            process_manager=ProcessManager(protected_dir=self.protected),
            protected_dir=self.protected,
        )

        rec1 = FileEventRecord("modified", target_file, None, "12:00:00.000", 10.000)
        rec2_dup = FileEventRecord("modified", target_file, None, "12:00:00.015", 10.015)
        rec3_later = FileEventRecord("modified", target_file, None, "12:00:00.120", 10.120)

        self.assertIsNotNone(processor.process_single_event(rec1))
        self.assertIsNone(processor.process_single_event(rec2_dup))
        self.assertIsNotNone(processor.process_single_event(rec3_later))

    def test_api_status_includes_os_memory_rss_vms_and_rejects_unconfirmed_kill(self) -> None:
        """Verify /api/status returns valid system/daemon RSS & VMS and /api/process/kill enforces confirmation."""
        init_resp = self.client.post("/api/initialize", json={"sample_count": 20})
        self.assertEqual(init_resp.status_code, 200)

        status_resp = self.client.get("/api/status")
        self.assertEqual(status_resp.status_code, 200)
        data = status_resp.get_json()["data"]

        self.assertIn("resources", data)
        sys_mem = data["resources"]["system_memory"]
        daemon = data["resources"]["daemon_process"]
        self.assertGreater(sys_mem["total_mb"], 0)
        self.assertGreater(daemon["rss_mb"], 0)
        self.assertGreaterEqual(daemon["vms_mb"], daemon["rss_mb"])

        kill_unconfirmed = self.client.post("/api/process/kill", json={"confirmed": False})
        self.assertEqual(kill_unconfirmed.status_code, 403)
        self.assertFalse(kill_unconfirmed.get_json()["ok"])


if __name__ == "__main__":
    unittest.main()
