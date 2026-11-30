"""
Automated Unit Tests for Protected Setup, Backup, and Recovery (`tests/test_backup.py`)
======================================================================================
Verifies 100-file initialization, separate snapshot backups, SHA-256 hash
calculation, full recovery of modified/deleted files, stray file cleanup, and
strict path-traversal / sandbox-boundary enforcement.
"""

from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path

import config
from core.backup_manager import BackupManager, calculate_sha256
from core.folder_setup import (
    SandboxViolationError,
    initialize_protected_folder,
    list_protected_files,
)


class TestBackupAndRecovery(unittest.TestCase):
    def setUp(self) -> None:
        self.temp_dir = tempfile.TemporaryDirectory()
        self.base = Path(self.temp_dir.name)
        self.protected = self.base / "protected"
        self.backups = self.base / "backups"

        # Pre-seed sandbox marker so `initialize_protected_folder` authorizes this temp dir
        self.protected.mkdir(parents=True, exist_ok=True)
        (self.protected / config.SANDBOX_MARKER_FILENAME).write_text(
            config.SANDBOX_MARKER_CONTENT, encoding="utf-8"
        )

    def tearDown(self) -> None:
        self.temp_dir.cleanup()

    def test_initialize_100_files_backup_and_verified_restore(self) -> None:
        """Create 100 files, back them up, corrupt/delete several, restore, and verify 100% SHA-256 match."""
        setup_res = initialize_protected_folder(protected_dir=self.protected, sample_count=100)
        self.assertEqual(setup_res["sample_files_created"], 100)
        files = list_protected_files(self.protected)
        self.assertEqual(len(files), 100)

        mgr = BackupManager(protected_dir=self.protected, backups_dir=self.backups)
        bkp = mgr.create_backup()
        self.assertEqual(bkp["total_backed_up"], 100)

        # Record original hashes
        orig_hashes = {f.relative_to(self.protected).as_posix(): calculate_sha256(f) for f in files}

        # Corrupt 10 files, delete 5 files, and drop 2 unauthorized stray files
        for f in files[:10]:
            f.write_bytes(b"CORRUPTED_BY_SIMULATION")
        for f in files[10:15]:
            f.unlink()
        (self.protected / "stray_artifact_1.locked").write_text("stray", encoding="utf-8")
        (self.protected / "docs" / "stray_artifact_2.locked").write_text("stray", encoding="utf-8")

        restore_res = mgr.restore_backup()
        self.assertEqual(restore_res["status"], "Recovery completed")
        self.assertEqual(restore_res["total_backed_up"], 100)
        self.assertEqual(restore_res["restored_count"], 100)
        self.assertEqual(restore_res["verified_count"], 100)
        self.assertEqual(restore_res["failed_count"], 0)
        self.assertEqual(restore_res["verification_rate"], 100.0)
        self.assertEqual(restore_res["stray_files_removed"], 2)

        # Independently verify all 100 SHA-256 digests match originals
        restored_files = list_protected_files(self.protected)
        self.assertEqual(len(restored_files), 100)
        for rf in restored_files:
            rel = rf.relative_to(self.protected).as_posix()
            self.assertEqual(calculate_sha256(rf), orig_hashes[rel])

    def test_restore_blocks_external_target_and_path_traversal(self) -> None:
        """Restore must reject overwriting any folder outside the dedicated sandbox."""
        initialize_protected_folder(protected_dir=self.protected, sample_count=10)
        mgr = BackupManager(protected_dir=self.protected, backups_dir=self.backups)
        mgr.create_backup()

        outside_dir = self.base / "outside_user_folder"
        outside_dir.mkdir()
        with self.assertRaises(SandboxViolationError):
            mgr.restore_backup(target_override=outside_dir)

        # Inject a malicious `../escape.txt` entry into manifest.json and ensure it is blocked
        manifest = json.loads(mgr.manifest_path.read_text(encoding="utf-8"))
        manifest["files"].append(
            {"rel_path": "../escape.txt", "sha256": "0" * 64, "size_bytes": 4}
        )
        mgr.manifest_path.write_text(json.dumps(manifest), encoding="utf-8")
        with self.assertRaises(SandboxViolationError):
            mgr.restore_backup()
        self.assertFalse((self.base / "escape.txt").exists())


if __name__ == "__main__":
    unittest.main()
