"""
Backup and Recovery Manager (`core/backup_manager.py`)
======================================================
Creates clean point-in-time file snapshots of the protected directory inside a
separate backup storage folder (`data/backups/`), calculates original SHA-256
cryptographic hashes, restores damaged files safely, and verifies post-restore
integrity by recalculating and comparing SHA-256 hashes.

SAFETY GUARANTEES:
- Backups are stored separately from `data/protected/` inside `data/backups/`.
- Restoration validates every relative file path using `ensure_within_directory`
  so a malformed or tampered manifest can NEVER overwrite files outside the
  dedicated protected sandbox directory.
"""

from __future__ import annotations

import hashlib
import json
import shutil
import threading
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import config
from core.folder_setup import (
    SandboxViolationError,
    ensure_within_directory,
    is_sandbox_marker,
    list_protected_files,
)
from database.db_manager import DatabaseManager


def calculate_sha256(file_path: Path) -> str:
    """
    Compute the SHA-256 cryptographic digest of `file_path` in 64 KB chunks.
    Even a single flipped bit produces a completely different 256-bit hash
    (the avalanche effect), providing strong integrity verification.
    """
    hasher = hashlib.sha256()
    with file_path.open("rb") as fh:
        while chunk := fh.read(65536):
            hasher.update(chunk)
    return hasher.hexdigest()


class BackupManager:
    """Manages snapshot backups, SHA-256 manifests, and verified file restoration."""

    def __init__(
        self,
        protected_dir: Path | None = None,
        backups_dir: Path | None = None,
        db_manager: DatabaseManager | None = None,
    ) -> None:
        self.protected_dir: Path = (
            Path(protected_dir) if protected_dir else config.PROTECTED_DIR
        ).resolve()
        self.backups_dir: Path = (
            Path(backups_dir) if backups_dir else config.BACKUPS_DIR
        ).resolve()
        self.snapshot_dir: Path = self.backups_dir / "snapshot"
        self.manifest_path: Path = self.backups_dir / "manifest.json"
        self.db = db_manager
        self._lock = threading.Lock()
        self._last_recovery_result: dict[str, Any] | None = None

    def _verify_protected_sandbox_boundary(self) -> None:
        """Ensure `self.protected_dir` is an authorized CanaryGuard test directory."""
        is_default_subpath = self.protected_dir.is_relative_to(config.DATA_DIR.resolve())
        has_marker = (self.protected_dir / config.SANDBOX_MARKER_FILENAME).exists()
        if not (is_default_subpath or has_marker):
            raise SandboxViolationError(
                f"Restore/Backup refused: '{self.protected_dir}' is not a valid CanaryGuard sandbox."
            )

    def create_backup(self) -> dict[str, Any]:
        """
        Copy all files in `protected_dir` to `backups_dir/snapshot/` and record
        their original SHA-256 hashes in `manifest.json`.
        """
        with self._lock:
            self._verify_protected_sandbox_boundary()
            if not self.protected_dir.exists():
                raise FileNotFoundError(
                    f"Protected directory '{self.protected_dir}' does not exist. Initialize it first."
                )

            if self.snapshot_dir.exists():
                shutil.rmtree(self.snapshot_dir)
            self.snapshot_dir.mkdir(parents=True, exist_ok=True)

            files = list_protected_files(self.protected_dir)
            manifest_entries: list[dict[str, Any]] = []

            for src_file in files:
                ensure_within_directory(src_file, self.protected_dir)
                rel_path = src_file.relative_to(self.protected_dir).as_posix()
                dest_file = ensure_within_directory(
                    self.snapshot_dir / rel_path, self.snapshot_dir
                )
                dest_file.parent.mkdir(parents=True, exist_ok=True)
                shutil.copy2(src_file, dest_file)

                file_hash = calculate_sha256(src_file)
                manifest_entries.append(
                    {
                        "rel_path": rel_path,
                        "sha256": file_hash,
                        "size_bytes": src_file.stat().st_size,
                    }
                )

            created_at = datetime.now(timezone.utc).astimezone().strftime("%Y-%m-%d %H:%M:%S")
            manifest_data = {
                "backup_created_at": created_at,
                "protected_dir": str(self.protected_dir),
                "total_files": len(manifest_entries),
                "files": manifest_entries,
            }
            self.backups_dir.mkdir(parents=True, exist_ok=True)
            self.manifest_path.write_text(
                json.dumps(manifest_data, indent=2), encoding="utf-8"
            )

            return {
                "status": "Backup created",
                "backup_created_at": created_at,
                "total_backed_up": len(manifest_entries),
                "manifest_path": str(self.manifest_path),
            }

    def restore_backup(self, target_override: Path | None = None) -> dict[str, Any]:
        """
        Restore all backed-up files into `protected_dir`, clean up unauthorized
        files created during an attack, and verify every restored file's SHA-256
        hash against the original manifest.

        `target_override` is accepted solely so tests can verify that attempting
        to restore outside `protected_dir` raises `SandboxViolationError`.
        """
        with self._lock:
            restore_root = (
                Path(target_override).resolve() if target_override else self.protected_dir
            )
            if restore_root != self.protected_dir:
                raise SandboxViolationError(
                    f"Safety block: Restore target '{restore_root}' does not match "
                    f"dedicated protected directory '{self.protected_dir}'."
                )

            self._verify_protected_sandbox_boundary()

            if not self.manifest_path.exists() or not self.snapshot_dir.exists():
                result = {
                    "status": "Recovery failed",
                    "error": "No backup snapshot found. Please create a backup before restoring.",
                    "total_backed_up": 0,
                    "restored_count": 0,
                    "verified_count": 0,
                    "failed_count": 0,
                    "verification_rate": 0.0,
                    "restored_at": datetime.now(timezone.utc).astimezone().strftime("%Y-%m-%d %H:%M:%S"),
                }
                self._last_recovery_result = result
                return result

            manifest_data = json.loads(self.manifest_path.read_text(encoding="utf-8"))
            entries: list[dict[str, Any]] = manifest_data.get("files", [])

            # Validate ALL manifest paths upfront before modifying disk state
            expected_rel_paths: set[str] = set()
            for entry in entries:
                rel_path = entry["rel_path"]
                # Reject absolute paths or parent traversal (`..`)
                rel_obj = Path(rel_path)
                if rel_obj.is_absolute() or ".." in rel_obj.parts:
                    raise SandboxViolationError(
                        f"Safety block: Unsafe relative path '{rel_path}' in backup manifest."
                    )
                ensure_within_directory(restore_root / rel_obj, restore_root)
                ensure_within_directory(self.snapshot_dir / rel_obj, self.snapshot_dir)
                expected_rel_paths.add(rel_obj.as_posix())

            restore_root.mkdir(parents=True, exist_ok=True)
            marker = ensure_within_directory(
                restore_root / config.SANDBOX_MARKER_FILENAME, restore_root
            )
            if not marker.exists():
                marker.write_text(config.SANDBOX_MARKER_CONTENT, encoding="utf-8")

            # Remove stray files dropped or renamed during an attack simulation
            stray_removed = 0
            for existing in list_protected_files(restore_root):
                rel_existing = existing.relative_to(restore_root).as_posix()
                if rel_existing not in expected_rel_paths:
                    ensure_within_directory(existing, restore_root)
                    existing.unlink(missing_ok=True)
                    stray_removed += 1

            restored_count = 0
            verified_count = 0
            failed_files: list[str] = []

            for entry in entries:
                rel_path = entry["rel_path"]
                expected_hash = entry["sha256"]
                backup_file = ensure_within_directory(
                    self.snapshot_dir / rel_path, self.snapshot_dir
                )
                dest_file = ensure_within_directory(
                    restore_root / rel_path, restore_root
                )

                if not backup_file.exists():
                    failed_files.append(rel_path)
                    continue

                dest_file.parent.mkdir(parents=True, exist_ok=True)
                shutil.copy2(backup_file, dest_file)
                restored_count += 1

                actual_hash = calculate_sha256(dest_file)
                if actual_hash == expected_hash:
                    verified_count += 1
                else:
                    failed_files.append(rel_path)

            total_expected = len(entries)
            failed_count = total_expected - verified_count
            verification_rate = (
                round((verified_count / total_expected) * 100.0, 2)
                if total_expected > 0
                else 100.0
            )
            overall_ok = (failed_count == 0) and (total_expected > 0)
            status_str = "Recovery completed" if overall_ok else "Recovery failed"
            restored_at = datetime.now(timezone.utc).astimezone().strftime("%Y-%m-%d %H:%M:%S")

            if self.db is not None:
                if overall_ok:
                    self.db.mark_all_canaries_intact()
                    self.db.mark_incidents_recovered(
                        f"Restored & Verified ({verified_count}/{total_expected} SHA-256 OK)"
                    )
                else:
                    self.db.mark_incidents_recovered(
                        f"Recovery Incomplete ({verified_count}/{total_expected} verified)"
                    )

            result = {
                "status": status_str,
                "total_backed_up": total_expected,
                "restored_count": restored_count,
                "verified_count": verified_count,
                "failed_count": failed_count,
                "stray_files_removed": stray_removed,
                "verification_rate": verification_rate,
                "failed_files": failed_files,
                "restored_at": restored_at,
            }
            self._last_recovery_result = result
            return result

    def get_status(self) -> dict[str, Any]:
        """Return current backup availability and most recent recovery verification metrics."""
        with self._lock:
            has_backup = self.manifest_path.exists() and self.snapshot_dir.exists()
            backup_info: dict[str, Any] = {
                "has_backup": has_backup,
                "backup_created_at": None,
                "total_backed_up": 0,
                "last_recovery": self._last_recovery_result,
            }
            if has_backup:
                try:
                    data = json.loads(self.manifest_path.read_text(encoding="utf-8"))
                    backup_info["backup_created_at"] = data.get("backup_created_at")
                    backup_info["total_backed_up"] = data.get("total_files", 0)
                except (OSError, json.JSONDecodeError):
                    backup_info["has_backup"] = False
            return backup_info
