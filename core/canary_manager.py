"""
Canary Decoy File Manager (`core/canary_manager.py`)
====================================================
Deploys distinctive decoy ("canary" / honeyfile) documents inside the protected
directory, stores reference copies in `data/canaries/`, records their paths and
SHA-256 hashes in SQLite, and tracks whether any decoy has been touched.

WHY CANARY FILES MATTER (OS & SECURITY CONCEPT):
Canary modifications are treated as high-signal security events because these
decoy files have no expected legitimate workflow. Automated mass-modification
scripts traverse directories via `readdir()` / `os.walk()` and alter files
indiscriminately, whereas detection is evaluated alongside other file activity.
"""

from __future__ import annotations

import hashlib
import shutil
import threading
from pathlib import Path
from typing import Any

import config
from core.folder_setup import ensure_within_directory
from database.db_manager import DatabaseManager


CANARY_EXPLANATION: str = (
    "Canary modifications are treated as high-signal security events because these "
    "decoy files have no expected legitimate workflow. Detection is evaluated "
    "alongside other file activity."
)


def _compute_sha256(path: Path) -> str:
    """Calculate the SHA-256 hex digest of a file."""
    digest = hashlib.sha256()
    with path.open("rb") as fh:
        while chunk := fh.read(65536):
            digest.update(chunk)
    return digest.hexdigest()


def _build_canary_content(rel_path: str, description: str) -> str:
    """Generate realistic-looking but completely fake decoy file content."""
    if rel_path.endswith(".csv"):
        return (
            "employee_id,department,decoy_salary_band,canary_token\n"
            "EMP-9001,SecurityOps,BAND_A,CANARY_DO_NOT_MODIFY_01\n"
            "EMP-9002,Infrastructure,BAND_B,CANARY_DO_NOT_MODIFY_02\n"
        )
    if rel_path.endswith(".json"):
        return (
            "{\n"
            '  "_notice": "CANARYGUARD_DECOY_HONEYFILE",\n'
            f'  "purpose": "{description}",\n'
            '  "fake_api_token": "cg_decoy_00000000000000000000"\n'
            "}\n"
        )
    if rel_path.endswith(".sql"):
        return (
            "-- CanaryGuard Decoy SQL Dump (Harmless Honeyfile)\n"
            "CREATE TABLE decoy_audit_log (id INT PRIMARY KEY, note VARCHAR(128));\n"
            "INSERT INTO decoy_audit_log VALUES (1, 'CANARY_SENTINEL_ROW');\n"
        )
    return (
        "============================================================\n"
        "CANARYGUARD DECOY FILE (HONEYFILE TRAP - DO NOT MODIFY)\n"
        "============================================================\n"
        f"Role: {description}\n"
        "This file contains synthetic placeholder text used solely to\n"
        "detect unauthorized bulk file modifications in real time.\n"
    )


class CanaryManager:
    """Manages deployment, lookup, and integrity status of canary decoy files."""

    def __init__(
        self,
        db_manager: DatabaseManager,
        protected_dir: Path | None = None,
        canaries_dir: Path | None = None,
    ) -> None:
        self.db = db_manager
        self.protected_dir: Path = (
            Path(protected_dir) if protected_dir else config.PROTECTED_DIR
        ).resolve()
        self.canaries_dir: Path = (
            Path(canaries_dir) if canaries_dir else config.CANARIES_DIR
        ).resolve()
        self._lock = threading.Lock()
        # Maps normalized absolute file path -> relative path inside protected_dir
        self._canary_map: dict[str, str] = {}
        self._reload_from_db()

    def _reload_from_db(self) -> None:
        """Populate the fast O(1) in-memory canary lookup table from SQLite."""
        records = self.db.get_canary_files()
        with self._lock:
            self._canary_map = {
                str(Path(r["file_path"]).resolve()): r["rel_path"] for r in records
            }

    def deploy_canaries(self) -> list[dict[str, str]]:
        """
        Generate decoy canary files inside `protected_dir`, store clean reference
        copies inside `canaries_dir`, and register their paths in SQLite.
        """
        self.protected_dir.mkdir(parents=True, exist_ok=True)
        if self.canaries_dir.exists():
            shutil.rmtree(self.canaries_dir)
        self.canaries_dir.mkdir(parents=True, exist_ok=True)

        deployed_entries: list[dict[str, str]] = []
        new_map: dict[str, str] = {}

        for spec in config.CANARY_FILE_SPECS:
            rel_path = spec["rel_path"]
            description = spec["description"]
            content = _build_canary_content(rel_path, description)

            # Write active decoy inside protected directory
            active_path = ensure_within_directory(
                self.protected_dir / rel_path, self.protected_dir
            )
            active_path.parent.mkdir(parents=True, exist_ok=True)
            active_path.write_text(content, encoding="utf-8")

            # Store pristine reference copy inside data/canaries/
            ref_path = ensure_within_directory(
                self.canaries_dir / rel_path, self.canaries_dir
            )
            ref_path.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(active_path, ref_path)

            digest = _compute_sha256(active_path)
            resolved_str = str(active_path.resolve())
            new_map[resolved_str] = rel_path
            deployed_entries.append(
                {
                    "file_path": resolved_str,
                    "rel_path": rel_path,
                    "description": description,
                    "sha256_hash": digest,
                }
            )

        self.db.register_canary_files(deployed_entries)
        with self._lock:
            self._canary_map = new_map

        return deployed_entries

    def is_canary_path(self, path_str: str | Path | None) -> bool:
        """Return True in O(1) time if `path_str` matches a registered canary file."""
        if not path_str:
            return False
        normalized = str(Path(path_str).resolve())
        with self._lock:
            return normalized in self._canary_map

    def get_canary_rel_path(self, path_str: str | Path) -> str | None:
        """Return the friendly relative path if `path_str` is a canary file."""
        normalized = str(Path(path_str).resolve())
        with self._lock:
            return self._canary_map.get(normalized)

    def get_canary_paths_set(self) -> set[str]:
        """Return a copy of all registered canary absolute paths."""
        with self._lock:
            return set(self._canary_map.keys())

    def record_canary_event(self, path_str: str | Path, event_type: str) -> None:
        """Update SQLite status when a canary file is modified, moved, or deleted."""
        normalized = str(Path(path_str).resolve())
        new_status = "DELETED" if event_type in ("deleted", "moved") else "TAMPERED"
        self.db.update_canary_status(normalized, new_status)

    def verify_and_refresh_status(self) -> dict[str, Any]:
        """
        Inspect all registered canary files on disk, verify SHA-256 hashes,
        sync SQLite statuses, and return a summary for the dashboard.
        """
        records = self.db.get_canary_files()
        intact_count = 0
        compromised_count = 0

        for rec in records:
            fpath = Path(rec["file_path"])
            if not fpath.exists():
                status = "DELETED"
                compromised_count += 1
            else:
                try:
                    current_hash = _compute_sha256(fpath)
                    if current_hash == rec["sha256_hash"]:
                        status = "INTACT"
                        intact_count += 1
                    else:
                        status = "TAMPERED"
                        compromised_count += 1
                except OSError:
                    status = "TAMPERED"
                    compromised_count += 1

            if status != rec["status"]:
                self.db.update_canary_status(rec["file_path"], status)
                rec["status"] = status

        return {
            "total_canaries": len(records),
            "intact_canaries": intact_count,
            "compromised_canaries": compromised_count,
            "explanation": CANARY_EXPLANATION,
            "files": records,
        }
