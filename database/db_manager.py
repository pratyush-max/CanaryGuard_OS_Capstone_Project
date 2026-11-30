"""
SQLite Database Manager (`database/db_manager.py`)
==================================================
Handles persistent storage of security incidents and canary decoy file metadata
using Python's built-in `sqlite3` library.

SECURITY & OS CONCEPTS:
- Parameterized SQL queries (`?` placeholders) prevent SQL injection even if an
  adversarial filename contains quotes or SQL metacharacters.
- A `threading.Lock` serializes writes across the Flask web threads and the
  background event-consumer thread, preventing `database is locked` contention.
"""

from __future__ import annotations

import sqlite3
import threading
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import config


class DatabaseManager:
    """Thread-safe SQLite database wrapper for CanaryGuard."""

    def __init__(self, db_path: Path | None = None) -> None:
        self.db_path: Path = Path(db_path) if db_path else config.DB_PATH
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.Lock()
        self.initialize_database()

    def _get_connection(self) -> sqlite3.Connection:
        """Create a SQLite connection with dictionary-style row access."""
        conn = sqlite3.connect(str(self.db_path), timeout=10.0, check_same_thread=False)
        conn.row_factory = sqlite3.Row
        return conn

    def initialize_database(self) -> None:
        """Create required tables (`incidents` and `canary_files`) if absent."""
        with self._lock:
            with self._get_connection() as conn:
                conn.execute(
                    """
                    CREATE TABLE IF NOT EXISTS incidents (
                        id INTEGER PRIMARY KEY AUTOINCREMENT,
                        timestamp TEXT NOT NULL,
                        event_type TEXT NOT NULL,
                        file_path TEXT NOT NULL,
                        severity TEXT NOT NULL DEFAULT 'HIGH',
                        detection_reason TEXT NOT NULL,
                        process_pid INTEGER,
                        process_name TEXT,
                        attribution_type TEXT NOT NULL DEFAULT 'Unknown',
                        entropy REAL,
                        containment_status TEXT NOT NULL,
                        recovery_status TEXT NOT NULL DEFAULT 'Pending Recovery'
                    )
                    """
                )
                conn.execute(
                    """
                    CREATE TABLE IF NOT EXISTS canary_files (
                        id INTEGER PRIMARY KEY AUTOINCREMENT,
                        file_path TEXT NOT NULL UNIQUE,
                        rel_path TEXT NOT NULL,
                        description TEXT NOT NULL,
                        sha256_hash TEXT NOT NULL,
                        created_at TEXT NOT NULL,
                        status TEXT NOT NULL DEFAULT 'INTACT'
                    )
                    """
                )
                conn.commit()

    # ------------------------------------------------------------------
    # Incident Operations
    # ------------------------------------------------------------------
    def log_incident(
        self,
        event_type: str,
        file_path: str,
        detection_reason: str,
        containment_status: str,
        severity: str = "HIGH",
        process_pid: int | None = None,
        process_name: str | None = None,
        attribution_type: str = "Unknown",
        entropy: float | None = None,
        recovery_status: str = "Pending Recovery",
        timestamp: str | None = None,
    ) -> int:
        """Insert a new incident record using parameterized SQL and return its ID."""
        ts = timestamp or datetime.now(timezone.utc).astimezone().strftime("%Y-%m-%d %H:%M:%S")
        with self._lock:
            with self._get_connection() as conn:
                cursor = conn.execute(
                    """
                    INSERT INTO incidents (
                        timestamp,
                        event_type,
                        file_path,
                        severity,
                        detection_reason,
                        process_pid,
                        process_name,
                        attribution_type,
                        entropy,
                        containment_status,
                        recovery_status
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        ts,
                        event_type,
                        file_path,
                        severity,
                        detection_reason,
                        process_pid,
                        process_name,
                        attribution_type,
                        round(entropy, 4) if entropy is not None else None,
                        containment_status,
                        recovery_status,
                    ),
                )
                conn.commit()
                return int(cursor.lastrowid)

    def get_recent_incidents(self, limit: int = 50) -> list[dict[str, Any]]:
        """Return the most recent incidents ordered newest first."""
        with self._lock:
            with self._get_connection() as conn:
                rows = conn.execute(
                    """
                    SELECT
                        id,
                        timestamp,
                        event_type,
                        file_path,
                        severity,
                        detection_reason,
                        process_pid,
                        process_name,
                        attribution_type,
                        entropy,
                        containment_status,
                        recovery_status
                    FROM incidents
                    ORDER BY id DESC
                    LIMIT ?
                    """,
                    (limit,),
                ).fetchall()
                return [dict(row) for row in rows]

    def get_incident_count(self) -> int:
        """Return the total number of recorded incidents."""
        with self._lock:
            with self._get_connection() as conn:
                row = conn.execute("SELECT COUNT(*) AS cnt FROM incidents").fetchone()
                return int(row["cnt"]) if row else 0

    def update_containment_status_for_pid(self, pid: int, new_status: str) -> int:
        """Update containment status on recent incidents associated with a tracked PID."""
        with self._lock:
            with self._get_connection() as conn:
                cursor = conn.execute(
                    """
                    UPDATE incidents
                    SET containment_status = ?
                    WHERE process_pid = ?
                    """,
                    (new_status, pid),
                )
                conn.commit()
                return int(cursor.rowcount)

    def mark_incidents_recovered(self, recovery_label: str) -> int:
        """Update recovery status for all unrecovered incidents after backup restoration."""
        with self._lock:
            with self._get_connection() as conn:
                cursor = conn.execute(
                    """
                    UPDATE incidents
                    SET recovery_status = ?
                    WHERE recovery_status LIKE 'Pending%' OR recovery_status LIKE 'Recovery Failed%'
                    """,
                    (recovery_label,),
                )
                conn.commit()
                return int(cursor.rowcount)

    def clear_incidents(self) -> None:
        """Clear all recorded incidents when resetting the test environment."""
        with self._lock:
            with self._get_connection() as conn:
                conn.execute("DELETE FROM incidents")
                conn.commit()

    # ------------------------------------------------------------------
    # Canary File Operations
    # ------------------------------------------------------------------
    def register_canary_files(self, canary_entries: list[dict[str, str]]) -> None:
        """Replace canary registry records with freshly deployed decoy files."""
        now_str = datetime.now(timezone.utc).astimezone().strftime("%Y-%m-%d %H:%M:%S")
        with self._lock:
            with self._get_connection() as conn:
                conn.execute("DELETE FROM canary_files")
                for entry in canary_entries:
                    conn.execute(
                        """
                        INSERT INTO canary_files (
                            file_path, rel_path, description, sha256_hash, created_at, status
                        ) VALUES (?, ?, ?, ?, ?, 'INTACT')
                        """,
                        (
                            entry["file_path"],
                            entry["rel_path"],
                            entry["description"],
                            entry["sha256_hash"],
                            now_str,
                        ),
                    )
                conn.commit()

    def update_canary_status(self, file_path: str, status: str) -> None:
        """Mark a specific canary file as TAMPERED, DELETED, or INTACT."""
        with self._lock:
            with self._get_connection() as conn:
                conn.execute(
                    "UPDATE canary_files SET status = ? WHERE file_path = ?",
                    (status, file_path),
                )
                conn.commit()

    def mark_all_canaries_intact(self) -> None:
        """Reset all registered canary files back to INTACT after verified restoration."""
        with self._lock:
            with self._get_connection() as conn:
                conn.execute("UPDATE canary_files SET status = 'INTACT'")
                conn.commit()

    def get_canary_files(self) -> list[dict[str, Any]]:
        """Retrieve all registered canary decoy files and their current integrity status."""
        with self._lock:
            with self._get_connection() as conn:
                rows = conn.execute(
                    """
                    SELECT id, file_path, rel_path, description, sha256_hash, created_at, status
                    FROM canary_files
                    ORDER BY id ASC
                    """
                ).fetchall()
                return [dict(row) for row in rows]
