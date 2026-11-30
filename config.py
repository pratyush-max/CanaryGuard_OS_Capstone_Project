"""
CanaryGuard Configuration Module
================================
Centralizes all directory paths, safety boundaries, and detection thresholds.

SAFETY DESIGN:
All file monitoring, mock simulations, backups, and restorations are strictly
confined inside `DATA_DIR` (`CanaryGuard/data/`). CanaryGuard never accesses
arbitrary user directories such as `$HOME` or system paths.
"""

import os
from pathlib import Path

# ---------------------------------------------------------------------------
# Project & Sandbox Directory Paths
# ---------------------------------------------------------------------------
BASE_DIR: Path = Path(__file__).resolve().parent
DATA_DIR: Path = BASE_DIR / "data"

PROTECTED_DIR: Path = DATA_DIR / "protected"
BACKUPS_DIR: Path = DATA_DIR / "backups"
BACKUP_SNAPSHOT_DIR: Path = BACKUPS_DIR / "snapshot"
BACKUP_MANIFEST_PATH: Path = BACKUPS_DIR / "manifest.json"
CANARIES_DIR: Path = DATA_DIR / "canaries"
DB_PATH: Path = DATA_DIR / "canaryguard.db"

# Hidden marker file placed inside PROTECTED_DIR so the mock simulator can
# independently verify that a directory is an authorized CanaryGuard sandbox.
SANDBOX_MARKER_FILENAME: str = ".canaryguard_sandbox"
SANDBOX_MARKER_CONTENT: str = "CANARYGUARD_DEDICATED_TEST_SANDBOX_V1\n"

# ---------------------------------------------------------------------------
# Protected Environment & Sample File Settings
# ---------------------------------------------------------------------------
DEFAULT_SAMPLE_FILE_COUNT: int = 100

# Distinctive decoy (canary) filenames placed inside PROTECTED_DIR
CANARY_FILE_SPECS: list[dict[str, str]] = [
    {
        "rel_path": "00_CANARY_admin_credentials_decoy.txt",
        "description": "Decoy administrator credentials note placed near top of sort order",
    },
    {
        "rel_path": "docs/01_CANARY_payroll_records_2026.csv",
        "description": "Decoy payroll spreadsheet inside docs/ subdirectory",
    },
    {
        "rel_path": "configs/aa_CANARY_api_tokens_backup.json",
        "description": "Decoy API configuration file inside configs/ subdirectory",
    },
    {
        "rel_path": "reports/CANARY_confidential_research_notes.md",
        "description": "Decoy research summary inside reports/ subdirectory",
    },
    {
        "rel_path": "zz_CANARY_database_dump_decoy.sql",
        "description": "Decoy SQL backup placed near bottom of sort order",
    },
]

# ---------------------------------------------------------------------------
# Producer-Consumer Event Queue & Monitoring Settings
# ---------------------------------------------------------------------------
EVENT_QUEUE_MAXSIZE: int = 5000
# Coalesce duplicate inotify modify events for the exact same file within 50ms
EVENT_DEBOUNCE_SECONDS: float = 0.05
RECENT_EVENTS_LIMIT: int = 120
RECENT_ENTROPY_LIMIT: int = 40

# ---------------------------------------------------------------------------
# Multi-Factor Anomaly Detection Thresholds
# ---------------------------------------------------------------------------
# Sliding time window (in seconds) used to count burst modifications
BURST_WINDOW_SECONDS: float = 3.0

# Minimum number of distinct files modified/deleted/renamed in the window
# required to trigger a mass-modification burst alert
BURST_FILE_THRESHOLD: int = 8

# Modification frequency threshold (events/sec) when sustained over >= 6 files
RAPID_RATE_THRESHOLD: float = 5.0
RAPID_MIN_DISTINCT_FILES: int = 6

# Minimum cooldown between duplicate burst incident rows during one burst wave
INCIDENT_COOLDOWN_SECONDS: float = 1.5

# ---------------------------------------------------------------------------
# Shannon Entropy Analysis Settings
# ---------------------------------------------------------------------------
# Byte range entropy goes from 0.0 (uniform bytes) to 8.0 (perfectly random).
# Compressed files (.zip, .png) and encrypted/random streams both often exceed 7.2.
# Therefore, high entropy is NEVER used alone to trigger containment.
HIGH_ENTROPY_THRESHOLD: float = 7.2

# Maximum bytes read per file for entropy calculation (64 KB) to avoid blocking I/O
MAX_ENTROPY_SAMPLE_BYTES: int = 65536

# Minimum number of high-entropy modified files in the burst window before
# high entropy is cited as an anomaly corroborating factor
MIN_HIGH_ENTROPY_FILES_FOR_FACTOR: int = 2

# ---------------------------------------------------------------------------
# Safe Mock Simulator Defaults
# ---------------------------------------------------------------------------
SIM_DEFAULT_MAX_FILES: int = 60
SIM_DEFAULT_DELAY_SECONDS: float = 0.04

# ---------------------------------------------------------------------------
# Flask Local Web Server Settings (Strictly Localhost by Default)
# ---------------------------------------------------------------------------
FLASK_HOST: str = os.environ.get("CANARYGUARD_HOST", "127.0.0.1")
FLASK_PORT: int = int(os.environ.get("CANARYGUARD_PORT", "5000"))
