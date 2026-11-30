"""
Normal Activity Simulator (`simulator/normal_activity.py`)
==========================================================
Performs a harmless, realistic single-file edit on one ordinary sample text file
inside `data/protected/` to demonstrate that normal user edits do NOT trigger
false-positive security alerts or process containment (Demo Step 5).
"""

from __future__ import annotations

from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import config
from core.folder_setup import SandboxViolationError, ensure_within_directory, is_sandbox_marker


def perform_normal_file_edit(protected_dir: Path | None = None) -> dict[str, Any]:
    """
    Append a benign study note to a single non-canary `.txt` sample file inside
    the dedicated protected sandbox directory.
    """
    sandbox = (Path(protected_dir) if protected_dir else config.PROTECTED_DIR).resolve()
    marker = sandbox / config.SANDBOX_MARKER_FILENAME
    if not sandbox.exists() or not marker.exists():
        raise SandboxViolationError(
            f"Protected sandbox '{sandbox}' is not initialized. Initialize test folder first."
        )

    target_file: Path | None = None
    for candidate in sorted(sandbox.rglob("*.txt")):
        if candidate.is_file() and not is_sandbox_marker(candidate) and "CANARY" not in candidate.name:
            target_file = ensure_within_directory(candidate, sandbox)
            break

    if target_file is None:
        raise FileNotFoundError("No ordinary .txt sample file found in protected folder.")

    now_str = datetime.now(timezone.utc).astimezone().strftime("%Y-%m-%d %H:%M:%S")
    note_line = (
        f"\n[Normal Student Edit @ {now_str}] Reviewed lecture summary on Linux inotify and POSIX signals.\n"
    )
    with target_file.open("a", encoding="utf-8") as fh:
        fh.write(note_line)
        fh.flush()

    rel_path = target_file.relative_to(sandbox).as_posix()
    return {
        "status": "Normal edit completed",
        "edited_file": rel_path,
        "timestamp": now_str,
        "message": f"Edited '{rel_path}' normally (low text entropy, 1 file) — should NOT trigger an alert.",
    }


if __name__ == "__main__":
    res = perform_normal_file_edit()
    print(res["message"])
