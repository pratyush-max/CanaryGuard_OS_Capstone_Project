"""
Protected Folder Setup Module (`core/folder_setup.py`)
======================================================
Creates and resets the dedicated CanaryGuard test directory (`data/protected/`)
and populates it with 100 harmless, realistic sample files across 10 file types.

SAFETY BOUNDARIES:
- Never modifies or scans directories outside `CanaryGuard/data/`.
- Validates every file path using `Path.resolve()` and `is_relative_to()` to
  prevent accidental path traversal (`../`) or symlink escapes.
"""

from __future__ import annotations

import shutil
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import config


class SandboxViolationError(PermissionError):
    """Raised when an operation attempts to access a path outside the sandbox."""


def ensure_within_directory(target_path: Path, allowed_root: Path) -> Path:
    """
    Resolve `target_path` and verify it resides strictly inside `allowed_root`.
    Raises `SandboxViolationError` if the path escapes the allowed boundary.
    """
    resolved_root = allowed_root.resolve()
    resolved_target = target_path.resolve()
    if resolved_target != resolved_root and not resolved_target.is_relative_to(resolved_root):
        raise SandboxViolationError(
            f"Safety block: Path '{resolved_target}' is outside allowed sandbox '{resolved_root}'."
        )
    return resolved_target


def is_sandbox_marker(path: Path) -> bool:
    """Return True if the file is the internal `.canaryguard_sandbox` marker."""
    return path.name == config.SANDBOX_MARKER_FILENAME


def _generate_sample_content(index: int, ext: str) -> str:
    """
    Create realistic, readable low-to-moderate entropy text (~3.8–4.7 bits/byte)
    so normal files resemble real user documents, spreadsheets, configs, and logs.
    """
    if ext == ".txt":
        return (
            f"University Operating Systems Lecture Notes - Document #{index:03d}\n"
            "================================================================\n"
            "Topic: Virtual Memory, File Systems, and Process Scheduling.\n"
            "In Linux, every active process is represented by a task_struct in kernel\n"
            "memory and exposed to user space through the virtual /proc file system.\n"
            f"Document Revision: {index}.0 | Status: Verified Study Material\n"
        ) * 3
    if ext == ".csv":
        rows = ["student_id,module_code,lab_score,attendance_pct,grade_band"]
        for r in range(1, 16):
            score = 70 + ((index + r) % 28)
            att = 82 + ((index * r) % 18)
            rows.append(f"STU{1000 + index * 10 + r},CS30{index % 5},{score},{att},PASS")
        return "\n".join(rows) + "\n"
    if ext == ".json":
        return (
            "{\n"
            f'  "config_id": "service_profile_{index:03d}",\n'
            '  "environment": "university_capstone_sandbox",\n'
            '  "bind_host": "127.0.0.1",\n'
            f'  "worker_threads": {(index % 4) + 2},\n'
            '  "logging_enabled": true,\n'
            '  "allowed_extensions": [".txt", ".csv", ".md", ".json"]\n'
            "}\n"
        )
    if ext == ".md":
        return (
            f"# Lab Exercise {index:03d}: POSIX Signals & File Descriptors\n\n"
            "## Overview\n"
            "This lab explores how `SIGSTOP` suspends a running Linux task without\n"
            "terminating its address space, allowing analysts to inspect `/proc/<pid>`.\n\n"
            "- Step 1: Launch worker process.\n"
            "- Step 2: Monitor file descriptor activity.\n"
            "- Step 3: Verify SHA-256 checksums before and after recovery.\n"
        )
    if ext == ".log":
        lines = [
            f"2026-11-01 09:{(index % 50):02d}:{s:02d} INFO [daemon-{index:02d}] Health check OK (latency={10 + s}ms)"
            for s in range(1, 14)
        ]
        return "\n".join(lines) + "\n"
    if ext == ".py":
        return (
            f'"""Sample helper script #{index:03d} for OS coursework exercises."""\n\n'
            "def compute_average_turnaround(burst_times: list[int]) -> float:\n"
            "    elapsed = 0\n"
            "    total = 0\n"
            "    for burst in burst_times:\n"
            "        elapsed += burst\n"
            "        total += elapsed\n"
            "    return total / max(len(burst_times), 1)\n"
        )
    if ext == ".html":
        return (
            "<!DOCTYPE html>\n<html lang=\"en\">\n<head>\n"
            f"  <title>Course Portal Notice #{index:03d}</title>\n"
            "</head>\n<body>\n"
            f"  <h1>Operating Systems Capstone Milestone {index}</h1>\n"
            "  <p>Remember to submit unit test outputs and viva documentation on time.</p>\n"
            "</body>\n</html>\n"
        )
    if ext == ".xml":
        return (
            '<?xml version="1.0" encoding="UTF-8"?>\n'
            f'<report id="{index:03d}" department="ComputerScience">\n'
            "  <title>File System Integrity Summary</title>\n"
            "  <status>Normal</status>\n"
            "  <reviewer>LabInstructor</reviewer>\n"
            "</report>\n"
        )
    if ext == ".ini":
        return (
            f"[profile_{index:03d}]\n"
            "mode = educational\n"
            "sandbox_only = true\n"
            f"max_retries = {(index % 5) + 1}\n"
            "timeout_seconds = 30\n"
        )
    # .yaml
    return (
        f"pipeline_id: capstone_build_{index:03d}\n"
        "stage: verification\n"
        "checks:\n"
        "  - unit_tests\n"
        "  - sha256_integrity\n"
        "  - localhost_binding\n"
    )


def initialize_protected_folder(
    protected_dir: Path | None = None,
    sample_count: int = config.DEFAULT_SAMPLE_FILE_COUNT,
) -> dict[str, Any]:
    """
    Create or reset the dedicated protected test folder and populate it with
    `sample_count` (default: 100) harmless sample files across subdirectories.

    Safety check: Refuses to wipe any folder outside `config.DATA_DIR` unless
    explicitly marked with `.canaryguard_sandbox` (for isolated unit tests).
    """
    target_dir = (Path(protected_dir) if protected_dir else config.PROTECTED_DIR).resolve()

    # Safety verification before deleting existing test contents
    is_default_data_subpath = target_dir.is_relative_to(config.DATA_DIR.resolve())
    has_marker = (target_dir / config.SANDBOX_MARKER_FILENAME).exists()
    if target_dir.exists() and any(target_dir.iterdir()):
        if not (is_default_data_subpath or has_marker):
            raise SandboxViolationError(
                f"Refusing to reset non-sandbox directory '{target_dir}'. "
                "CanaryGuard only operates on its dedicated protected test directory."
            )
        shutil.rmtree(target_dir)

    target_dir.mkdir(parents=True, exist_ok=True)
    config.BACKUPS_DIR.mkdir(parents=True, exist_ok=True)
    config.CANARIES_DIR.mkdir(parents=True, exist_ok=True)

    # Write sandbox verification marker
    marker_path = ensure_within_directory(target_dir / config.SANDBOX_MARKER_FILENAME, target_dir)
    marker_path.write_text(config.SANDBOX_MARKER_CONTENT, encoding="utf-8")

    # Distribute 100 sample files across root and realistic subdirectories
    extensions = [".txt", ".csv", ".json", ".md", ".log", ".py", ".html", ".xml", ".ini", ".yaml"]
    subdirs = ["", "docs", "reports", "configs", "logs"]
    for sub in subdirs:
        if sub:
            (target_dir / sub).mkdir(parents=True, exist_ok=True)

    created_files: list[str] = []
    for i in range(1, sample_count + 1):
        ext = extensions[(i - 1) % len(extensions)]
        subdir = subdirs[(i - 1) % len(subdirs)]
        rel_dir = f"{subdir}/" if subdir else ""
        rel_path = f"{rel_dir}sample_{i:03d}{ext}"
        full_path = ensure_within_directory(target_dir / rel_path, target_dir)
        full_path.write_text(_generate_sample_content(i, ext), encoding="utf-8")
        created_files.append(rel_path)

    return {
        "protected_dir": str(target_dir),
        "sample_files_created": len(created_files),
        "extensions_used": extensions,
        "initialized_at": datetime.now(timezone.utc).astimezone().strftime("%Y-%m-%d %H:%M:%S"),
    }


def list_protected_files(protected_dir: Path | None = None) -> list[Path]:
    """
    Return all regular monitored files inside `protected_dir` (excluding the
    internal `.canaryguard_sandbox` marker file).
    """
    target_dir = (Path(protected_dir) if protected_dir else config.PROTECTED_DIR).resolve()
    if not target_dir.exists():
        return []
    files: list[Path] = []
    for p in sorted(target_dir.rglob("*")):
        if p.is_file() and not is_sandbox_marker(p):
            files.append(p)
    return files


def count_protected_files(
    protected_dir: Path | None = None, canary_paths: set[str] | None = None
) -> dict[str, int]:
    """
    Count total monitored files, ordinary sample files, and active canary files
    currently present in `protected_dir`.
    """
    all_files = list_protected_files(protected_dir)
    canary_lookup = { str(Path(cp).resolve()) for cp in (canary_paths or set()) }
    canary_present = sum(1 for f in all_files if str(f.resolve()) in canary_lookup)
    total = len(all_files)
    return {
        "total_monitored_files": total,
        "sample_files": max(0, total - canary_present),
        "canary_files_present": canary_present,
    }
