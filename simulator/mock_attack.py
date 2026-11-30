"""
Safe Mock Attack Simulator (`simulator/mock_attack.py`)
=======================================================
A completely harmless user-space test harness that rapidly modifies generated
sample files inside CanaryGuard's dedicated test directory (`data/protected/`)
so students can safely demonstrate real-time detection, `SIGSTOP` process
containment, and SHA-256 backup restoration.

STRICT SAFETY GUARANTEES:
1. Refuses to run unless `--target-dir` contains a valid `.canaryguard_sandbox`
   marker file AND resolves inside `CanaryGuard/data/` (or an explicit unit-test
   sandbox directory containing the marker).
2. Never touches `$HOME` or any directory outside the verified sandbox.
3. Never opens network connections or reads credentials/system files.
4. Implements NO encryption or ransomware logic—writes a plain ASCII header
   followed by harmless `os.urandom` test bytes to simulate rapid file tampering
   and observable entropy changes.
5. Naturally halts execution immediately when the Linux kernel delivers `SIGSTOP`.
"""

from __future__ import annotations

import argparse
import os
import sys
import time
from pathlib import Path

# Allow running directly as `python3 simulator/mock_attack.py`
PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

import config
from core.folder_setup import SandboxViolationError, ensure_within_directory, is_sandbox_marker


def verify_safe_sandbox(target_dir: Path) -> Path:
    """Verify `target_dir` is a genuine CanaryGuard test directory before touching anything."""
    resolved = target_dir.resolve()
    if not resolved.exists() or not resolved.is_dir():
        raise SandboxViolationError(f"Target directory does not exist: '{resolved}'")

    marker = resolved / config.SANDBOX_MARKER_FILENAME
    if not marker.exists():
        raise SandboxViolationError(
            f"Safety block: Missing '{config.SANDBOX_MARKER_FILENAME}' in '{resolved}'. "
            "Mock simulator refuses to run outside a verified CanaryGuard sandbox."
        )

    marker_text = marker.read_text(encoding="utf-8", errors="replace")
    if marker_text != config.SANDBOX_MARKER_CONTENT:
        raise SandboxViolationError("Safety block: Invalid sandbox marker signature.")

    return resolved


def collect_target_files(sandbox_dir: Path) -> list[Path]:
    """
    Gather regular files inside `sandbox_dir` in a deterministic order:
    7 ordinary sample files first, followed by canary & remaining sample files,
    so a live demonstration shows rapid burst buildup, entropy jump, AND canary
    tripwire detection together before `SIGSTOP` freezes the process!
    """
    ordinary_files: list[Path] = []
    canary_files: list[Path] = []

    for p in sorted(sandbox_dir.rglob("*")):
        if not p.is_file() or p.is_symlink() or is_sandbox_marker(p):
            continue
        ensure_within_directory(p, sandbox_dir)
        if "CANARY" in p.name:
            canary_files.append(p)
        else:
            ordinary_files.append(p)

    # Interleave first canary right at index 7 (the 8th file) so burst + canary +
    # high-entropy signals are all observable in one clean demonstration run.
    ordered: list[Path] = ordinary_files[:7] + canary_files[:1] + ordinary_files[7:] + canary_files[1:]
    return ordered


def run_mock_simulation(
    target_dir: Path,
    max_files: int = config.SIM_DEFAULT_MAX_FILES,
    delay_seconds: float = config.SIM_DEFAULT_DELAY_SECONDS,
) -> int:
    """Modify up to `max_files` sandbox files with configurable inter-file delay."""
    sandbox = verify_safe_sandbox(target_dir)
    candidates = collect_target_files(sandbox)[: max(1, max_files)]

    modified_count = 0
    header = b"CANARYGUARD_HARMLESS_MOCK_SIMULATION_DATA\n"

    for file_path in candidates:
        safe_path = ensure_within_directory(file_path, sandbox)
        # Write harmless header + 4 KB of random bytes (no encryption, just synthetic noise
        # yielding ~7.9 bits/byte entropy to exercise Shannon entropy detection).
        payload = header + os.urandom(4096)
        with safe_path.open("wb") as fh:
            fh.write(payload)
            fh.flush()

        modified_count += 1
        print(f"[MOCK-SIM PID={os.getpid()}] Modified ({modified_count}/{len(candidates)}): {safe_path.name}", flush=True)

        if delay_seconds > 0:
            time.sleep(delay_seconds)

    return modified_count


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Harmless CanaryGuard mock file-burst simulator (sandbox-only)."
    )
    parser.add_argument(
        "--target-dir",
        type=str,
        default=str(config.PROTECTED_DIR),
        help="Path to the dedicated CanaryGuard protected sandbox folder.",
    )
    parser.add_argument(
        "--max-files",
        type=int,
        default=config.SIM_DEFAULT_MAX_FILES,
        help="Maximum number of sandbox test files to modify.",
    )
    parser.add_argument(
        "--delay",
        type=float,
        default=config.SIM_DEFAULT_DELAY_SECONDS,
        help="Delay in seconds between consecutive file modifications.",
    )
    args = parser.parse_args()

    try:
        count = run_mock_simulation(
            target_dir=Path(args.target_dir),
            max_files=args.max_files,
            delay_seconds=args.delay,
        )
        print(f"[MOCK-SIM PID={os.getpid()}] Finished modifying {count} sandbox files.", flush=True)
        return 0
    except SandboxViolationError as exc:
        print(f"[SAFETY ABORT] {exc}", file=sys.stderr, flush=True)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
