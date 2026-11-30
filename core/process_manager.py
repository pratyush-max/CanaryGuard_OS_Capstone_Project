"""
Process Identification and Safe Containment (`core/process_manager.py`)
=======================================================================
Launches, inspects, pauses (`SIGSTOP`), resumes (`SIGCONT`), and terminates
(`SIGKILL` after explicit confirmation) the tracked CanaryGuard mock simulator
subprocess using POSIX signals, Linux `/proc/<pid>` virtual files, and `psutil`.

CRITICAL SAFETY DESIGN:
1. Automatic containment (`SIGSTOP`) ONLY targets the verified mock simulator
   process launched and tracked by CanaryGuard itself (checked via PID AND
   process creation timestamp to prevent PID-reuse hazards).
2. `SIGKILL` is NEVER sent automatically—it requires `confirmed=True` from the
   user interface and still only targets the tracked simulator subprocess.
3. CanaryGuard NEVER sends `SIGSTOP` or `SIGKILL` to arbitrary system processes.
4. When suspicious file events occur without an active tracked simulator, this
   module performs a read-only, best-effort scan of user-owned `/proc/<pid>/fd`
   entries and labels any result as `Best-Effort (Alert Only - Not Auto-Paused)`.
"""

from __future__ import annotations

import os
import signal
import subprocess
import sys
import threading
import time
from pathlib import Path
from typing import Any

import psutil

import config


def read_linux_proc_info(pid: int) -> dict[str, Any]:
    """
    Read real Linux kernel process telemetry from `/proc/<pid>/status` and
    `/proc/<pid>/cmdline` when running on Linux (Ubuntu / WSL2).
    """
    proc_dir = Path(f"/proc/{pid}")
    details: dict[str, Any] = {
        "proc_available": False,
        "kernel_state": None,
        "vm_rss_kb": None,
        "vm_size_kb": None,
        "threads": None,
        "ppid": None,
        "cmdline_raw": None,
        "write_bytes": None,
    }
    if not proc_dir.exists():
        return details

    try:
        status_file = proc_dir / "status"
        if status_file.exists():
            details["proc_available"] = True
            for line in status_file.read_text(encoding="utf-8", errors="replace").splitlines():
                if line.startswith("State:"):
                    details["kernel_state"] = line.split(":", 1)[1].strip()
                elif line.startswith("VmRSS:"):
                    details["vm_rss_kb"] = line.split(":", 1)[1].strip()
                elif line.startswith("VmSize:"):
                    details["vm_size_kb"] = line.split(":", 1)[1].strip()
                elif line.startswith("Threads:"):
                    details["threads"] = line.split(":", 1)[1].strip()
                elif line.startswith("PPid:"):
                    details["ppid"] = line.split(":", 1)[1].strip()

        cmdline_file = proc_dir / "cmdline"
        if cmdline_file.exists():
            raw = cmdline_file.read_bytes().replace(b"\x00", b" ").decode("utf-8", errors="replace").strip()
            details["cmdline_raw"] = raw

        io_file = proc_dir / "io"
        if io_file.exists():
            for line in io_file.read_text(encoding="utf-8", errors="replace").splitlines():
                if line.startswith("write_bytes:"):
                    details["write_bytes"] = int(line.split(":", 1)[1].strip())
    except OSError:
        # Process may have exited between check and read, or permission denied
        pass

    return details


class ProcessManager:
    """Tracks the mock attack subprocess and manages safe POSIX signal containment."""

    def __init__(self, protected_dir: Path | None = None) -> None:
        self.protected_dir: Path = (
            Path(protected_dir) if protected_dir else config.PROTECTED_DIR
        ).resolve()
        self._lock = threading.Lock()
        self._popen: subprocess.Popen[bytes] | None = None
        self._tracked_pid: int | None = None
        self._tracked_create_time: float | None = None
        self._started_monotonic: float | None = None
        self._first_contained_latency_ms: float | None = None
        self._state_label: str = "Idle"  # "Idle", "Running", "Paused (SIGSTOP)", "Terminated"
        self._last_pid_snapshot: dict[str, Any] | None = None

    def _is_verified_tracked_process_unlocked(self) -> tuple[bool, psutil.Process | None]:
        """
        Verify that the tracked subprocess is still alive and has the exact same
        OS `create_time` (protecting against Linux PID wrap-around reuse).
        """
        if self._popen is None or self._tracked_pid is None:
            return False, None

        if self._popen.poll() is not None:
            if self._state_label not in ("Terminated (SIGKILL)", "Completed"):
                self._state_label = "Completed"
            return False, None

        pid = self._tracked_pid
        if pid <= 1 or pid == os.getpid():
            return False, None

        try:
            proc = psutil.Process(pid)
            if not proc.is_running() or proc.status() == psutil.STATUS_ZOMBIE:
                return False, None
            if (
                self._tracked_create_time is not None
                and abs(proc.create_time() - self._tracked_create_time) > 1.0
            ):
                return False, None
            return True, proc
        except (psutil.NoSuchProcess, psutil.AccessDenied):
            return False, None

    def launch_mock_attack(
        self,
        max_files: int = config.SIM_DEFAULT_MAX_FILES,
        delay_seconds: float = config.SIM_DEFAULT_DELAY_SECONDS,
        script_path: Path | None = None,
    ) -> dict[str, Any]:
        """
        Launch the harmless `simulator/mock_attack.py` script as a tracked child
        process targeting ONLY `self.protected_dir`.
        """
        with self._lock:
            alive, _ = self._is_verified_tracked_process_unlocked()
            if alive:
                return {
                    "started": False,
                    "error": f"Mock simulator is already active (PID {self._tracked_pid}, state: {self._state_label}).",
                    "pid": self._tracked_pid,
                }

            sim_script = (
                Path(script_path).resolve()
                if script_path
                else (config.BASE_DIR / "simulator" / "mock_attack.py").resolve()
            )
            if not sim_script.exists():
                raise FileNotFoundError(f"Mock simulator script not found at '{sim_script}'.")

            cmd = [
                sys.executable,
                str(sim_script),
                "--target-dir",
                str(self.protected_dir),
                "--max-files",
                str(max_files),
                "--delay",
                str(delay_seconds),
            ]

            popen = subprocess.Popen(
                cmd,
                cwd=str(config.BASE_DIR),
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
            )
            pid = popen.pid
            create_time = None
            try:
                create_time = psutil.Process(pid).create_time()
            except (psutil.NoSuchProcess, psutil.AccessDenied):
                pass

            self._popen = popen
            self._tracked_pid = pid
            self._tracked_create_time = create_time
            self._started_monotonic = time.monotonic()
            self._first_contained_latency_ms = None
            self._state_label = "Running"
            self._last_pid_snapshot = None

        return {
            "started": True,
            "pid": pid,
            "command": " ".join(cmd),
            "status": "Running",
        }

    def pause_tracked_process(self) -> dict[str, Any]:
        """
        Send `SIGSTOP` to immediately freeze the verified tracked mock simulator
        process in kernel space without destroying its memory state.
        """
        with self._lock:
            alive, proc = self._is_verified_tracked_process_unlocked()
            if not alive or proc is None or self._tracked_pid is None:
                return {
                    "contained": False,
                    "reason": "No active tracked mock simulator process to pause.",
                    "pid": None,
                }

            pid = self._tracked_pid
            if self._state_label == "Paused (SIGSTOP)":
                return {
                    "contained": True,
                    "already_paused": True,
                    "pid": pid,
                    "process_name": proc.name(),
                    "status": self._state_label,
                    "containment_latency_ms": self._first_contained_latency_ms,
                }

            if hasattr(signal, "SIGSTOP"):
                os.kill(pid, signal.SIGSTOP)
            else:
                proc.suspend()

            now_mono = time.monotonic()
            if self._started_monotonic is not None and self._first_contained_latency_ms is None:
                self._first_contained_latency_ms = round(
                    (now_mono - self._started_monotonic) * 1000.0, 2
                )

            self._state_label = "Paused (SIGSTOP)"
            proc_info = read_linux_proc_info(pid)
            snapshot = {
                "pid": pid,
                "process_name": proc.name(),
                "attribution": "Confirmed (Tracked Subprocess)",
                "status": self._state_label,
                "kernel_state": proc_info.get("kernel_state") or "T (stopped)",
                "containment_latency_ms": self._first_contained_latency_ms,
            }
            self._last_pid_snapshot = snapshot
            return {
                "contained": True,
                "already_paused": False,
                **snapshot,
            }

    def resume_tracked_process(self) -> dict[str, Any]:
        """Send `SIGCONT` to resume a paused tracked mock simulator process."""
        with self._lock:
            alive, proc = self._is_verified_tracked_process_unlocked()
            if not alive or proc is None or self._tracked_pid is None:
                return {
                    "resumed": False,
                    "error": "No paused tracked simulator process is currently active.",
                }

            pid = self._tracked_pid
            if hasattr(signal, "SIGCONT"):
                os.kill(pid, signal.SIGCONT)
            else:
                proc.resume()

            self._state_label = "Running (Resumed via SIGCONT)"
            return {
                "resumed": True,
                "pid": pid,
                "process_name": proc.name(),
                "status": self._state_label,
            }

    def kill_tracked_process(self, confirmed: bool = False) -> dict[str, Any]:
        """
        Send `SIGKILL` to terminate the tracked mock simulator process ONLY after
        explicit user confirmation (`confirmed=True`), then reap the child via
        `wait()` so no zombie (`Z`) entry remains in the Linux process table.
        """
        if not confirmed:
            raise PermissionError(
                "Safety block: Explicit user confirmation (confirmed=True) is required before sending SIGKILL."
            )

        with self._lock:
            alive, proc = self._is_verified_tracked_process_unlocked()
            if not alive or proc is None or self._tracked_pid is None:
                return {
                    "killed": False,
                    "error": "No active tracked simulator process to terminate.",
                }

            pid = self._tracked_pid
            pname = proc.name()

            if hasattr(signal, "SIGKILL"):
                os.kill(pid, signal.SIGKILL)
            else:
                proc.kill()

            if self._popen is not None:
                try:
                    self._popen.wait(timeout=3.0)
                except subprocess.TimeoutExpired:
                    pass

            self._state_label = "Terminated (SIGKILL)"
            self._last_pid_snapshot = {
                "pid": pid,
                "process_name": pname,
                "attribution": "Confirmed (Tracked Subprocess)",
                "status": self._state_label,
                "kernel_state": "Terminated & Reaped",
                "containment_latency_ms": self._first_contained_latency_ms,
            }
            return {
                "killed": True,
                "pid": pid,
                "process_name": pname,
                "status": self._state_label,
            }

    def find_external_process_best_effort(self) -> dict[str, Any]:
        """
        Best-effort inspection of `/proc/<pid>/fd` for same-UID processes holding
        an open file descriptor inside `self.protected_dir`.

        TRANSPARENCY NOTE:
        Standard Linux `inotify` events do NOT include the writer's PID. If an
        external script opens, writes, and closes a file in <0.2ms, its file
        descriptor is already closed before user-space `/proc` scanning runs.
        CanaryGuard therefore reports external findings strictly as best-effort
        and NEVER auto-freezes unverified external processes.
        """
        proc_root = Path("/proc")
        own_pid = os.getpid()
        protected_str = str(self.protected_dir)

        if proc_root.exists():
            for entry in proc_root.iterdir():
                if not entry.name.isdigit():
                    continue
                cand_pid = int(entry.name)
                if cand_pid in (own_pid, self._tracked_pid):
                    continue
                fd_dir = entry / "fd"
                try:
                    if not fd_dir.exists():
                        continue
                    for fd_link in fd_dir.iterdir():
                        target = os.readlink(fd_link)
                        if target.startswith(protected_str):
                            p = psutil.Process(cand_pid)
                            return {
                                "pid": cand_pid,
                                "process_name": p.name(),
                                "attribution": "Best-Effort (/proc fd scan)",
                                "note": (
                                    "External process observed holding an open FD in protected folder; "
                                    "alert logged without automatic SIGSTOP for system safety."
                                ),
                            }
                except (OSError, psutil.Error):
                    continue

        return {
            "pid": None,
            "process_name": "Unknown External Process",
            "attribution": "Unattributed (FD closed before user-space scan)",
            "note": (
                "No tracked simulator active and external writer closed its file descriptor "
                "before user-space /proc inspection completed (a known inotify limitation)."
            ),
        }

    def attribute_and_contain_if_tracked(self) -> dict[str, Any]:
        """
        Called by the EventProcessor when an anomaly threshold is crossed.
        - If the tracked mock simulator is active: pauses it via `SIGSTOP` and
          returns confirmed attribution details.
        - Otherwise: performs best-effort read-only attribution and creates an
          alert WITHOUT freezing any uncertain process.
        """
        pause_res = self.pause_tracked_process()
        if pause_res.get("contained"):
            return {
                "pid": pause_res["pid"],
                "process_name": pause_res.get("process_name", "python3 (mock_attack.py)"),
                "attribution_type": "Confirmed (Tracked Simulator)",
                "containment_status": "Paused via SIGSTOP",
                "containment_latency_ms": pause_res.get("containment_latency_ms"),
            }

        ext = self.find_external_process_best_effort()
        return {
            "pid": ext["pid"],
            "process_name": ext["process_name"],
            "attribution_type": ext["attribution"],
            "containment_status": "Alert Only (External/Unconfirmed PID Not Frozen)",
            "containment_latency_ms": None,
        }

    def get_process_status(self) -> dict[str, Any]:
        """Return rich real-time process and `/proc` telemetry for the web dashboard."""
        with self._lock:
            alive, proc = self._is_verified_tracked_process_unlocked()
            if alive and proc is not None and self._tracked_pid is not None:
                pid = self._tracked_pid
                proc_details = read_linux_proc_info(pid)
                try:
                    mem_info = proc.memory_info()
                    mem_mb = round(mem_info.rss / (1024 * 1024), 2)
                    vms_mb = round(mem_info.vms / (1024 * 1024), 2)
                    cpu_pct = round(proc.cpu_percent(interval=None), 1)
                    nice_prio = proc.nice()
                    os_status = proc.status()
                    cmdline = " ".join(proc.cmdline())
                except (psutil.NoSuchProcess, psutil.AccessDenied):
                    mem_mb = 0.0
                    vms_mb = 0.0
                    cpu_pct = 0.0
                    nice_prio = None
                    os_status = "unknown"
                    cmdline = ""

                return {
                    "has_tracked_process": True,
                    "is_alive": True,
                    "pid": pid,
                    "process_name": proc.name(),
                    "script": "simulator/mock_attack.py",
                    "attribution": "Confirmed (Tracked Subprocess)",
                    "status_label": self._state_label,
                    "os_status": os_status,
                    "memory_rss_mb": mem_mb,
                    "memory_vms_mb": vms_mb,
                    "cpu_percent": cpu_pct,
                    "nice_priority": nice_prio,
                    "cmdline": cmdline,
                    "proc_details": proc_details,
                    "containment_latency_ms": self._first_contained_latency_ms,
                }

            if self._last_pid_snapshot is not None:
                return {
                    "has_tracked_process": False,
                    "is_alive": False,
                    "pid": self._last_pid_snapshot["pid"],
                    "process_name": self._last_pid_snapshot["process_name"],
                    "script": "simulator/mock_attack.py",
                    "attribution": self._last_pid_snapshot["attribution"],
                    "status_label": self._state_label,
                    "os_status": "terminated" if "Terminated" in self._state_label else "exited",
                    "memory_rss_mb": 0.0,
                    "memory_vms_mb": 0.0,
                    "cpu_percent": 0.0,
                    "nice_priority": None,
                    "cmdline": "",
                    "proc_details": {"kernel_state": self._last_pid_snapshot.get("kernel_state")},
                    "containment_latency_ms": self._first_contained_latency_ms,
                }

            return {
                "has_tracked_process": False,
                "is_alive": False,
                "pid": None,
                "process_name": None,
                "script": None,
                "attribution": "None",
                "status_label": "No Active Suspicious Process",
                "os_status": "idle",
                "memory_rss_mb": 0.0,
                "memory_vms_mb": 0.0,
                "cpu_percent": 0.0,
                "nice_priority": None,
                "cmdline": "",
                "proc_details": {},
                "containment_latency_ms": None,
            }

    def cleanup(self) -> None:
        """Terminate any leftover tracked child process during reset or shutdown."""
        with self._lock:
            alive, _ = self._is_verified_tracked_process_unlocked()
        if alive:
            self.kill_tracked_process(confirmed=True)
        with self._lock:
            self._popen = None
            self._tracked_pid = None
            self._tracked_create_time = None
            self._started_monotonic = None
            self._first_contained_latency_ms = None
            self._state_label = "Idle"
            self._last_pid_snapshot = None
