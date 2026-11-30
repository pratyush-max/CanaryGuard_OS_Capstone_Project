"""
OS Memory, CPU, Storage & Concurrency Resource Monitor (`core/resource_monitor.py`)
===================================================================================
Collects real host and daemon process telemetry via `psutil`, Linux `/proc`,
and `shutil.disk_usage()` to demonstrate Operating Systems resource management:

- **RSS (Resident Set Size):** Physical RAM pages currently held in memory by a process.
- **VMS (Virtual Memory Size):** Total virtual address space mapped by a process
  (including shared libraries, heap reservations, and memory-mapped files).
- **Concurrency & Deadlock Safety:** CanaryGuard avoids circular lock waits by
  using non-nested per-subsystem mutexes and a bounded `queue.Queue` between the
  Watchdog producer and the event-consumer thread.
"""

from __future__ import annotations

import os
import shutil
from pathlib import Path
from typing import Any

import psutil


def _read_proc_meminfo_available_mb() -> float | None:
    """Read `MemAvailable` directly from Linux `/proc/meminfo` if present."""
    meminfo_path = Path("/proc/meminfo")
    if not meminfo_path.exists():
        return None
    try:
        for line in meminfo_path.read_text(encoding="utf-8", errors="replace").splitlines():
            if line.startswith("MemAvailable:"):
                kb_val = int(line.split(":", 1)[1].strip().split()[0])
                return round(kb_val / 1024.0, 1)
    except (OSError, ValueError, IndexError):
        return None
    return None


class ResourceMonitor:
    """Provides real-time OS memory, CPU, storage, and daemon process telemetry."""

    def __init__(self) -> None:
        self._daemon_proc = psutil.Process(os.getpid())
        # Prime psutil CPU measurement counters once at startup
        psutil.cpu_percent(interval=None)
        self._daemon_proc.cpu_percent(interval=None)

    def get_system_and_daemon_resources(
        self,
        protected_dir: Path,
        backups_dir: Path,
        fs_type: str,
    ) -> dict[str, Any]:
        """Collect current system memory, CPU, storage, and daemon process metrics."""
        vm = psutil.virtual_memory()
        swap = psutil.swap_memory()
        proc_avail_mb = _read_proc_meminfo_available_mb()

        total_mb = round(vm.total / (1024 * 1024), 1)
        used_mb = round(vm.used / (1024 * 1024), 1)
        available_mb = (
            proc_avail_mb
            if proc_avail_mb is not None
            else round(vm.available / (1024 * 1024), 1)
        )

        load_avg_1m: float | None = None
        if hasattr(os, "getloadavg"):
            try:
                load_avg_1m = round(os.getloadavg()[0], 2)
            except OSError:
                load_avg_1m = None

        try:
            mem_info = self._daemon_proc.memory_info()
            daemon_rss_mb = round(mem_info.rss / (1024 * 1024), 2)
            daemon_vms_mb = round(mem_info.vms / (1024 * 1024), 2)
            daemon_threads = self._daemon_proc.num_threads()
        except (psutil.NoSuchProcess, psutil.AccessDenied):
            daemon_rss_mb = 0.0
            daemon_vms_mb = 0.0
            daemon_threads = 1

        usage_target = protected_dir if protected_dir.exists() else backups_dir.parent
        try:
            disk = shutil.disk_usage(usage_target)
            disk_free_gb = round(disk.free / (1024**3), 2)
        except OSError:
            disk_free_gb = 0.0

        return {
            "system_memory": {
                "total_mb": total_mb,
                "used_mb": used_mb,
                "available_mb": available_mb,
                "percent_used": round(vm.percent, 1),
                "swap_percent": round(swap.percent, 1),
            },
            "system_cpu": {
                "cpu_percent": round(psutil.cpu_percent(interval=None), 1),
                "cpu_count": psutil.cpu_count(logical=True) or 1,
                "load_avg_1m": load_avg_1m,
            },
            "daemon_process": {
                "pid": self._daemon_proc.pid,
                "rss_mb": daemon_rss_mb,
                "vms_mb": daemon_vms_mb,
                "threads": daemon_threads,
            },
            "storage": {
                "disk_free_gb": disk_free_gb,
                "filesystem_type": fs_type,
            },
            "sync_safety": (
                "Non-nested per-subsystem mutexes + bounded producer-consumer queue "
                "(maxsize=5000) — avoids circular wait deadlock"
            ),
        }
