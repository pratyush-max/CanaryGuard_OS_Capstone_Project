"""
Real-Time File-System Monitor (`core/file_monitor.py`)
======================================================
Implements the PRODUCER side of CanaryGuard's Producer-Consumer architecture
using `watchdog`.

LINUX OS & VFS CONCEPTS:
- On native Linux local filesystems (`ext4`, `xfs`, `btrfs`, `tmpfs`), `watchdog`'s
  default `Observer` uses the Linux kernel `inotify` subsystem (`inotify_init`,
  `inotify_add_watch`) so the kernel pushes inode events (`IN_CREATE`,
  `IN_MODIFY`, `IN_DELETE`, `IN_MOVED_FROM/TO`) in <1 millisecond with ~0% idle CPU.
- On virtual 9P mounts (such as WSL2 `/mnt/c` or `/mnt/d` mounted via `9p`/`drvfs`)
  or network filesystems (`nfs`, `cifs`), the underlying filesystem driver does not
  emit full Linux `inotify` notifications. By inspecting `/proc/mounts`, `FileMonitor`
  automatically selects `InotifyObserver` (`Observer`) on native Linux filesystems
  and falls back cleanly to `PollingObserver` on `9p`/`nfs`/`cifs` mounts.
- Non-blocking Producer Design: This event handler performs NO file reads, NO
  SHA-256 or entropy math, and NO database queries. It timestamps the event and
  enqueues it onto a thread-safe `queue.Queue` in microseconds.
"""

from __future__ import annotations

import queue
import threading
import time
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path

from watchdog.events import FileMovedEvent, FileSystemEvent, FileSystemEventHandler
from watchdog.observers import Observer
from watchdog.observers.api import BaseObserver
from watchdog.observers.polling import PollingObserver

import config
from core.folder_setup import is_sandbox_marker

# Filesystem types in `/proc/mounts` that do not reliably emit Linux inotify events
NON_INOTIFY_FS_TYPES: set[str] = {"9p", "drvfs", "v9fs", "nfs", "nfs4", "cifs", "smb3"}


def detect_linux_mount_fstype(target_path: Path) -> str:
    """
    Inspect `/proc/mounts` on Linux to determine the filesystem type backing
    `target_path` using longest mount-point prefix matching.
    Returns `'unknown'` on non-Linux platforms.
    """
    proc_mounts = Path("/proc/mounts")
    if not proc_mounts.exists():
        return "unknown"

    resolved_str = str(target_path.resolve())
    best_mount_len = -1
    best_fstype = "unknown"

    try:
        for line in proc_mounts.read_text(encoding="utf-8", errors="replace").splitlines():
            parts = line.split()
            if len(parts) < 3:
                continue
            mount_point = parts[1].replace("\\040", " ")
            fs_type = parts[2]
            if resolved_str == mount_point or resolved_str.startswith(
                mount_point.rstrip("/") + "/"
            ) or mount_point == "/":
                if len(mount_point) > best_mount_len:
                    best_mount_len = len(mount_point)
                    best_fstype = fs_type
    except OSError:
        return "unknown"

    return best_fstype


@dataclass(frozen=True)
class FileEventRecord:
    """Lightweight immutable message passed from the Watchdog producer to the consumer."""

    event_type: str       # "created", "modified", "deleted", "moved"
    file_path: str        # Primary source path
    dest_path: str | None # Destination path when event_type == "moved"
    timestamp_str: str    # Human-readable local timestamp
    monotonic_ts: float   # Monotonic clock timestamp for accurate window & latency math


class _CanaryWatchdogHandler(FileSystemEventHandler):
    """Non-blocking watchdog callback handler that pushes file events into `event_queue`."""

    def __init__(self, event_queue: queue.Queue[FileEventRecord]) -> None:
        super().__init__()
        self.event_queue = event_queue
        self.dropped_events: int = 0

    def _enqueue(self, event_type: str, src_path: str, dest_path: str | None = None) -> None:
        path_obj = Path(src_path)
        if is_sandbox_marker(path_obj):
            return
        if dest_path and is_sandbox_marker(Path(dest_path)):
            return

        record = FileEventRecord(
            event_type=event_type,
            file_path=str(path_obj.resolve()),
            dest_path=str(Path(dest_path).resolve()) if dest_path else None,
            timestamp_str=datetime.now(timezone.utc).astimezone().strftime("%H:%M:%S.%f")[:-3],
            monotonic_ts=time.monotonic(),
        )
        try:
            self.event_queue.put_nowait(record)
        except queue.Full:
            self.dropped_events += 1

    def on_created(self, event: FileSystemEvent) -> None:
        if not event.is_directory:
            self._enqueue("created", str(event.src_path))

    def on_modified(self, event: FileSystemEvent) -> None:
        if not event.is_directory:
            self._enqueue("modified", str(event.src_path))

    def on_deleted(self, event: FileSystemEvent) -> None:
        if not event.is_directory:
            self._enqueue("deleted", str(event.src_path))

    def on_moved(self, event: FileMovedEvent) -> None:
        if not event.is_directory:
            self._enqueue("moved", str(event.src_path), str(event.dest_path))


class FileMonitor:
    """Manages the lifecycle of the recursive Watchdog observer on `protected_dir`."""

    def __init__(
        self,
        event_queue: queue.Queue[FileEventRecord],
        protected_dir: Path | None = None,
    ) -> None:
        self.event_queue = event_queue
        self.protected_dir: Path = (
            Path(protected_dir) if protected_dir else config.PROTECTED_DIR
        ).resolve()
        self._lock = threading.Lock()
        self._observer: BaseObserver | None = None
        self._handler = _CanaryWatchdogHandler(self.event_queue)
        self._running = False
        self.fs_type: str = detect_linux_mount_fstype(self.protected_dir)
        self.backend_label: str = "inotify"

    @property
    def is_running(self) -> bool:
        with self._lock:
            return self._running and self._observer is not None and self._observer.is_alive()

    def start(self) -> bool:
        """Start watching `self.protected_dir` recursively."""
        with self._lock:
            if self._running and self._observer is not None and self._observer.is_alive():
                return True

            self.protected_dir.mkdir(parents=True, exist_ok=True)
            self.fs_type = detect_linux_mount_fstype(self.protected_dir)

            if self.fs_type in NON_INOTIFY_FS_TYPES:
                # WSL2 /mnt/* (9p/drvfs) or NFS/CIFS mount: use fast 80ms polling observer
                observer: BaseObserver = PollingObserver(timeout=0.08)
                self.backend_label = f"polling ({self.fs_type} mount fallback)"
            else:
                # Native Linux filesystem (ext4/xfs/btrfs/tmpfs): use kernel inotify
                observer = Observer()
                self.backend_label = f"inotify ({self.fs_type})" if self.fs_type != "unknown" else "native"

            observer.schedule(self._handler, str(self.protected_dir), recursive=True)
            observer.daemon = True
            observer.start()
            self._observer = observer
            self._running = True
            return True

    def stop(self) -> None:
        """Cleanly stop and join the Watchdog observer thread."""
        with self._lock:
            observer = self._observer
            self._observer = None
            self._running = False

        if observer is not None:
            observer.stop()
            observer.join(timeout=3.0)
