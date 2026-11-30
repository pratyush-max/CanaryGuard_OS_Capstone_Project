"""
Background Event Processor (`core/event_processor.py`)
======================================================
Implements the CONSUMER side of CanaryGuard's Producer-Consumer architecture.

ARCHITECTURE OVERVIEW:
1. `FileMonitor` (Producer) receives Linux `inotify` events and places
   `FileEventRecord` items onto a thread-safe `queue.Queue`.
2. `EventProcessor` (Consumer) runs in a dedicated background `threading.Thread`,
   draining `event_queue` without blocking file-system watchers:
   - Debounces duplicate kernel flush notifications (<50ms on identical path/type).
   - Checks `CanaryManager` for decoy honeyfile tampering.
   - Computes bounded Shannon entropy via `EntropyAnalyzer`.
   - Evaluates multi-factor thresholds via `AnomalyDetector`.
   - Triggers safe `SIGSTOP` process containment via `ProcessManager` if needed.
   - Persists security incidents to SQLite via `DatabaseManager`.
"""

from __future__ import annotations

import queue
import threading
import time
from collections import deque
from pathlib import Path
from typing import Any

import config
from core.anomaly_detector import AnomalyDetector
from core.canary_manager import CanaryManager
from core.entropy_analyzer import EntropyAnalyzer
from core.file_monitor import FileEventRecord
from core.process_manager import ProcessManager
from database.db_manager import DatabaseManager


class EventProcessor:
    """Background worker thread coordinating detection, containment, and logging."""

    def __init__(
        self,
        event_queue: queue.Queue[FileEventRecord],
        db_manager: DatabaseManager,
        canary_manager: CanaryManager,
        entropy_analyzer: EntropyAnalyzer,
        anomaly_detector: AnomalyDetector,
        process_manager: ProcessManager,
        protected_dir: Path | None = None,
    ) -> None:
        self.event_queue = event_queue
        self.db = db_manager
        self.canary_manager = canary_manager
        self.entropy_analyzer = entropy_analyzer
        self.anomaly_detector = anomaly_detector
        self.process_manager = process_manager
        self.protected_dir: Path = (
            Path(protected_dir) if protected_dir else config.PROTECTED_DIR
        ).resolve()

        self._lock = threading.Lock()
        self._stop_event = threading.Event()
        self._worker_thread: threading.Thread | None = None

        # Debounce table: (event_type, file_path) -> last_monotonic_ts
        self._recent_debounce: dict[tuple[str, str], float] = {}

        # Live dashboard ring buffers
        self._recent_events: deque[dict[str, Any]] = deque(maxlen=config.RECENT_EVENTS_LIMIT)
        self._recent_entropy: deque[dict[str, Any]] = deque(maxlen=config.RECENT_ENTROPY_LIMIT)

        # High-level UI state banner & metrics
        self._activity_state: str = "Normal activity"
        self._last_detection_latency_ms: float | None = None
        self._files_modified_in_current_attack: set[str] = set()
        self._files_modified_before_containment: int | None = None
        self._attack_first_event_mono: float | None = None
        self._suppress_events: bool = False

    def set_suppress_events(self, suppress: bool) -> None:
        """
        Temporarily ignore self-generated administrative file writes during
        environment initialization or backup restoration so CanaryGuard does not
        treat its own file restoration as an external attack!
        """
        with self._lock:
            self._suppress_events = suppress
        if suppress:
            self.drain_queue()

    def drain_queue(self) -> None:
        """Discard any pending stale items currently sitting in `event_queue`."""
        while True:
            try:
                self.event_queue.get_nowait()
                self.event_queue.task_done()
            except queue.Empty:
                break

    def start(self) -> None:
        """Start the background consumer worker thread if not already running."""
        with self._lock:
            if self._worker_thread is not None and self._worker_thread.is_alive():
                return
            self._stop_event.clear()
            thread = threading.Thread(
                target=self._run_loop,
                name="CanaryGuard-EventConsumer",
                daemon=True,
            )
            thread.start()
            self._worker_thread = thread

    def stop(self) -> None:
        """Signal the background consumer worker thread to exit cleanly."""
        self._stop_event.set()
        with self._lock:
            thread = self._worker_thread
            self._worker_thread = None
        if thread is not None:
            thread.join(timeout=3.0)

    def reset_telemetry(self) -> None:
        """Clear live buffers and metrics when resetting the test environment."""
        self.drain_queue()
        self.anomaly_detector.reset()
        self.entropy_analyzer.clear_cache()
        with self._lock:
            self._recent_debounce.clear()
            self._recent_events.clear()
            self._recent_entropy.clear()
            self._activity_state = "Normal activity"
            self._last_detection_latency_ms = None
            self._files_modified_in_current_attack.clear()
            self._files_modified_before_containment = None
            self._attack_first_event_mono = None

    def set_activity_state(self, state_label: str) -> None:
        """Update the high-level system status indicator shown on the dashboard."""
        with self._lock:
            self._activity_state = state_label

    def _rel_display_path(self, full_path: str) -> str:
        """Format an absolute path relative to `protected_dir` for clean display."""
        try:
            return Path(full_path).resolve().relative_to(self.protected_dir).as_posix()
        except ValueError:
            return Path(full_path).name

    def _run_loop(self) -> None:
        """Continuous consumer loop pulling events from `self.event_queue`."""
        while not self._stop_event.is_set():
            try:
                record = self.event_queue.get(timeout=0.15)
            except queue.Empty:
                continue

            try:
                self.process_single_event(record)
            finally:
                self.event_queue.task_done()

    def process_single_event(self, record: FileEventRecord) -> dict[str, Any] | None:
        """
        Process one `FileEventRecord` synchronously (called by `_run_loop` and
        directly usable in deterministic unit tests).
        """
        with self._lock:
            if self._suppress_events:
                return None

            # Debounce duplicate modify flushes for the same file within 50ms
            key = (record.event_type, record.file_path)
            prev_ts = self._recent_debounce.get(key)
            if (
                record.event_type == "modified"
                and prev_ts is not None
                and (record.monotonic_ts - prev_ts) < config.EVENT_DEBOUNCE_SECONDS
            ):
                return None
            self._recent_debounce[key] = record.monotonic_ts
            if len(self._recent_debounce) > 2000:
                self._recent_debounce.clear()

        # 1. Check whether source or destination path is a registered canary file
        src_is_canary = self.canary_manager.is_canary_path(record.file_path)
        dst_is_canary = (
            self.canary_manager.is_canary_path(record.dest_path)
            if record.dest_path
            else False
        )
        is_canary = src_is_canary or dst_is_canary
        if src_is_canary:
            self.canary_manager.record_canary_event(record.file_path, record.event_type)
        if dst_is_canary and record.dest_path:
            self.canary_manager.record_canary_event(record.dest_path, record.event_type)

        # 2. Calculate Shannon entropy if the target file exists on disk
        target_for_entropy = (
            record.dest_path
            if (record.event_type == "moved" and record.dest_path)
            else record.file_path
        )
        entropy_val: float | None = None
        entropy_category = "N/A (Deleted)"
        if record.event_type in ("created", "modified", "moved"):
            ent_res = self.entropy_analyzer.analyze_file(target_for_entropy)
            entropy_val = ent_res.entropy
            entropy_category = ent_res.category

        # 3. Track wave start & modified count for accurate detection latency measurement
        with self._lock:
            if self._attack_first_event_mono is None or (
                record.monotonic_ts - self._attack_first_event_mono > config.BURST_WINDOW_SECONDS
                and self._activity_state == "Normal activity"
            ):
                self._attack_first_event_mono = record.monotonic_ts
                self._files_modified_in_current_attack.clear()
            self._files_modified_in_current_attack.add(record.file_path)

        # 4. Run multi-factor anomaly evaluation
        decision = self.anomaly_detector.evaluate_event(
            event_type=record.event_type,
            file_path=record.file_path,
            monotonic_ts=record.monotonic_ts,
            is_canary=is_canary,
            entropy=entropy_val,
        )

        rel_name = self._rel_display_path(record.file_path)
        if record.event_type == "moved" and record.dest_path:
            rel_name = f"{rel_name} -> {self._rel_display_path(record.dest_path)}"

        # 5. Handle suspicious verdict: containment + SQLite incident logging
        containment_info: dict[str, Any] | None = None
        if decision.is_suspicious:
            containment_info = self.process_manager.attribute_and_contain_if_tracked()
            now_mono = time.monotonic()

            with self._lock:
                if self._last_detection_latency_ms is None and self._attack_first_event_mono is not None:
                    self._last_detection_latency_ms = round(
                        (now_mono - self._attack_first_event_mono) * 1000.0, 2
                    )
                if self._files_modified_before_containment is None:
                    self._files_modified_before_containment = len(
                        self._files_modified_in_current_attack
                    )

                if containment_info["containment_status"].startswith("Paused"):
                    self._activity_state = "Process paused"
                else:
                    self._activity_state = "Suspicious activity"

            if decision.should_log_incident:
                self.db.log_incident(
                    event_type=record.event_type,
                    file_path=rel_name,
                    severity=decision.severity,
                    detection_reason=decision.formatted_reason,
                    process_pid=containment_info["pid"],
                    process_name=containment_info["process_name"],
                    attribution_type=containment_info["attribution_type"],
                    entropy=entropy_val,
                    containment_status=containment_info["containment_status"],
                    recovery_status="Pending Recovery",
                )

        # 6. Record recent events & entropy readings for real-time dashboard display
        event_summary = {
            "timestamp": record.timestamp_str,
            "event_type": record.event_type,
            "file_path": rel_name,
            "is_canary": is_canary,
            "entropy": entropy_val,
            "entropy_category": entropy_category,
            "severity": decision.severity,
            "reason": decision.formatted_reason,
        }

        with self._lock:
            self._recent_events.appendleft(event_summary)
            if entropy_val is not None:
                self._recent_entropy.appendleft(
                    {
                        "timestamp": record.timestamp_str,
                        "file_path": rel_name,
                        "entropy": entropy_val,
                        "category": entropy_category,
                        "is_high": entropy_val >= config.HIGH_ENTROPY_THRESHOLD,
                    }
                )

        return event_summary

    def get_live_telemetry(self) -> dict[str, Any]:
        """Return thread-safe snapshot of recent events, entropy, and metrics."""
        with self._lock:
            return {
                "activity_state": self._activity_state,
                "recent_events": list(self._recent_events)[:50],
                "recent_entropy": list(self._recent_entropy)[:25],
                "detection_latency_ms": self._last_detection_latency_ms,
                "files_modified_before_containment": self._files_modified_before_containment,
                "queue_depth": self.event_queue.qsize(),
            }
