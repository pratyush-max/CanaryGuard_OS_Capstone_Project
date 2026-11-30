"""
Multi-Factor Anomaly Detector (`core/anomaly_detector.py`)
==========================================================
Evaluates file-system events using an explainable, configurable sliding-window
detection model combining four signals:

1. Canary File Activity (modifications, deletions, or renames on decoy files).
2. Burst Volume (distinct files modified/deleted/moved within a time window).
3. Modification Frequency (events per second across multiple distinct files).
4. Shannon Entropy Indicator (corroborating factor ONLY—never triggers critical
   alerts or process containment on its own, preventing false alarms when users
   save legitimate compressed `.zip` or `.png` files).
"""

from __future__ import annotations

import threading
from collections import deque
from dataclasses import dataclass, field
from pathlib import Path

import config


@dataclass
class WindowEntry:
    """Single event stored inside the detector's sliding time window."""

    monotonic_ts: float
    event_type: str
    file_path: str
    is_canary: bool
    is_high_entropy: bool
    entropy: float | None


@dataclass
class DetectionDecision:
    """Explainable verdict produced for each processed file-system event."""

    is_suspicious: bool
    should_log_incident: bool
    should_contain_process: bool
    severity: str  # "NORMAL", "INFO", "HIGH", "CRITICAL"
    reasons: list[str] = field(default_factory=list)
    distinct_files_in_window: int = 0
    modification_rate_per_sec: float = 0.0
    canary_hit: bool = False
    note: str = ""

    @property
    def formatted_reason(self) -> str:
        return " | ".join(self.reasons) if self.reasons else self.note or "Normal file activity."


class AnomalyDetector:
    """Thread-safe sliding-window multi-factor anomaly detector."""

    def __init__(
        self,
        burst_window_seconds: float = config.BURST_WINDOW_SECONDS,
        burst_file_threshold: int = config.BURST_FILE_THRESHOLD,
        rapid_rate_threshold: float = config.RAPID_RATE_THRESHOLD,
        rapid_min_distinct_files: int = config.RAPID_MIN_DISTINCT_FILES,
        high_entropy_threshold: float = config.HIGH_ENTROPY_THRESHOLD,
        incident_cooldown_seconds: float = config.INCIDENT_COOLDOWN_SECONDS,
    ) -> None:
        self.burst_window_seconds = burst_window_seconds
        self.burst_file_threshold = burst_file_threshold
        self.rapid_rate_threshold = rapid_rate_threshold
        self.rapid_min_distinct_files = rapid_min_distinct_files
        self.high_entropy_threshold = high_entropy_threshold
        self.incident_cooldown_seconds = incident_cooldown_seconds

        self._lock = threading.Lock()
        self._window: deque[WindowEntry] = deque()
        self._last_burst_incident_ts: float = -9999.0
        self._first_event_in_wave_ts: float | None = None

    def reset(self) -> None:
        """Clear sliding window state (called on environment reset or re-arm)."""
        with self._lock:
            self._window.clear()
            self._last_burst_incident_ts = -9999.0
            self._first_event_in_wave_ts = None

    def evaluate_event(
        self,
        event_type: str,
        file_path: str,
        monotonic_ts: float,
        is_canary: bool,
        entropy: float | None,
    ) -> DetectionDecision:
        """
        Evaluate a single file-system event against all configured detection rules
        and return an explainable `DetectionDecision`.
        """
        is_high_ent = (
            entropy is not None and entropy >= self.high_entropy_threshold
        )

        with self._lock:
            # Evict events older than the sliding burst window
            cutoff = monotonic_ts - self.burst_window_seconds
            while self._window and self._window[0].monotonic_ts < cutoff:
                self._window.popleft()

            if not self._window:
                self._first_event_in_wave_ts = monotonic_ts

            entry = WindowEntry(
                monotonic_ts=monotonic_ts,
                event_type=event_type,
                file_path=file_path,
                is_canary=is_canary,
                is_high_entropy=is_high_ent,
                entropy=entropy,
            )
            self._window.append(entry)

            distinct_files = {e.file_path for e in self._window}
            distinct_count = len(distinct_files)
            high_entropy_files = {e.file_path for e in self._window if e.is_high_entropy}
            canary_files_in_window = {e.file_path for e in self._window if e.is_canary}

            span = max(0.05, monotonic_ts - self._window[0].monotonic_ts)
            rate = round(len(self._window) / span, 2) if len(self._window) > 1 else 1.0

            reasons: list[str] = []
            primary_triggered = False
            severity = "NORMAL"

            # Factor 1: Canary file touched (Immediate Critical Signal)
            if is_canary:
                primary_triggered = True
                severity = "CRITICAL"
                fname = Path(file_path).name
                action_verb = {
                    "modified": "modified",
                    "deleted": "deleted",
                    "moved": "renamed/moved",
                    "created": "overwritten/created",
                }.get(event_type, "accessed")
                reasons.append(
                    f"A canary decoy file was {action_verb} ('{fname}')."
                )

            # Factor 2: Burst of distinct files within the sliding time window
            if distinct_count >= self.burst_file_threshold:
                primary_triggered = True
                severity = "CRITICAL"
                elapsed = round(monotonic_ts - self._window[0].monotonic_ts, 2)
                reasons.append(
                    f"{distinct_count} files modified within {max(elapsed, 0.01):.2f} seconds "
                    f"(threshold: {self.burst_file_threshold} files in {self.burst_window_seconds:.1f}s)."
                )

            # Factor 3: Rapid modification frequency across multiple distinct files
            if (
                distinct_count >= self.rapid_min_distinct_files
                and rate >= self.rapid_rate_threshold
            ):
                primary_triggered = True
                if severity != "CRITICAL":
                    severity = "HIGH"
                reasons.append(
                    f"High file modification frequency: {rate:.1f} events/sec across {distinct_count} files."
                )

            # Factor 4: High Entropy (Supporting Factor ONLY — never triggers alone!)
            if primary_triggered:
                if is_high_ent and entropy is not None:
                    reasons.append(
                        f"The modified file has unusually high entropy ({entropy:.2f}/8.00 bits/byte)."
                    )
                elif len(high_entropy_files) >= config.MIN_HIGH_ENTROPY_FILES_FOR_FACTOR:
                    reasons.append(
                        f"{len(high_entropy_files)} modified files in window show high entropy (>={self.high_entropy_threshold} bits/byte)."
                    )
                if not is_canary and len(canary_files_in_window) > 0:
                    reasons.append(
                        f"{len(canary_files_in_window)} canary file(s) also touched during this burst."
                    )

                # Decide whether to emit a new SQLite incident row (always log canary hits;
                # apply a short cooldown for consecutive burst events in the same wave)
                should_log = False
                if is_canary:
                    should_log = True
                    self._last_burst_incident_ts = monotonic_ts
                elif (monotonic_ts - self._last_burst_incident_ts) >= self.incident_cooldown_seconds:
                    should_log = True
                    self._last_burst_incident_ts = monotonic_ts

                return DetectionDecision(
                    is_suspicious=True,
                    should_log_incident=should_log,
                    should_contain_process=True,
                    severity=severity,
                    reasons=reasons,
                    distinct_files_in_window=distinct_count,
                    modification_rate_per_sec=rate,
                    canary_hit=is_canary,
                )

            # Non-suspicious event: check if high entropy appeared alone
            if is_high_ent and entropy is not None:
                return DetectionDecision(
                    is_suspicious=False,
                    should_log_incident=False,
                    should_contain_process=False,
                    severity="INFO",
                    reasons=[],
                    distinct_files_in_window=distinct_count,
                    modification_rate_per_sec=rate,
                    canary_hit=False,
                    note=(
                        f"High entropy observed ({entropy:.2f} bits/byte) on a single file without "
                        "burst or canary activity — ignored to avoid false positives on compressed data."
                    ),
                )

            return DetectionDecision(
                is_suspicious=False,
                should_log_incident=False,
                should_contain_process=False,
                severity="NORMAL",
                reasons=[],
                distinct_files_in_window=distinct_count,
                modification_rate_per_sec=rate,
                canary_hit=False,
                note="Normal single-file activity.",
            )
