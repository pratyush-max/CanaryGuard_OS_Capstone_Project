"""
Shannon Entropy Analyzer (`core/entropy_analyzer.py`)
=====================================================
Calculates the byte-level Shannon entropy of files to provide an additional
corroborating indicator during file-system anomaly detection.

WHAT IS SHANNON ENTROPY?
Introduced by Claude Shannon in 1948, information entropy measures the average
unpredictability (randomness) per byte in a file on a scale from 0.0 to 8.0 bits:

    H(X) = - SUM_{i=0..255} P(x_i) * log2(P(x_i))

- 0.0 bits/byte: Completely uniform bytes (e.g., a file of all 'A's or zeros).
- ~3.5 - 5.0 bits/byte: Plain English text, CSV tables, JSON, source code.
- ~7.2 - 8.0 bits/byte: High byte uniformity—typical of compressed formats
  (.zip, .png, .gz, .mp4) AND encrypted or pseudo-random data.

IMPORTANT LIMITATION:
Because legitimate compressed archives and media files naturally exhibit high
entropy, CanaryGuard NEVER relies on entropy alone to declare ransomware or
freeze a process. Entropy is used strictly as a supporting multi-factor signal.
"""

from __future__ import annotations

import math
import threading
from collections import Counter
from dataclasses import dataclass
from pathlib import Path

import config


@dataclass(frozen=True)
class EntropyResult:
    """Structured result returned by the Shannon entropy analyzer."""

    file_path: str
    entropy: float | None
    sampled_bytes: int
    file_size: int
    is_high_entropy: bool
    category: str
    status: str  # "ok", "empty", "missing", "error"


def calculate_bytes_entropy(data: bytes) -> float:
    """
    Compute Shannon entropy in bits per byte [0.0, 8.0] from a raw byte buffer.
    Returns 0.0 for an empty buffer.
    """
    total = len(data)
    if total == 0:
        return 0.0

    counts = Counter(data)
    entropy = 0.0
    for count in counts.values():
        probability = count / total
        entropy -= probability * math.log2(probability)

    # Guard against tiny floating-point negative zero (-0.0)
    return round(abs(entropy), 4)


def classify_entropy(entropy: float | None, status: str = "ok") -> str:
    """Return a beginner-friendly label explaining the entropy value."""
    if status == "empty":
        return "Empty File (0.00 bits/byte)"
    if entropy is None:
        return "Unavailable (Deleted or Unreadable)"
    if entropy < 1.0:
        return "Very Low / Uniform"
    if entropy < 5.5:
        return "Normal / Structured Text"
    if entropy < config.HIGH_ENTROPY_THRESHOLD:
        return "Moderate / Mixed Data"
    return "High (Compressed or Random/Encrypted-like)"


class EntropyAnalyzer:
    """
    Reads bounded byte samples from files and computes Shannon entropy with an
    in-memory `(mtime_ns, size)` cache to avoid re-reading unchanged files.
    """

    def __init__(
        self,
        max_sample_bytes: int = config.MAX_ENTROPY_SAMPLE_BYTES,
        high_threshold: float = config.HIGH_ENTROPY_THRESHOLD,
        max_cache_entries: int = 512,
    ) -> None:
        self.max_sample_bytes = max(1024, max_sample_bytes)
        self.high_threshold = high_threshold
        self.max_cache_entries = max_cache_entries
        self._lock = threading.Lock()
        self._cache: dict[str, tuple[int, int, EntropyResult]] = {}

    def _read_bounded_sample(self, path: Path, file_size: int) -> bytes:
        """
        Read up to `self.max_sample_bytes`. For large files exceeding the limit,
        sample three evenly spaced slices (beginning, middle, end) so analysis
        stays fast and O(1) in I/O cost regardless of file size.
        """
        with path.open("rb") as fh:
            if file_size <= self.max_sample_bytes:
                return fh.read(self.max_sample_bytes)

            chunk_size = self.max_sample_bytes // 3
            head = fh.read(chunk_size)
            fh.seek(file_size // 2)
            middle = fh.read(chunk_size)
            fh.seek(max(0, file_size - chunk_size))
            tail = fh.read(chunk_size)
            return head + middle + tail

    def analyze_file(self, file_path: str | Path) -> EntropyResult:
        """
        Safely compute the Shannon entropy of `file_path`.
        Handles missing files, empty files, and OS permission errors gracefully.
        """
        path = Path(file_path)
        resolved_str = str(path)

        try:
            if not path.exists() or not path.is_file():
                return EntropyResult(
                    file_path=resolved_str,
                    entropy=None,
                    sampled_bytes=0,
                    file_size=0,
                    is_high_entropy=False,
                    category=classify_entropy(None, "missing"),
                    status="missing",
                )

            stat_info = path.stat()
            file_size = stat_info.st_size
            mtime_ns = stat_info.st_mtime_ns

            if file_size == 0:
                return EntropyResult(
                    file_path=resolved_str,
                    entropy=0.0,
                    sampled_bytes=0,
                    file_size=0,
                    is_high_entropy=False,
                    category=classify_entropy(0.0, "empty"),
                    status="empty",
                )

            with self._lock:
                cached = self._cache.get(resolved_str)
                if cached and cached[0] == mtime_ns and cached[1] == file_size:
                    return cached[2]

            sample = self._read_bounded_sample(path, file_size)
            if len(sample) == 0:
                return EntropyResult(
                    file_path=resolved_str,
                    entropy=0.0,
                    sampled_bytes=0,
                    file_size=0,
                    is_high_entropy=False,
                    category=classify_entropy(0.0, "empty"),
                    status="empty",
                )

            entropy_val = calculate_bytes_entropy(sample)
            is_high = entropy_val >= self.high_threshold
            result = EntropyResult(
                file_path=resolved_str,
                entropy=entropy_val,
                sampled_bytes=len(sample),
                file_size=file_size,
                is_high_entropy=is_high,
                category=classify_entropy(entropy_val, "ok"),
                status="ok",
            )

            with self._lock:
                if len(self._cache) >= self.max_cache_entries:
                    self._cache.clear()
                self._cache[resolved_str] = (mtime_ns, file_size, result)

            return result

        except OSError:
            return EntropyResult(
                file_path=resolved_str,
                entropy=None,
                sampled_bytes=0,
                file_size=0,
                is_high_entropy=False,
                category=classify_entropy(None, "error"),
                status="error",
            )

    def clear_cache(self) -> None:
        """Clear cached entropy values (e.g., when resetting the test folder)."""
        with self._lock:
            self._cache.clear()
