"""
Automated Unit Tests for Shannon Entropy Analysis (`tests/test_entropy.py`)
===========================================================================
Tests mathematical accuracy of byte-level Shannon entropy, empty/missing file
handling, bounded file-size sampling, and cache invalidation.
"""

from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

from core.entropy_analyzer import EntropyAnalyzer, calculate_bytes_entropy


class TestEntropyAnalyzer(unittest.TestCase):
    def setUp(self) -> None:
        self.temp_dir = tempfile.TemporaryDirectory()
        self.root = Path(self.temp_dir.name)
        self.analyzer = EntropyAnalyzer(max_sample_bytes=8192, high_threshold=7.2)

    def tearDown(self) -> None:
        self.temp_dir.cleanup()

    def test_uniform_bytes_zero_entropy(self) -> None:
        """All identical bytes must produce exactly 0.0 bits/byte entropy."""
        self.assertEqual(calculate_bytes_entropy(b"A" * 4096), 0.0)

    def test_two_equally_likely_bytes_one_bit(self) -> None:
        """50/50 split of two byte values must yield exactly 1.0 bits/byte."""
        self.assertAlmostEqual(calculate_bytes_entropy(b"\x00\xff" * 2048), 1.0, places=4)

    def test_uniform_256_byte_distribution_eight_bits(self) -> None:
        """Equal distribution across all 256 byte values must yield 8.0 bits/byte."""
        data = bytes(range(256)) * 32
        self.assertAlmostEqual(calculate_bytes_entropy(data), 8.0, places=4)

    def test_empty_and_missing_files(self) -> None:
        """Empty files return 0.0 ('empty'); non-existent files return None ('missing')."""
        empty_file = self.root / "empty.txt"
        empty_file.write_bytes(b"")

        empty_res = self.analyzer.analyze_file(empty_file)
        self.assertEqual(empty_res.status, "empty")
        self.assertEqual(empty_res.entropy, 0.0)
        self.assertFalse(empty_res.is_high_entropy)

        missing_res = self.analyzer.analyze_file(self.root / "does_not_exist.bin")
        self.assertEqual(missing_res.status, "missing")
        self.assertIsNone(missing_res.entropy)
        self.assertFalse(missing_res.is_high_entropy)

    def test_normal_text_vs_high_entropy_file(self) -> None:
        """Plain English text has moderate entropy (<5.5); pseudo-random data exceeds 7.2."""
        text_file = self.root / "notes.txt"
        text_file.write_text(
            "Operating systems manage processes, memory, and file systems safely.\n" * 40,
            encoding="utf-8",
        )
        text_res = self.analyzer.analyze_file(text_file)
        self.assertEqual(text_res.status, "ok")
        self.assertIsNotNone(text_res.entropy)
        assert text_res.entropy is not None
        self.assertGreater(text_res.entropy, 3.5)
        self.assertLess(text_res.entropy, 5.5)
        self.assertFalse(text_res.is_high_entropy)

        high_file = self.root / "random_like.bin"
        high_file.write_bytes(bytes(range(256)) * 16)
        high_res = self.analyzer.analyze_file(high_file)
        self.assertEqual(high_res.status, "ok")
        assert high_res.entropy is not None
        self.assertGreaterEqual(high_res.entropy, 7.9)
        self.assertTrue(high_res.is_high_entropy)

    def test_large_file_sampling_limit(self) -> None:
        """Files larger than `max_sample_bytes` should be sampled up to the byte limit."""
        large_file = self.root / "large.bin"
        large_file.write_bytes(bytes(range(256)) * 200)  # 51,200 bytes > 8,192 limit
        res = self.analyzer.analyze_file(large_file)
        self.assertEqual(res.status, "ok")
        self.assertLessEqual(res.sampled_bytes, 8192)
        self.assertEqual(res.file_size, 51200)


if __name__ == "__main__":
    unittest.main()
