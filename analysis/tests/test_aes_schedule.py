"""Check AES-256 expansion against the published 256-bit key schedule example."""
from __future__ import annotations

from pathlib import Path
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from go127_pipeline.analyst_tools.aes_schedule import expand_aes256_key  # noqa: E402


class AesScheduleTests(unittest.TestCase):
    def test_first_derived_round_for_incrementing_key(self):
        schedule = expand_aes256_key(bytes(range(32)))
        self.assertEqual(len(schedule), 240)
        self.assertEqual(schedule[:32], bytes(range(32)))
        self.assertEqual(schedule[32:48].hex(),
                         "a573c29fa176c498a97fce93a572c09c")


if __name__ == "__main__":
    unittest.main()
