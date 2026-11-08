"""Format carving tests cover true bytes, malformed bytes and scan limits."""
from __future__ import annotations

from pathlib import Path
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from go127_pipeline.indexing.carving import index_carved_formats  # noqa: E402


class BytesCore:
    def __init__(self, data: bytes, *, flags: int = 4, va: int = 0x10000):
        self.data = data
        self.loads = [{"va": va, "offset": 0, "filesz": len(data),
                       "flags": flags}]

    def read_offset(self, offset: int, length: int) -> bytes:
        return self.data[offset:offset + length]

    def loc(self, *, va: int, length: int, raw: bytes, kind: str) -> dict:
        return {"va": va, "file_offset": va - self.loads[0]["va"],
                "length": length, "kind": kind}


class CarvingTests(unittest.TestCase):
    def test_formats_have_individual_byte_locations(self):
        data = (b"https://example.org/path?x=1\x00"
                b"203.0.113.17:443\x00"
                b"api.example.net\x00"
                b"-----BEGIN TEST KEY-----\nYWJj\n-----END TEST KEY-----")
        result = index_carved_formats(BytesCore(data))
        self.assertEqual(result["status"], "complete")
        by_kind = {kind: [r for r in result["rows"] if r["kind"] == kind]
                   for kind in ("url", "ip_port", "domain", "pem")}
        self.assertEqual(by_kind["url"][0]["value_preview"],
                         "https://example.org/path?x=1")
        self.assertEqual(by_kind["ip_port"][0]["value_preview"],
                         "203.0.113.17:443")
        self.assertTrue(by_kind["domain"])
        self.assertEqual(by_kind["pem"][0]["value_preview"], "TEST KEY")
        self.assertEqual(by_kind["pem"][0]["evidence"]["file_offset"],
                         data.index(b"-----BEGIN"))

    def test_invalid_formats_and_missing_envelope_not_asserted(self):
        data = b"999.0.113.17:99999\x00-----BEGIN TEST-----\nYWJj\n"
        result = index_carved_formats(BytesCore(data))
        self.assertFalse([r for r in result["rows"] if r["kind"] in
                          ("ip_port", "pem")])

    def test_limit_and_unreadable_mapping_are_explicit(self):
        raw = b"z" * 200 + b"https://example.org/x"
        limited = index_carved_formats(BytesCore(raw), scan_budget_bytes=100)
        self.assertEqual(limited["status"], "partial")
        self.assertEqual(limited["stop_reason"], "scan_budget_reached")
        unreadable = index_carved_formats(BytesCore(raw, flags=0))
        self.assertEqual(unreadable["rows"], [])

    def test_token_across_chunks(self):
        data = b"X" * 69989 + b"\x00https://different.example.org/path\x00"
        result = index_carved_formats(BytesCore(data), chunk_bytes=70000)
        self.assertEqual(len([r for r in result["rows"] if r["kind"] == "url"]), 1)

    def test_noisy_domains_do_not_hide_later_url(self):
        data = (b"a.example " * 1000) + b"\x00https://real.example/path\x00"
        result = index_carved_formats(
            BytesCore(data), max_per_kind={"domain": 2, "url": 10,
                                           "ip_port": 10, "pem": 10})
        self.assertEqual(result["status"], "partial")
        self.assertIn("domain", result["truncated_kinds"])
        self.assertEqual(result["bytes_scanned"], len(data))
        self.assertEqual(len([r for r in result["rows"] if r["kind"] == "url"]), 1)


if __name__ == "__main__":
    unittest.main()
