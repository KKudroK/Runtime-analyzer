"""Swiss-map and hchan decoding under several layouts and failure modes."""
from __future__ import annotations

from pathlib import Path
import struct
import sys
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from go127_pipeline.analyst_tools import containers


PROFILE = {"runtime_private_profile_id": containers.PROFILE_ID,
           "runtime_private_layout_status": containers.LAYOUT_STATUS}
KEY = {"name": "int64", "kind": "int64", "value_size": 8}
ELEM = {"name": "int64", "kind": "int64", "value_size": 8}


class MemoryCore:
    def __init__(self):
        self.chunks = {}

    def put(self, address: int, data: bytes):
        self.chunks[address] = data

    def is_stored(self, address: int, size: int) -> bool:
        return any(start <= address and address + size <= start + len(raw)
                   for start, raw in self.chunks.items())

    def va(self, address: int, size: int) -> bytes:
        for start, raw in self.chunks.items():
            if start <= address and address + size <= start + len(raw):
                return raw[address-start:address-start+size]
        raise ValueError("missing memory bytes")

    def loc(self, *, va: int, length: int, raw: bytes | None = None, kind: str):
        return {"va": va, "file_offset": va + 0x100, "length": length,
                "kind": kind}


def map_layout(*, indirect_key=False, indirect_elem=False):
    return {"type": {"name": "map[int64]int64"}, "key": KEY, "elem": ELEM,
            "group": {"value_size": 136}, "group_size": 136,
            "keys_off": 8, "key_stride": 16,
            "elems_off": 16, "elem_stride": 16,
            "indirect_key": indirect_key, "indirect_elem": indirect_elem,
            "locations": []}


def group(pairs: dict[int, tuple[int, int]]) -> bytes:
    data = bytearray([0x80] * 8 + [0] * 128)
    for slot, (key, value) in pairs.items():
        data[slot] = 0x7F
        struct.pack_into("<Q", data, 8 + slot * 16, key)
        struct.pack_into("<Q", data, 16 + slot * 16, value)
    return bytes(data)


def map_header(used: int, directory_va: int, directory_len: int,
               global_depth: int = 0) -> bytes:
    data = bytearray(48)
    struct.pack_into("<4Q", data, 0, used, 0xFEDCBA, directory_va, directory_len)
    struct.pack_into("<3B", data, 32, global_depth, 64-global_depth, 0)
    return bytes(data)


def channel_header(*, qcount: int, capacity: int, buf: int,
                   elem_type: int, elem_size: int, sendx: int, recvx: int) -> bytes:
    data = bytearray(104)
    struct.pack_into("<3Q", data, 0, qcount, capacity, buf)
    struct.pack_into("<H", data, 24, elem_size)
    struct.pack_into("<Q", data, 40, elem_type)
    struct.pack_into("<2Q", data, 48, sendx, recvx)
    return bytes(data)


class MapTests(unittest.TestCase):
    def test_maptype_reads_target_offsets_and_strides(self):
        core = MemoryCore()
        raw = bytearray(136)
        struct.pack_into("<10QI", raw, 48,
                         0x9100, 0x9200, 0x9300, 0x9400,
                         136, 8, 16, 16, 16, 8, 0)
        core.put(0x9000, bytes(raw))
        descriptors = {
            0x9000: {"kind": "map", "name": "map[int64]int64", "evidence": []},
            0x9100: KEY, 0x9200: ELEM,
            0x9300: {"kind": "struct", "name": "group", "value_size": 136},
        }
        with patch.object(containers, "_type", side_effect=lambda _c, _m, a: descriptors[a]):
            layout = containers._map_layout(core, {}, 0x9000)
        self.assertEqual((layout["group_size"], layout["keys_off"],
                          layout["elem_stride"]), (136, 8, 16))

    def test_small_map_multiple_slots(self):
        core = MemoryCore()
        core.put(0x1000, map_header(2, 0x2000, 0))
        core.put(0x2000, group({0: (11, 111), 5: (22, 222)}))
        with patch.object(containers, "_map_layout", return_value=map_layout()):
            result = containers.decode_map(core, {}, PROFILE, 0x9000, 0x1000)
        self.assertEqual(result["status"], "decoded_snapshot_entries")
        self.assertEqual([(x["key"]["value"], x["elem"]["value"])
                          for x in result["entries"]], [(11, 111), (22, 222)])

    def test_multi_table_directory_and_duplicate_directory_pointer(self):
        core = MemoryCore()
        core.put(0x1000, map_header(3, 0x3000, 2, 1))
        core.put(0x3000, struct.pack("<2Q", 0x4000, 0x5000))
        for address, used, index, data in ((0x4000, 1, 0, 0x6000),
                                           (0x5000, 2, 1, 0x7000)):
            header = bytearray(32)
            struct.pack_into("<3H", header, 0, used, 8, 2)
            header[6] = 1
            struct.pack_into("<q", header, 8, index)
            struct.pack_into("<2Q", header, 16, data, 0)
            core.put(address, bytes(header))
        core.put(0x6000, group({0: (1, 10)}))
        core.put(0x7000, group({1: (2, 20), 7: (3, 30)}))
        with patch.object(containers, "_map_layout", return_value=map_layout()):
            result = containers.decode_map(core, {}, PROFILE, 0x9000, 0x1000)
        self.assertEqual(result["status"], "decoded_snapshot_entries")
        self.assertEqual(len(result["entries"]), 3)
        self.assertEqual(len(result["table_meta"]), 2)

    def test_count_disagreement_fails_closed(self):
        core = MemoryCore()
        core.put(0x1000, map_header(2, 0x2000, 0))
        core.put(0x2000, group({0: (11, 111)}))
        with patch.object(containers, "_map_layout", return_value=map_layout()):
            result = containers.decode_map(core, {}, PROFILE, 0x9000, 0x1000)
        self.assertEqual(result["status"], "unconfirmed")
        self.assertEqual(result["entries"], [])

    def test_deleted_slot_bytes_are_not_live_entries(self):
        core = MemoryCore()
        core.put(0x1000, map_header(1, 0x3000, 1, 0))
        core.put(0x3000, struct.pack("<Q", 0x4000))
        table = bytearray(32)
        struct.pack_into("<3H", table, 0, 1, 8, 2)
        struct.pack_into("<q", table, 8, 0)
        struct.pack_into("<2Q", table, 16, 0x2000, 0)
        core.put(0x4000, bytes(table))
        raw = bytearray(group({0: (11, 111), 3: (999, 9999)}))
        raw[3] = 0xFE  # Swiss tombstone: old slot bytes remain present.
        core.put(0x2000, bytes(raw))
        with patch.object(containers, "_map_layout", return_value=map_layout()):
            result = containers.decode_map(core, {}, PROFILE, 0x9000, 0x1000)
        self.assertEqual(result["status"], "decoded_snapshot_entries")
        self.assertEqual(len(result["entries"]), 1)
        self.assertEqual(result["entries"][0]["key"]["value"], 11)

    def test_indirect_key_follows_exact_pointer(self):
        core = MemoryCore()
        core.put(0x1000, map_header(1, 0x2000, 0))
        core.put(0x2000, group({2: (0x8000, 99)}))
        core.put(0x8000, struct.pack("<q", -123))
        with patch.object(containers, "_map_layout",
                          return_value=map_layout(indirect_key=True)):
            result = containers.decode_map(core, {}, PROFILE, 0x9000, 0x1000)
        self.assertEqual(result["entries"][0]["key"]["value"], -123)
        self.assertEqual(result["entries"][0]["elem"]["value"], 99)

    def test_zero_sized_value_has_no_fabricated_bytes(self):
        core = MemoryCore()
        core.put(0x1000, map_header(1, 0x2000, 0))
        core.put(0x2000, group({2: (55, 0)}))
        layout = map_layout()
        layout["elem"] = {"name": "struct {}", "kind": "struct", "value_size": 0}
        layout["elem_stride"] = 0
        with patch.object(containers, "_map_layout", return_value=layout):
            result = containers.decode_map(core, {}, PROFILE, 0x9000, 0x1000)
        self.assertEqual(result["status"], "decoded_snapshot_entries")
        self.assertEqual(result["entries"][0]["elem"]["status"], "zero_sized_value")

    def test_unvalidated_private_profile_does_not_decode(self):
        core = MemoryCore()
        core.put(0x1000, map_header(1, 0x2000, 0))
        core.put(0x2000, group({0: (11, 111)}))
        with patch.object(containers, "_map_layout", return_value=map_layout()):
            result = containers.decode_map(core, {}, {}, 0x9000, 0x1000)
        self.assertEqual(result["status"], "unconfirmed")


class ChannelTests(unittest.TestCase):
    def _types(self, _core, _module, va):
        if va == 0x9000:
            return {"kind": "chan", "name": "chan int64", "evidence": []}
        if va == 0x9100:
            return ELEM
        raise ValueError("unexpected type")

    def test_ring_wrap_preserves_queue_order(self):
        core = MemoryCore()
        core.put(0x9000+48, struct.pack("<Q", 0x9100))
        core.put(0x1000, channel_header(qcount=2, capacity=4, buf=0x5000,
                                        elem_type=0x9100, elem_size=8,
                                        sendx=1, recvx=3))
        core.put(0x5000, struct.pack("<4q", 22, 0, 0, 11))
        with patch.object(containers, "_type", side_effect=self._types):
            result = containers.decode_channel(core, {}, PROFILE, 0x9000, 0x1000)
        self.assertEqual(result["status"], "decoded_snapshot_queue")
        self.assertEqual([r["value"]["value"] for r in result["queued_elements"]],
                         [11, 22])

    def test_missing_queued_bytes_fails_closed(self):
        core = MemoryCore()
        core.put(0x9000+48, struct.pack("<Q", 0x9100))
        core.put(0x1000, channel_header(qcount=1, capacity=2, buf=0x5000,
                                        elem_type=0x9100, elem_size=8,
                                        sendx=1, recvx=0))
        with patch.object(containers, "_type", side_effect=self._types):
            result = containers.decode_channel(core, {}, PROFILE, 0x9000, 0x1000)
        self.assertEqual(result["status"], "unconfirmed")
        self.assertEqual(result["queued_elements"], [])


if __name__ == "__main__":
    unittest.main()
