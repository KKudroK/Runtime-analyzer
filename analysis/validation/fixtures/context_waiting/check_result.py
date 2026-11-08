"""Check the controlled PodDump report against its original Core bytes.

This fixture intentionally checks both decoded values and the evidence path:
method frame -> typed receiver -> Client fields -> map/channel values.  It does
not claim that the Core proves delivery, GC allocation state, or past calls.
"""
from __future__ import annotations

import argparse
import json
from pathlib import Path


def at(core: bytes, location: dict, expected: bytes) -> None:
    offset = location["file_offset"]
    assert core[offset:offset + len(expected)] == expected, (offset, expected)


def check(report: dict, core: bytes) -> dict:
    assert report["summary"]["typed_method_receiver_candidates"] == 2
    extension = report["method_receiver_extension"]
    rows = extension["method_receivers"]["receivers"]
    by_method = {row["function"]: row for row in rows}
    assert set(by_method) == {"main.(*Client).Handle", "os.(*File).Read"}
    client = by_method["main.(*Client).Handle"]
    assert client["goid"] == 7
    assert client["receiver_pointer_type"] == "*main.Client"
    assert client["object"]["object_va"] == client["receiver_object_va"]
    fields = {field["name"]: field for field in client["object"]["fields"]}
    assert set(fields) == {"File", "Token", "Values", "Buffered"}

    token = fields["Token"]["value"]["backing"]
    expected_token = b"MEMORY-CONTEXT-TOKEN-8VQ4"
    assert token["utf8_preview"] == expected_token.decode()
    at(core, token["location"], expected_token)

    containers = {item["field_name"]: item
                  for item in extension["containers"]["containers"]}
    mapping = containers["Values"]
    assert mapping["kind"] == "map" and mapping["used"] == 2
    decoded_map = {}
    for item in mapping["entries"]:
        key = item["key"]["backing"]["utf8_preview"]
        value = item["elem"]["value"]
        at(core, item["key"]["backing"]["location"], key.encode())
        at(core, item["elem"]["value_location"], value.to_bytes(8, "little"))
        decoded_map[key] = value
    assert decoded_map == {"alpha": 17, "beta": 29}

    channel = containers["Buffered"]
    assert channel["kind"] == "chan"
    assert (channel["qcount"], channel["capacity"]) == (2, 4)
    queued = []
    for item in channel["queued_elements"]:
        value = item["value"]["value"]["utf8_preview"]
        at(core, item["value"]["value_location"], value.encode())
        queued.append(value)
    assert queued == ["BUF-A001", "BUF-B002"]

    waits = {row["goid"]: row for row in
             report["extended_core_analysis"]["wait_objects"]["waits"]}
    sender = waits[8]
    assert sender["status"] == "validated_wait_queue"
    pending = sender["sudogs"][0]["pending_element"]
    assert pending["typed_value"]["value"]["utf8_preview"] == "WAIT-001"
    at(core, pending["location"], b"WAIT-001")
    assert waits[9]["status"] == "validated_wait_queue"
    assert waits[10]["status"] == "validated_select_wait_set"
    assert waits[11]["status"] == "validated_sleep_timer_state"

    graph = extension["linked_graph"]
    assert graph["counts"]["goroutine_roots"] >= 1
    return {"status": "pass", "method_receivers": len(rows),
            "client_goid": client["goid"], "token": token["utf8_preview"],
            "map": decoded_map, "buffered_channel": queued,
            "pending_send": "WAIT-001", "graph": graph["counts"]}


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--report", required=True, type=Path)
    parser.add_argument("--core", required=True, type=Path)
    args = parser.parse_args()
    report = json.loads(args.report.read_text(encoding="utf-8"))
    with args.core.open("rb") as handle:
        core = handle.read()
    print(json.dumps(check(report, core), ensure_ascii=False, indent=2))


if __name__ == "__main__":
    main()
