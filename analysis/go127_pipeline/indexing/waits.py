"""Bounded Go 1.27.3 channel/select/sleep-timer snapshot evidence.

The g→sudog and hchan queue→sudog links must agree.  A select wait set also
requires every case's sudog.isSelect and g.selectDone==0; the waiting-list
order is *channel lock order*, never source case order.  Sleep deadlines are
validated against g.sleepWhen, timer.when, timer.arg and runtime.goroutineReady.
None of these captured bytes establishes a prior send, a future timer fire,
or a successfully selected case.  Private offsets are gated to the tested
Go 1.27.3 baseline.  Sources: runtime/runtime2.go, chan.go, select.go,
time.go in the bundled Go 1.27.3 source tree.
"""
from __future__ import annotations

import struct
from ..analyst_tools.objects import ObjectDecodeError, _read_value, _type
from ..profile import G, SUDOG, HCHAN, TIMER, private_layout_eligible


def _word(core, address: int) -> int | None:
    if address < 0 or not core.is_stored(address, 8):
        return None
    return struct.unpack("<Q", core.va(address, 8))[0]


def _timer_state(core, recovery: dict, timer_va: int, *,
                 expected_arg_data: int, kind: str,
                 expected_when: int | None = None) -> dict:
    """Decode one *anchored* timer; no timer-heap search or wall-clock claim."""
    if not core.is_stored(timer_va, TIMER["header_bytes"]):
        return {"status": "evidence_missing", "timer_va": timer_va,
                "reason": "timer header bytes missing"}
    raw = core.va(timer_va, TIMER["header_bytes"])
    state, astate = raw[TIMER["state"]], raw[TIMER["astate"]]
    is_chan, is_fake = raw[TIMER["is_chan"]], raw[TIMER["is_fake"]]
    blocked = struct.unpack_from("<I", raw, TIMER["blocked"])[0]
    when = struct.unpack_from("<q", raw, TIMER["when"])[0]
    period = struct.unpack_from("<q", raw, TIMER["period"])[0]
    funcval = struct.unpack_from("<Q", raw, TIMER["funcval"])[0]
    arg_type = struct.unpack_from("<Q", raw, TIMER["arg_type"])[0]
    arg_data = struct.unpack_from("<Q", raw, TIMER["arg_data"])[0]
    ts = struct.unpack_from("<Q", raw, TIMER["ts"])[0]
    function_pc = _word(core, funcval) if funcval else None
    indexed = {f["entry"]: f["name"] for f in recovery.get("functions", ())}
    function = indexed.get(function_pc)
    type_ranges = [m.get("layout", {}).get("all_type_data_range")
                   for m in recovery.get("modules", ())]
    type_plausible = any(isinstance(span, (tuple, list)) and len(span) == 2 and
                         span[0] <= arg_type < span[1] and arg_type % 8 == 0
                         for span in type_ranges)
    problems = []
    if state & ~7 or astate & ~7 or is_chan not in (0, 1) or is_fake not in (0, 1):
        problems.append("timer state/boolean fields implausible")
    if (state & 6 and not state & 1) or (state & 1 and ts == 0):
        problems.append("timer heap state and timer-set pointer disagree")
    if when < 0 or period < 0:
        problems.append("timer when/period negative")
    if is_chan != (1 if kind == "channel" else 0):
        problems.append("timer.isChan disagrees with anchored owner")
    if arg_data != expected_arg_data:
        problems.append("timer.arg data does not point back to owner")
    if not type_plausible:
        problems.append("timer.arg type not in indexed module type range")
    if function is None:
        problems.append("timer function target not in validated function index")
    if kind == "sleep":
        if function != "runtime.goroutineReady":
            problems.append("sleep timer callback is not runtime.goroutineReady")
        if period != 0:
            problems.append("sleep timer period is not zero")
        if expected_when is None or when != expected_when or when <= 0:
            problems.append("timer.when does not match positive g.sleepWhen")
    return {
        "status": (f"validated_{kind}_timer_state" if not problems else
                   "timer_state_unconfirmed"),
        "timer_va": timer_va, "when_runtime_monotonic_ns": when,
        "period_ns": period, "state_bits": state, "astate_bits": astate,
        "heaped_bit": bool(state & 1), "modified_bit": bool(state & 2),
        "zombie_bit": bool(state & 4), "is_channel_timer": bool(is_chan),
        "is_fake_time": bool(is_fake), "blocked_receivers": blocked,
        "function_va": function_pc, "function": function,
        "arg_type_va": arg_type, "arg_data_va": arg_data,
        "timer_set_va": ts, "checks_failed": problems,
        "locations": [core.loc(va=timer_va, length=TIMER["header_bytes"],
                               kind="Go127_timer_state")] + ([
            core.loc(va=funcval, length=8, kind="Go127_timer_funcval_entry")]
            if function_pc is not None else []),
        "meaning": "captured timer fields; no wall-clock deadline or firing history",
    }


def _queue_contains(core, first: int, last: int, wanted: int, *, limit: int) -> str:
    """Require a complete first→last chain before claiming membership."""
    seen = set()
    ptr = first
    found = False
    for _ in range(limit):
        if ptr == 0:
            return "no" if last == 0 else "unknown_tail_mismatch"
        if ptr == wanted:
            found = True
        if ptr in seen:
            return "unknown_cycle"
        seen.add(ptr)
        nxt = _word(core, ptr + SUDOG["next"])
        if nxt is None:
            return "unknown_bytes_missing"
        if nxt == 0:
            return ("yes" if found else "no") if ptr == last else "unknown_tail_mismatch"
        if ptr == last:
            return "unknown_tail_has_next"
        ptr = nxt
    return "unknown_budget"


def _channel(core, recovery: dict, channel_va: int, sudog_va: int, *, queue_limit: int,
             max_buffer_bytes: int) -> dict:
    if not core.is_stored(channel_va, HCHAN["header_bytes"]):
        return {"status": "evidence_missing", "reason": "hchan bytes missing",
                "channel_va": channel_va}
    raw = core.va(channel_va, HCHAN["header_bytes"])
    qcount, capacity, buf = struct.unpack_from("<3Q", raw, HCHAN["qcount"])
    elemsize = struct.unpack_from("<H", raw, HCHAN["elem_size"])[0]
    closed = struct.unpack_from("<I", raw, HCHAN["closed"])[0]
    timer_va = struct.unpack_from("<Q", raw, HCHAN["timer"])[0]
    elemtype = struct.unpack_from("<Q", raw, HCHAN["elem_type"])[0]
    sendx, recvx = struct.unpack_from("<2Q", raw, HCHAN["sendx"])
    recv_first, recv_last, send_first, send_last = struct.unpack_from(
        "<4Q", raw, HCHAN["recvq_first"])
    if (capacity > 1_000_000 or qcount > capacity or elemsize > 65535 or
            closed not in (0, 1) or
            (capacity == 0 and (qcount or sendx or recvx)) or
            (capacity and (sendx >= capacity or recvx >= capacity)) or
            (recv_first == 0) != (recv_last == 0) or
            (send_first == 0) != (send_last == 0)):
        return {"status": "structure_rejected", "reason":
                "hchan queue/count/index fields inconsistent",
                "channel_va": channel_va}
    recv_member = _queue_contains(core, recv_first, recv_last, sudog_va,
                                  limit=queue_limit)
    send_member = _queue_contains(core, send_first, send_last, sudog_va,
                                  limit=queue_limit)
    if recv_member == send_member == "yes":
        return {"status": "structure_rejected", "reason":
                "one sudog appears on both send and receive queues",
                "channel_va": channel_va}
    membership = "recv" if recv_member == "yes" else "send" if send_member == "yes" else None
    # A queue edge is required: a plausible hchan header alone is insufficient.
    status = "validated_wait_queue" if membership else "queue_link_unconfirmed"
    sample = []
    sample_status = "empty_or_zero_sized"
    if qcount and elemsize and buf:
        count = min(qcount, max_buffer_bytes // elemsize)
        sample_status = ("truncated_by_byte_budget" if count < qcount else
                         "captured_buffered_elements")
        for i in range(count):
            slot = buf + ((recvx + i) % capacity) * elemsize
            if not core.is_stored(slot, elemsize):
                sample_status = "buffer_element_bytes_missing"
                break
            data = core.va(slot, elemsize)
            sample.append({"slot_va": slot, "value_hex": data.hex(),
                           "location": core.loc(va=slot, length=elemsize,
                                                kind="Go127_hchan_queued_element_bytes")})
    channel_timer = (_timer_state(core, recovery, timer_va,
                                  expected_arg_data=channel_va, kind="channel")
                     if timer_va else None)
    return {"status": status, "channel_va": channel_va,
            "queue_membership": membership,
            "queue_search": {"recv": recv_member, "send": send_member},
            "qcount": qcount, "capacity": capacity, "elemsize": elemsize,
            "closed": bool(closed), "elemtype_va": elemtype,
            "sendx": sendx, "recvx": recvx, "buffer_va": buf,
            "buffered_elements_sample": sample,
            "buffered_elements_status": sample_status,
            "timer": channel_timer,
            "location": core.loc(va=channel_va, length=HCHAN["header_bytes"],
                                 kind="Go127_hchan_header")}


def _pending_element(core, recovery: dict, elem_va: int | None, channel: dict, *,
                     max_buffer_bytes: int) -> dict:
    """A waiting sender's elem is unsent data; a receiver's is a destination."""
    if channel.get("status") != "validated_wait_queue":
        return {"status": "queue_link_unconfirmed"}
    direction = channel.get("queue_membership")
    if direction == "recv":
        return {"status": "receive_destination_only", "destination_va": elem_va,
                "meaning": "existing destination bytes are not a received value"}
    if direction != "send":
        return {"status": "direction_unresolved"}
    size = channel.get("elemsize", 0)
    if size == 0:
        return {"status": "zero_sized_send", "elem_va": elem_va}
    if not elem_va:
        return {"status": "evidence_missing", "reason": "sender sudog.elem is nil"}
    take = min(size, max_buffer_bytes)
    if not core.is_stored(elem_va, take):
        return {"status": "evidence_missing", "elem_va": elem_va,
                "reason": "pending sender elem bytes not in Core"}
    raw = core.va(elem_va, take)
    result = {"status": ("captured_pending_send_bytes" if take == size else
                         "pending_send_bytes_truncated"),
            "elem_va": elem_va, "element_size": size,
            "value_hex": raw.hex(),
            "location": core.loc(va=elem_va, length=take,
                                 kind="Go127_sudog_pending_send_bytes"),
            "meaning": "sender's pending value, not proof of delivery"}
    if take == size:
        element_type = channel.get("elemtype_va")
        module = next((m for m in recovery.get("modules", ())
                       if isinstance(m.get("layout", {}).get("all_type_data_range"),
                                     (tuple, list)) and
                       m["layout"]["all_type_data_range"][0] <= element_type <
                       m["layout"]["all_type_data_range"][1]), None)
        if module is not None:
            try:
                typ = _type(core, module, element_type)
                if typ["value_size"] == size:
                    typed = _read_value(core, module, typ, elem_va,
                                        max_value_bytes=max_buffer_bytes,
                                        depth=0, visited=set())
                    if typed.get("status") == "decoded":
                        result["typed_value"] = typed
                        result["element_type"] = typ["name"]
                        result["type_evidence_status"] = "in_core_static_descriptor"
                    else:
                        result["type_evidence_status"] = typed.get("status", "unresolved")
                else:
                    result["type_evidence_status"] = "type_size_disagrees_with_hchan"
            except (ObjectDecodeError, ValueError, TypeError) as exc:
                result["type_evidence_status"] = "type_descriptor_unresolved"
                result["type_reason"] = str(exc)
        else:
            result["type_evidence_status"] = "type_descriptor_not_in_static_module"
    return result


def index_wait_objects(core, recovery: dict, profile: dict, goroutines: dict,
                       *, max_sudogs_per_g: int = 64, queue_limit: int = 128,
                       max_buffer_bytes: int = 256) -> dict:
    """Read anchored waits; each stronger state requires all relevant links."""
    if min(max_sudogs_per_g, queue_limit, max_buffer_bytes) <= 0:
        raise ValueError("wait traversal budgets must be positive")
    if not private_layout_eligible(profile, core):
        return {"status": "layout_unsupported", "waits": [],
                "reason": "private g/sudog/hchan offsets require Go 1.27.3 baseline"}
    if goroutines.get("status") != "validated_go127_allgs":
        return {"status": "evidence_missing", "waits": [],
                "reason": "validated allgs required"}
    waits = []
    for g in goroutines["goroutines"]:
        if g.get("status") != "waiting":
            continue
        reason = g.get("wait_reason") or "unknown"
        is_select_reason = reason == "select" or reason == "select (durable)"
        row = {"goid": g["goid"], "g_va": g["g_va"],
               "wait_reason": reason, "sudogs": [], "timer": None,
               "select_done": None, "status": "reason_only"}
        if g.get("scan_in_progress") or g.get("stack_released"):
            row["status"] = ("scan_in_progress" if g.get("scan_in_progress")
                             else "stack_released")
            waits.append(row)
            continue
        timer = _word(core, g["g_va"] + G["timer"])
        if reason == "sleep":
            if timer is None:
                row["status"] = "timer_pointer_bytes_missing"
            elif timer == 0:
                row["status"] = "sleep_timer_absent"
            else:
                sleep_when = (_word(core, g["g_va"] + G["sleep_when"])
                              if core.is_stored(g["g_va"] + G["sleep_when"], 8)
                              else None)
                # Go runtime sleepWhen is an int64; a negative bit pattern is
                # rejected by _timer_state rather than treated as a deadline.
                if sleep_when is not None and sleep_when >= (1 << 63):
                    sleep_when -= 1 << 64
                row["timer"] = _timer_state(
                    core, recovery, timer, expected_arg_data=g["g_va"],
                    kind="sleep", expected_when=sleep_when)
                row["timer"]["owner_pointer_location"] = core.loc(
                    va=g["g_va"] + G["timer"], length=8,
                    kind="Go127_g_timer_pointer")
                row["timer"]["sleep_when_location"] = (
                    core.loc(va=g["g_va"] + G["sleep_when"], length=8,
                             kind="Go127_g_sleepWhen")
                    if sleep_when is not None else None)
                row["status"] = row["timer"]["status"]
            waits.append(row)
            continue
        if not (reason.startswith("chan ") or reason.startswith("select")):
            waits.append(row)
            continue
        if is_select_reason:
            state_va = g["g_va"] + G["select_done"]
            row["select_done"] = (struct.unpack("<I", core.va(state_va, 4))[0]
                                  if core.is_stored(state_va, 4) else None)
            if row["select_done"] is not None:
                row["select_done_location"] = core.loc(
                    va=state_va, length=4, kind="Go127_g_selectDone")
        head = _word(core, g["g_va"] + G["waiting"])
        if head is None:
            row.update(status="evidence_missing", reason="g.waiting bytes missing")
            waits.append(row)
            continue
        if head == 0:
            row["status"] = "nil_channel_or_no_sudog" if "nil chan" in reason or "no cases" in reason else "sudog_absent"
            waits.append(row)
            continue
        row["waiting_pointer_location"] = core.loc(
            va=g["g_va"] + G["waiting"], length=8, kind="Go127_g_waiting")
        seen, pointer = set(), head
        complete_chain = False
        for _ in range(max_sudogs_per_g):
            if pointer == 0:
                complete_chain = True
                break
            if pointer in seen:
                row.update(status="sudog_cycle_rejected", reason="g.waitlink cycle")
                break
            seen.add(pointer)
            if not core.is_stored(pointer, SUDOG["header_bytes"]):
                row.update(status="evidence_missing", reason="sudog bytes missing")
                break
            if _word(core, pointer + SUDOG["g"]) != g["g_va"]:
                row.update(status="sudog_g_mismatch", reason="sudog.g does not point back to g")
                break
            select_byte = core.va(pointer + SUDOG["is_select"], 1)[0]
            if select_byte not in (0, 1):
                row.update(status="sudog_select_flag_invalid",
                           reason="sudog.isSelect not Boolean")
                break
            channel_va = _word(core, pointer + SUDOG["chan_vu"])
            next_pointer = _word(core, pointer + SUDOG["waitlink"])
            if channel_va is None or next_pointer is None:
                row.update(status="evidence_missing", reason="sudog channel/link bytes missing")
                break
            channel = (_channel(core, recovery, channel_va, pointer,
                                queue_limit=queue_limit,
                                max_buffer_bytes=max_buffer_bytes)
                       if channel_va else {"status": "nil_channel"})
            elem_va = _word(core, pointer + SUDOG["elem_vu"])
            row["sudogs"].append({
                "sudog_va": pointer, "is_select": bool(select_byte),
                "elem_va": elem_va,
                "channel": channel,
                "pending_element": _pending_element(
                    core, recovery, elem_va, channel,
                    max_buffer_bytes=max_buffer_bytes),
                "location": core.loc(va=pointer, length=SUDOG["header_bytes"],
                                     kind="Go127_sudog_header")})
            pointer = next_pointer
        else:
            row.update(status="sudog_budget_reached", reason="g.waitlink exceeds limit")
        if complete_chain:
            channels_valid = bool(row["sudogs"]) and all(
                s["channel"]["status"] == "validated_wait_queue"
                for s in row["sudogs"])
            if is_select_reason:
                if row["select_done"] is None:
                    row["status"] = "select_done_bytes_missing"
                elif row["select_done"] == 1:
                    row["status"] = "select_wake_transition"
                elif row["select_done"] != 0:
                    row["status"] = "select_done_invalid"
                elif not all(s["is_select"] for s in row["sudogs"]):
                    row["status"] = "select_sudog_flag_mismatch"
                elif channels_valid:
                    row["status"] = "validated_select_wait_set"
                    row["select_cases"] = [
                        {"lock_order_index": index,
                         "channel_va": s["channel"]["channel_va"],
                         "direction": s["channel"]["queue_membership"],
                         "pending_element": s["pending_element"],
                         "locations": [s["location"], s["channel"]["location"]]}
                        for index, s in enumerate(row["sudogs"])]
                else:
                    row["status"] = "select_wait_set_unconfirmed"
            else:
                expected = ("send" if reason.startswith("chan send") else
                            "recv" if reason.startswith("chan receive") else None)
                if len(row["sudogs"]) != 1 or row["sudogs"][0]["is_select"]:
                    row["status"] = "direct_channel_sudog_mismatch"
                elif not channels_valid:
                    row["status"] = "queue_link_unconfirmed"
                elif expected != row["sudogs"][0]["channel"]["queue_membership"]:
                    row["status"] = "queue_direction_mismatch"
                else:
                    row["status"] = "validated_wait_queue"
        # A channel queue may still contain a select sudog after a different
        # case has won.  Downgrade any partial/transition state so the main
        # evidence pipeline cannot mislabel it as an active wait relation.
        if row["status"] not in ("validated_wait_queue", "validated_select_wait_set"):
            for s in row["sudogs"]:
                ch = s["channel"]
                if ch.get("status") == "validated_wait_queue":
                    ch["status"] = "queue_link_unconfirmed_wait_state"
                pending = s["pending_element"]
                if pending.get("status") in ("captured_pending_send_bytes",
                                             "pending_send_bytes_truncated"):
                    pending["status"] = "candidate_bytes_unconfirmed_wait_state"
        waits.append(row)
    channel_timers = {s["channel"]["timer"]["timer_va"]
                      for row in waits for s in row["sudogs"]
                      if s["channel"].get("timer") and
                      s["channel"]["timer"]["status"] ==
                      "validated_channel_timer_state"}
    return {"status": "bounded_complete", "waits": waits,
            "summary": {"waiting_goroutines": len(waits),
                        "confirmed_channel_waits": sum(
                            r["status"] in ("validated_wait_queue",
                                            "validated_select_wait_set") for r in waits),
                        "confirmed_select_wait_sets": sum(
                            r["status"] == "validated_select_wait_set" for r in waits),
                        "pending_send_value_samples": sum(
                            s["pending_element"].get("status") in
                            ("captured_pending_send_bytes", "pending_send_bytes_truncated")
                            for row in waits for s in row["sudogs"]),
                        "validated_sleep_timers": sum(
                            r["status"] == "validated_sleep_timer_state" for r in waits),
                        "validated_channel_timers": len(channel_timers),
                        "sleep_timer_pointers": sum(r["timer"] is not None for r in waits)},
            "limits": ["Queue bytes show a captured state, not prior sends/receives.",
                       "Buffered bytes remain raw; a pending send is typed only when its in-Core descriptor validates. Neither proves delivery.",
                       "Select waiting-list order is lock order, not source case order.",
                       "Timer.when is runtime monotonic time, not wall time or a firing history."]}
