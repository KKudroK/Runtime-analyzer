# Go 1.27.3 stack-root fixture

This directory is an isolated, harmless K3s/PodDump experiment. The Go program
has no application package globals. It decodes a 29-byte canary locally, passes
the slice to `main.holdPayload`, and parks that goroutine on a channel receive.
The backing bytes can be in the Go heap; **stack-only means the intended
application root is the goroutine frame**, not that the bytes are stored on the
stack.

## Capture and inputs

- Built with Go 1.27.3, optimized and stripped (`-s -w`). The exact plaintext
  occurs zero times in the built binary.
- Collected using PodDump 0.3.1 from a K3s Pod with UID
  `cf1b8f98-aab5-4f08-9acf-115a654c8201`.
- Successful capture: `captures/run02/capture/manifest.json` (complete, 2/2
  processes, PodDump elapsed 0.251 s), with the Go Core
  `captures/run02/capture/2601_118722.core` (85,045,248 bytes). The other Core
  belongs to the pause process. The first attempt in `run01` failed before a
  Core was produced; it is retained as a failure record.
- The independent global index and goroutine index read only the Core and
  manifest. They did not read the source, built binary, logs, or
  `ground_truth.json`.

## Observations

- Global index: 10,893 GC pointer slots, no `main.*` global write references,
  and no direct global slot pointing to the canary bytes. This is a negative
  result for the current **direct application-global root path**, not a proof
  that no possible transitive path from runtime globals exists.
- Goroutine index: 23 `allgs` entries; one parked goroutine (`goid=5`) has a
  frame chain `runtime.gopark -> runtime.chanrecv -> runtime.chanrecv1 ->
  main.holdPayload -> main.launch.gowrap1 -> runtime.goexit`.
- The canary bytes occur once in the Core at file offset 40,206,464, virtual
  address `0x2e775ecf2080`.
- `probe_stack_slices.py` does **not** use the canary or ground truth. It found
  one slice-shaped candidate on saved goroutine stack `goid=5`: triple at Core
  offset 40,552,368, virtual address `0x2e775ed467b0`, with data pointer
  `0x2e775ecf2080`, length 29 and capacity 29. It reads the exact canary bytes.
- `verify_stack_reference.py` then consults the ground truth **post hoc** and
  confirms this pointer, frame, and byte match in
  `captures/run02/stack_reference_verification.json`.

The generic 24-byte slice shape is a **candidate**, not proof of a live typed
`[]byte` argument. A proper analyzer still needs Go stack maps, frame layout,
and typed object traversal to establish that stronger claim. The Core records
one instant; it does not reveal all previous executions.

After capture the fixture Pod was later observed in `Error` state. The cause
was not established; the PodDump manifest reports `complete`. The dedicated
temporary namespace was removed after verification.
