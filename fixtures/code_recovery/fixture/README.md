# Go 1.27 Core reconstruction fixture

Benign, self-contained program for the PodDump Core experiment. It has eight authored functions, including `main`, and intentionally uses the default compiler optimization. The `holdCase` directive keeps that single function visible in a captured goroutine stack. Build with `-ldflags='-s -w'` to remove regular symbol and DWARF sections while retaining the Go runtime's required metadata.

The program normalizes a label, transforms a byte payload, splits it into blocks, computes a digest, verifies its own result, and retains the `Case` instance. It does not perform network I/O or execute commands. The source and executable are ground truth only: the reconstruction analyzer must receive the PodDump Core and manifest, not these files.
