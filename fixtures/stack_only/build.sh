#!/usr/bin/env bash
set -euo pipefail

root=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd -P)
go_bin=/mnt/c/Users/kar72/Desktop/Project/tools/go127/go/bin/go
[[ -x $go_bin ]] || { echo "Go 1.27.3 toolchain not found" >&2; exit 1; }
mkdir -p "$root/bin" "$root/build"
GOOS=linux GOARCH=amd64 GOAMD64=v1 CGO_ENABLED=0 GOTOOLCHAIN=local \
  "$go_bin" build -buildvcs=false -trimpath -ldflags='-s -w' \
  -o "$root/bin/go127_stack_only" "$root/fixture/main.go"
"$go_bin" version > "$root/build/go-version.txt"
sha256sum "$root/bin/go127_stack_only" > "$root/build/binary-sha256.txt"
file "$root/bin/go127_stack_only" > "$root/build/binary-file.txt"
echo "Built $root/bin/go127_stack_only"
