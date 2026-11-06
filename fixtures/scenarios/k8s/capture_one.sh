#!/usr/bin/env bash
set -euo pipefail

# Capture exactly one predeclared test Pod by its *current Kubernetes UID*.
# Usage: bash capture_one.sh go127-decrypt run01
# The result always stays under this experiment's captures/<pod>/<run>/ tree.
if [[ $# -ne 2 ]]; then
  echo "Usage: bash capture_one.sh POD_NAME RUN_ID" >&2
  exit 2
fi
pod=$1
run_id=$2
case "$pod" in
  go127-decrypt|go127-flow|go127-command|go127-net-seed|go127-net-peer|go127-net-decoy|go127-runtime-key) ;;
  *) echo "Pod not in controlled fixture set: $pod" >&2; exit 2 ;;
esac
[[ $run_id =~ ^[A-Za-z0-9_-]{1,40}$ ]] || {
  echo "RUN_ID must be 1-40 ASCII letters, digits, '_' or '-'" >&2; exit 2;
}

root=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd -P)
session="$root/captures/$pod/$run_id"
namespace=kdfs-go127-scenarios
poddump=/mnt/c/Users/kar72/Desktop/Project/artifacts/poddump_experiment_20261017/release/poddump
binary="$root/bin/go127_scenarios"
if [[ $pod == go127-runtime-key ]]; then
  binary="$root/bin/go127_runtime_key"
fi
[[ -x $poddump && -x $binary ]] || {
  echo "PodDump or Go binary is unavailable" >&2; exit 1;
}
[[ ! -e $session ]] || { echo "Session already exists: $session" >&2; exit 2; }

uid=$(kubectl get pod -n "$namespace" "$pod" -o jsonpath='{.metadata.uid}')
phase=$(kubectl get pod -n "$namespace" "$pod" -o jsonpath='{.status.phase}')
node=$(kubectl get pod -n "$namespace" "$pod" -o jsonpath='{.spec.nodeName}')
[[ -n $uid && $phase == Running ]] || {
  echo "Pod must be Running: pod=$pod phase=$phase uid=$uid" >&2; exit 1;
}

mkdir -p "$session"
staging=$(mktemp -d /tmp/kdfs-go127-scenario.XXXXXX)
verified=false
cleanup() {
  # PodDump needs private Linux permissions, so its first output goes to /tmp.
  # Remove only this exact mktemp directory after the copied files compare
  # byte-for-byte.  A failed capture preserves staging for inspection.
  if [[ $verified == true && ! -L $staging && -d $staging ]]; then
    local resolved
    resolved=$(realpath -e -- "$staging")
    if [[ $(dirname -- "$resolved") == /tmp &&
          $(basename -- "$resolved") == kdfs-go127-scenario.* ]]; then
      rm -rf -- "$resolved"
    fi
  fi
}
trap cleanup EXIT

printf '%s\n' "$staging" > "$session/native_staging_path.txt"
printf '%s\n' "$uid" > "$session/pod_uid.txt"
printf '%s\n' "$node" > "$session/node.txt"
date -u +'%Y-%m-%dT%H:%M:%SZ' > "$session/capture_started_utc.txt"
sha256sum "$binary" > "$session/target_binary_sha256.txt"
"$poddump" --version > "$session/poddump_version.txt"
kubectl get pod -n "$namespace" "$pod" -o json > "$session/pod_at_capture.json"
# Some local K3s API setups deny/unavailable the pods/log subresource even
# while GET Pod and PodDump by UID work. Logs are ground truth only, never an
# analyzer input, so their absence must not prevent memory collection.
if ! kubectl logs -n "$namespace" "$pod" \
    > "$session/pod_logs_before_capture.txt" \
    2> "$session/pod_logs_error.txt"; then
  printf '%s\n' 'unavailable' > "$session/pod_logs_status.txt"
fi

"$poddump" --pod "$uid" --output "$staging/capture" \
  --request-id "go127-${pod}-${run_id}" \
  > "$session/poddump.stdout.txt" 2> "$session/poddump.stderr.txt"

[[ -s $staging/capture/manifest.json ]] || {
  echo "PodDump did not produce a manifest" >&2; exit 1;
}
cp -R -- "$staging/capture" "$session/capture"

# Verify every copied file before freeing Linux staging space.  This check
# includes Core bytes, manifest, and any additional files PodDump produced.
while IFS= read -r -d '' original; do
  relative=${original#"$staging/capture/"}
  cmp -s -- "$original" "$session/capture/$relative" || {
    echo "Copied file mismatch: $relative" >&2; exit 1;
  }
done < <(find "$staging/capture" -type f -print0)
verified=true

date -u +'%Y-%m-%dT%H:%M:%SZ' > "$session/capture_finished_utc.txt"
find "$session/capture" -maxdepth 3 -type f -printf '%P\t%s bytes\n' \
  | sort > "$session/file_inventory.txt"
echo "Captured $pod UID=$uid node=$node into $session/capture"
