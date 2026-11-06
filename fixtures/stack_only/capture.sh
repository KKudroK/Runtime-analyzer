#!/usr/bin/env bash
set -euo pipefail

# Capture the one known fixture Pod by current Kubernetes UID.  Logs and the
# ground-truth sidecar are saved for evaluation, never passed to the analyzer.
root=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd -P)
namespace=kdfs-go127-stack-only
pod=go127-stack-only
run=${1:-run01}
[[ $run =~ ^[A-Za-z0-9_-]{1,40}$ ]] || { echo "invalid run ID" >&2; exit 2; }
session="$root/captures/$run"
[[ ! -e $session ]] || { echo "capture already exists: $session" >&2; exit 2; }
poddump=/mnt/c/Users/kar72/Desktop/Project/artifacts/poddump_experiment_20261017/release/poddump
[[ -x $poddump ]] || { echo "PodDump unavailable" >&2; exit 1; }
kubectl wait --for=condition=Ready "pod/$pod" -n "$namespace" --timeout=120s
uid=$(kubectl get pod "$pod" -n "$namespace" -o jsonpath='{.metadata.uid}')
node=$(kubectl get pod "$pod" -n "$namespace" -o jsonpath='{.spec.nodeName}')
[[ -n $uid && -n $node ]] || { echo "missing Pod identity" >&2; exit 1; }
mkdir -p "$session"
staging=$(mktemp -d /tmp/kdfs-go127-stack.XXXXXX)
verified=false
cleanup() {
  if [[ $verified == true && ! -L $staging && -d $staging ]]; then
    resolved=$(realpath -e -- "$staging")
    if [[ $(dirname -- "$resolved") == /tmp &&
          $(basename -- "$resolved") == kdfs-go127-stack.* ]]; then
      rm -rf -- "$resolved"
    fi
  fi
}
trap cleanup EXIT
printf '%s\n' "$uid" > "$session/pod_uid.txt"
printf '%s\n' "$node" > "$session/node.txt"
printf '%s\n' "$staging" > "$session/native_staging_path.txt"
date -u +'%Y-%m-%dT%H:%M:%SZ' > "$session/capture_started_utc.txt"
sha256sum "$root/bin/go127_stack_only" > "$session/target_binary_sha256.txt"
"$poddump" --version > "$session/poddump_version.txt"
kubectl get pod "$pod" -n "$namespace" -o json > "$session/pod_at_capture.json"
kubectl logs "$pod" -n "$namespace" > "$session/pod_logs_before_capture.txt" 2> "$session/pod_logs_error.txt" || true
"$poddump" --pod "$uid" --output "$staging/capture" \
  --request-id "go127-stack-only-$run" \
  > "$session/poddump.stdout.txt" 2> "$session/poddump.stderr.txt"
[[ -s $staging/capture/manifest.json ]] || { echo "manifest missing" >&2; exit 1; }
cp -R -- "$staging/capture" "$session/capture"
while IFS= read -r -d '' original; do
  relative=${original#"$staging/capture/"}
  cmp -s -- "$original" "$session/capture/$relative" || {
    echo "copied file mismatch: $relative" >&2; exit 1;
  }
done < <(find "$staging/capture" -type f -print0)
verified=true
date -u +'%Y-%m-%dT%H:%M:%SZ' > "$session/capture_finished_utc.txt"
find "$session/capture" -maxdepth 3 -type f -printf '%P\t%s bytes\n' | sort > "$session/file_inventory.txt"
echo "Captured Pod UID=$uid node=$node into $session/capture"
