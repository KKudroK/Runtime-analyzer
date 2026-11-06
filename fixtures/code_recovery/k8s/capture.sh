#!/usr/bin/env bash
set -euo pipefail

if [[ $# -ne 1 ]]; then
  echo "Usage: bash capture.sh ABSOLUTE_SESSION_DIRECTORY" >&2
  exit 2
fi

session=$1
if [[ $session != /* ]]; then
  echo "Session directory must be an absolute path" >&2
  exit 2
fi

namespace=kdfs-go127-code-lab
pod=go127-code-target
poddump=/mnt/c/Users/kar72/Desktop/Project/artifacts/poddump_experiment_20261017/release/poddump
binary=/mnt/c/Users/kar72/Desktop/Project/experiments/go127_core_reconstruction_20261031/bin/go127_case

[[ -x $poddump ]] || { echo "PodDump is unavailable: $poddump" >&2; exit 1; }
[[ -x $binary ]] || { echo "Go target is unavailable: $binary" >&2; exit 1; }
[[ ! -e $session ]] || { echo "Session path already exists: $session" >&2; exit 2; }

uid=$(kubectl get pod -n "$namespace" "$pod" -o jsonpath='{.metadata.uid}')
phase=$(kubectl get pod -n "$namespace" "$pod" -o jsonpath='{.status.phase}')
node=$(kubectl get pod -n "$namespace" "$pod" -o jsonpath='{.spec.nodeName}')
[[ -n $uid && $phase == Running ]] || {
  echo "Pod must be Running; phase=$phase uid=$uid" >&2
  exit 1
}

mkdir -p "$session"
staging=$(mktemp -d /tmp/kdfs-go127-poddump.XXXXXX)
printf '%s\n' "$staging" > "$session/native_staging_path.txt"
printf '%s\n' "$uid" > "$session/pod_uid.txt"
printf '%s\n' "$node" > "$session/node.txt"
date -u +'%Y-%m-%dT%H:%M:%SZ' > "$session/capture_started_utc.txt"
sha256sum "$binary" > "$session/target_sha256.txt"
"$poddump" --version > "$session/poddump_version.txt"

# PodDump requires private permissions, which DrvFS cannot guarantee.
# Capture on the native Linux filesystem and then copy the completed result.
"$poddump" --pod "$uid" --output "$staging/capture" \
  --request-id "go127-code-${uid}-$(basename "$session")" \
  > "$session/poddump.stdout.txt" 2> "$session/poddump.stderr.txt"

cp -R "$staging/capture" "$session/capture"
date -u +'%Y-%m-%dT%H:%M:%SZ' > "$session/capture_finished_utc.txt"
find "$session/capture" -maxdepth 3 -type f -printf '%P\t%s bytes\n' \
  | sort > "$session/file_inventory.txt"
echo "Captured real Kubernetes Pod UID $uid on node $node into $session/capture"
