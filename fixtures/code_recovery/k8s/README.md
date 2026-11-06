# Go 1.27 Code Recovery: Real K3s Pod

`TestForCollect` is an existing WSL2 distro with one ready K3s 1.36.4 node. This manifest creates only the `kdfs-go127-code-lab` namespace and its `go127-code-target` Pod. It leaves existing workloads alone.

The Pod runs the compiled `bin/go127_case` mounted read-only from the shared Project workspace. Build that binary for `linux/amd64` with Go 1.27 before applying `pod.yaml`. The cached local Debian image is used only as a container root filesystem; its entrypoint is replaced by the target binary. No image pull is required.

Run from root in `TestForCollect`:

```bash
kubectl apply -f /mnt/c/Users/kar72/Desktop/Project/experiments/go127_core_reconstruction_20261031/k8s/pod.yaml
kubectl wait -n kdfs-go127-code-lab --for=condition=Ready pod/go127-code-target --timeout=120s
kubectl get pod -n kdfs-go127-code-lab go127-code-target -o wide

bash /mnt/c/Users/kar72/Desktop/Project/experiments/go127_core_reconstruction_20261031/k8s/capture.sh \
  /mnt/c/Users/kar72/Desktop/Project/experiments/go127_core_reconstruction_20261031/captures/real-k3s-001
```

`capture.sh` obtains the Pod's actual Kubernetes UID before calling PodDump 0.3.1. The session path must not already exist; PodDump's `capture` directory is created by PodDump. PodDump captures the Pod sandbox and each process independently, so select the Go process Core from its manifest and do not describe the collection as Pod-atomic.

If the WSL DrvFs directory cannot be bind-mounted into the Pod, place the binary in a directory on the `TestForCollect` Linux filesystem and change only the manifest's `hostPath.path` to that directory. Record the change in the experiment report. To remove only this experiment after evidence has been saved: `kubectl delete namespace kdfs-go127-code-lab`.
