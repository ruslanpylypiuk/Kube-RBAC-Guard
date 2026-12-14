# Running KubeRBACGuard in a cluster

The collector runs inside the cluster in one of two modes, installed by the Helm chart in [`charts/kuberbacguard`](../charts/kuberbacguard). Both modes write the same SQLite store on a PersistentVolumeClaim, and `report` runs inside the collector pod.

| Mode | Runs as | Reads | Needs on the API server |
|---|---|---|---|
| `file` | DaemonSet on control-plane nodes | `/var/log/kubernetes/audit.log` through a read-only `hostPath` | `--audit-log-path` (already set for phase 1) |
| `webhook` | single-replica Deployment and a NodePort Service | audit batches POSTed by the API server | `--audit-webhook-config-file` pointing at the Service |

Both need the audit policy from [`hack/kind/audit-policy.yaml`](../hack/kind/audit-policy.yaml): every request at `level: Metadata`, `omitStages: [RequestReceived]`.

## Image

```bash
make image IMAGE=registry.example.com/kuberbacguard:0.2.0
docker push registry.example.com/kuberbacguard:0.2.0
```

The image is a static binary on `gcr.io/distroless/static-debian12:nonroot` (about 11 MB). It has no shell, so commands run as `kubectl exec <pod> -- kuberbacguard ...`.

## File mode

```bash
helm install kbg charts/kuberbacguard -n kuberbacguard --create-namespace \
  --set mode=file --set cluster=prod \
  --set image.repository=registry.example.com/kuberbacguard --set image.tag=0.2.0
```

The pod runs as root with every capability dropped, a read-only root filesystem and no privilege escalation, because the API server writes the log as root with mode `0600`. Set `file.auditLogDir` if your `--audit-log-path` is elsewhere. The cursor (inode and offset) is saved with the counts, so a restarted pod resumes where the last commit ended, across log rotation.

File mode supports one API server: the store is one ReadWriteOnce volume. On a control plane with several servers, use webhook mode, which receives every server's events in one place.

## Webhook mode

The API server posts `audit.k8s.io/v1` EventLists to the collector. The collector answers `200` only after the batch's counts are committed, `500` if the commit failed, and `400` or `413` for a batch it cannot read. The API server retries every non-`2xx` answer the same way, about five attempts over about 80 seconds, and then drops the batch. A batch that can never be read is therefore lost after its retries; the report lists how many distinct batches were rejected (retries of one batch count once). Redelivered events are counted once.

1. Create a serving certificate whose subject alternative names include `127.0.0.1`, and store it as a TLS Secret:

   ```bash
   kubectl -n kuberbacguard create secret tls kbg-webhook-tls --cert=tls.crt --key=tls.key
   ```

2. Install the chart:

   ```bash
   helm install kbg charts/kuberbacguard -n kuberbacguard \
     --set mode=webhook --set cluster=prod --set webhook.tls.secretName=kbg-webhook-tls \
     --set image.repository=registry.example.com/kuberbacguard --set image.tag=0.2.0
   ```

3. Give every API server a webhook kubeconfig that points at the NodePort on its own loopback address, signed by the CA of step 1:

   ```yaml
   apiVersion: v1
   kind: Config
   clusters:
     - name: kuberbacguard
       cluster:
         server: https://127.0.0.1:30443/
         certificate-authority-data: <base64 of ca.crt>
   contexts:
     - name: kuberbacguard
       context: {cluster: kuberbacguard, user: kube-apiserver}
   current-context: kuberbacguard
   users:
     - name: kube-apiserver
       user: {}
   ```

   On k3s, in `/etc/rancher/k3s/config.yaml`:

   ```yaml
   kube-apiserver-arg:
     - audit-policy-file=/etc/rancher/k3s/audit-policy.yaml
     - audit-webhook-config-file=/etc/rancher/k3s/kuberbacguard-webhook.kubeconfig
     - audit-webhook-batch-max-wait=5s
   ```

   The log backend and the webhook backend can run together.

Why a NodePort on `127.0.0.1`: the API server runs on the host network of each control-plane node, where it cannot resolve Service names. kube-proxy in iptables mode answers NodePorts on loopback (`route_localnet`), so the same kubeconfig works on every server, wherever the collector pod is scheduled. kube-proxy in IPVS or nftables mode does not answer on loopback: point the kubeconfig at the node's own IP instead and add that IP to the certificate.

The API server retries a failed batch for about two minutes, then drops it. A collector that starts more than a minute after its last stored event records a gap, which the report lists under Confidence. Batches the API server drops for other reasons (its buffer overflowing) are visible only in its own `apiserver_audit_error_total` metric.

### Memory

The collector reads at most `webhook.maxConcurrentBatches` batches at once (default 4), each at most `webhook.maxBodyBytes` (default 2 MiB), and decodes one event at a time, so its memory does not grow with the number of events in a batch. Another batch waits up to 5 seconds for a slot and then gets `429`, which the API server retries like any error; the report lists those refusals under Confidence, because a batch refused on every attempt is dropped. A real batch is far smaller than the cap: on k3s, Metadata-level events average 1.1 KB, so the API server's default batch of 400 events is about 0.5 MiB.

Measured on 14 Dec 2026 with `go test ./internal/source -run TestWebhookPeakMemoryAtLimits -v`, which sends four 2 MiB batches at once and samples the Go runtime's memory (`/memory/classes/total` minus released) every 100 µs above an idle baseline:

| Batch shape (4 at once, 2 MiB each) | Peak Go memory above idle |
|---|---|
| realistic Metadata events (about 1,500 each) | +22 to +25 MiB |
| empty events `{}` (about 700,000 each) | +37 to +42 MiB |
| one event with about 1,000,000 empty group names (worst found) | +71 to +73 MiB |
| one event with about 150,000 annotations | +43 to +45 MiB |

The same shapes were then sent live to the chart's webhook pod on k3s (k3d, default values: 128 MiB limit, `GOMEMLIMIT=100MiB`), four at once through `kubectl port-forward`, reading the container cgroup's `memory.peak` from a fresh pod each time:

| Batch shape (4 at once, 2 MiB each) | Idle | Peak (`memory.peak`) | Restarts |
|---|---|---|---|
| realistic Metadata events | 13 to 14 MiB | 36 to 39 MiB | 0 |
| empty events `{}` | 11 to 17 MiB | 42 to 80 MiB | 0 |
| one event with about 1,000,000 empty group names | 14 to 16 MiB | 87 to 93 MiB | 0 |

Before this bound, five concurrent 7.2 MB batches killed the 128 MiB pod. If you raise `maxBodyBytes` or `maxConcurrentBatches`, raise `resources.limits.memory` and `goMemLimit` in proportion.

Plain HTTP (`webhook.insecureHTTP=true`) works but sends audit metadata unencrypted.

### NetworkPolicy

`networkPolicy.enabled=true` admits only the peers listed in `networkPolicy.webhookFrom` to the webhook port and those in `networkPolicy.metricsFrom` to the metrics port. An empty list admits nobody to that port.

The API server's batches reach the pod through the NodePort, and kube-proxy rewrites their source to an address of the node that sent them: on the pod's own node an address such as the CNI bridge (`cni0`, `10.42.0.1` on k3s), on another node that node's address. What to list in `webhookFrom`:

- every control-plane node's IP, for example the node CIDR as an `ipBlock` (`kubectl get nodes -o wide`, INTERNAL-IP), and
- when the collector can run on a node without an API server, each control-plane node's CNI address in the pod network as a `/32` (with flannel, the `flannel.1` address, `10.42.<n>.0` on k3s). Listing the whole pod CIDR would admit every pod.

k3s's network policy controller (kube-router) always admits traffic whose source is the pod's own node, so on a single-server k3s the API server reaches the webhook even with an empty `webhookFrom`; other CNIs may not. The kubelet's probes and `kubectl get --raw .../proxy/metrics` also come from the node. Verified on k3s with `make e2e-k3s-incluster`: the API server delivers with `webhookFrom` set to the node's address, and a pod in another namespace cannot connect to either port.

## Report

```bash
POD=$(kubectl -n kuberbacguard get pod -l app.kubernetes.io/instance=kbg -o name | head -1)
kubectl -n kuberbacguard exec "$POD" -- kuberbacguard report \
  --db /data/kuberbacguard.db --cluster prod --format markdown > report.md
```

The report reads the live RBAC snapshot with the chart's ServiceAccount, which has only `get, list, watch` on Roles, ClusterRoles, RoleBindings and ClusterRoleBindings.

## Metrics

Both modes serve `/metrics` and `/healthz` on port 9090 (Service `<release>-kuberbacguard-metrics`).

| Metric | Meaning |
|---|---|
| `kuberbacguard_events_total{result}` | events read: `counted`, `denied`, `skipped` (other stages, duplicates), `malformed` |
| `kuberbacguard_flush_total{result}` | store commits, `ok` or `error` |
| `kuberbacguard_flush_duration_seconds` | commit latency |
| `kuberbacguard_last_flush_timestamp_seconds` | time of the last successful commit; alert when it stops moving |
| `kuberbacguard_pending_keys` | accesses held in memory until the next commit |
| `kuberbacguard_webhook_batches_total{code}` | webhook answers by HTTP status; `429` means the collector was busy |

`/healthz` answers `503` after a failed commit. The collector then exits and Kubernetes restarts it: file mode rereads from the saved cursor, webhook mode relies on the API server's retries.
