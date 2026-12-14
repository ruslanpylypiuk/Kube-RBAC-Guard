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

Plain HTTP (`webhook.insecureHTTP=true`) works but sends audit metadata unencrypted. `networkPolicy.enabled=true` renders an example policy that admits only the peers you list.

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
| `kuberbacguard_webhook_batches_total{code}` | webhook answers by HTTP status |

`/healthz` answers `503` after a failed commit. The collector then exits and Kubernetes restarts it: file mode rereads from the saved cursor, webhook mode relies on the API server's retries.
