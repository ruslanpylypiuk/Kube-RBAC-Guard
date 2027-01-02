# Running KubeRBACGuard in a cluster

The collector runs inside the cluster in one of three modes, installed by the Helm chart from [`charts/kuberbacguard`](../charts/kuberbacguard). By default every mode writes the same SQLite store on a PersistentVolumeClaim, `report` runs inside the collector pod, and an optional [web UI](#web-ui) runs next to it. Webhook and eks mode can write a [Postgres](#postgres) database instead: webhook mode can then run several replicas, the UI runs as a Deployment of its own, and `report` runs from anywhere that reaches the database, with [a login that only reads](#a-login-for-each-component). When several clusters write one database, a [central page](#central-page) shows them all.

| Mode | Runs as | Reads | Needs on the API server |
|---|---|---|---|
| `file` | DaemonSet on control-plane nodes | `/var/log/kubernetes/audit.log` through a read-only `hostPath` | `--audit-log-path` |
| `webhook` | Deployment and a NodePort Service: one replica on SQLite, `webhook.replicas` on [Postgres](#webhook-ha) | audit batches POSTed by the API server | `--audit-webhook-config-file` pointing at the Service |
| `eks` | single-replica Deployment, no Service but metrics | the EKS audit log in CloudWatch Logs | nothing: turn on control-plane logging type `audit` ([EKS](#eks)) |

`file` and `webhook` need the audit policy from [`hack/kind/audit-policy.yaml`](../hack/kind/audit-policy.yaml): every request at `level: Metadata`, `omitStages: [RequestReceived]`. On EKS, AWS sets the policy.

## Supported clusters

| Cluster | Audit source | Status |
|---|---|---|
| kind, k3s, k3d, kubeadm | Log file or webhook | Tested |
| EKS | CloudWatch Logs | Tested on EKS 1.35 with the collector outside the cluster. A collector in the cluster with its own IAM role is not tested yet |
| AKS, GKE | | Not supported yet |

## Image

Each release publishes `ghcr.io/ruslanpylypiuk/kuberbacguard:<version>` for amd64 and arm64, and the chart at `oci://ghcr.io/ruslanpylypiuk/charts/kuberbacguard`. The chart uses the image of its own version.

To run your own build, push it and add `--set image.repository=... --set image.tag=...` to the commands below:

```bash
make image IMAGE=registry.example.com/kuberbacguard:dev
docker push registry.example.com/kuberbacguard:dev
```

The image is a static binary on `gcr.io/distroless/static-debian12:nonroot` (for 0.3.0 the download is 15.1 MB on amd64 and 13.5 MB on arm64). It has no shell, so commands run as `kubectl exec <pod> -- kuberbacguard ...`.

## Verify a release

Everything a release signs is tied to the release workflow running at the release's tag. The commands below need the GitHub CLI and cosign 3 or later.

### The image

Releases from 0.3.0 on push three things to GHCR next to the image: a keyless cosign signature, a GitHub artifact attestation of its build provenance, and one of its SPDX SBOM.

```bash
VERSION=0.6.0 # 0.3.0 or later
IMAGE=ghcr.io/ruslanpylypiuk/kuberbacguard:$VERSION
WORKFLOW=ruslanpylypiuk/Kube-RBAC-Guard/.github/workflows/release.yaml

# Build provenance
gh attestation verify "oci://$IMAGE" --repo ruslanpylypiuk/Kube-RBAC-Guard \
  --signer-workflow "$WORKFLOW" --source-ref "refs/tags/v$VERSION"

# SBOM
gh attestation verify "oci://$IMAGE" --repo ruslanpylypiuk/Kube-RBAC-Guard \
  --signer-workflow "$WORKFLOW" --source-ref "refs/tags/v$VERSION" \
  --predicate-type https://spdx.dev/Document/v2.3

# Signature
cosign verify "$IMAGE" \
  --certificate-identity "https://github.com/$WORKFLOW@refs/tags/v$VERSION" \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com
```

All three name the multi-arch image index, the digest the tag points to. The SBOM lists the linux/amd64 image; the arm64 image is built from the same modules.

### The binaries

Releases from 0.4.0 on attach an archive for each of Linux and macOS on amd64 and arm64 and for Windows on amd64, and `checksums.txt` with their SHA-256 sums. A keyless cosign signature, `checksums.txt.sigstore.json`, covers that file and so every archive in it. Each file has a build provenance attestation as well.

```bash
VERSION=0.6.0 # 0.4.0 or later
FILE=kuberbacguard_${VERSION}_linux_amd64.tar.gz
WORKFLOW=ruslanpylypiuk/Kube-RBAC-Guard/.github/workflows/release.yaml
gh release download "v$VERSION" --repo ruslanpylypiuk/Kube-RBAC-Guard --pattern "$FILE" --pattern 'checksums.txt*'

# Signature of the checksums, then the archive's checksum
cosign verify-blob checksums.txt --bundle checksums.txt.sigstore.json \
  --certificate-identity "https://github.com/$WORKFLOW@refs/tags/v$VERSION" \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com
grep " $FILE\$" checksums.txt | sha256sum -c

# Build provenance
gh attestation verify "$FILE" --repo ruslanpylypiuk/Kube-RBAC-Guard \
  --signer-workflow "$WORKFLOW" --source-ref "refs/tags/v$VERSION"
```

`hack/release-binaries.sh <version> <directory>` builds the same archives from the tag's commit, with the Go version of the release.

### The chart

Releases from 0.5.0 on list the chart in `checksums.txt` too, and it has a build provenance attestation. The file in the GitHub release and the one Helm pulls from GHCR are the same.

```bash
VERSION=0.6.0 # 0.5.0 or later
FILE=kuberbacguard-$VERSION.tgz
WORKFLOW=ruslanpylypiuk/Kube-RBAC-Guard/.github/workflows/release.yaml
helm pull oci://ghcr.io/ruslanpylypiuk/charts/kuberbacguard --version "$VERSION"
gh attestation verify "$FILE" --repo ruslanpylypiuk/Kube-RBAC-Guard \
  --signer-workflow "$WORKFLOW" --source-ref "refs/tags/v$VERSION"
```

To check it against `checksums.txt`, use the commands of [The binaries](#the-binaries) with this `FILE`.

## Upgrade the chart

`helm upgrade --reuse-values` keeps every value of the release, the old chart's defaults among them. A value the new chart added takes its default there. A default the new chart changed stays as it was: `--reset-then-reuse-values` (Helm 3.14 or later) keeps only the values you set, and takes every other from the new chart. CI renders the chart over the values of each earlier release (`make chart-upgrade`).

## A policy that leaves requests out

A request that the audit policy does not log is a use that nobody sees, and the permission reads `Unused`. If your policy has rules with `level: None`, or omits the stage `ResponseComplete`, give it to the collector. What it may keep out of the log then reads `Unobservable`, with the index of the rule:

```bash
kubectl -n kuberbacguard create configmap kbg-audit-policy --from-file=policy.yaml=/etc/kubernetes/audit-policy.yaml
helm upgrade kbg oci://ghcr.io/ruslanpylypiuk/charts/kuberbacguard --namespace kuberbacguard \
  --reuse-values --set auditPolicy.configMap.name=kbg-audit-policy
```

The collector stores the policy in the database, so the UI, `report`, and the [central page](#central-page) need nothing more. It does not start with a file that the API server would refuse, or one with a field it does not know.

To change the policy, change the API server's file first and restart the API server. Then replace the ConfigMap and restart the collector, which reads the file once, at its start. What either policy leaves out stays `Unobservable` while the window holds time from both. To see whether the log was written under the policy, run [`doctor`](guides/doctor.md) in the pod.

On EKS there is no file to give. The tool has the rules of the EKS policy built in.

## File mode

```bash
helm install kbg oci://ghcr.io/ruslanpylypiuk/charts/kuberbacguard --version 0.6.0 -n kuberbacguard --create-namespace \
  --set mode=file --set cluster=prod
```

The collector runs as root with every capability dropped, a read-only root filesystem and no privilege escalation, because the API server writes the log as root with mode `0600`. Its primary group is 65532, which it shares with the optional [web UI](#web-ui). Set `file.auditLogDir` if your `--audit-log-path` is elsewhere. The cursor (inode and offset) is saved with the counts, so a restarted pod resumes where the last commit ended, across log rotation. The first start reads the rotated backups (`audit-<time>.log`, compressed or not) oldest first, then `audit.log`; `file.start=end` starts at the end of `audit.log` instead. A collector that finds no position saved for its path takes the one saved for another path that points into the same files, so changing `file.auditLogDir` or `file.auditLogFile` to another mount of the same log does not count it again; it logs a warning when the positions it finds point elsewhere.

File mode supports one API server: the store is one ReadWriteOnce volume. On a control plane with several servers, use webhook mode, which receives every server's events in one place.

The window is dated by when records were written (`stageTimestamp`), so a watch opened before logging began does not move its start earlier. A running API server logs lease renewals every few seconds, so a stretch of `--quiet-gap` (10m) or more with no record, between two records or across a collector restart, means it was stopped or was not logging. In file and webhook mode that stretch is recorded as a quiet gap: the report lists it apart from the parts the collector could not read, and it does not count as time the log covered. An idle threshold longer than the covered time makes nothing read `Unused`, and the UI's idle window walks back over covered time only. With an audit policy so sparse that a running cluster logs nothing for 10 minutes, raise `--quiet-gap` or set it to `0`.

## Webhook mode

The API server posts `audit.k8s.io/v1` EventLists to the collector. The collector answers `200` only after the batch's counts are committed, `500` if the commit failed, and `400` or `413` for a batch it cannot read, such as one without an `items` list. The API server treats every non-`2xx` answer as a failure: it tries a batch five times over about 90 seconds (81 to 98, with its default `--audit-webhook-initial-backoff` of 10s), and then drops it. A batch that can never be read is therefore lost after its retries; the report lists how many distinct batches were rejected (retries of one batch count once). Redelivered events are counted once.

1. Create a serving certificate whose subject alternative names include `127.0.0.1`, and store it as a TLS Secret:

   ```bash
   kubectl -n kuberbacguard create secret tls kbg-webhook-tls --cert=tls.crt --key=tls.key
   ```

   The collector reads the certificate again when the kubelet updates the mounted Secret, so a renewal (cert-manager, or replacing the Secret) needs no restart.

2. Install the chart:

   ```bash
   helm install kbg oci://ghcr.io/ruslanpylypiuk/charts/kuberbacguard --version 0.6.0 -n kuberbacguard \
     --set mode=webhook --set cluster=prod --set webhook.tls.secretName=kbg-webhook-tls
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

4. Optional: have the collector accept no caller but the API server. Without this step anyone who reaches the port can post events, which can make an unused permission read `Used`. Sign a client certificate (`extendedKeyUsage = clientAuth`) with a CA of its own, not with the cluster's, whose certificates many clients hold. Name both files in the kubeconfig of every API server first:

   ```yaml
   users:
     - name: kube-apiserver
       user:
         client-certificate: /etc/kubernetes/pki/kuberbacguard-client.crt
         client-key: /etc/kubernetes/pki/kuberbacguard-client.key
   ```

   Then give the collector the CA:

   ```bash
   kubectl -n kuberbacguard create secret generic kbg-webhook-client-ca --from-file=ca.crt=client-ca.crt
   helm upgrade kbg oci://ghcr.io/ruslanpylypiuk/charts/kuberbacguard -n kuberbacguard --reuse-values \
     --set webhook.tls.clientCASecret.name=kbg-webhook-client-ca
   ```

   The collector reads the CA again when the Secret changes. To replace it, put the old and the new CA in the one file until every API server has a new certificate. The API server reads its kubeconfig only at start. A caller without a valid certificate fails the TLS handshake, which [a metric counts](#metrics), and its events are lost once it gives up.

Why a NodePort on `127.0.0.1`: the API server runs on the host network of each control-plane node, where it cannot resolve Service names. kube-proxy in iptables mode answers NodePorts on loopback (`route_localnet`), so the same kubeconfig works on every server, wherever the collector pod is scheduled. kube-proxy in IPVS or nftables mode does not answer on loopback: point the kubeconfig at the node's own IP instead and add that IP to the certificate.

The API server retries a failed batch for about 90 seconds, then drops it. A collector that starts more than a minute after its last stored event records a gap, which the report lists under Confidence. Batches the API server drops for other reasons (its buffer overflowing) are visible only in its own `apiserver_audit_error_total` metric.

### Memory

The collector reads at most `webhook.maxConcurrentBatches` batches at once (default 4), each at most `webhook.maxBodyBytes` (default 2 MiB), and decodes one event at a time, so its memory does not grow with the number of events in a batch. Another batch waits up to 5 seconds for a slot and then gets `429` with `Retry-After: 1`, which has the API server repeat each of its five attempts, for about 4 minutes in all; the report lists those refusals under Confidence, because a batch refused on every attempt is dropped. A real batch is far smaller than the cap: on k3s, Metadata-level events average 1.1 KB, so the API server's default batch of 400 events is about 0.5 MiB.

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

## EKS

> [!NOTE]
> Run once against a real EKS 1.35 cluster, with the collector on a laptop: every check of the demo scenario passed ([results](plan.md#first-real-run-14-dec-2026-eks-135-a-busy-dev-cluster-laptop-collector)). Not tested yet: the collector in the cluster with IRSA or Pod Identity, and the minimal IAM policy below. The run used an admin profile.

On EKS the API server is AWS's, so neither its log file nor its webhook flags are yours. EKS ships the audit log to CloudWatch Logs, log group `/aws/eks/<cluster>/cluster`, streams `kube-apiserver-audit-*`. The collector reads it with `FilterLogEvents`, the one AWS permission it needs, and reads RBAC from the Kubernetes API as in the other modes. It runs in the cluster from the chart, or on a laptop.

### 1. Turn on audit logging

Audit logging is off by default.

```bash
aws eks update-cluster-config --region us-west-2 --name demo \
  --logging '{"clusterLogging":[{"types":["audit"],"enabled":true}]}'
aws eks describe-cluster --region us-west-2 --name demo --query 'cluster.logging.clusterLogging'
```

EKS creates the log group with no expiry. If you set a retention, keep it longer than `--since` (7 days) plus the longest time the collector may be down: records past retention are gone, and the collector records that span as a gap. CloudWatch Logs bills ingestion and storage of the audit log. `FilterLogEvents` is not billed per GB scanned (Logs Insights is).

### 2. Give the collector read access to that log group

The whole AWS policy (account `111122223333`, region `us-west-2` and cluster `demo` are placeholders):

```json
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Effect": "Allow",
      "Action": "logs:FilterLogEvents",
      "Resource": [
        "arn:aws:logs:us-west-2:111122223333:log-group:/aws/eks/demo/cluster",
        "arn:aws:logs:us-west-2:111122223333:log-group:/aws/eks/demo/cluster:*"
      ]
    }
  ]
}
```

Both ARNs name the same log group: IAM has evaluated `FilterLogEvents` against either form. Which one suffices is step 8 of the [manual run](#manual-capture-and-end-to-end-check). Nothing else is needed: no `DescribeLogGroups`, no write. The collector finds the region and credentials with the default AWS chain: environment variables, the shared profile (SSO included), IRSA, EKS Pod Identity, then the instance role.

```bash
aws iam create-policy --policy-name kuberbacguard-read-audit --policy-document file://policy.json
```

Then give the policy to the chart's ServiceAccount (`<release>-kuberbacguard`, or `serviceAccount.name`), in one of two ways:

| | Setup | Chart values |
|---|---|---|
| EKS Pod Identity | Add-on `eks-pod-identity-agent`; a role trusting `pods.eks.amazonaws.com` (`sts:AssumeRole`, `sts:TagSession`) with the policy; then `aws eks create-pod-identity-association --cluster-name demo --namespace kuberbacguard --service-account kbg-kuberbacguard --role-arn arn:aws:iam::111122223333:role/kuberbacguard` | none |
| IRSA | The cluster's OIDC provider in IAM (`eksctl utils associate-iam-oidc-provider --cluster demo --approve`); then `eksctl create iamserviceaccount --cluster demo --namespace kuberbacguard --name kbg-kuberbacguard --role-name kuberbacguard --attach-policy-arn arn:aws:iam::111122223333:policy/kuberbacguard-read-audit --role-only --approve` | `serviceAccount.annotations."eks\.amazonaws\.com/role-arn"=arn:aws:iam::111122223333:role/kuberbacguard` |

### 3. Install

```bash
helm install kbg oci://ghcr.io/ruslanpylypiuk/charts/kuberbacguard --version 0.6.0 -n kuberbacguard --create-namespace \
  --set mode=eks --set cluster=demo --set eks.clusterName=demo --set eks.region=us-west-2
```

Set `cluster` to the name you will pass to `report`; the EKS name is the natural choice. The pod runs as 65532, non-root, with a read-only root filesystem and no `hostPath`. It mounts only the database and `/tmp`. It needs egress to `logs.<region>.amazonaws.com` (and to STS or the Pod Identity agent for credentials). The chart's NetworkPolicy restricts ingress only.

On a laptop, the same collector reads with your AWS profile and kubeconfig. `--cluster` defaults to `--eks-cluster`:

```bash
AWS_PROFILE=prod kuberbacguard collect --mode eks --eks-cluster demo --region us-west-2 --db kbg.db
# or read what is there and exit
AWS_PROFILE=prod kuberbacguard collect --mode eks --eks-cluster demo --region us-west-2 --db kbg.db --follow=false
kuberbacguard report --db kbg.db --cluster demo --format markdown
```

### How it reads a log that arrives late

CloudWatch Logs sorts and filters by each record's own time, and EKS delivers "within a few minutes" on a best-effort basis. A record can therefore turn up after later records were read. The collector reads the same time order in two passes, and each record belongs to exactly one of them by its lateness (arrival minus its own time):

| Pass | Reads up to | Emits a record when |
|---|---|---|
| head | the log's clock minus `--settle` (5m) | it arrived at most `--settle` minus `--margin` (3m) after its time, or it is older than the first start minus `--late` |
| late | the log's clock minus `--late` (1h) | the rest |

- A record that arrives up to `--late` minus `--margin` (58m) late is read once. Later than that it may be missed; the collector logs the largest lateness it sees past half of that bound.
- "The log's clock" is the `Date` header of CloudWatch Logs' answers. The collector refuses to run when its own clock is more than 30s off.
- `--settle`, `--late` and `--margin` are saved in the cursor at the first start. A later start with other values is refused, because which pass owns a record depends on them. To change them, start once with the new values and `--reset-cursor`: both passes restart at the older saved position, so up to `--late` of requests may be counted twice, and none is skipped.
- The first start reads `--since` (168h) of history, so a cluster that already had audit logging on reports a week at once. History older than the first start minus `--late` is read by the head pass whatever its lateness. With `--since` shorter than `--late`, both passes start at `--since`. A start after a stop reads the missed time `--late` at a time, so silences are found as it goes and the saved position stays small.
- `--follow=false` runs one round of both passes and exits. Late records of the last hour are read by the next run, and until then the report says that records after a given time may still arrive.
- Throttling (every code the AWS SDK treats as throttling, `LimitExceededException` included), `5xx` answers, dropped connections and requests unanswered after a minute are retried with backoff and lose nothing. Requests are spaced 500ms apart, under the smallest per-account quota for `FilterLogEvents` (5 a second in some regions), which every reader in the account shares. A denied call or a missing log group stops the collector with the error.

### Gaps and silent request classes

| What | Recorded when | Effect on the report |
|---|---|---|
| The whole log is silent | No record for `--quiet-gap` (10m) of event time, once both passes have read past it | A Confidence line, when the span overlaps the analysed window |
| `get`, `list` or `watch` is silent while other requests arrive | No such request for `--class-quiet-gap` (6h) of minutes in which the log had records | Every grant of that verb (and `*`) reads `Unobservable` instead of `Unused` while the span overlaps the analysed window |
| A class never seen in the analysed window | Always, on EKS | The same: that verb's grants read `Unobservable` |
| A truncated line | CloudWatch cut a long event, and its user, verb and resource still parse | Counted as allowed at the record's time; the report gives the count |

Kubelet node-lease updates are logged by the EKS audit policy, every 10 seconds per node, so a cluster with nodes is never silent for 10 minutes unless delivery stopped. A cluster with no nodes may be, and records a gap. EKS's own policy drops some requests (`level: None`): core `events`, `/healthz*`, `/version`, `/swagger*`, and a few control-plane reads such as kube-proxy's watches of endpoints and services. A grant those requests would need reads `Unobservable` on EKS, with the reason. Users named `eks:*` are EKS's own and hidden with the system identities.

There is no idle gap after a restart, unlike webhook mode: the log keeps the records of the downtime, and the restart reads them.

### Manual capture and end-to-end check

Run once against a disposable EKS cluster, with an AWS profile that may change that cluster. It turns on audit logging (CloudWatch ingestion charges apply) and creates the namespace `demo`. Steps 1 to 7 passed on 14 Dec 2026, step 6 without meeting a truncated line. Step 8, in the cluster with the minimal policy, has not been run yet. The table after the steps says what each one settles.

```bash
export AWS_PROFILE=<profile> AWS_REGION=us-west-2 CLUSTER=<eks cluster> CTX=<kube context of that cluster>
export WORK=$(mktemp -d) GROUP=/aws/eks/$CLUSTER/cluster
make build

# 1) Audit logging on, then wait about 10 minutes for the first records.
aws eks update-cluster-config --name "$CLUSTER" --logging '{"clusterLogging":[{"types":["audit"],"enabled":true}]}'

# 2) The demo/excess scenario from the kind e2e, as the ServiceAccount.
source hack/lib/demo.sh
demo_setup && demo_kubeconfig && demo_list && demo_get && demo_watch && demo_exec
START_MS=$(( ($(date +%s) - 3600) * 1000 ))

# 3) Capture raw records for fixtures (stays in $WORK; scrub before committing).
aws logs filter-log-events --log-group-name "$GROUP" --log-stream-name-prefix kube-apiserver-audit- \
  --start-time "$START_MS" --output json > "$WORK/capture.json"

# 4) Lateness: median, 99th percentile and maximum of ingestionTime - timestamp, in seconds.
jq '[.events[] | (.ingestionTime - .timestamp) / 1000] | sort | {n: length, p50: .[length/2|floor], p99: .[length*0.99|floor], max: .[-1]}' "$WORK/capture.json"

# 5) Heartbeat: node lease updates per minute, and EventId on every record.
jq -r '.events[] | .message | fromjson? | select(.objectRef.resource == "leases" and .verb == "update" and (.user.username | startswith("system:node:"))) | .stageTimestamp[0:16]' "$WORK/capture.json" | uniq -c | head
jq '[.events[] | select(.eventId == null)] | length' "$WORK/capture.json"

# 6) Truncated lines: records whose message is not whole JSON.
jq '[.events[] | select((.message | try fromjson catch null | type) != "object")] | length' "$WORK/capture.json"

# 7) Wait 10 more minutes, then collect from the laptop, one shot, and check the predicate.
bin/kuberbacguard collect --mode eks --eks-cluster "$CLUSTER" --context "$CTX" --since 2h --follow=false --db "$WORK/kbg.db" --metrics-listen=
bin/kuberbacguard report --db "$WORK/kbg.db" --cluster "$CLUSTER" --context "$CTX" --format json --out "$WORK/report.json"
demo_check "$WORK/report.json"

# 8) The same from the chart, with only the policy above (step 2 of this guide), then:
POD=$(kubectl --context "$CTX" -n kuberbacguard get pod -l app.kubernetes.io/instance=kbg -o name | head -1)
kubectl --context "$CTX" -n kuberbacguard logs "$POD" | grep -E "cursor|resuming|gap|lateness|reached the log"
kubectl --context "$CTX" -n kuberbacguard exec "$POD" -- kuberbacguard report --db /data/kuberbacguard.db --cluster "$CLUSTER" --format json > "$WORK/report-incluster.json"
demo_check "$WORK/report-incluster.json"

# 9) Clean up.
kubectl --context "$CTX" delete namespace demo
```

| Step | Pass when | Settles |
|---|---|---|
| 4 | `max` well under 180s (`--settle` minus `--margin`) for most records, and under 3480s for all | Whether the late pass ever fires, and the defaults |
| 5 | A lease update in every minute; no record without `eventId` | The heartbeat behind `--quiet-gap`; IDs used by the cursor |
| 6 | A count, and for any truncated line, where the cut falls | Truncation salvage |
| 7, 8 | `demo_check` passes; the window has no gap; `kuberbacguard_source_requests_total` shows no `error` | The whole path, laptop and in-cluster, with the minimal policy |
| 8 | Repeated with each `Resource` ARN alone in the policy: the collector starts with one of them | Which ARN form IAM evaluates |

Also record: the user names EKS writes for IAM principals (role sessions, access entries), the `eks:*` identities seen, the request count and the run's cost.

## One cluster per name

A database holds one window per `--cluster` name (`cluster` in the chart), and the window belongs to one cluster. The collector stores that cluster's identity with it: the UID of ClusterRole `cluster-admin`, read from the RBAC it lists anyway, so it costs no permission and no request. A collector of another cluster under the same name stops at its first flush, before it writes a row:

```
flush: cluster "default" in /data/kuberbacguard.db belongs to another cluster (UID 3f2a...); this one is 9c41...: pass --cluster a name of its own
```

Without the check the second cluster's requests merged into the first cluster's window, and the first cluster's weeks of observation stood in for grants the second had held for minutes, which could read `Unused`.

- Give every cluster its own name when two collect into one database file.
- A cluster rebuilt under its old name is a new cluster and is refused. Give it a new name; the old window stays as history.
- If the cluster is the same and only `cluster-admin` was deleted and recreated, pass `--cluster-uid` with the stored UID from the message (in the chart, `extraArgs: [--cluster-uid=3f2a...]`) to keep the window.
- A collector that reads no RBAC (`--no-snapshot`) knows no identity unless `--cluster-uid` gives one. It collects as before and claims nothing.
- A database an older version wrote has no identity. The first flush of this version claims it.

## Postgres

`database.url` points the collector at a Postgres database instead of SQLite on the volume. Use it to run webhook mode on [several replicas](#webhook-ha), or to keep the store outside the cluster. The chart then renders no PersistentVolumeClaim, and the [web UI](#web-ui) runs as its own Deployment. File mode cannot write Postgres and is refused: the collector on every control-plane node would share one cursor. Collect such a cluster with webhook mode.

1. Create the collector's login and a database it owns. The collector creates the tables at its first start, and later versions add columns and tables, under a lock, so many collectors may start at once.

   ```sql
   CREATE ROLE kuberbacguard LOGIN PASSWORD '...';
   CREATE DATABASE kuberbacguard OWNER kuberbacguard;
   ```

2. Store the password, and the CA that signed the server's certificate, as Secrets:

   ```bash
   kubectl -n kuberbacguard create secret generic kbg-db --from-file=password=./password
   kubectl -n kuberbacguard create secret generic kbg-db-ca --from-file=ca.crt=./ca.crt
   ```

3. Install with the URL, without a password in it:

   ```bash
   helm install kbg oci://ghcr.io/ruslanpylypiuk/charts/kuberbacguard --version 0.6.0 -n kuberbacguard \
     --set mode=webhook --set cluster=prod --set webhook.tls.secretName=kbg-webhook-tls \
     --set database.url=postgres://kuberbacguard@db.example.com:5432/kuberbacguard \
     --set database.passwordSecret.name=kbg-db --set database.caSecret.name=kbg-db-ca
   ```

| Value | Default | What it does |
|---|---|---|
| `database.url` | empty: SQLite on the volume | `postgres://` or `postgresql://` URL. One with a password in it, or `password=` in its query, is refused |
| `database.passwordSecret.name`, `.key` | empty, `password` | The password, mounted read-only at `/etc/kuberbacguard/db/password` (mode `0440`, group 65532) and passed as `--db-password-file`. The collector reads it at every new connection, so a rotated Secret needs no restart once the kubelet has updated the file. It is in no value, argument or environment variable |
| `database.caSecret.name`, `.key` | empty, `ca.crt` | The server's CA, mounted at `/etc/kuberbacguard/db-ca/ca.crt` and named by `PGSSLROOTCERT`. Empty: the image's public CAs |

A URL without `sslmode` connects with `verify-full`: TLS, a certificate the CA signed, and the URL's host name in it. Use the name the certificate holds, such as the Service's `<name>.<namespace>.svc` for a database in the cluster. A weaker mode must be written into the URL (`?sslmode=require`, or `?sslmode=disable` for a test database).

The collectors still list ClusterRoles, which give them the cluster's [identity](#one-cluster-per-name) at start. On Postgres a flush with no identity is refused, so a collector that cannot read RBAC at its start fails its first flush and restarts until it can. To not depend on that read, pass the stored UID: `extraArgs: [--cluster-uid=<UID>]`.

Each collector holds one connection. The UI opens a pool of at most four connections for each view it builds (once per `ui.refresh`) and each read of the exception list, one for each exception write, and closes each when done, so it holds none between reads. The store keeps no session state, and a flush's lock and timeout live in its transaction, so PgBouncer in transaction mode can sit in front of a database many clusters share (by design; not run in this repo's tests). One database is one trust domain: every collector login can write every cluster's rows.

The UI of a collector's release uses the collector's login, which can write counts, as it can write the SQLite file. The [central page](#central-page) is a release of its own, so its `database.url` can name [a login that writes exceptions alone](#a-login-for-each-component).

Moving a release from SQLite to Postgres with `helm upgrade` deletes the release's PersistentVolumeClaim and the SQLite database on it. [Copy the cluster to Postgres](#from-sqlite-to-postgres) first, or the collector starts a new window there.

### A login for each component

The login of step 1 owns the database and can do everything. A `report`, `generate` or `serve` you run yourself needs less. Start the collector once, so the tables exist, then run this in its database as an administrator:

```sql
CREATE ROLE krg_report LOGIN PASSWORD '...';
CREATE ROLE krg_ui LOGIN PASSWORD '...';
GRANT CONNECT ON DATABASE kuberbacguard TO krg_report, krg_ui;
GRANT USAGE ON SCHEMA public TO krg_report, krg_ui;
GRANT SELECT ON usage, windows, exceptions, snapshots, history, births, meta TO krg_report, krg_ui;
GRANT INSERT, DELETE ON exceptions TO krg_ui;
```

| Login | Runs | Can |
|---|---|---|
| `kuberbacguard` | `collect`, `copy --to` | Create the tables, add columns and tables after an upgrade, and read and write every row |
| `krg_report` | `report`, `check`, `generate`, `serve --read-only`. `copy --from` also needs `SELECT` on `cursors` | Read |
| `krg_ui` | `serve`, and so the [central page](#central-page) | Read, and add and remove exceptions. It cannot change a count or a window |

Every login needs `SELECT` on `meta`, which holds the oldest version that may open the database. Without it a command cannot tell whether it is too old to read the tables. It refuses the database, and the error names the missing grant.

When several clusters write one database, each collector can have a login that does not own the tables:

```sql
CREATE ROLE krg_collector LOGIN PASSWORD '...';
GRANT CONNECT ON DATABASE kuberbacguard TO krg_collector;
GRANT USAGE, CREATE ON SCHEMA public TO krg_collector;
GRANT SELECT, INSERT, UPDATE ON usage, windows, cursors, snapshots, history, births TO krg_collector;
GRANT SELECT, INSERT ON meta TO krg_collector;
```

It can still write every cluster's counts, but it can neither write nor read an exception. `report` and the UI read them, so with this login both fail with `permission denied for table exceptions`. [Report as `krg_report`](#report), and in place of `ui.enabled` run the [central page](#central-page) as `krg_ui`.

Every collector runs `CREATE TABLE IF NOT EXISTS` at its start, which Postgres refuses without `CREATE` on the schema even when the tables exist. Only the owner can add a column, so after an upgrade that adds one, start a collector with the owner's login first. Until then the others stop with `must be owner of table`. Version 0.5.0 added one to `windows`. 0.4.0 and 0.6.0 add none. The tables `history` and `births` are created only by the login that owns `windows`, so that one login owns every table.

CI runs this SQL on Postgres 18 and checks what each login can and cannot do. [One role per command](internals/security.md#one-role-per-command) says why the logins are split.

### Grant the history after an upgrade

From 0.4.0 on a collector keeps the history of the cluster's RBAC, since when each rule and each subject is there, in the new table `history`, and the ServiceAccounts the audit log shows created in the new table `births`. A database on which every login is the owner's needs nothing. With the logins above, the ones that do not own the tables need a new grant:

1. Upgrade the collector that logs in as the tables' owner first. Its start creates both tables, and from 0.5.0 on adds a column to `windows`, which needs no grant. If no release uses that login, start one by hand with the new version, and stop it once it logs `collecting`. It stores nothing:

   ```bash
   kuberbacguard collect --mode webhook --insecure-http --listen 127.0.0.1:0 --metrics-listen '' --no-snapshot \
     --cluster none --cluster-uid none --db postgres://kuberbacguard@db.example.com:5432/kuberbacguard --db-password-file ./password
   ```

2. Run this as the owner:

   ```sql
   GRANT SELECT, INSERT, UPDATE ON history, births TO krg_collector;
   GRANT SELECT ON history, births TO krg_report, krg_ui;
   ```

3. Upgrade the other releases, the central page among them.

In another order no count is lost, but a collector of 0.5.0 or later that finds `windows` without the column stops at its start with `must be owner of table windows`. In webhook mode the pod of the old version goes on until the new one is ready. In file and eks mode the new one resumes the log where the old one stopped, once the owner's login has started one.

The readers stop once the tables are there. `report`, `generate`, `mcp` and the web UI fail without their grants, because a report without the history or the births would propose what is too new to judge:

```
permission denied for table history: GRANT SELECT ON history TO krg_ui (docs/deploy.md)
```

A collector without its grant on `history` collects and stores its snapshot as before, keeps no history, counts every read as `failed` in [`kuberbacguard_rbac_reads_total`](#metrics), and logs once what is missing:

```
the history of cluster "prod" is not kept: permission denied for table history: GRANT SELECT, INSERT, UPDATE ON history TO krg_collector (docs/deploy.md)
```

It needs no restart: its next read of the RBAC finds the grant and starts the history. What changed before that read is dated by each object's own time alone.

A collector without its grant on `births` says so at the first ServiceAccount it sees created:

```
the creation of ServiceAccounts in cluster "prod" is not stored, so a grant to a new one can read Unused: permission denied for table births: GRANT SELECT, INSERT, UPDATE ON births TO krg_collector (docs/deploy.md)
```

It keeps up to 20,000 of them in memory, offers them to the database once a minute, and needs no restart after the grant. A restart before the grant forgets them.

### From SQLite to Postgres

`kuberbacguard copy --from <db> --to <db> --cluster <name>` moves one cluster's usage, window, source cursors, exceptions, [RBAC history](internals/store.md#rbac-history) and [ServiceAccount creations](internals/store.md#serviceaccount-creations) to another database, SQLite or Postgres, either way. It reads the source in one transaction that sees one moment, so no cursor is ahead of its counts, and writes the target in one transaction. A target that holds anything of the cluster is refused and left unchanged, so a second copy cannot count a request twice, and a copy that fails writes nothing. A database that 0.2.0 or an earlier release wrote may hold a key with bytes Postgres cannot hold: copy writes it escaped (`%FF`), as the collector writes such a key now, and adds together the rows whose keys are then equal. `--from-password-file` and `--to-password-file` give each `postgres://` side its password; without them it comes from `PGPASSWORD`.

The history keeps its dates. If the collector's first read of the RBAC after the move begins within 3.5 `--snapshot-refresh` of its last one before it (17.5 minutes by default, an hour at most), the history goes on as if nothing had moved. A later read cannot know what happened meanwhile, so it dates each role and binding that was written since, or that Kubernetes gives no time for. The new database's clock decides, so keep it right. If it is still before the last read, the first one counts as later too.

A source login that may not read the table `history` or `births` fails the copy, and the error names [the grant](#grant-the-history-after-an-upgrade). A source that 0.3.0 wrote has no such tables and is copied without them. Run the `copy` of the version that collects: 0.3.0's leaves both behind and does not say so.

The steps are for webhook and eks mode, whose collector is a Deployment, with release `kbg`, cluster `prod`, and the database and Secrets of steps 1 and 2 of [Postgres](#postgres). The image has no shell, so a pod of its own runs the copy on the release's volume.

1. Check that the release's image has `copy`, and upgrade the release first, still on SQLite, if it has not. Then stop the collector, so the database stops changing. In webhook mode the API server retries the batches it sends meanwhile, for about 90 seconds, so keep the next step short. In eks mode the collector resumes the log at the copied cursor.

   ```bash
   kubectl -n kuberbacguard exec deployment/kbg-kuberbacguard -- kuberbacguard copy -h >/dev/null && echo has copy
   IMAGE=$(kubectl -n kuberbacguard get deployment/kbg-kuberbacguard -o jsonpath='{.spec.template.spec.containers[?(@.name=="collect")].image}')
   kubectl -n kuberbacguard scale deployment/kbg-kuberbacguard --replicas=0
   kubectl -n kuberbacguard wait --for=delete pod -l app.kubernetes.io/name=kuberbacguard,app.kubernetes.io/instance=kbg --timeout=2m
   ```

2. Copy the cluster from a pod that runs that image and mounts the volume and the two Secrets:

   ```bash
   kubectl -n kuberbacguard apply -f - <<EOF
   apiVersion: v1
   kind: Pod
   metadata:
     name: kbg-copy
   spec:
     restartPolicy: Never
     securityContext: {runAsUser: 65532, runAsGroup: 65532, runAsNonRoot: true, fsGroup: 65532, seccompProfile: {type: RuntimeDefault}}
     containers:
       - name: copy
         image: $IMAGE
         args: [copy, --from=/data/kuberbacguard.db, --cluster=prod, --to-password-file=/etc/kuberbacguard/db/password,
           --to=postgres://kuberbacguard@db.example.com:5432/kuberbacguard]
         env: [{name: PGSSLROOTCERT, value: /etc/kuberbacguard/db-ca/ca.crt}]
         securityContext: {allowPrivilegeEscalation: false, readOnlyRootFilesystem: true, capabilities: {drop: [ALL]}}
         volumeMounts:
           - {name: data, mountPath: /data}
           - {name: db-password, mountPath: /etc/kuberbacguard/db, readOnly: true}
           - {name: db-ca, mountPath: /etc/kuberbacguard/db-ca, readOnly: true}
           - {name: tmp, mountPath: /tmp}
     volumes:
       - {name: data, persistentVolumeClaim: {claimName: kbg-kuberbacguard-data}}
       - {name: db-password, secret: {secretName: kbg-db, defaultMode: 288, items: [{key: password, path: password}]}}
       - {name: db-ca, secret: {secretName: kbg-db-ca, items: [{key: ca.crt, path: ca.crt}]}}
       - {name: tmp, emptyDir: {}}
   EOF
   kubectl -n kuberbacguard wait --for=jsonpath='{.status.phase}'=Succeeded pod/kbg-copy --timeout=5m
   kubectl -n kuberbacguard logs kbg-copy
   ```

   The log ends with `copied cluster "prod" from /data/kuberbacguard.db to postgres://...`, the number of usage rows, events, cursors, exceptions and ServiceAccount creations, and `RBAC history since` its first read, or `no RBAC history`. The volume is mounted writable because SQLite reads a database in WAL mode through a shared-memory file beside it; the copy changes nothing in the database. If the pod fails, its log says why and the database holds nothing of the cluster: `kubectl -n kuberbacguard scale deployment/kbg-kuberbacguard --replicas=1` collects into SQLite again.

3. Upgrade the release to the database, which deletes the volume, and remove the copy's pod:

   ```bash
   helm upgrade kbg oci://ghcr.io/ruslanpylypiuk/charts/kuberbacguard --version 0.6.0 -n kuberbacguard --reuse-values \
     --set database.url=postgres://kuberbacguard@db.example.com:5432/kuberbacguard \
     --set database.passwordSecret.name=kbg-db --set database.caSecret.name=kbg-db-ca
   kubectl -n kuberbacguard delete pod kbg-copy
   ```

The collector reads the cluster's identity at its start, finds it in the copied window, and continues that window. The same command copies a cluster from Postgres back to a SQLite file, which it creates.

Verified on 24 Dec 2026 by `hack/pg.sh hack/e2e-copy.sh` on Postgres 18.7, outside a cluster, three runs. A webhook collector on SQLite received two of four batches, `copy` moved the cluster, a collector on Postgres received the other two, and the report equalled that of one SQLite collector that received all four. A second copy was refused. A cluster of 20,000 usage rows and a history of 15,400 objects copied from SQLite to Postgres in 1.0 to 1.1s, with a peak of 63 to 77 MiB (`/usr/bin/time`), and the collector's first read on Postgres changed nothing in the history. The chart steps above were not run on a cluster.

### Webhook HA

```bash
helm install kbg oci://ghcr.io/ruslanpylypiuk/charts/kuberbacguard --version 0.6.0 -n kuberbacguard \
  --set mode=webhook --set cluster=prod --set webhook.tls.secretName=kbg-webhook-tls --set webhook.replicas=2 \
  --set database.url=postgres://kuberbacguard@db.example.com:5432/kuberbacguard \
  --set database.passwordSecret.name=kbg-db --set database.caSecret.name=kbg-db-ca
```

`webhook.replicas` above 1 needs `database.url` and is refused without it. The chart then renders that many collectors behind the same NodePort Service, a rolling update that starts a new pod before it stops an old one, a PodDisruptionBudget that lets one collector go at a time, a soft spread over nodes (`ScheduleAnyway`, so a cluster with fewer schedulable nodes still runs every replica), and a `preStop` sleep of 5s on each collector. One webhook collector on Postgres also rolls this way. The `sleep` action needs Kubernetes 1.30 or later. eks mode keeps one replica and `Recreate` with a URL: a second reader of one log would count every record twice.

kube-proxy picks a collector for each connection the API server opens, and the API server keeps its connections open, so a replica started later receives batches only once a new connection reaches it. When a replica is deleted, it leaves the Service's endpoints and keeps serving for the 5s sleep, while kube-proxy stops sending it new connections; then the batches in flight finish and commit, the API server sends the next ones over a connection to another replica, and a batch that failed is retried there. Without the sleep the collector would close its listener while kube-proxy still sent it connections, and a batch refused on its last retry would be lost. The replicas write one cluster's rows, one flush at a time under a row lock, so the counts add up whatever replica a batch reached.

The replicas share the webhook source ID, and with it one cursor row. A request's stages and recently delivered events are remembered per process, so a request whose two stages reach two replicas, such as a watch whose replica stops while it is open, or a batch sent again to the other replica, counts twice. That raises a count and never makes a grant `Unused`. A source ID per pod would keep them apart, but pod names change at every restart, so cursor rows and the window's sources would grow without bound. A replica that receives nothing for `--quiet-gap` while another is busy records no gap: it measures the silence from the cluster's stored window.

A cluster's flushes run one at a time, so keep the database close to the collectors, within about 2 ms (inferred from flush times measured on a loopback Postgres).

Verified on 21 Dec 2026 with `make kind-incluster-up e2e-kind-incluster` (kind v0.31.0, Kubernetes v1.35.0, `postgres:18` as one pod with TLS, `verify-full`), in three runs of its `webhook-ha` mode: two collectors, the demo/excess scenario, and the replica the API server was sending to deleted while the scenario's watch was open. Each report from Postgres passed the predicate with no gap and no rejected batch, the API server gave up on no event once delivery had begun, and every count equalled what one collector counted in file mode: the watch ended within the deleted replica's 5s, so both its stages reached it. The UI's own Deployment served the same view, and the replacement replica received batches too (one flush each run). Flush p99, interpolated in the histogram as Prometheus's `histogram_quantile` does, was 16 to 58 ms on the deleted collector and 16 to 231 ms on the survivor. The 229 and 231 ms came from one or two flushes in the 64 to 256 ms bucket, which the buckets cannot place more closely; the SQLite collector of webhook mode, the baseline, had such a flush in one of four runs, and a run with Postgres logging lock waits over 20 ms had none, so the cause is likely the shared test machine, not Postgres. No batch was answered `429`, and peak memory (`memory.peak`) was at most 15 MiB on the deleted collector and 21 MiB on the survivor (baseline 28 MiB). Before the `preStop` sleep, one run in three lost a batch of 5 events: its last retry reached the deleted replica after it had closed its listener.

## Central page

One page can show every cluster whose collector writes to one Postgres database. Each cluster's collector stores that cluster's RBAC beside its counts (`publishSnapshot=true`), and a release of its own, `central.enabled=true`, runs `kuberbacguard serve --all-clusters` on that database. The page asks no Kubernetes API, so it holds no login to any cluster and needs no route to one.

1. In each cluster, run a collector on [Postgres](#postgres), in webhook or eks mode, with a [cluster name of its own](#one-cluster-per-name) and `publishSnapshot=true`:

   ```bash
   helm install kbg oci://ghcr.io/ruslanpylypiuk/charts/kuberbacguard --version 0.6.0 -n kuberbacguard \
     --set mode=webhook --set cluster=prod-eu --set webhook.tls.secretName=kbg-webhook-tls --set publishSnapshot=true \
     --set database.url=postgres://kuberbacguard@db.example.com:5432/kuberbacguard \
     --set database.passwordSecret.name=kbg-db --set database.caSecret.name=kbg-db-ca
   ```

   At every `snapshotRefresh` (5m) the collector then also lists pods, ReplicaSets, Deployments, StatefulSets, DaemonSets, Jobs and CronJobs, which the ClusterRole allows it with this value, and stores them with the RBAC.

2. Create the login `krg_ui` as in [a login for each component](#a-login-for-each-component), and store its password and the CA where the page will run, in one of the clusters or in another:

   ```bash
   kubectl create namespace kuberbacguard-central
   kubectl -n kuberbacguard-central create secret generic central-db --from-file=password=./ui-password
   kubectl -n kuberbacguard-central create secret generic kbg-db-ca --from-file=ca.crt=./ca.crt
   ```

3. Install the page, and open it:

   ```bash
   helm install central oci://ghcr.io/ruslanpylypiuk/charts/kuberbacguard --version 0.6.0 -n kuberbacguard-central \
     --set central.enabled=true --set database.url=postgres://krg_ui@db.example.com:5432/kuberbacguard \
     --set database.passwordSecret.name=central-db --set database.caSecret.name=kbg-db-ca
   kubectl -n kuberbacguard-central port-forward deployment/central-kuberbacguard-ui 8080:8080
   open http://localhost:8080/
   ```

The release renders one Deployment, `central-kuberbacguard-ui`, and nothing that collects: no collector, no ClusterRole, no ServiceAccount and no volume claim. Its pod runs as the namespace's `default` ServiceAccount, or the one `serviceAccount.name` gives, with no API token mounted. The `ui` values work as for [one cluster](#web-ui), and need no `ui.enabled`: a sign-in mode adds the Service, and `networkPolicy.enabled` the NetworkPolicy. `mode`, `cluster` and `publishSnapshot` belong to the collectors' releases and are refused here, so `helm upgrade --set central.enabled=true` on such a release fails and does not remove its collector.

The page opens on a [card per cluster](internals/report-generate-ui.md#the-overview), the ones that need attention first. A card opens the cluster's map, where the cluster's name in the header is the switcher. A cluster is listed once its collector has written to the database. One whose collector does not publish has no view, and its card says so.

**A cluster that is not current proposes nothing.** When its RBAC was last read more than 15 minutes ago, because the collector or the cluster is gone, or when its audit log ends that long before the RBAC was read, the cluster is held: the map stays, every permission that would read `Unused` reads `Unobservable`, the page says why and how old the RBAC is, and `GET /api/v1/plan` answers `409`. Keep `snapshotRefresh` well below 15 minutes, or the page holds that cluster between reads.

Everyone who signs in sees every cluster of the database, and can except in every one unless `ui.readOnly` is set. Run one database and one central page for each group of clusters whose operators may see each other's access.

### Remove a retired cluster

A cluster that is gone stays on the page, held, and after an hour as one that stopped reporting, until its rows are deleted. Uninstall its collector first: one that still runs would start a new window for the cluster at its next flush. Then run this as the tables' owner, with the cluster's name in all seven lines:

```sql
BEGIN;
DELETE FROM windows WHERE cluster = 'old-prod';
DELETE FROM usage WHERE cluster = 'old-prod';
DELETE FROM cursors WHERE cluster = 'old-prod';
DELETE FROM snapshots WHERE cluster = 'old-prod';
DELETE FROM history WHERE cluster = 'old-prod';
DELETE FROM births WHERE cluster = 'old-prod';
DELETE FROM exceptions WHERE cluster = 'old-prod';
COMMIT;
```

Keep it one transaction, with `windows` first. A window whose usage is gone would say that nobody used anything, and every grant of the cluster would read `Unused`. Deleting the window first also takes the lock a flush of that cluster takes. A database that no collector after 0.3.0 has opened has no tables `history` and `births`: leave those lines out there.

> [!CAUTION]
> This cannot be undone. Take a backup if the cluster's history matters.

Verified on 22 Dec 2026 with `make e2e-central` (kind v0.31.0, Kubernetes v1.35.0, Helm 4.3.3, `postgres:18` as a container beside the clusters, TLS with `verify-full`), two runs that passed every check. Cluster `a` collected as `kuberbacguard` and was deleted. Cluster `b` collected as `krg_collector`, and the page ran there as `krg_ui`. The page listed both. `b` read as `report --rbac stored` read it. Fifteen minutes after its last RBAC read `a` was held, with the reason and the age: nothing read `Unused`, nothing was proposed, and its plan answered `409`. The central pod had no token, and its ServiceAccount could do no more than one nobody granted anything. The SQL above, taken from this page, removed `a`. CI runs it on Postgres 18 too. k3s was not run.

## Web UI

`kuberbacguard serve` shows which permissions each subject used, as a page and as `GET /api/v1/view`, and the [roles to generate](#generated-roles) for one. The chart runs it as a second container in the collector's pod (`ui.enabled=true`, off by default), or with [Postgres](#postgres) as its own one-replica Deployment, `<release>-kuberbacguard-ui`, that reads the same database. It reads the collector's database read-only, and its one write is an [exception](#exceptions) into the same database; it never writes the cluster. It has its own `ui.resources` and `ui.goMemLimit`, and only a liveness probe, so it cannot take the pod out of the webhook Service by being unready. Until the collector has recorded an event the page says it is waiting. It reads the cluster's RBAC every `ui.refresh` (5m), and proposes nothing from RBAC older than `ui.maxRBACAge` (15m). With a `ui.refresh` above that it does not start, so raise both.

The page's "Unused if idle for" control, or `GET /api/v1/view?idle=3d|7d|30d|auto`, counts a permission as used only if it was last used within that long before the end of the audit window, so a permission used last week but not since reads as unused with `3d`. The page opens on `7d`, so weekly jobs read as used, or on the whole window while the log is shorter than a week. `auto` is the one it opens on. The verdicts, narrowed rules and removable bindings all follow the threshold; any other value answers 400. "Hide system identities" hides control-plane subjects, `system:` users and groups, and everything in `kube-system`, and the removal candidates follow it.

A permission that was added too recently for the threshold is grey with the word "new", and the panel says from which day it can be judged. A strip under the header says when the collector's history of the cluster's RBAC starts, or when its latest gap ended, while that is inside the window: a permission added while no collector read the RBAC may show as unused too soon. Dismiss it, and it stays away in that browser until the history has a new gap.

| `ui.auth.mode` | Who gets in | Reached through |
|---|---|---|
| `none` (default) | anyone allowed to port-forward to the pod (`pods/portforward`) | `kubectl port-forward` to the pod's loopback |
| `basic` | users in an htpasswd file of bcrypt hashes | an Ingress with TLS to Service `<release>-kuberbacguard-ui` |
| `oidc` | users of your identity provider who are in the allow lists | an Ingress with TLS |
| `proxy` | users an authenticating proxy, such as an oauth2-proxy sidecar, signed in | an Ingress to the proxy |

Every signed-in user sees every subject: the page is a map of who can do what, so the allow lists decide who may see it. With the UI enabled, the ClusterRole also gets `list` on pods, ReplicaSets and Jobs, which say which workload runs as a ServiceAccount. It never gets `get`, `watch` or a write verb: the code only lists.

The UI runs as user 65532. To share the SQLite database with the collector, which runs as root in file mode, the pod runs both with primary group 65532 and `fsGroup: 65532`, and the collector creates the database with mode `0660`, so the UI can take its read locks in the `-shm` file and write exceptions. Keep the `data` volume writable for the `ui` container, as the chart mounts it, even with `ui.readOnly`.

Every response carries `Content-Security-Policy: default-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'; object-src 'none'`, `X-Content-Type-Options: nosniff`, `Referrer-Policy: no-referrer`, `X-KRG-Auth` with the auth mode and `X-KRG-Read-Only`; `/api/*` and `/auth/*` also carry `Cache-Control: no-store`.

A binding can name a ServiceAccount by its username, as `kind: User` with `system:serviceaccount:<namespace>:<name>`. The map draws those bindings as an identity of its own, and the panels of the two link to each other, since each shows a part of what the ServiceAccount holds.

### Exceptions

A permission used less often than the window, such as by a monthly backup, reads as never used. Click its amber cell in the panel and choose "1 week", "1 month" or "Never warn", with an optional reason: it reads Excepted, grey with a clock, instead of being proposed for removal, for everyone who opens the page and in `report`, until it lapses. A rule, a role or every finding of a workload ("Except all for this workload") can be excepted the same way, also from a never-used chip in the pinned chain. "Exceptions (N)" in the header lists the active ones with who created them, and the panel lists a subject's, both with Remove. A permission that was used, or cannot be observed, is never excepted. Roles Kubernetes manages offer no action.

An excepted permission stays excepted in any rule of that role, so you can remove, split or reorder the role's rules. A rule is excepted by its position. After you remove or add a rule before it, remove that exception and except the rule again.

```
GET    /api/v1/exceptions        the active ones
POST   /api/v1/exceptions        {"subject": {...}, "binding": {...}, "role": {...},
                                  "scope": {"kind": "permission", "ruleIndex": 1, "verb": "get", "apiGroup": "", "resource": "secrets"},
                                  "duration": "7d" | "30d" | "never", "reason": "monthly backup"}
                                 every finding of the subject: "scope": {"kind": "subject"}, no binding or role, 7d or 30d
                                 or a JSON array of up to 500 of these: 201 with the array
DELETE /api/v1/exceptions/{id}
                                 204, or 404 when it is not there
DELETE /api/v1/exceptions?id=A&id=B   up to 500: 204, or 404 that lists the ids not found in "missing" and removes none
```

A list is checked whole before any of it is kept: an item that would be refused alone refuses the list, named by its position (`exception 3: ...`), and so does a target listed twice. The writes are one transaction, so a list the database fails to take is not kept in part. Removing several is one transaction too: they all go, or all stay.

Any signed-in user can add and remove exceptions, and each one records who made it (`local` with auth `none`). An exception must name access the cluster grants now: a subject with no binding, a binding and role that do not bind it, or a rule or permission the role does not have answers `400`, so nobody can except access before someone grants it. One for every finding of a subject must lapse, after `7d` or `30d`. Dangerous permissions an exception keeps stay in the Dangerous list, under Excepted, with who excepted them and until when, and the header counts them apart, as in "9 + 3 excepted". Writes must come from the page's own origin (`Origin` checked, missing refused) as JSON under 8 KiB per exception. `ui.readOnly: true` refuses them (`405`) and hides the actions. Exceptions live in the collector's database, in a table the collector creates, so until a collector of this version has started, writes answer `503`. `report --ignore-exceptions` shows the verdicts without them.

### Generated roles

"Generate roles" in the panel of a User or ServiceAccount shows the plan `kuberbacguard generate --subject` writes for it: roles of its own that grant what it used, and what the log cannot show it does not need, as YAML to apply, with the diff and the steps as comments. What the plan changes beyond dropping unused permissions, such as a cluster-wide grant narrowed to the namespaces it was used in, stands as a warning above the YAML. Copy it, or download it as `<plan name>.yaml`, the file its steps read. Nothing changes in the cluster until you apply it. It is a read, so `ui.readOnly` keeps it.

The plan follows the page's idle threshold: a permission last used before it is dropped, as the page calls it unused. A threshold longer than the time the log covers gives no plan, as nothing reads unused then. Without `idle` it reads the whole window, as `generate` does without `--idle`.

```
GET /api/v1/plan?subject=ServiceAccount:<namespace>/<name>&idle=7d    or subject=User:<name>; idle 3d, 7d, 30d or none
  200  text/yaml, Content-Disposition: attachment; filename="kbg-sa-<namespace>.<name>.yaml"
  400  a missing or malformed subject, a Group, or another idle
  409  the collector has counted no request yet
  422  no plan for this identity, and why: a control-plane identity, or a threshold longer than the log
  503  the cluster's RBAC or the database could not be read
```

Every refusal is JSON, `{"error": "..."}`.

### Port-forward (auth none)

```bash
helm upgrade --install kbg oci://ghcr.io/ruslanpylypiuk/charts/kuberbacguard --version 0.6.0 -n kuberbacguard --reuse-values --set ui.enabled=true
POD=$(kubectl -n kuberbacguard get pod -l app.kubernetes.io/instance=kbg -o name | head -1)
kubectl -n kuberbacguard port-forward "$POD" 8080:8080
open http://localhost:8080/
```

With Postgres, forward to the UI's Deployment: `kubectl -n kuberbacguard port-forward deployment/kbg-kuberbacguard-ui 8080:8080`.

With `none` the UI listens on the pod's `127.0.0.1` only, so Kubernetes RBAC on `pods/portforward` is the gate, and it refuses a request whose `Host` is not `localhost` or a loopback address, so a web page whose name resolves to `127.0.0.1` cannot read it (DNS rebinding). `serve --auth none` refuses to start on any other address.

### OIDC with Dex behind an Ingress

Register the UI as a client in Dex, with the callback under the UI's public origin:

```yaml
staticClients:
  - id: kuberbacguard
    name: KubeRBACGuard
    redirectURIs: [https://rbac.example.com/auth/callback]
    secret: <client secret>
```

Store the client secret and a session key, then install:

```bash
kubectl -n kuberbacguard create secret generic kbg-ui \
  --from-literal=oidc-client-secret='<client secret>' \
  --from-literal=session-key="$(openssl rand -base64 32)"
```

```yaml
ui:
  enabled: true
  externalURL: https://rbac.example.com
  auth:
    mode: oidc
    secretName: kbg-ui
    oidc:
      issuerURL: https://dex.example.com
      clientID: kuberbacguard
      scopes: [openid, email, profile, groups]   # Dex sends groups only when asked
      allowedGroups: [platform-team]
      # allowedEmails: [alice@example.com]
networkPolicy:
  enabled: true
  uiFrom:
    - namespaceSelector: {matchLabels: {kubernetes.io/metadata.name: ingress-nginx}}
```

```yaml
apiVersion: networking.k8s.io/v1
kind: Ingress
metadata: {name: kbg-ui, namespace: kuberbacguard}
spec:
  ingressClassName: nginx
  tls: [{hosts: [rbac.example.com], secretName: rbac-example-com-tls}]
  rules:
    - host: rbac.example.com
      http:
        paths:
          - {path: /, pathType: Prefix, backend: {service: {name: kbg-kuberbacguard-ui, port: {number: 80}}}}
```

How sign-in works: the Authorization Code flow with PKCE and `response_mode=query`. The state, nonce and PKCE verifier live in a sealed cookie for 10 minutes, and the redirect URI is built from `ui.externalURL`, never from the request's `Host`. The ID token is checked against the issuer's keys, its audience and its nonce. A user is let in when their email is in `allowedEmails` and `email_verified` is true, or one of their groups (claim `groupsClaim`) is in `allowedGroups`; with both lists empty the UI refuses to start unless `allowAny: true`. The user, whom exceptions record, is the email only when `email_verified` is true, else the token's subject (`sub`): with `allowAny` or a group, an account that claims someone else's address cannot sign as them. The session is an AES-GCM sealed cookie (`__Host-krg_session`, `HttpOnly; Secure; SameSite=Lax`) holding only the subject, verified email and expiry, valid for `ui.auth.sessionTTL` (default 8h). Sessions are stateless: sign-out (`POST /auth/logout`, same origin only) clears the cookie, but a copied cookie stays valid until it expires. Replacing `session-key` signs everyone out. The issuer is contacted at the first sign-in, not at start, so an unreachable issuer never stops the UI.

Other issuers: Keycloak and Okta work the same way. Google sends no groups claim, so use `allowedEmails`. Entra ID sends group object IDs, and its group overage claim (more than about 200 groups) is not supported.

### Basic auth

```bash
htpasswd -nbB alice '<password>' > htpasswd      # bcrypt only; other hash types are refused at start
kubectl -n kuberbacguard create secret generic kbg-ui --from-file=htpasswd
helm upgrade --install kbg oci://ghcr.io/ruslanpylypiuk/charts/kuberbacguard --version 0.6.0 -n kuberbacguard --reuse-values \
  --set ui.enabled=true --set ui.auth.mode=basic --set ui.auth.secretName=kbg-ui
```

Put the same Ingress with TLS in front of it: Basic credentials travel with every request. A verified credential is remembered for 5 minutes by its HMAC-SHA-256 under a random key made at start, so bcrypt runs once per user, not per request, and at most two bcrypt checks run at once, so a password-guessing client costs at most two cores and locks nobody out.

### Behind oauth2-proxy (proxy)

The UI reads the signed-in user from `X-Forwarded-Email` (`ui.auth.proxy.userHeader`), and only from connections from `ui.auth.proxy.trustedCIDRs`, by default loopback: an oauth2-proxy sidecar in the same pod. Any other source gets `403`. Point the Service at the sidecar; with a sidecar the UI listens on loopback only:

```yaml
ui:
  enabled: true
  auth: {mode: proxy}
  service: {targetPort: oauth2-proxy}
  extraContainers:
    - name: oauth2-proxy
      image: quay.io/oauth2-proxy/oauth2-proxy:v7.12.0
      args:
        - --http-address=0.0.0.0:4180
        - --upstream=http://127.0.0.1:8080/
        - --provider=oidc
        - --oidc-issuer-url=https://dex.example.com
        - --client-id=kuberbacguard
        - --redirect-url=https://rbac.example.com/oauth2/callback
        - --email-domain=example.com
      envFrom:
        - secretRef: {name: kbg-oauth2-proxy}   # OAUTH2_PROXY_CLIENT_SECRET, OAUTH2_PROXY_COOKIE_SECRET
      ports: [{name: oauth2-proxy, containerPort: 4180}]
      securityContext: {runAsNonRoot: true, allowPrivilegeEscalation: false, readOnlyRootFilesystem: true, capabilities: {drop: [ALL]}}
networkPolicy:
  enabled: true
  uiFrom:
    - namespaceSelector: {matchLabels: {kubernetes.io/metadata.name: ingress-nginx}}
```

For a proxy outside the pod (Pomerium, Envoy ext-authz), set `ui.auth.proxy.trustedCIDRs` to the addresses it connects from, never to the whole pod network, because any pod could then set the header. Set `networkPolicy.enabled: true` with the proxy in `networkPolicy.uiFrom`, so no other pod reaches the UI port. The chart refuses proxy mode when only loopback is trusted and no sidecar is configured, since nothing could then sign in; when a trusted CIDR is a `/0`; and when addresses beyond loopback are trusted without `networkPolicy.enabled`.

### UI memory

Measured on 14 Dec 2026 with `make e2e-k3s-incluster` (file mode, k3d v5.9.0, k3s v1.35.5+k3s1), reading the UI container cgroup's `memory.current` and `memory.peak` after it built one view of 64 subjects, 298 grants and 7 workloads (297 KB of JSON, 16 KB gzipped): 16 MiB now, 16 MiB peak, no restarts. The defaults (`ui.resources.limits.memory: 128Mi`, `ui.goMemLimit: 100MiB`) leave room for larger clusters. The view holds the whole RBAC snapshot and report in memory while it is built, so memory grows with the number of RBAC objects and grants (inferred); pods are read 500 at a time and reduced to names and owners, so their count matters less. The view is built at most once per `ui.refresh` (default 5m), and requests in between are served from the cached gzipped bytes. Each idle threshold the page asks for is one more view, built on its first request and cached until the same refresh, so at most four are held (16 KB gzipped each here); two thresholds asked for at the same moment are built at the same time, which can double the peak (inferred). Where exceptions can be saved, what the last view was made from also stays in memory until 10 minutes after its last use, so that the view after a saved exception is quick. One is kept, whatever the number of thresholds: about 260 MiB on a cluster with 100,000 grants, where the highest peak of several runs rose from 1.3 to 1.6 GiB (measured on 1 Jan 2027). With `ui.readOnly` none is kept. On a cluster of that size raise `ui.resources.limits.memory` and `ui.goMemLimit`, as the defaults are far below what one view needs.

The [central page](#central-page) keeps the views of the three clusters opened last. Measured on 22 Dec 2026 on kind with two clusters of 62 subjects and 279 grants, every view opened: a `memory.peak` of 19 and 20 MiB, against 16 MiB for the one-cluster UI measured the same day. The kernel charges a file's pages to the container that reads them first. A central pod that was the first on its node to read the 37 MiB binary peaked at 45 MiB, 28 MiB of them the binary's pages, which the kernel can drop. The one-cluster UI on Postgres reached 43 MiB once and 15 to 16 MiB in two other runs.

## Report

[`doctor`](guides/doctor.md#in-the-charts-pod) in the same pod checks first that the log, the RBAC, and the database hold all a report needs.

```bash
POD=$(kubectl -n kuberbacguard get pod -l app.kubernetes.io/instance=kbg -o name | head -1)
kubectl -n kuberbacguard exec "$POD" -- kuberbacguard report \
  --db /data/kuberbacguard.db --cluster prod --format markdown > report.md
```

With [Postgres](#postgres), pick a collector pod by name and pass the URL and the mounted password file; the pod's `PGSSLROOTCERT` applies:

```bash
POD=$(kubectl -n kuberbacguard get pod -l app.kubernetes.io/name=kuberbacguard,app.kubernetes.io/instance=kbg -o name | head -1)
kubectl -n kuberbacguard exec "$POD" -- kuberbacguard report \
  --db 'postgres://kuberbacguard@db.example.com:5432/kuberbacguard' --db-password-file /etc/kuberbacguard/db/password \
  --cluster prod --format markdown > report.md
```

That is the collector's login. One that does not own the tables, such as `krg_collector`, may not read the exceptions. Report as [`krg_report`](#a-login-for-each-component) then, from the same pod, with the password on stdin:

```bash
kubectl -n kuberbacguard exec -i "$POD" -- kuberbacguard report \
  --db 'postgres://krg_report@db.example.com:5432/kuberbacguard' --db-password-file /dev/stdin \
  --cluster prod --format markdown < krg_report-password > report.md
```

The report reads the live RBAC snapshot with the chart's ServiceAccount. Its ClusterRole has only `list`, on:

| Resources | When | What for |
|---|---|---|
| Roles, ClusterRoles, RoleBindings, ClusterRoleBindings | Always | The RBAC to compare the log with |
| Deployments, StatefulSets, DaemonSets, CronJobs | Always | To know [which workloads did not run](internals/verdicts.md#workloads-that-did-not-run), so that what a monthly CronJob needs does not read `Unused` |
| Pods, ReplicaSets, Jobs | With `ui.enabled` or `publishSnapshot` | The workload behind each running pod, and the note on pods that started before the window. Without them a confidence line says that this note is missing |

To report from your own machine, with your own login, needs none of these.

## Metrics

Every mode serves `/metrics` and `/healthz` on port 9090 (Service `<release>-kuberbacguard-metrics`).

| Metric | Meaning |
|---|---|
| `kuberbacguard_events_total{result}` | events read: `counted`, `denied`, `skipped` (a later stage of a request already read, or no request), `unauthenticated` (failed authentication, so no authorizer saw it), `malformed`; and `redelivered`: webhook events the API server sent again, dropped unread |
| `kuberbacguard_flush_total{result}` | store commits, `ok` or `error` |
| `kuberbacguard_flush_duration_seconds` | commit latency |
| `kuberbacguard_last_flush_timestamp_seconds` | time of the last successful commit; alert when it stops moving |
| `kuberbacguard_pending_keys` | accesses held in memory until the next commit |
| `kuberbacguard_rbac_reads_total{result}` | reads of the cluster's RBAC, one at start and one at every `--snapshot-refresh`, by what they did to its history: `folded` (something changed, or nobody read for longer than 3.5 refreshes), `unchanged`, `dropped` (another collector of the cluster read later), or `failed`: the RBAC could not be listed, or the history could not be stored, as the log says |
| `kuberbacguard_webhook_batches_total{code}` | webhook answers by HTTP status; `429` means the collector was busy |
| `kuberbacguard_webhook_tls_handshake_errors_total` | webhook connections whose TLS handshake failed: a caller that does not trust the certificate (wrong CA, or a name the certificate lacks), has no certificate of the client CA where one is set, or speaks plain HTTP. A connection closed before its handshake began is not counted |
| `kuberbacguard_webhook_certificate_expiry_timestamp_seconds` | webhook with TLS: when the served certificate expires; updated when a renewed one is loaded |
| `kuberbacguard_source_requests_total{code}` | eks: `FilterLogEvents` calls by result: `ok`, a throttling or server error code, `transport`, `error` |
| `kuberbacguard_source_lag_seconds` | eks: how far the head pass trails the log's clock; about `--settle` while it keeps up. Absent in other modes and before the first search |

`/healthz` answers `503` after a failed commit. The collector then exits and Kubernetes restarts it: file and eks mode reread from the saved cursor, webhook mode relies on the API server's retries. A commit that finds the database locked by another writer (the UI adding an exception, or someone holding a lock) waits 10 seconds for it, and is retried by the next flush; three such waits in a row are a failed commit. Each counts in `kuberbacguard_flush_total{result="error"}`.

An API server that cannot deliver its batches over TLS leaves no trace in `/healthz` or in the event counts: its batches never arrive. Alert on the handshake errors, and on a certificate that is about to expire:

```yaml
groups:
  - name: kuberbacguard
    rules:
      - alert: KubeRBACGuardWebhookTLSFailing
        expr: increase(kuberbacguard_webhook_tls_handshake_errors_total[10m]) > 0
        annotations:
          summary: An audit webhook caller fails the TLS handshake; check the CA, server address and client certificate in its kubeconfig.
      - alert: KubeRBACGuardWebhookCertificateExpiring
        expr: kuberbacguard_webhook_certificate_expiry_timestamp_seconds - time() < 7 * 86400
```

## Releasing

1. Set `version` and `appVersion` in `charts/kuberbacguard/Chart.yaml` to the new version, and the `--version` in the README and this guide. Set `VERSION` in the install commands of the README, [Quick start](getting-started.md#install), the site's home page and [The binaries](#the-binaries). Add the release to [`CHANGELOG.md`](../CHANGELOG.md).
2. After that is merged, tag the commit on `main`: `git tag -a v0.6.0 -m v0.6.0 && git push origin v0.6.0`.

The [release workflow](../.github/workflows/release.yaml) refuses a tag that does not match the chart or is not on `main`, runs the tests, and then publishes the image with its [signature and attestations](#verify-a-release), the chart and a GitHub release. The release holds the chart, the [binaries](#the-binaries), and `rbac-guard.yaml`, the manifest of the krew plugin with the checksums of that release filled in from [`plugins/rbac-guard.yaml`](../plugins/rbac-guard.yaml).

The workflow does not send the plugin to krew. To publish or update it, copy the release's `rbac-guard.yaml` to `plugins/rbac-guard.yaml` in a fork of [krew-index](https://github.com/kubernetes-sigs/krew-index), and open a pull request there. Once the first one is merged, drop "after the plugin is accepted" from the README and the quick start.
