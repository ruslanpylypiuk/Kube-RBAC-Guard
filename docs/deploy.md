# Running KubeRBACGuard in a cluster

The collector runs inside the cluster in one of two modes, installed by the Helm chart in [`charts/kuberbacguard`](../charts/kuberbacguard). Both modes write the same SQLite store on a PersistentVolumeClaim, `report` runs inside the collector pod, and an optional [web UI](#web-ui) runs next to it.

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

The collector runs as root with every capability dropped, a read-only root filesystem and no privilege escalation, because the API server writes the log as root with mode `0600`. Its primary group is 65532, which it shares with the optional [web UI](#web-ui). Set `file.auditLogDir` if your `--audit-log-path` is elsewhere. The cursor (inode and offset) is saved with the counts, so a restarted pod resumes where the last commit ended, across log rotation.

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

## Web UI

`kuberbacguard serve` shows which permissions each subject used, as a page and as `GET /api/v1/view`. The chart runs it as a second container in the collector's pod (`ui.enabled=true`, off by default). It reads the collector's database read-only, and its one write is an [exception](#exceptions) into the same database; it never writes the cluster. It has its own `ui.resources` and `ui.goMemLimit`, and only a liveness probe, so it cannot take the pod out of the webhook Service by being unready. Until the collector has recorded an event the page says it is waiting.

The page's "Unused if idle for" control, or `GET /api/v1/view?idle=3d|7d|30d`, counts a permission as used only if it was last used within that long before the end of the audit window, so a permission used last week but not since reads as unused with `3d`. The page opens on `7d`, so weekly jobs read as used. The verdicts, narrowed rules and removable bindings all follow the threshold; any other value answers 400. "Hide system identities" hides control-plane subjects, `system:` users and groups, and everything in `kube-system`, and the removal candidates follow it.

| `ui.auth.mode` | Who gets in | Reached through |
|---|---|---|
| `none` (default) | anyone allowed to port-forward to the pod (`pods/portforward`) | `kubectl port-forward` to the pod's loopback |
| `basic` | users in an htpasswd file of bcrypt hashes | an Ingress with TLS to Service `<release>-kuberbacguard-ui` |
| `oidc` | users of your identity provider who are in the allow lists | an Ingress with TLS |
| `proxy` | users an authenticating proxy, such as an oauth2-proxy sidecar, signed in | an Ingress to the proxy |

Every signed-in user sees every subject: the page is a map of who can do what, so the allow lists decide who may see it. With the UI enabled, the ClusterRole also gets `list` on pods, ReplicaSets and Jobs, to resolve pods to their Deployment, DaemonSet, StatefulSet, Job or CronJob. It never gets `get`, `watch` or a write verb: the code only lists.

The UI runs as user 65532. To share the SQLite database with the collector, which runs as root in file mode, the pod runs both with primary group 65532 and `fsGroup: 65532`, and the collector creates the database with mode `0660`, so the UI can take its read locks in the `-shm` file and write exceptions. Keep the `data` volume writable for the `ui` container, as the chart mounts it, even with `ui.readOnly`.

Every response carries `Content-Security-Policy: default-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'; object-src 'none'`, `X-Content-Type-Options: nosniff`, `Referrer-Policy: no-referrer`, `X-KRG-Auth` with the auth mode and `X-KRG-Read-Only`; `/api/*` and `/auth/*` also carry `Cache-Control: no-store`.

### Exceptions

A permission used less often than the window, such as by a monthly backup, reads as never used. Click its amber cell in the panel and choose "1 week", "1 month" or "Never warn", with an optional reason: it reads Excepted, grey with a clock, instead of being proposed for removal, for everyone who opens the page and in `report`, until it lapses. A rule, a role or every finding of a workload ("Except all for this workload") can be excepted the same way, also from a never-used chip in the pinned chain. "Exceptions (N)" in the header lists the active ones with who created them, and the panel lists a subject's, both with Remove. A permission that was used, or cannot be observed, is never excepted. Roles Kubernetes manages offer no action.

```
GET    /api/v1/exceptions        the active ones
POST   /api/v1/exceptions        {"subject": {...}, "binding": {...}, "role": {...},
                                  "scope": {"kind": "permission", "ruleIndex": 1, "verb": "get", "apiGroup": "", "resource": "secrets"},
                                  "duration": "7d" | "30d" | "never", "reason": "monthly backup"}
                                 every finding of the subject: "scope": {"kind": "subject"}, no binding or role
DELETE /api/v1/exceptions/{id}
```

Any signed-in user can add and remove exceptions, and each one records who made it (`local` with auth `none`). Writes must come from the page's own origin (`Origin` checked, missing refused) as JSON under 8 KiB. `ui.readOnly: true` refuses them (`405`) and hides the actions. Exceptions live in the collector's database, in a table the collector creates, so until a collector of this version has started, writes answer `503`. `report --ignore-exceptions` shows the verdicts without them.

### Port-forward (auth none)

```bash
helm upgrade --install kbg charts/kuberbacguard -n kuberbacguard --reuse-values --set ui.enabled=true
POD=$(kubectl -n kuberbacguard get pod -l app.kubernetes.io/instance=kbg -o name | head -1)
kubectl -n kuberbacguard port-forward "$POD" 8080:8080
open http://localhost:8080/
```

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

How sign-in works: the Authorization Code flow with PKCE and `response_mode=query`. The state, nonce and PKCE verifier live in a sealed cookie for 10 minutes, and the redirect URI is built from `ui.externalURL`, never from the request's `Host`. The ID token is checked against the issuer's keys, its audience and its nonce. A user is let in when their email is in `allowedEmails` and `email_verified` is true, or one of their groups (claim `groupsClaim`) is in `allowedGroups`; with both lists empty the UI refuses to start unless `allowAny: true`. The session is an AES-GCM sealed cookie (`__Host-krg_session`, `HttpOnly; Secure; SameSite=Lax`) holding only the subject, email and expiry, valid for `ui.auth.sessionTTL` (default 8h). Sessions are stateless: sign-out (`POST /auth/logout`, same origin only) clears the cookie, but a copied cookie stays valid until it expires. Replacing `session-key` signs everyone out. The issuer is contacted at the first sign-in, not at start, so an unreachable issuer never stops the UI.

Other issuers: Keycloak and Okta work the same way. Google sends no groups claim, so use `allowedEmails`. Entra ID sends group object IDs, and its group overage claim (more than about 200 groups) is not supported.

### Basic auth

```bash
htpasswd -nbB alice '<password>' > htpasswd      # bcrypt only; other hash types are refused at start
kubectl -n kuberbacguard create secret generic kbg-ui --from-file=htpasswd
helm upgrade --install kbg charts/kuberbacguard -n kuberbacguard --reuse-values \
  --set ui.enabled=true --set ui.auth.mode=basic --set ui.auth.secretName=kbg-ui
```

Put the same Ingress with TLS in front of it: Basic credentials travel with every request. A verified credential is remembered for 5 minutes by its SHA-256, so bcrypt runs once per user, not per request, and at most two bcrypt checks run at once, so a password-guessing client costs at most two cores and locks nobody out.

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

For a proxy outside the pod (Pomerium, Envoy ext-authz), set `ui.auth.proxy.trustedCIDRs` to the addresses it connects from, never to the whole pod network, because any pod could then set the header. The chart refuses proxy mode when only loopback is trusted and no sidecar is configured, since nothing could then sign in.

### UI memory

Measured on 14 Dec 2026 with `make e2e-k3s-incluster` (file mode, k3d v5.9.0, k3s v1.35.5+k3s1), reading the UI container cgroup's `memory.current` and `memory.peak` after it built one view of 64 subjects, 298 grants and 7 workloads (297 KB of JSON, 16 KB gzipped): 16 MiB now, 16 MiB peak, no restarts. The defaults (`ui.resources.limits.memory: 128Mi`, `ui.goMemLimit: 100MiB`) leave room for larger clusters. The view holds the whole RBAC snapshot and report in memory while it is built, so memory grows with the number of RBAC objects and grants (inferred); pods are read 500 at a time and reduced to names and owners, so their count matters less. The view is built at most once per `ui.refresh` (default 5m), and requests in between are served from the cached gzipped bytes. Each idle threshold the page asks for is one more view, built on its first request and cached until the same refresh, so at most four are held (16 KB gzipped each here); two thresholds asked for at the same moment are built at the same time, which can double the peak (inferred).

## Report

```bash
POD=$(kubectl -n kuberbacguard get pod -l app.kubernetes.io/instance=kbg -o name | head -1)
kubectl -n kuberbacguard exec "$POD" -- kuberbacguard report \
  --db /data/kuberbacguard.db --cluster prod --format markdown > report.md
```

The report reads the live RBAC snapshot with the chart's ServiceAccount, which has only `list` on Roles, ClusterRoles, RoleBindings and ClusterRoleBindings.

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
