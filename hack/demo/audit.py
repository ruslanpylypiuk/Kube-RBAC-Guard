"""Writes the audit log of `kuberbacguard demo`: python3 hack/demo/audit.py > cmd/kuberbacguard/demo/audit.log

Two weeks of a made-up cluster, whose RBAC is in rbac.yaml beside the log. The
tool moves every time in both files so that the log ends when the demo runs.
"""

import datetime as dt
import json
import uuid

END = dt.datetime(2026, 12, 15, 12, 0, 0)
DAYS = 14

# who, verb, group/resource[/subresource], namespace ("" is the cluster), object name, requests in the window
REQUESTS = [
    ("shop/storefront", "get", "/configmaps", "shop", "storefront", 14),
    ("shop/storefront", "list", "/configmaps", "shop", "", 3),
    ("shop/storefront", "watch", "/configmaps", "shop", "", 14),
    ("shop/cart", "get", "/configmaps", "shop", "cart", 14),
    ("shop/cart", "get", "coordination.k8s.io/leases", "shop", "cart-leader", 14),
    ("shop/cart", "update", "coordination.k8s.io/leases", "shop", "cart-leader", 14),
    ("payments/checkout-api", "get", "/secrets", "payments", "payment-provider-key", 14),
    ("payments/checkout-api", "get", "/configmaps", "payments", "checkout-api", 7),
    ("payments/refund-report", "get", "/configmaps", "payments", "refund-report", 2),
    ("ci/deployer", "get", "apps/deployments", "shop", "storefront", 10),
    ("ci/deployer", "patch", "apps/deployments", "shop", "storefront", 10),
    ("ci/deployer", "get", "apps/deployments", "payments", "checkout-api", 5),
    ("ci/deployer", "patch", "apps/deployments", "payments", "checkout-api", 5),
    ("ci/deployer", "list", "apps/deployments", "shop", "", 10),
    ("monitoring/prometheus", "list", "/pods", "", "", 3),
    ("monitoring/prometheus", "watch", "/pods", "", "", 14),
    ("monitoring/prometheus", "list", "/services", "", "", 3),
    ("monitoring/prometheus", "watch", "/services", "", "", 14),
    ("monitoring/prometheus", "list", "/nodes", "", "", 3),
    ("monitoring/prometheus", "watch", "/nodes", "", "", 14),
    ("monitoring/grafana", "list", "/configmaps", "monitoring", "", 3),
    ("monitoring/grafana", "watch", "/configmaps", "monitoring", "", 14),
    ("platform/cert-operator", "list", "certs.example.com/certificates", "", "", 3),
    ("platform/cert-operator", "watch", "certs.example.com/certificates", "", "", 14),
    ("platform/cert-operator", "update", "certs.example.com/certificates/status", "shop", "storefront-tls", 7),
    ("platform/cert-operator", "get", "/secrets", "shop", "storefront-tls", 7),
    ("platform/cert-operator", "update", "/secrets", "shop", "storefront-tls", 2),
    ("platform/cleanup", "list", "/pods", "", "", 14),
    ("platform/cleanup", "delete", "/pods", "shop", "storefront-5d9c7b6f4-evict", 4),
    ("alice@example.com", "list", "/pods", "payments", "", 6),
    ("alice@example.com", "get", "/pods/log", "payments", "checkout-api-7c6d5b9f8-x2x7k", 5),
    ("alice@example.com", "get", "/pods/exec", "payments", "checkout-api-7c6d5b9f8-x2x7k", 2),
]
# Bound two days before the log ends, so nothing of theirs is older.
NEW = {"payments/refund-report"}


def user(who):
    namespace, _, name = who.partition("/")
    if not name:
        return {"username": who, "groups": ["oncall", "system:authenticated"]}
    groups = ["system:serviceaccounts", f"system:serviceaccounts:{namespace}", "system:authenticated"]
    return {"username": f"system:serviceaccount:{namespace}:{name}", "groups": groups}


def event(n, at, who, verb, target, namespace, name):
    group, resource, *sub = target.split("/")
    ref = {"resource": resource, "namespace": namespace, "name": name, "apiGroup": group, "apiVersion": "v1", "subresource": "".join(sub)}
    path = [f"/apis/{group}/v1" if group else "/api/v1", f"namespaces/{namespace}" if namespace else "", resource, name, *sub]
    stamp = at.strftime("%Y-%m-%dT%H:%M:%S.%fZ")
    return {
        "kind": "Event",
        "apiVersion": "audit.k8s.io/v1",
        "level": "Metadata",
        "auditID": str(uuid.uuid5(uuid.NAMESPACE_URL, f"kuberbacguard-demo/{n}")),
        "stage": "ResponseComplete",
        "requestURI": "/".join(filter(None, path)) + ("?watch=true" if verb == "watch" else ""),
        "verb": verb,
        "user": user(who),
        "sourceIPs": ["192.0.2.10"],
        "objectRef": {k: v for k, v in ref.items() if v},
        "responseStatus": {"metadata": {}, "code": 101 if sub == ["exec"] else 200},
        "requestReceivedTimestamp": stamp,
        "stageTimestamp": stamp,
        "annotations": {"authorization.k8s.io/decision": "allow"},
    }


requests = []
for i, (who, *request, count) in enumerate(REQUESTS):
    span = dt.timedelta(days=1.5 if who in NEW else DAYS)
    for k in range(count):
        # Each row keeps its own second of the minute, so no two requests share a time.
        at = END - span * (k / count) - dt.timedelta(minutes=17 * i % 60)
        requests.append((at.replace(second=i, microsecond=0) - dt.timedelta(minutes=1), who, *request))
for n, r in enumerate(sorted(requests)):
    print(json.dumps(event(n, *r), separators=(",", ":")))
