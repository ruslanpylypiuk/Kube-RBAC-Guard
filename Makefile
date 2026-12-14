CLUSTER ?= kuberbacguard
BIN := bin/kuberbacguard
IMAGE ?= kuberbacguard:dev

.PHONY: build test vet e2e kind-up kind-down image chart-check

build:
	go build -o $(BIN) ./cmd/kuberbacguard

test:
	go test ./...

vet:
	go vet ./...

image:
	docker build -t $(IMAGE) .

chart-check:
	./hack/chart-check.sh

kind-up:
	mkdir -p .kind-audit
	kind create cluster --name $(CLUSTER) --config hack/kind/cluster.yaml --wait 120s

kind-down:
	kind delete cluster --name $(CLUSTER)

e2e: build
	CLUSTER=$(CLUSTER) ./hack/e2e.sh

K3S_CLUSTER ?= krg-k3s
WEBHOOK_NODEPORT ?= 30443

.PHONY: k3s-up k3s-down e2e-k3s e2e-k3s-ui e2e-k3s-incluster

# The API server writes the audit log (file mode, and phase 1 on the host) and
# also posts every batch to the webhook NodePort on 127.0.0.1 (webhook mode).
k3s-up:
	mkdir -p .k3s-audit
	./hack/k3s/webhook-certs.sh .k3s-webhook $(WEBHOOK_NODEPORT)
	k3d cluster create $(K3S_CLUSTER) --servers 1 --agents 0 --servers-memory 2g --wait \
	  --volume "$(CURDIR)/hack/kind/audit-policy.yaml:/etc/rancher/k3s/audit-policy.yaml@server:0" \
	  --volume "$(CURDIR)/.k3s-audit:/var/log/kubernetes@server:0" \
	  --volume "$(CURDIR)/.k3s-webhook/apiserver:/etc/rancher/k3s/kuberbacguard@server:0" \
	  --k3s-arg "--kube-apiserver-arg=audit-policy-file=/etc/rancher/k3s/audit-policy.yaml@server:0" \
	  --k3s-arg "--kube-apiserver-arg=audit-log-path=/var/log/kubernetes/audit.log@server:0" \
	  --k3s-arg "--kube-apiserver-arg=audit-log-maxsize=100@server:0" \
	  --k3s-arg "--kube-apiserver-arg=audit-webhook-config-file=/etc/rancher/k3s/kuberbacguard/kubeconfig@server:0" \
	  --k3s-arg "--kube-apiserver-arg=audit-webhook-batch-max-wait=1s@server:0"

k3s-down:
	k3d cluster delete $(K3S_CLUSTER)

e2e-k3s: build
	CLUSTER=$(K3S_CLUSTER) CTX=k3d-$(K3S_CLUSTER) AUDIT_LOG=$(CURDIR)/.k3s-audit/audit.log ./hack/e2e.sh

# kuberbacguard serve on the host against the database e2e-k3s collected.
e2e-k3s-ui: build
	mkdir -p .k3s-ui
	CLUSTER=$(K3S_CLUSTER) CTX=k3d-$(K3S_CLUSTER) AUDIT_LOG=$(CURDIR)/.k3s-audit/audit.log KEEP_DB=$(CURDIR)/.k3s-ui/kbg.db ./hack/e2e.sh
	CLUSTER=$(K3S_CLUSTER) CTX=k3d-$(K3S_CLUSTER) DB=$(CURDIR)/.k3s-ui/kbg.db ./hack/e2e-ui.sh

e2e-k3s-incluster:
	CLUSTER=$(K3S_CLUSTER) CTX=k3d-$(K3S_CLUSTER) WEBHOOK_DIR=$(CURDIR)/.k3s-webhook ./hack/e2e-incluster.sh
