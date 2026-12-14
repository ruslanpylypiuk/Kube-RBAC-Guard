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

.PHONY: k3s-up k3s-down e2e-k3s

k3s-up:
	mkdir -p .k3s-audit
	k3d cluster create $(K3S_CLUSTER) --servers 1 --agents 0 --wait \
	  --volume "$(CURDIR)/hack/kind/audit-policy.yaml:/etc/rancher/k3s/audit-policy.yaml@server:0" \
	  --volume "$(CURDIR)/.k3s-audit:/var/log/kubernetes@server:0" \
	  --k3s-arg "--kube-apiserver-arg=audit-policy-file=/etc/rancher/k3s/audit-policy.yaml@server:0" \
	  --k3s-arg "--kube-apiserver-arg=audit-log-path=/var/log/kubernetes/audit.log@server:0" \
	  --k3s-arg "--kube-apiserver-arg=audit-log-maxsize=100@server:0"

k3s-down:
	k3d cluster delete $(K3S_CLUSTER)

e2e-k3s: build
	CLUSTER=$(K3S_CLUSTER) CTX=k3d-$(K3S_CLUSTER) AUDIT_LOG=$(CURDIR)/.k3s-audit/audit.log ./hack/e2e.sh
