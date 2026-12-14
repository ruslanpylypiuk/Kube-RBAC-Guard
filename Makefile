CLUSTER ?= kuberbacguard
BIN := bin/kuberbacguard

.PHONY: build test vet e2e kind-up kind-down

build:
	go build -o $(BIN) ./cmd/kuberbacguard

test:
	go test ./...

vet:
	go vet ./...

kind-up:
	mkdir -p .kind-audit
	kind create cluster --name $(CLUSTER) --config hack/kind/cluster.yaml --wait 120s

kind-down:
	kind delete cluster --name $(CLUSTER)

e2e: build
	CLUSTER=$(CLUSTER) ./hack/e2e.sh
