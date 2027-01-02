CLUSTER ?= kuberbacguard
BIN := bin/kuberbacguard
IMAGE ?= kuberbacguard:dev
VERSION ?= $(shell git describe --tags --always --dirty 2>/dev/null)

.PHONY: build test vet e2e kind-up kind-down image chart-check chart-diff chart-upgrade

GOLANGCI_LINT ?= go run github.com/golangci/golangci-lint/v2/cmd/golangci-lint@v2.16.0
ACTIONLINT ?= go run github.com/rhysd/actionlint/cmd/actionlint@v1.7.12
GOVULNCHECK ?= go run golang.org/x/vuln/cmd/govulncheck@v1.11.0

build:
	go build -ldflags "-X main.version=$(VERSION)" -o $(BIN) ./cmd/kuberbacguard

test:
	go test ./...

vet:
	go vet ./...

image:
	docker build --build-arg VERSION=$(VERSION) -t $(IMAGE) .

chart-check:
	./hack/chart-check.sh

# Default values render what they render at the merge base with BASE, comment
# lines at column 0 aside.
BASE ?= origin/main
chart-diff:
	./hack/chart-diff.sh $(BASE)

# helm upgrade --reuse-values from every release tag renders what a fresh
# install with those values does. Needs the tags: git fetch --tags.
chart-upgrade:
	./hack/chart-upgrade.sh

# lint needs helm and shellcheck on PATH; the Go tools run at pinned versions.
.PHONY: lint lint-go lint-tidy lint-shell lint-actions lint-chart vulncheck

lint: lint-go lint-tidy lint-shell lint-actions lint-chart

lint-go:
	@test -z "$$(gofmt -l .)" || { echo "gofmt needed:"; gofmt -l .; exit 1; }
	$(GOLANGCI_LINT) run ./...

lint-tidy:
	go mod tidy -diff

lint-shell:
	shellcheck $$(find hack -name '*.sh')

lint-actions:
	$(ACTIONLINT)

lint-chart:
	./hack/kubeconform.sh

vulncheck:
	$(GOVULNCHECK) ./...

# The documentation site needs uv, which installs the versions in hack/docs/uv.lock.
.PHONY: docs docs-serve docs-cli
MKDOCS := uv run --project hack/docs --locked mkdocs

docs:
	$(MKDOCS) build --strict

docs-serve:
	$(MKDOCS) serve

# Writes the command-line reference from the tool's own help.
docs-cli:
	python3 hack/docs/cli.py > docs/reference/cli.md

# Takes the UI screenshots in docs/images from `kuberbacguard demo`. CHROME names
# a browser to use in place of the one it downloads.
.PHONY: screenshots
screenshots: build
	cd hack/screenshots && npm ci --no-audit --no-fund
	$(if $(CHROME),,cd hack/screenshots && npx playwright-core install chromium-headless-shell)
	node hack/screenshots/capture.mjs

.PHONY: cover fuzz

# Counts a line covered by any package's tests. CI fails below the floor set
# in .github/workflows/ci.yaml.
cover:
	go test -coverpkg=./... -coverprofile=cover.out ./...
	go tool cover -func=cover.out | tail -1

FUZZTIME ?= 30s
fuzz:
	FUZZTIME=$(FUZZTIME) ./hack/fuzz.sh

kind-up:
	mkdir -p .kind-audit
	kind create cluster --name $(CLUSTER) --config hack/kind/cluster.yaml --wait 120s

kind-down:
	kind delete cluster --name $(CLUSTER)

e2e: build
	CLUSTER=$(CLUSTER) ./hack/e2e.sh

.PHONY: kind-incluster-up e2e-kind-incluster

# The kind counterpart of k3s-up and e2e-k3s-incluster, for a machine without
# k3d: every mode of hack/e2e-incluster.sh on one control-plane node. Beside
# other kind clusters the host may need fs.inotify.max_user_instances=512,
# or kube-proxy fails with "too many open files" (kind's known issues).
kind-incluster-up:
	mkdir -p .kind-audit
	./hack/k3s/webhook-certs.sh .kind-webhook $(WEBHOOK_NODEPORT)
	kind create cluster --name $(CLUSTER) --config hack/kind/incluster.yaml --wait 120s

e2e-kind-incluster:
	RUNTIME=kind CLUSTER=$(CLUSTER) CTX=kind-$(CLUSTER) WEBHOOK_DIR=$(CURDIR)/.kind-webhook ./hack/e2e-incluster.sh

.PHONY: e2e-central

# The central page over two clusters that collect into one Postgres container.
# It creates the clusters, one at a time, and deletes them. RUNTIME=k3d runs
# it on k3s.
e2e-central:
	RUNTIME=$(or $(RUNTIME),kind) ./hack/e2e-central.sh

.PHONY: test-pg e2e-pg

# Postgres from hack/pg.sh: server binaries on PATH or PG_BIN, else docker.
test-pg:
	./hack/pg.sh go test ./...

e2e-pg: build
	./hack/pg.sh ./hack/e2e-pg.sh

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
