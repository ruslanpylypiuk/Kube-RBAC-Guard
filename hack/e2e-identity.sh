#!/usr/bin/env bash
# A window belongs to one cluster: a collector of another cluster under the
# same --cluster name stops with both identities, and changes nothing.
#
#   hack/e2e-identity.sh            no cluster: one-shot runs on the kind
#                                   fixture with --cluster-uid a, then b
#   hack/e2e-identity.sh clusters   two clusters, one at a time:
#     1. make k3s-up, then the demo/excess scenario under the default name:
#        CLUSTER=default CTX=k3d-krg-k3s AUDIT_LOG=$PWD/.k3s-audit/audit.log \
#          KEEP_DB=/tmp/k3s.db ./hack/e2e.sh
#     2. make k3s-down, then make kind-up
#     3. DB=/tmp/k3s.db CTX=kind-kuberbacguard hack/e2e-identity.sh clusters
#        It collects kind's audit log into a copy of that database.
#
# BIN=<binary> runs another build.
set -euo pipefail

ROOT=$(cd "$(dirname "$0")/.." && pwd)
BIN=${BIN:-$ROOT/bin/kuberbacguard}
FIXTURE=$ROOT/internal/audit/testdata/kind-events.jsonl
SNAPSHOT=$ROOT/internal/report/testdata/snapshot.yaml
WORK=$(mktemp -d)

cleanup() {
	status=$?
	if [[ $status -eq 0 ]]; then
		rm -rf "$WORK"
	else
		echo "e2e-identity: FAIL, artifacts kept in $WORK" >&2
	fi
}
trap cleanup EXIT

[[ -x $BIN ]] || { echo "e2e-identity: $BIN missing, run make build" >&2; exit 1; }

# refused <log> <stored uid> <this uid> fails unless the run logged the
# refusal with both identities.
refused() {
	if ! grep -q "belongs to another cluster (UID $2); this one is $3: pass --cluster a name of its own" "$1"; then
		echo "e2e-identity: the second cluster's collector was not refused with both identities:" >&2
		cat "$1" >&2
		return 1
	fi
	grep "belongs to another cluster" "$1" | tail -1 | sed 's/^/  /'
}

# fixture <log> [flags] runs a one-shot collector without RBAC on a log.
fixture() {
	"$BIN" collect --mode file --follow=false --no-snapshot --metrics-listen "" --db "$WORK/kbg.db" --audit-log "$@"
}

without_cluster() {
	local seen
	mkdir -p "$WORK/a" "$WORK/b"
	cp "$FIXTURE" "$WORK/a/audit.log"
	cp "$FIXTURE" "$WORK/b/audit.log"

	echo "== the first cluster, --cluster-uid a"
	fixture "$WORK/a/audit.log" --cluster-uid a >"$WORK/first.log" 2>&1
	seen=$(grep -o '[0-9]* events seen' "$WORK/first.log")
	echo "  $seen"

	echo "== another cluster under the same name, --cluster-uid b"
	if fixture "$WORK/b/audit.log" --cluster-uid b >"$WORK/second.log" 2>&1; then
		echo "e2e-identity: the second cluster's collector ran:" >&2
		cat "$WORK/second.log" >&2
		return 1
	fi
	refused "$WORK/second.log" a b

	echo "== the first cluster again, --cluster-uid a"
	fixture "$WORK/a/audit.log" --cluster-uid a >"$WORK/third.log" 2>&1
	if ! grep -q "$seen" "$WORK/third.log"; then
		echo "e2e-identity: the third run did not log the first run's $seen:" >&2
		cat "$WORK/third.log" >&2
		return 1
	fi
	echo "  $seen, as the first run"
}

clusters() {
	: "${DB:?DB is the database the demo/excess scenario wrote on k3s under the default name}"
	: "${CTX:?CTX is the kubeconfig context of the second cluster}"
	local audit_log=${AUDIT_LOG:-$ROOT/.kind-audit/audit.log} db=$WORK/kbg.db stored this
	cp "$DB" "$db"
	stored=$("$BIN" report --db "$db" --format json --snapshot-file "$SNAPSHOT" | jq -r '.window.clusterUID // empty')
	this=$(kubectl --context "$CTX" get clusterrole cluster-admin -o jsonpath='{.metadata.uid}')
	echo "== the stored window is UID ${stored:-(none)}; $CTX is UID $this"
	[[ -n $stored ]] || { echo "e2e-identity: $DB holds no identity; write it with this build" >&2; return 1; }

	echo "== collecting $CTX under the default name"
	if "$BIN" collect --db "$db" --context "$CTX" --audit-log "$audit_log" --follow=false --metrics-listen "" >"$WORK/second.log" 2>&1; then
		echo "e2e-identity: the second cluster's collector ran:" >&2
		grep -E "events seen|gap" "$WORK/second.log" >&2
		return 1
	fi
	refused "$WORK/second.log" "$stored" "$this"

	echo "== collecting $CTX as --cluster other"
	"$BIN" collect --db "$db" --cluster other --context "$CTX" --audit-log "$audit_log" --follow=false --metrics-listen "" >"$WORK/other.log" 2>&1
	grep -o '[0-9]* events seen.*' "$WORK/other.log" | sed 's/^/  /'
}

case ${1:-} in
"") without_cluster ;;
clusters) clusters ;;
*) echo "usage: $0 [clusters]" >&2; exit 2 ;;
esac
echo "e2e-identity: PASS"
