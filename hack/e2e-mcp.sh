#!/usr/bin/env bash
# An MCP client that is not ours, the official inspector, talks to the binary
# over stdio and gets what report and generate write. No cluster is needed.
#
#   make build && hack/e2e-mcp.sh
#
# A one-shot collector records the kind fixture's events, in which
# ServiceAccount kbg-probe/probe lists, gets and watches pods and runs exec.
# The RBAC below also grants it what it never used, and what the log cannot
# show. The script prints the handshake, the tools and two answers.
#
# It needs jq and npx, which downloads the inspector. INSPECTOR=<command> runs
# one that is installed, BIN=<binary> another build.
set -euo pipefail

ROOT=$(cd "$(dirname "$0")/.." && pwd)
BIN=${BIN:-$ROOT/bin/kuberbacguard}
INSPECTOR=${INSPECTOR:-npx -y @modelcontextprotocol/inspector@2.20.0}
WHO=ServiceAccount:kbg-probe/probe
WORK=$(mktemp -d)

cleanup() {
	status=$?
	if [[ $status -eq 0 ]]; then
		rm -rf "$WORK"
	else
		echo "e2e-mcp: FAIL, artifacts kept in $WORK" >&2
	fi
}
trap cleanup EXIT

fail() {
	echo "e2e-mcp: $*" >&2
	exit 1
}

[[ -x $BIN ]] || fail "$BIN missing, run make build"

cat >"$WORK/rbac.yaml" <<'EOF'
apiVersion: v1
kind: List
items:
- apiVersion: rbac.authorization.k8s.io/v1
  kind: Role
  metadata:
    name: probe
    namespace: kbg-probe
    creationTimestamp: "2026-12-01T00:00:00Z"
    managedFields:
    - {manager: kubectl, operation: Update, time: "2026-12-01T00:00:00Z", fieldsType: FieldsV1, fieldsV1: {"f:rules": {}}}
  rules:
  - {apiGroups: [""], resources: [pods], verbs: [get, list, watch, create, delete]}
  - {apiGroups: [""], resources: [pods/exec], verbs: [get, create]}
  - {apiGroups: [""], resources: [secrets], verbs: [get]}
  - {apiGroups: [rbac.authorization.k8s.io], resources: [roles], verbs: [bind]}
- apiVersion: rbac.authorization.k8s.io/v1
  kind: RoleBinding
  metadata:
    name: probe
    namespace: kbg-probe
    creationTimestamp: "2026-12-01T00:00:00Z"
    managedFields:
    - {manager: kubectl, operation: Update, time: "2026-12-01T00:00:00Z", fieldsType: FieldsV1, fieldsV1: {"f:subjects": {}}}
  roleRef: {apiGroup: rbac.authorization.k8s.io, kind: Role, name: probe}
  subjects:
  - {kind: ServiceAccount, name: probe, namespace: kbg-probe}
EOF
"$BIN" collect --mode file --follow=false --no-snapshot --metrics-listen "" --cluster kind --cluster-uid a \
	--db "$WORK/kbg.db" --audit-log "$ROOT/internal/audit/testdata/kind-events.jsonl" 2>"$WORK/collect.log"

inputs=(--db "$WORK/kbg.db" --cluster kind --snapshot-file "$WORK/rbac.yaml")
"$BIN" report "${inputs[@]}" --format json >"$WORK/report.json"
"$BIN" generate "${inputs[@]}" --subject "$WHO" >"$WORK/plan.yaml"

# ask <method> [flags] is one session of the inspector with the server.
ask() {
	# shellcheck disable=SC2086 # INSPECTOR is a command with arguments
	$INSPECTOR --cli "$BIN" mcp "${inputs[@]}" --method "$@"
}
# call <tool> [name=value ...] prints the structured answer.
call() {
	local tool=$1 args=()
	shift
	for a in "$@"; do args+=(--tool-arg "$a"); done
	ask tools/call --tool-name "$tool" "${args[@]}" | tee "$WORK/$tool.json" | jq -e .structuredContent
}

echo "== initialize, by hand"
coproc SERVER { "$BIN" mcp "${inputs[@]}" 2>"$WORK/server.log"; }
echo '{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"e2e-mcp","version":"1"}}}' >&"${SERVER[1]}"
read -r -t 30 hello <&"${SERVER[0]}" || fail "no answer to initialize"
jq -c '.result | {protocolVersion, serverInfo, capabilities}' <<<"$hello"
pid=$SERVER_PID
eval "exec ${SERVER[1]}>&-" # the client leaves
wait "$pid" || fail "the server exited with $? when its client left"

echo "== tools/list"
ask tools/list | tee "$WORK/tools.json" | jq -r '.tools[] | "\(.name)\treadOnly=\(.annotations.readOnlyHint)"'
jq -e '[.tools[].name | select(endswith("_exception"))] == []' "$WORK/tools.json" >/dev/null || fail "a tool writes without --allow-writes"

echo "== summary"
call summary | jq -c '.clusters[0] | del(.confidence)'
jq -r '.content[0].text' "$WORK/summary.json"
jq -e --slurpfile r "$WORK/report.json" '.structuredContent.clusters[0] | .confidence == $r[0].confidence and
	([.grants.Used, .grants.Unused, .grants.Unobservable, .grants.Redundant] == ($r[0].summary | [.used, .unused, .unobservable, .redundant]))' \
	"$WORK/summary.json" >/dev/null || fail "summary differs from the report"

echo "== explain_subject"
call explain_subject subject="$WHO" | jq -r '.grants[] | .ruleIndex as $i | .permissions[] |
	"rule \($i): \(.verb) \(.resource)\t\(.verdict)\t\(.count)\(if .reason then "\t" + .reason else "" end)"'
jq -c '.structuredContent.grants[].observed[]?' "$WORK/explain_subject.json"
jq -e --slurpfile r "$WORK/report.json" '[.structuredContent.grants[].permissions[]] == [$r[0].subjects[].bindings[].rules[].permissions[]]' \
	"$WORK/explain_subject.json" >/dev/null || fail "explain_subject differs from the report"

echo "== suggest_role"
call suggest_role subject="$WHO" | jq -j .yaml >"$WORK/mcp.yaml"
diff "$WORK/plan.yaml" "$WORK/mcp.yaml" || fail "suggest_role differs from generate"
grep -A3 '^rules' "$WORK/mcp.yaml"

echo "e2e-mcp: PASS"
