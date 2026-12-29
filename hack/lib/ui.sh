# shellcheck shell=bash
# ui_check fetches /api/v1/view from a running `kuberbacguard serve` and
# checks it against a JSON report of the same database. The caller sources
# hack/lib/demo.sh and sets WORK, and SYSTEM_DEPLOYMENT when the cluster runs
# no kube-system/traefik (kind: coredns).

# ui_check base-url report.json auth-mode [curl args...]; prints one line per
# check and returns the number that failed.
ui_check() {
	local base=$1 report=$2 mode=$3 failures=0 dir=$WORK/ui-$3
	shift 3
	mkdir -p "$dir"
	curl -sS --compressed -D "$dir/headers" -o "$dir/view.json" "$@" "$base/api/v1/view"
	header() { grep -i "^$1:" "$dir/headers" | head -1 | cut -d' ' -f2- | tr -d '\r'; }
	expect() { # description, got, want
		if [[ $2 == "$3" ]]; then
			printf '  PASS  %-44s %s\n' "$1" "$2"
		else
			printf '  FAIL  %-44s got %s, want %s\n' "$1" "$2" "$3"
			failures=$((failures + 1))
		fi
	}
	local excess='.subjects[] | select(.subject == {"kind": "ServiceAccount", "name": "excess", "namespace": "demo"})'
	expect "GET /api/v1/view" "$(head -1 "$dir/headers" | cut -d' ' -f2)" 200
	expect "X-KRG-Auth" "$(header X-KRG-Auth)" "$mode"
	expect "Content-Security-Policy" "$(header Content-Security-Policy)" \
		"default-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'; object-src 'none'"
	expect "Cache-Control" "$(header Cache-Control)" no-store
	local sys=${SYSTEM_DEPLOYMENT:-traefik}
	expect "kube-system/$sys is a Deployment" \
		"$(jq -c --arg n "$sys" '[.workloads[] | select(.namespace == "kube-system" and .name == $n) | .kind] | unique' "$dir/view.json")" '["Deployment"]'
	expect "$sys's ServiceAccount is a system subject" \
		"$(jq -c --arg n "$sys" '[.report.subjects[] | select(.subject == {"kind": "ServiceAccount", "name": $n, "namespace": "kube-system"}) | .system]' "$dir/view.json")" '[true]'
	expect "demo/excess is not a system subject" "$(jq -c "[.report | $excess | .system]" "$dir/view.json")" '[false]'
	expect "demo/excess reads as in the report" \
		"$(jq -c ".report | $excess | .bindings" "$dir/view.json" | shasum | cut -c1-12)" \
		"$(jq -c "$excess | .bindings" "$report" | shasum | cut -c1-12)"
	# weak is left out: the view counts system identities too
	expect "its dates rest on what the report's do" \
		"$(jq -c '.report.dating | del(.weak)?' "$dir/view.json")" "$(jq -c '.dating | del(.weak)?' "$report")"
	jq '.report' "$dir/view.json" >"$dir/view-report.json"
	demo_check "$dir/view-report.json" || failures=$((failures + $?))
	echo "  view: $(jq -c '{workloads: (.workloads | length), subjects: (.report.subjects | length),
		system: ([.report.subjects[] | select(.system)] | length), grants: .report.summary.grants}' "$dir/view.json")"
	return "$failures"
}
