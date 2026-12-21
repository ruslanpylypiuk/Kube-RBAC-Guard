# shellcheck shell=bash
# The demo/excess scenario shared by the end-to-end scripts. The caller sets
# CTX (kube context) and WORK (scratch directory) before sourcing.
#
# ServiceAccount demo/excess is granted get,list,watch,create,delete on pods,
# get on secrets, get,create on pods/exec, and create,patch on configmaps. As
# that ServiceAccount the scenario runs get pods, get pod, a brief watch, exec,
# and a server-side apply of a new ConfigMap. The pass predicate: get,list,watch
# pods, get,create pods/exec and create,patch configmaps Used, create,delete
# pods and get secrets Unused, a suggestion to narrow pods to get,list,watch, and
# get secrets first among the subject's dangerous permissions to remove.

POD_IMAGE=${POD_IMAGE:-busybox:1.37}

step() { echo "e2e: $*"; }
k() { kubectl --context "$CTX" "$@"; }
sa() { kubectl --kubeconfig="$WORK/excess.kubeconfig" --cache-dir="$WORK/kube-cache" "$@"; }

demo_setup() {
	step "creating demo/excess"
	k delete namespace demo --ignore-not-found --wait=true >/dev/null
	k create namespace demo >/dev/null
	k apply -f - >/dev/null <<EOF
apiVersion: v1
kind: ServiceAccount
metadata: {name: excess, namespace: demo}
---
apiVersion: rbac.authorization.k8s.io/v1
kind: Role
metadata: {name: excess, namespace: demo}
rules:
- {apiGroups: [""], resources: [pods], verbs: [get, list, watch, create, delete]}
- {apiGroups: [""], resources: [secrets], verbs: [get]}
- {apiGroups: [""], resources: [pods/exec], verbs: [get, create]}
- {apiGroups: [""], resources: [configmaps], verbs: [create, patch]}
---
apiVersion: rbac.authorization.k8s.io/v1
kind: RoleBinding
metadata: {name: excess, namespace: demo}
roleRef: {apiGroup: rbac.authorization.k8s.io, kind: Role, name: excess}
subjects:
- {kind: ServiceAccount, name: excess, namespace: demo}
---
apiVersion: v1
kind: Pod
metadata: {name: target, namespace: demo}
spec:
  terminationGracePeriodSeconds: 1
  containers:
  - {name: main, image: $POD_IMAGE, imagePullPolicy: IfNotPresent, command: [sleep, "3600"]}
EOF
	k -n demo wait --for=condition=Ready pod/target --timeout=180s >/dev/null
}

# demo_kubeconfig [name] writes $WORK/<name>.kubeconfig with a token for
# ServiceAccount demo/<name>, demo/excess by default.
demo_kubeconfig() {
	local name=${1:-excess} kcfg server token
	kcfg=$WORK/$name.kubeconfig
	kubectl config view --raw --minify --context "$CTX" -o json >"$WORK/admin.json"
	server=$(jq -r '.clusters[0].cluster.server' "$WORK/admin.json")
	jq -r '.clusters[0].cluster["certificate-authority-data"]' "$WORK/admin.json" | base64 -d >"$WORK/ca.crt"
	token=$(k -n demo create token "$name" --duration=10m)
	kubectl config --kubeconfig="$kcfg" set-cluster e2e --server="$server" --certificate-authority="$WORK/ca.crt" --embed-certs=true >/dev/null
	kubectl config --kubeconfig="$kcfg" set-credentials "$name" --token="$token" >/dev/null
	kubectl config --kubeconfig="$kcfg" set-context e2e --cluster=e2e --user="$name" --namespace=demo >/dev/null
	kubectl config --kubeconfig="$kcfg" use-context e2e >/dev/null
	[[ $(kubectl --kubeconfig="$kcfg" --cache-dir="$WORK/kube-cache" auth whoami -o jsonpath='{.status.userInfo.username}') == "system:serviceaccount:demo:$name" ]] ||
		{ echo "e2e: token does not authenticate as the ServiceAccount" >&2; return 1; }
}

demo_list() { sa get pods >/dev/null; }
demo_get() { sa get pod target >/dev/null; }
demo_exec() { sa exec target -- true; }

# demo_apply creates a ConfigMap the way Argo CD and Flux do: the API server
# checks create and patch, and logs only the patch.
demo_apply() { sa create configmap applied --dry-run=client -o yaml | sa apply --server-side -f - >/dev/null; }

# demo_watch holds a watch on pods for three seconds.
demo_watch() {
	# Background kubectl itself, not the sa function, so kill reaches it.
	kubectl --kubeconfig="$WORK/excess.kubeconfig" --cache-dir="$WORK/kube-cache" get pods -w >/dev/null 2>&1 &
	local watch=$!
	sleep 3
	kill "$watch" 2>/dev/null || true
	wait "$watch" 2>/dev/null || true
}

# demo_check prints one line per predicate check for a JSON report and
# returns the number of failed checks.
demo_check() {
	local report=$1 failures=0 rules
	rules='.subjects[]
	| select(.subject == {"kind": "ServiceAccount", "name": "excess", "namespace": "demo"})
	| .bindings[]
	| select(.binding == {"kind": "RoleBinding", "namespace": "demo", "name": "excess"}
		and .role == {"kind": "Role", "namespace": "demo", "name": "excess"})
	| .rules[]'
	expect() { # description, jq filter, expected value
		local got
		got=$(jq -c "$2" "$report" 2>/dev/null || echo "(no report)")
		if [[ $got == "$3" ]]; then
			printf '  PASS  %-36s %s\n' "$1" "$got"
		else
			printf '  FAIL  %-36s got %s, want %s\n' "$1" "$got" "$3"
			failures=$((failures + 1))
		fi
	}
	permission() { # verb resource
		echo "[$rules | .permissions[] | select(.apiGroup == \"\" and .resource == \"$2\" and .verb == \"$1\") | .verdict]"
	}
	rule() { # resource
		echo "[$rules | select(.rule.resources == [\"$1\"])"
	}
	local v
	for v in get list watch; do expect "$v pods" "$(permission "$v" pods)" '["Used"]'; done
	for v in get create; do expect "$v pods/exec" "$(permission "$v" pods/exec)" '["Used"]'; done
	for v in create patch; do expect "$v configmaps" "$(permission "$v" configmaps)" '["Used"]'; done
	for v in create delete; do expect "$v pods" "$(permission "$v" pods)" '["Unused"]'; done
	expect "get secrets" "$(permission get secrets)" '["Unused"]'
	expect "pods/exec rule verdict" "$(rule pods/exec) | .verdict]" '["Used"]'
	expect "secrets rule verdict" "$(rule secrets) | .verdict]" '["Unused"]'
	expect "pods rule suggestion" "$(rule pods) | .suggestion | {action, rules}]" \
		'[{"action":"NarrowRule","rules":[{"verbs":["get","list","watch"],"apiGroups":[""],"resources":["pods"]}]}]'
	expect "first danger to remove" '[.risks.remove[]
		| select(.subject == {"kind": "ServiceAccount", "name": "excess", "namespace": "demo"})][0]
		| [.level, .ids[0], .action, (.permissions[] | .verb + " " + .resource), (.targets[] | .role.name + " " + (.ruleIndex | tostring))]' \
		'["High","read-secrets","EditRole","get secrets","excess 1"]'
	return "$failures"
}

# demo_markdown prints the demo/excess section of a Markdown report.
demo_markdown() {
	sed -n '/^### ServiceAccount:demo\/excess/,/^### /p' "$1" | sed '$d'
}
