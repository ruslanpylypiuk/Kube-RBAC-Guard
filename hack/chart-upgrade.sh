#!/usr/bin/env bash
# Renders the chart as `helm upgrade --reuse-values` does from each release tag
# (default: every v* tag), and fails when that is not what the same upgrade
# renders with the values added since filled in from values.yaml.
#
# --reuse-values renders the new templates with the old chart's values.yaml
# under the user's values, so a key added since is missing, not at its
# default. Here the chart gets that values.yaml in place of its own. The other
# side passes the old values.yaml to the unchanged chart with -f, which adds
# the new defaults and nothing else: a default that a release changes on
# purpose stays old on both sides, as --reuse-values keeps it.
set -euo pipefail

ROOT=$(cd "$(dirname "$0")/.." && pwd)
CHART=$ROOT/charts/kuberbacguard
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

if [[ $# -eq 0 ]]; then
	mapfile -t tags < <(git -C "$ROOT" tag --list 'v*' --sort=version:refname)
	[[ ${#tags[@]} -gt 0 ]] || { echo "chart-upgrade: no release tag here: git fetch --tags" >&2; exit 1; }
	set -- "${tags[@]}"
fi

http="--set mode=webhook --set webhook.insecureHTTP=true"
eks="--set mode=eks --set eks.clusterName=demo --set eks.region=us-west-2"
pg="--set database.url=postgres://krg@db.example.com:5432/krg --set database.passwordSecret.name=kbg-db --set database.caSecret.name=kbg-db-ca"
modes=(
	"file:--set mode=file"
	"webhook-tls:--set mode=webhook --set webhook.tls.secretName=kbg-webhook-tls"
	"webhook-http:$http"
	"eks:$eks"
	"webhook, publishSnapshot:$http --set publishSnapshot=true"
	"webhook, auditPolicy:$http --set auditPolicy.configMap.name=p"
	"webhook, to Postgres:$http $pg"
	"webhook, to Postgres, 2 replicas:$http $pg --set webhook.replicas=2"
	"eks, to Postgres:$eks $pg"
	"central:--set central.enabled=true $pg"
)
policy=(--set networkPolicy.enabled=true --set 'networkPolicy.metricsFrom[0].podSelector.matchLabels.app=prom')
failures=0
for tag in "$@"; do
	rm -rf "$work/old" "$work/chart"
	mkdir "$work/old"
	git -C "$ROOT" archive "$tag" charts/kuberbacguard/values.yaml | tar -x -C "$work/old"
	old=$work/old/charts/kuberbacguard/values.yaml
	cp -R "$CHART" "$work/chart"
	cp "$old" "$work/chart/values.yaml"
	for m in "${modes[@]}"; do
		for ui in false true; do
			name="$tag, ${m%%:*}, ui.enabled=$ui"
			# shellcheck disable=SC2206 # the mode is a list of flags
			args=(--namespace kuberbacguard --is-upgrade ${m#*:} --set "ui.enabled=$ui" "${policy[@]}")
			helm template kbg "$CHART" -f "$old" "${args[@]}" >"$work/want.yaml"
			if ! helm template kbg "$work/chart" "${args[@]}" >"$work/got.yaml" 2>"$work/err"; then
				echo "  FAIL  $name does not render with --reuse-values:"
				sed 's/^/        /' "$work/err"
				failures=$((failures + 1))
			elif cmp -s "$work/want.yaml" "$work/got.yaml"; then
				echo "  PASS  $name renders with --reuse-values"
			else
				echo "  FAIL  $name renders differently with --reuse-values:"
				diff -u --label "with the new defaults" --label "--reuse-values" "$work/want.yaml" "$work/got.yaml" | sed 's/^/        /' || true
				failures=$((failures + 1))
			fi
		done
	done
done
if [[ $failures -ne 0 ]]; then
	echo "chart-upgrade: $failures rendering(s) failed. A value added since a release goes in kuberbacguard.newValues, in templates/_helpers.tpl"
	exit 1
fi
echo "chart-upgrade: PASS"
