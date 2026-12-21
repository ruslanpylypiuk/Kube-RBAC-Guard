#!/usr/bin/env bash
# Renders the chart at the merge base of REF (default origin/main) and in the
# working tree, for the default values of every mode with and without the UI,
# and fails when they differ in anything but comment lines that start at column
# 0. A cluster never sees those, and no value can hold one: the lines of a block
# scalar in a manifest are indented. An indented # line is compared, since it
# may be part of a value. Both sides render with the working tree's Chart.yaml,
# so a release that changes the chart's version changes both alike.
set -euo pipefail

ROOT=$(cd "$(dirname "$0")/.." && pwd)
REF=${1:-origin/main}
base=$(git -C "$ROOT" merge-base "$REF" HEAD)
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

without_comments() { sed '/^#/d' "$1"; }

git -C "$ROOT" archive "$base" charts/kuberbacguard | tar -x -C "$work"
cp "$ROOT/charts/kuberbacguard/Chart.yaml" "$work/charts/kuberbacguard/Chart.yaml"

modes=(
	"file:--set mode=file"
	"webhook-tls:--set mode=webhook --set webhook.tls.secretName=kbg-webhook-tls"
	"webhook-http:--set mode=webhook --set webhook.insecureHTTP=true"
	"eks:--set mode=eks --set eks.clusterName=demo --set eks.region=us-west-2"
)
failures=0
for m in "${modes[@]}"; do
	for ui in false true; do
		name="${m%%:*}, ui.enabled=$ui"
		# shellcheck disable=SC2086 # the mode is a list of flags
		helm template kbg "$work/charts/kuberbacguard" --namespace kuberbacguard ${m#*:} --set ui.enabled=$ui >"$work/base.yaml"
		# shellcheck disable=SC2086
		helm template kbg "$ROOT/charts/kuberbacguard" --namespace kuberbacguard ${m#*:} --set ui.enabled=$ui >"$work/head.yaml"
		if cmp -s <(without_comments "$work/base.yaml") <(without_comments "$work/head.yaml"); then
			echo "  PASS  $name renders as at ${base:0:12}"
		else
			echo "  FAIL  $name renders differently from ${base:0:12}:"
			diff -u --label base --label head "$work/base.yaml" "$work/head.yaml" | sed 's/^/        /' || true
			failures=$((failures + 1))
		fi
	done
done
if [[ $failures -ne 0 ]]; then
	echo "chart-diff: $failures default rendering(s) changed"
	exit 1
fi
echo "chart-diff: PASS"
