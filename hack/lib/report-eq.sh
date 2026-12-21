#!/usr/bin/env bash
# report-eq.sh [--sources-apart] a.json b.json exits 0 when two outputs of
# `kuberbacguard report --format json` are equal, generatedAt aside, and
# prints their difference otherwise. --sources-apart also leaves out
# window.sources, for two reports of the same events read through different
# sources.
set -euo pipefail

drop='del(.generatedAt)'
if [[ ${1:-} == --sources-apart ]]; then
	drop+=' | del(.window.sources)'
	shift
fi
[[ $# -eq 2 ]] || { echo "usage: $0 [--sources-apart] a.json b.json" >&2; exit 2; }
for f in "$1" "$2"; do
	jq -e 'type == "object" and has("window")' "$f" >/dev/null || { echo "report-eq: $f is not a JSON report" >&2; exit 2; }
done
diff <(jq -S "$drop" "$1") <(jq -S "$drop" "$2")
