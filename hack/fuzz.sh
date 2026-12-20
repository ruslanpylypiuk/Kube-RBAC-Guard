#!/usr/bin/env bash
# Usage: fuzz.sh [-l | <target>]
# Runs every native fuzz target, or only <target>, for FUZZTIME each, one at
# a time. -l lists the target names: CI runs one job per name. A failing input
# lands in the package's testdata/fuzz/<target>/: commit it as a regression
# seed with the fix.
set -euo pipefail

cd "$(dirname "$0")/.."
FUZZTIME=${FUZZTIME:-30s}
FUZZ_PARALLEL=${FUZZ_PARALLEL:-2}

name='Fuzz[A-Za-z0-9_]*'
list=
case ${1:-} in
-l) list=1 ;;
'') ;;
*) name=$1 ;;
esac

found=$(grep -rwo --include='*_test.go' "^func $name" . | sort) || {
	echo "no fuzz target named $name" >&2
	exit 1
}
if [[ -n $list ]]; then
	awk -F':func ' '{ print $2 }' <<<"$found" | sort -u
	exit
fi

while IFS=: read -r file match; do
	dir=$(dirname "$file")
	target=${match#func }
	echo "== $dir $target ($FUZZTIME)"
	go test -run '^$' -fuzz "^$target\$" -fuzztime "$FUZZTIME" -parallel "$FUZZ_PARALLEL" "$dir" </dev/null
done <<<"$found"
