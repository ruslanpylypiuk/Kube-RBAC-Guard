#!/usr/bin/env bash
# Runs every native fuzz target for FUZZTIME, one at a time. A failing input
# lands in the package's testdata/fuzz/<target>/: commit it as a regression
# seed with the fix.
set -euo pipefail

cd "$(dirname "$0")/.."
FUZZTIME=${FUZZTIME:-30s}
FUZZ_PARALLEL=${FUZZ_PARALLEL:-2}

grep -ro --include='*_test.go' '^func Fuzz[A-Za-z0-9_]*' . | sort | while IFS=: read -r file match; do
	dir=$(dirname "$file")
	target=${match#func }
	echo "== $dir $target ($FUZZTIME)"
	go test -run '^$' -fuzz "^$target\$" -fuzztime "$FUZZTIME" -parallel "$FUZZ_PARALLEL" "$dir" </dev/null
done
