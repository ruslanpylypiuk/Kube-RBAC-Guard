#!/usr/bin/env bash
# Prints version=X.Y.Z from Chart.yaml. Fails when version and appVersion
# differ, or when a tag is being released that is not v<version>.
set -euo pipefail

chart=$(cd "$(dirname "$0")/.." && pwd)/charts/kuberbacguard
meta=$(helm show chart "$chart")
version=$(yq .version <<<"$meta")
app=$(yq .appVersion <<<"$meta")
if [[ $version != "$app" ]]; then
	echo "Chart.yaml: version $version and appVersion $app differ" >&2
	exit 1
fi
if [[ ${GITHUB_REF_TYPE:-} == tag && $GITHUB_REF_NAME != "v$version" ]]; then
	echo "tag $GITHUB_REF_NAME does not match v$version in Chart.yaml" >&2
	exit 1
fi
echo "version=$version"
