#!/usr/bin/env bash
# Builds what a release attaches into an empty directory: an archive per
# platform, the krew plugin manifest with their checksums, the Helm chart, and
# checksums.txt for all of them. The same commit gives the same bytes, the
# chart only with Helm 4.
#
#   hack/release-binaries.sh <version> <directory>
set -euo pipefail

version=${1:?usage: $0 <version> <directory>}
mkdir -p "${2:?usage: $0 <version> <directory>}"
out=$(cd "$2" && pwd)
if [[ -n $(ls -A "$out") ]]; then
	echo "$out is not empty" >&2
	exit 1
fi
cd "$(dirname "$0")/.."
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
stamp=@$(git log -1 --format=%ct)

for target in linux/amd64 linux/arm64 darwin/amd64 darwin/arm64 windows/amd64; do
	os=${target%/*} arch=${target#*/}
	name=kuberbacguard_${version}_${os}_$arch
	bin=kuberbacguard
	if [[ $os == windows ]]; then bin=kuberbacguard.exe; fi
	dir=$work/$name
	mkdir "$dir"
	cp LICENSE "$dir"
	# The flags of the Dockerfile, which has no .git to take VCS data from.
	CGO_ENABLED=0 GOOS=$os GOARCH=$arch \
		go build -trimpath -buildvcs=false -ldflags="-s -w -X main.version=$version" -o "$dir/$bin" ./cmd/kuberbacguard
	touch -d "$stamp" "$dir"/*
	if [[ $os == windows ]]; then
		(cd "$dir" && TZ=UTC python3 -m zipfile -c "$out/$name.zip" "$bin" LICENSE)
	else
		tar -C "$dir" --owner=0 --group=0 --numeric-owner --mode=u=rwX,go=rX -cf - "$bin" LICENSE | gzip -9n >"$out/$name.tar.gz"
	fi
done
(cd "$out" && sha256sum -- * >"$work/checksums.txt")

manifest=$(<plugins/rbac-guard.yaml)
while read -r sum file; do
	platform=${file#"kuberbacguard_${version}_"}
	manifest=${manifest//"SHA256_${platform%%.*}"/$sum}
done <"$work/checksums.txt"
sed "/^#/d; s/VERSION/$version/g" <<<"$manifest" >"$work/rbac-guard.yaml"
if grep -n SHA256_ "$work/rbac-guard.yaml"; then
	echo "plugins/rbac-guard.yaml names a platform that was not built" >&2
	exit 1
fi
cp "$work/rbac-guard.yaml" "$out"

cp -R charts/kuberbacguard "$work/chart"
find "$work/chart" -exec touch -d "$stamp" {} +
helm package "$work/chart" --destination "$out" >/dev/null
(cd "$out" && sha256sum -- * >"$work/checksums.txt")
mv "$work/checksums.txt" "$out"
