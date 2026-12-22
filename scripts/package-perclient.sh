#!/bin/sh
# Run from the repository root after building client_v2.
set -eu
tag=${1:?expected vX.Y.Z-perclient.N}
arch=${2:-amd64}
case "$arch" in amd64|arm64) ;; *) exit 2 ;; esac
printf '%s\n' "$tag" | grep -Eq '^v(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)-perclient\.(0|[1-9][0-9]*)$'
test -f build/static/index.html
version=${tag#v}
version=${version%-perclient.*}
dir="AdGuardHome-perclient-linux-$arch"
out="build/AdGuardHome-perclient-$version-linux-$arch.tar.gz"
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
mkdir "$tmp/$dir"
pkg=github.com/AdguardTeam/AdGuardHome/internal/version
CGO_ENABLED=0 GOOS=linux GOARCH="$arch" go build -trimpath -ldflags "-s -w -X $pkg.version=$tag -X $pkg.channel=release" -o "$tmp/$dir/AdGuardHome" .
cp README-perclient.ru.md LICENSE.txt "$tmp/$dir/"
# Keep the updater archive allowlist unchanged while distributing the license.
printf '\n\nModified dnsproxy v0.87.1 (AdguardTeam), licensed under Apache-2.0:\n' >> "$tmp/$dir/LICENSE.txt"
cat third_party/dnsproxy/LICENSE >> "$tmp/$dir/LICENSE.txt"
# The updater in perclient.2 refuses archives larger than 32 MiB.
tar -C "$tmp" -czf "$tmp/release.tar.gz" "$dir"
bytes=$(wc -c < "$tmp/release.tar.gz")
if [ "$bytes" -gt 33554432 ]; then
    echo "archive exceeds the 32 MiB updater limit ($bytes bytes)" >&2
    exit 1
fi
mv "$tmp/release.tar.gz" "$out"
sha256sum "$out"
