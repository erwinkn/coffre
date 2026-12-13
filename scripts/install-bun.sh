#!/bin/sh
set -eu

fail() {
  echo "scripts/install-bun.sh: $*" >&2
  exit 1
}

root=$(cd "$(dirname "$0")/.." && pwd)
version=$(awk '$1 == "bun" { print $2 }' "$root/.tool-versions")
dir=${1:-${BUN_INSTALL:-$HOME/.bun}/bin}

case $(uname -s) in
  Linux) os=linux ;;
  Darwin) os=darwin ;;
  *) fail "no Bun build for $(uname -s)" ;;
esac
case $(uname -m) in
  x86_64 | amd64) arch=x64 ;;
  aarch64 | arm64) arch=aarch64 ;;
  *) fail "no Bun build for $(uname -m)" ;;
esac
[ "$os" = darwin ] && [ "$(sysctl -n sysctl.proc_translated 2> /dev/null)" = 1 ] && arch=aarch64
libc=
if [ "$os" = linux ] && ldd --version 2>&1 | grep -qi musl; then libc=-musl; fi
platform=$os-$arch$libc

case $version in
  1.4.5-canary.20261123.1) revision=dac8e3b0f4bcb8bec9df8ffc64c1bdc944f2baa9 ;;
  *) fail "no revision known for Bun $version" ;;
esac
case "$version $platform" in
  "1.4.5-canary.20261123.1 darwin-aarch64") sha256=42780130e524354bbab6d1c348955bb96636385033a787611bd03987f8ee12da ;;
  "1.4.5-canary.20261123.1 darwin-x64") sha256=e5ee8ade6da4d6e0472b252b1c7c257a690beb46b040237ba2f72b05af048bc9 ;;
  "1.4.5-canary.20261123.1 linux-aarch64") sha256=1e8d6a1c8793b6ffe25d8a6c308b1d89a64ed1cb74fa1ba1f8fee2ef1cc52543 ;;
  "1.4.5-canary.20261123.1 linux-aarch64-musl") sha256=dfa2e51f41b6a1129fd452777b8c6965fe36ea2cb7fdd3eb233767a055000c7f ;;
  "1.4.5-canary.20261123.1 linux-x64") sha256=97801efdfabec7f45e58a8480907e3a60aa97c8b2fd5680dff8fac0dfb04cf55 ;;
  "1.4.5-canary.20261123.1 linux-x64-musl") sha256=ef373015d63c11336016ddca2704461737870980dbd229192e9d377da8c9ee5c ;;
  *) fail "no SHA-256 known for Bun $version on $platform" ;;
esac

revisionOf() { "$1" -e 'process.stdout.write(Bun.revision)' 2> /dev/null || true; }

versions=$(mkdir -p "$dir/../versions" && cd "$dir/../versions" && pwd)
dispatch() {
  mkdir -p "$dir"
  cat > "$dir/.bun.$$" << DISPATCH
#!/bin/sh
dir=\$PWD
until [ -f "\$dir/.tool-versions" ] || [ "\$dir" = / ]; do dir=\$(dirname "\$dir"); done
version=\$(awk '\$1 == "bun" { print \$2 }' "\$dir/.tool-versions" 2> /dev/null)
version=\${version:-$version}
case \$version in .* | *[!0-9A-Za-z.+-]*) echo "bun: \$dir/.tool-versions pins no valid Bun version" >&2; exit 2 ;; esac
case \${0##*/} in bunx) set -- x "\$@" ;; esac
[ -x "$versions/\$version/bun" ] || { echo "bun: no Bun \$version in $versions: run sh scripts/install-bun.sh" >&2; exit 127; }
exec "$versions/\$version/bun" "\$@"
DISPATCH
  chmod 0755 "$dir/.bun.$$"
  mv -f "$dir/.bun.$$" "$dir/bun"
}

if [ "$(revisionOf "$versions/$version/bun")" = "$revision" ]; then
  dispatch
  echo "Bun $version is already in $versions"
  exit 0
fi

tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
curl -fsSL --retry 3 -o "$tmp/bun.tgz" "https://registry.npmjs.org/@oven/bun-$platform/-/bun-$platform-$version.tgz"
if command -v sha256sum > /dev/null; then
  actual=$(sha256sum "$tmp/bun.tgz")
else
  actual=$(shasum -a 256 "$tmp/bun.tgz")
fi
[ "${actual%% *}" = "$sha256" ] || fail "the download of Bun $version for $platform does not match its SHA-256"
tar -xzf "$tmp/bun.tgz" -C "$tmp" package/bin/bun
if [ "$(revisionOf "$tmp/package/bin/bun")" != "$revision" ]; then
  "$tmp/package/bin/bun" --revision >&2 || true
  fail "this machine cannot run Bun $version for $platform (above, what running it said)"
fi
mkdir -p "$versions/$version"
mv "$tmp/package/bin/bun" "$versions/$version/.bun.$$"
mv -f "$versions/$version/.bun.$$" "$versions/$version/bun"
dispatch
echo "Bun $version installed in $versions/$version: $dir/bun runs the Bun the nearest .tool-versions pins"
