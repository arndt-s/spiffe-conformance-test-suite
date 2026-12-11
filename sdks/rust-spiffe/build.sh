#!/usr/bin/env bash
# Builds the rust-spiffe harness.
#
#   build.sh [VERSIONS]
#
# VERSIONS overrides the SDK crates, as `spiffe=0.17.0,spiffe-rustls=0.9.0`.
# Both must be given: each spiffe-rustls release supports exactly one spiffe
# minor version, and cargo would otherwise link two incompatible copies of
# spiffe. Empty builds the versions pinned in Cargo.toml / Cargo.lock.
#
# An override is built from a scratch copy of the crate, so the tree stays
# clean; the binary still lands in target/release/.
#
# Build output goes to stderr. stdout gets the `suite run` parameters as
# key=value lines (cmd, args, ready_timeout) for $GITHUB_OUTPUT or eval.
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
spec=${1:-}
bin=rust-spiffe-harness

if [ -z "$spec" ]; then
  cargo build --release --locked --manifest-path "$here/Cargo.toml" >&2
else
  spiffe=""
  rustls=""
  IFS=',' read -ra parts <<<"$spec"
  for p in "${parts[@]}"; do
    case "$p" in
      spiffe=*) spiffe=${p#spiffe=} ;;
      spiffe-rustls=*) rustls=${p#spiffe-rustls=} ;;
      *) echo "build.sh: unknown version entry '$p' (want spiffe=X,spiffe-rustls=Y)" >&2; exit 1 ;;
    esac
  done
  if [ -z "$spiffe" ] || [ -z "$rustls" ]; then
    echo "build.sh: give both spiffe=X and spiffe-rustls=Y" >&2
    exit 1
  fi
  tmp=$(mktemp -d)
  trap 'rm -rf "$tmp"' EXIT
  cp -R "$here/Cargo.toml" "$here/src" "$tmp/"
  [ -f "$here/build.rs" ] && cp "$here/build.rs" "$tmp/"
  sed -i.bak -E \
    -e "s/^spiffe = \{ version = \"[^\"]*\"/spiffe = { version = \"=$spiffe\"/" \
    -e "s/^spiffe-rustls = \{ version = \"[^\"]*\"/spiffe-rustls = { version = \"=$rustls\"/" \
    "$tmp/Cargo.toml"
  CARGO_TARGET_DIR="$here/target" cargo build --release --manifest-path "$tmp/Cargo.toml" >&2
fi

echo "cmd=$here/target/release/$bin"
echo "args="
echo "ready_timeout=10s"
