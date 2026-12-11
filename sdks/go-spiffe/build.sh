#!/usr/bin/env bash
# Builds the go-spiffe harness.
#
#   build.sh [VERSION]
#
# VERSION is a github.com/spiffe/go-spiffe/v2 module version (e.g. v2.6.0, or
# any ref `go get` accepts). Empty builds the version pinned in go.mod; an
# override is resolved in a scratch copy of go.mod, so the tree stays clean.
#
# Build output goes to stderr. stdout gets the `suite run` parameters as
# key=value lines (cmd, args, ready_timeout) for $GITHUB_OUTPUT or eval.
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
version=${1:-}
cd "$here"

modflags=()
if [ -n "$version" ]; then
  tmp=$(mktemp -d)
  trap 'rm -rf "$tmp"' EXIT
  cp go.mod "$tmp/go.mod"
  cp go.sum "$tmp/go.sum"
  modflags=(-modfile "$tmp/go.mod")
  go get "${modflags[@]}" "github.com/spiffe/go-spiffe/v2@$version" >&2
  go mod tidy "${modflags[@]}" >&2
fi
go build ${modflags[@]+"${modflags[@]}"} -o "$here/go-spiffe" . >&2

echo "cmd=$here/go-spiffe"
echo "args="
echo "ready_timeout=10s"
