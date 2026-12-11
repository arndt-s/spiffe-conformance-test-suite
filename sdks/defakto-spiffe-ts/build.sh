#!/usr/bin/env bash
# Builds the defakto-spiffe-ts harness.
#
#   build.sh [VERSION]
#
# VERSION is a @defakto/spiffe release. Empty installs package-lock.json as pinned;
# an override is installed with --no-save, so package.json and the lock file
# stay unchanged.
#
# Build output goes to stderr. stdout gets the `suite run` parameters as
# key=value lines (cmd, args, ready_timeout) for $GITHUB_OUTPUT or eval.
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
version=${1:-}

npm ci --prefix "$here" >&2
if [ -n "$version" ]; then
  npm install --prefix "$here" --no-save "@defakto/spiffe@$version" >&2
fi
npm run build --prefix "$here" >&2

echo "cmd=node"
echo "args=$here/dist/index.js"
echo "ready_timeout=10s"
