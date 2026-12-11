#!/usr/bin/env bash
# Builds the spiffe-defakto harness: a virtualenv in .venv.
#
#   build.sh [VERSION]
#
# VERSION is a spiffe-defakto release (e.g. 1.0.0). Empty installs
# requirements.txt as pinned; an override replaces only the spiffe-defakto pin.
#
# Build output goes to stderr. stdout gets the `suite run` parameters as
# key=value lines (cmd, args, ready_timeout) for $GITHUB_OUTPUT or eval.
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
version=${1:-}
python=${PYTHON:-python3}

rm -rf "$here/.venv"
"$python" -m venv "$here/.venv"
pip="$here/.venv/bin/pip"

if [ -z "$version" ]; then
  "$pip" install -q -r "$here/requirements.txt" >&2
else
  "$pip" install -q -r <(grep -v '^spiffe-defakto==' "$here/requirements.txt") "spiffe-defakto==$version" >&2
fi

echo "cmd=$here/.venv/bin/python"
echo "args=$here/harness.py"
echo "ready_timeout=10s"
