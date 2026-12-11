#!/usr/bin/env bash
# Builds the py-spiffe harness: a virtualenv in .venv.
#
#   build.sh [VERSION]
#
# VERSION is a `spiffe` release (e.g. 0.2.2), or explicit pins as
# `spiffe=0.2.2,spiffe-tls=0.3.0`. Empty installs requirements.txt as pinned.
# With an override the transitive pins in requirements.txt are dropped and pip
# resolves them, along with any SDK package not named (e.g. a spiffe-tls
# release that works with the requested spiffe).
#
# Build output goes to stderr. stdout gets the `suite run` parameters as
# key=value lines (cmd, args, ready_timeout) for $GITHUB_OUTPUT or eval.
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
spec=${1:-}
python=${PYTHON:-python3}

rm -rf "$here/.venv"
"$python" -m venv "$here/.venv"
pip="$here/.venv/bin/pip"

if [ -z "$spec" ]; then
  "$pip" install -q -r "$here/requirements.txt" >&2
else
  case "$spec" in *=*) ;; *) spec="spiffe=$spec" ;; esac
  spiffe_req=spiffe
  tls_req=spiffe-tls
  IFS=',' read -ra parts <<<"$spec"
  for p in "${parts[@]}"; do
    case "$p" in
      spiffe=*) spiffe_req="spiffe==${p#spiffe=}" ;;
      spiffe-tls=*) tls_req="spiffe-tls==${p#spiffe-tls=}" ;;
      *) echo "build.sh: unknown version entry '$p' (want spiffe=X[,spiffe-tls=Y])" >&2; exit 1 ;;
    esac
  done
  reqs=("$spiffe_req" "$tls_req")
  "$pip" install -q "${reqs[@]}" >&2
fi

echo "cmd=$here/.venv/bin/python"
echo "args=$here/harness.py"
echo "ready_timeout=10s"
