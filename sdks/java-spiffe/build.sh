#!/usr/bin/env bash
# Builds the java-spiffe harness.
#
#   build.sh [VERSION]
#
# VERSION is a java-spiffe release (e.g. 0.8.12) used for java-spiffe-core and
# java-spiffe-provider. Empty builds the version pinned in pom.xml.
#
# Build output goes to stderr. stdout gets the `suite run` parameters as
# key=value lines (cmd, args, ready_timeout) for $GITHUB_OUTPUT or eval.
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
version=${1:-}

props=()
if [ -n "$version" ]; then
  props=("-Djava-spiffe.version=$version")
fi
mvn -B -q -f "$here/pom.xml" ${props[@]+"${props[@]}"} clean package >&2

echo "cmd=java"
echo "args=-jar,$here/target/harness.jar"
echo "ready_timeout=30s"
