#!/usr/bin/env bash
# Compiles the standalone ccbl1 compiler and verifier into build/ccbl-compiler.jar.
# Requires Java 17+ and kotlinc (on PATH or via KOTLINC_BIN).
set -euo pipefail
DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$DIR"

KOTLINC="${KOTLINC_BIN:-kotlinc}"
command -v "$KOTLINC" >/dev/null 2>&1 || {
  echo "error: kotlinc not found on PATH (or set KOTLINC_BIN)." >&2
  exit 1
}

mkdir -p build
rm -f build/ccbl-compiler.jar
"$KOTLINC" src -include-runtime -d build/ccbl-compiler.jar
echo "Built $DIR/build/ccbl-compiler.jar"
