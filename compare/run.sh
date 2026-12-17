#!/usr/bin/env bash
#
#  run.sh
#  snicholls-crypto
#
#  Copyright 2010-2026 Saxon Herschel Nicholls
#
#  Builds the comparison benchmarks (compare/compare.cpp) in the oracle image, in Release, runs them, and writes
#  COMPARISON.md from the result (scripts/compare_md.py). The library and the known ones run in one process, on
#  one machine, on the same inputs; the libraries are made to agree before anything is timed.
#
#      compare/run.sh              every comparison, 0.5 seconds each
#      compare/run.sh 2            2 seconds each
#      compare/run.sh 0.5 Ed25519  the comparisons whose name matches (COMPARISON.md is then not rewritten)
#

set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
MIN_TIME="${1:-0.5}"
FILTER="${2:-}"
IMAGE="$("$ROOT/scripts/oracles/image.sh")"
LIST="$(mktemp)"
OUT="$(mktemp -d)"
trap 'rm -rf "$LIST" "$OUT"' EXIT
( cd "$ROOT" && git ls-files && git submodule foreach --quiet --recursive 'git ls-files | sed "s|^|$sm_path/|"' ) > "$LIST"

docker run --rm -i -v "$ROOT:/src:ro" -v "$LIST:/filelist:ro" -v "$OUT:/out" \
    -e MIN_TIME="$MIN_TIME" -e FILTER="$FILTER" \
    ${CMAKE_BUILD_PARALLEL_LEVEL:+-e CMAKE_BUILD_PARALLEL_LEVEL="$CMAKE_BUILD_PARALLEL_LEVEL"} \
    "$IMAGE" bash -s <<'IN_CONTAINER'
set -uo pipefail
mkdir -p /work/crypto && cd /src && tar -cf - -T /filelist | tar -C /work/crypto -xf -
cd /work/crypto
cmake -S . -B /work/build -G Ninja -DCMAKE_BUILD_TYPE=Release -DCMAKE_CXX_COMPILER=clang++ \
    -DSNICHOLLS_CRYPTO_WERROR=ON -DSNICHOLLS_CRYPTO_BUILD_TESTS=OFF -DSNICHOLLS_CRYPTO_BUILD_COMPARE=ON >/work/configure.log 2>&1 ||
    { tail -30 /work/configure.log; exit 1; }
cmake --build /work/build --target snicholls_crypto_compare >/work/build.log 2>&1 ||
    { grep -m 20 -E "error|warning" /work/build.log; tail -5 /work/build.log; exit 1; }
{
    echo "compiler=$(clang++ --version | head -1)"
    echo "libraries=$(cat "$ORACLES_HOME/c/VERSIONS"), $(openssl version | cut -d' ' -f1-2)"
    echo "os=$(. /etc/os-release && echo "$PRETTY_NAME"), $(uname -m)"
    echo "cpu=$(grep -m1 'model name' /proc/cpuinfo | cut -d: -f2 | sed 's/^ //')"
} > /out/environment.txt
/work/build/compare/snicholls_crypto_compare --benchmark_min_time="${MIN_TIME}s" \
    ${FILTER:+--benchmark_filter="$FILTER"} --benchmark_out=/out/compare.json --benchmark_out_format=json
IN_CONTAINER

if [ -n "$FILTER" ]; then
    echo "compare: a filtered run; COMPARISON.md is not rewritten"
    exit 0
fi
python3 "$ROOT/scripts/compare_md.py" --json "$OUT/compare.json" --environment "$OUT/environment.txt" \
    --min-time "$MIN_TIME" --out "$ROOT/COMPARISON.md"
