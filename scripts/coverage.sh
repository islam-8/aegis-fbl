#!/usr/bin/env bash
# Source-based coverage with Clang, including MC/DC (the metric ISO 26262 asks for at
# ASIL D). The unit tests and the integration tests both contribute: the virtual
# ECU process is instrumented as well.
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
BUILD="${BUILD_DIR:-$ROOT/build-cov}"
export PYTHONPATH="$ROOT/tools"

cmake -S "$ROOT" -B "$BUILD" -G Ninja -DCMAKE_C_COMPILER=clang-18 -DCMAKE_CXX_COMPILER=clang++-18 \
    -DAEGIS_COVERAGE=ON >/dev/null
cmake --build "$BUILD"

rm -rf "$BUILD/profraw"
mkdir -p "$BUILD/profraw"
LLVM_PROFILE_FILE="$BUILD/profraw/unit-%p.profraw" "$BUILD/unit_tests" --gtest_brief=1
(cd "$ROOT" && AEGIS_BUILD_DIR="$BUILD" LLVM_PROFILE_FILE="$BUILD/profraw/it-%p.profraw" \
    python3 -m pytest -q)

llvm-profdata-18 merge -sparse "$BUILD"/profraw/*.profraw -o "$BUILD/coverage.profdata"
echo
llvm-cov-18 report "$BUILD/unit_tests" -object "$BUILD/vecu" \
    -instr-profile="$BUILD/coverage.profdata" --show-mcdc-summary --show-branch-summary \
    -ignore-filename-regex='(tests|/usr/|src/host)' > "$BUILD/coverage.txt"
echo "Coverage of the portable ECU code (src/core, src/crypto)"
python3 "$ROOT/tools/coverage_summary.py" "$BUILD/coverage.txt"
llvm-cov-18 show "$BUILD/unit_tests" -object "$BUILD/vecu" \
    -instr-profile="$BUILD/coverage.profdata" --show-mcdc --format=html \
    -output-dir="$BUILD/html" -ignore-filename-regex='(tests|/usr/|src/host)' >/dev/null
echo "HTML report with MC/DC details: $BUILD/html/index.html"
