#!/usr/bin/env bash
# Static analysis gate: clang-tidy (CERT, bugprone, Clang Static Analyzer) over all C
# sources and cppcheck with the MISRA C:2012 addon over the portable ECU code.
# Exits non-zero on any finding that is not a documented deviation (docs/misra.md).
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
BUILD="${BUILD_DIR:-$ROOT/build-analysis}"

cmake -S "$ROOT" -B "$BUILD" -G Ninja -DAEGIS_BUILD_TESTS=OFF >/dev/null

echo "== clang-tidy"
clang-tidy-18 -p "$BUILD" --quiet "$ROOT"/src/core/*.c "$ROOT"/src/crypto/*.c "$ROOT"/src/host/*.c

echo "== cppcheck with the MISRA C:2012 addon (portable ECU code)"
cppcheck --std=c11 --language=c --enable=warning,style,performance,portability \
    --addon=misra --inline-suppr --suppressions-list="$ROOT/misra-suppressions.txt" \
    --suppress=missingIncludeSystem -DMBEDTLS_VERSION_MAJOR=2 \
    -I "$ROOT/include" -I "$ROOT/src/core" --error-exitcode=1 --quiet \
    "$ROOT/src/core" "$ROOT/src/crypto"

echo "static analysis: clean"
