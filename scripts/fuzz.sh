#!/usr/bin/env bash
# Builds the libFuzzer targets (Clang, ASan + UBSan) and runs each of them.
#   FUZZ_SECONDS   time per target, default 60
#   BUILD_DIR      default build-fuzz
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
BUILD="${BUILD_DIR:-$ROOT/build-fuzz}"
SECONDS_PER_TARGET="${FUZZ_SECONDS:-60}"

cmake -S "$ROOT" -B "$BUILD" -G Ninja -DCMAKE_C_COMPILER=clang-18 -DCMAKE_CXX_COMPILER=clang++-18 \
    -DAEGIS_FUZZ=ON -DAEGIS_BUILD_TESTS=OFF -DCMAKE_BUILD_TYPE=RelWithDebInfo >/dev/null
cmake --build "$BUILD"

# Seed corpora are generated from text so that no binary files live in the repository.
seed() { # directory hex...
    local dir="$1"; shift
    mkdir -p "$dir"
    local n=0
    for hex in "$@"; do
        python3 -c 'import sys; sys.stdout.buffer.write(bytes.fromhex(sys.argv[1]))' "$hex" > "$dir/seed$n"
        n=$((n + 1))
    done
}
seed "$BUILD/corpus/isotp" \
    "0000000305223e80" "00000008061001020304050a" "00000008" "0100001e0f0a0f0a10" \
    "000000040000c0ff0505" "000000040a00c0ff0505" \
    "0300000003" "0000030103" "000000020a0302"
seed "$BUILD/corpus/uds" \
    "0003100300" "0001020222f190" "0300000001240111" "0301000700340044" \
    "0000062e04f184" "00001922f190" "03010501240111050f"

status=0
for target in fuzz_isotp fuzz_uds; do
    echo "=== $target for ${SECONDS_PER_TARGET}s ==="
    (cd "$BUILD" && "./$target" -max_total_time="$SECONDS_PER_TARGET" -max_len="$([[ $target == fuzz_isotp ]] && echo 128 || echo 1024)" \
        -print_final_stats=1 "corpus/${target#fuzz_}") 2>&1 | grep -E "^(#[0-9]+\s+(DONE|INITED)|stat::|Done|ERROR|SUMMARY)" \
        || status=1
done
exit $status
