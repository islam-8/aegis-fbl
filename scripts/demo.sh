#!/usr/bin/env bash
# End-to-end demonstration on one machine: factory provisioning, an update over
# UDS, a faulty update that rolls back by itself, and a refused downgrade.
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
BUILD="${BUILD_DIR:-$ROOT/build}"
VECU="$BUILD/vecu"
export PYTHONPATH="$ROOT/tools"

[[ -x "$VECU" ]] || { echo "build first: cmake -S . -B build && cmake --build build"; exit 1; }

WORK="$(mktemp -d "${TMPDIR:-/tmp}/aegis-demo.XXXXXX")"
# AEGIS_BUS=socketcan:vcan0 runs the same demonstration on a real SocketCAN interface.
BUS="${AEGIS_BUS:-unix:$WORK/can.sock}"
ECU_PID=""
cleanup() {
    if [[ -n "$ECU_PID" ]]; then kill "$ECU_PID" 2>/dev/null || true; wait "$ECU_PID" 2>/dev/null || true; fi
    rm -rf "$WORK"
}
trap cleanup EXIT

aegis() { python3 -m aegis_tool "$@"; }
step() { printf '\n=== %s ===\n' "$*"; }
image() { # version security-version behaviour file
    aegis build-image --key "$WORK/keys/signing_key.pem" --version "$1" \
        --security-version "$2" --behaviour "$3" --out "$WORK/$4" | sed "s#$WORK/##"
}
flash() { aegis flash --bus "$BUS" --image "$WORK/$1" --master "$WORK/keys/sa_master.hex"; }
expect_failure() { if flash "$1" 2>&1; then echo "UNEXPECTED: $1 was accepted"; exit 1; fi; }

step "1. Backend: keys and signed images"
aegis keygen --out "$WORK/keys" | sed "s#$WORK/##"
aegis derive-key --master "$WORK/keys/sa_master.hex" --serial AEGIS-SN-0001 --out "$WORK/ecu_key.hex"
image 1.0.0 1 healthy factory.afw
image 1.1.0 2 healthy update.afw
image 1.2.0 2 crash faulty.afw

step "2. Factory: provision the ECU and power it on"
"$VECU" provision --flash "$WORK/flash.bin" --hw-id 0x00A10001 --serial AEGIS-SN-0001 \
    --vin AEGSFBL0000000001 --pubkey "$WORK/keys/signing_pub.hex" \
    --sa-key "$WORK/ecu_key.hex" --image "$WORK/factory.afw" | sed "s#$WORK/##"
"$VECU" run --flash "$WORK/flash.bin" --bus "$BUS" > "$WORK/ecu.log" 2>&1 &
ECU_PID=$!
for _ in $(seq 100); do grep -q "listening on" "$WORK/ecu.log" 2>/dev/null && break; sleep 0.1; done

step "3. Update 1.0.0 -> 1.1.0 over UDS"
flash update.afw
aegis status --bus "$BUS"

step "4. Correctly signed but broken 1.2.0: trial fails, automatic rollback"
expect_failure faulty.afw
aegis dtc --bus "$BUS"

step "5. Downgrade attempt back to the factory 1.0.0"
expect_failure factory.afw
aegis status --bus "$BUS"

step "Virtual ECU log"
sed "s#$WORK/##" "$WORK/ecu.log"
