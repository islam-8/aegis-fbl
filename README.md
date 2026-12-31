# AegisFBL

**A secure, power-fail-safe flash bootloader for automotive ECUs: signed A/B software updates over
UDS on CAN and CAN FD, with automatic rollback, anti-rollback protection and a hardware-free test
bench that cuts the power at every single flash operation.**

Everything runs on a normal Linux machine. There is no ECU, no vendor tool and no license: the
bootloader is portable C11, the "hardware" is a flash and CAN model, and the tester is built on
independent open-source UDS and ISO-TP libraries.

```text
$ scripts/demo.sh        # excerpt of the real output, full text further down
SUCCESS: v1.1.0 confirmed in slot B after 0.5 s
FAILED: rolled back: the new software failed its trial, the ECU runs v1.1.0
FAILED: the ECU rejected the image: rollback refused
```

## The engineering problem

Software updates are now a regulated vehicle function. UNECE R156 requires a software update
management system, ISO 24089 defines how updates are engineered, and R155 with ISO/SAE 21434 requires
that the vehicle resist tampering. For the ECU doing the flashing this means four things that are in
tension with each other:

| Failure the ECU must survive | What an engineer has to build |
|------------------------------|-------------------------------|
| Power disappears halfway through writing flash | A scheme where every possible interruption leaves a bootable image, and a way to *prove* it |
| The new software is signed and correct but does not work | A trial boot with automatic fallback, without a workshop visit |
| Someone installs forged, modified or old vulnerable software | Signature checks before anything runs, and an anti-rollback floor that cannot be lowered |
| Someone guesses the diagnostic key, or removes power to avoid being counted | Authentication whose attempt counter survives power cycles |

AegisFBL implements all four on the standard diagnostic path (UDS over ISO-TP), and each claim above is
tested, not asserted.

## Architecture

```mermaid
flowchart LR
    subgraph Backend["OEM backend (tools/aegis_tool)"]
        KEYS["signing key and SecurityAccess master key"] --> IMG["build-image, derive-key"]
    end
    subgraph Tester["Diagnostic tester (udsoncan and can-isotp)"]
        FLASH["programming sequence"]
    end
    subgraph ECU["Virtual ECU, vecu (portable C11)"]
        TP["ISO-TP 15765-2, CAN and CAN FD"] --> UDS["UDS server 14229-1: sessions, NRC precedence, S3, response pending"]
        UDS --> SVC["services 10 11 14 19 22 27 28 2E 31 34 36 37 3E 85"]
        SVC --> UPD["update manager: erase, download, verify, activate"]
        SVC --> SA["SecurityAccess"]
        UPD --> VER["image verifier: ECDSA P-256 and SHA-256"]
        BOOT["boot manager: trial boot, rollback, anti-rollback"] --> VER
        UPD --> JRN[("boot journal")]
        BOOT --> JRN
        SA --> JRN
        VER --> FL[("flash: provisioning, journal, slot A, slot B")]
        JRN --> FL
    end
    IMG -- "signed image" --> FLASH
    FLASH <-- "CAN or CAN FD frames" --> TP
```

Everything left of the flash is hardware-independent. Flash, CAN, entropy and time are injected
([ADR-0001](docs/adr/0001-injected-hardware-interfaces.md)), which is what makes the fault injection
below possible.

| Module | Responsibility |
|--------|----------------|
| `src/core/isotp.c` | ISO 15765-2: segmentation, flow control (BlockSize, STmin, WAIT, OVFLW), CAN FD escape sequences, N_Bs/N_Cr timeouts, separate mailbox for functional frames |
| `src/core/uds.c` | ISO 14229-1 server: negative-response precedence, suppressPosRspMsgIndicationBit, functional-addressing silence, S3, cooperative long-running jobs with NRC 0x78 |
| `src/core/diag.c` | The ECU's services, bound to the modules below |
| `src/core/image.c` | Signed image format and incremental verification |
| `src/core/nvm.c` | Two-sector boot journal with CRC-protected records |
| `src/core/boot.c` | Boot decision: trial boot, rollback, fallback, secure boot |
| `src/core/update.c` | Download state machine for the inactive slot |
| `src/core/secacc.c` | SecurityAccess with persisted attempt counter |
| `src/core/ecu.c` | Reset behaviour, simulated application, heartbeat, confirmation |
| `src/crypto/crypto_mbedtls.c` | The only file that knows mbed TLS; an HSM driver would replace it |
| `src/host/*` | Linux side: NOR flash model with power-cut injection, CAN transports, `vecu` executable |
| `tools/aegis_tool` | Key and image tooling, diagnostic tester, reprogramming sequence |

### Flash layout and image

| Address | Content |
|---------|---------|
| `0x0000` | Provisioning sector, write-once: hardware ID, serial, VIN, update public key, SecurityAccess key, CRC |
| `0x1000`, `0x2000` | Boot journal (two sectors of 85 records of 48 bytes) |
| `0x3000` | Slot A, followed by slot B (256 KiB each in the demo) |

Flash is modelled as automotive NOR flash: 4 KiB sectors, 8 byte phrases, and a phrase may be
programmed once between erases (ECC rule). Software that breaks these rules fails its tests.

| Image offset | Field |
|--------------|-------|
| 0 | magic `AFBL`, header version, header size (128) |
| 8 | hardware ID, software version, **security version**, payload size |
| 32 | SHA-256 of the payload |
| 64 | ECDSA P-256 signature (r‖s) over bytes 0..63 |
| 128 | payload |

### How an update stays safe

```mermaid
stateDiagram-v2
    [*] --> EMPTY
    EMPTY --> VERIFIED: download and checkMemory succeed
    EMPTY --> REJECTED: checkMemory fails
    VERIFIED --> TRIAL: activate (the commit point)
    TRIAL --> TRIAL: boot, one of three attempts used
    TRIAL --> CONFIRMED: application self-test passed, floor rises
    TRIAL --> REJECTED: attempts used up or image invalid
    CONFIRMED --> EMPTY: erased for the next update, only while inactive
    REJECTED --> EMPTY: erased for the next update
```

`TRIAL` is a verified slot that the journal marks as pending (`trial_slot`). Two rules carry the
safety argument ([ADR-0002](docs/adr/0002-ab-slots-and-journal-commit-point.md)):

1. The update only ever writes the slot that is **not** confirmed.
2. The only way to change what runs is **one journal record**, and a record is either complete and
   CRC-valid or ignored. Activation is such a record.

Which image runs at power-on:

```mermaid
flowchart TD
    A["power on"] --> B{"programming request flag set?"}
    B -- yes --> P["stay in the bootloader and answer the pending 10 02"]
    B -- no --> C{"trial pending?"}
    C -- yes --> D{"attempts left and image verifies?"}
    D -- yes --> E["use one attempt, boot the trial image"]
    D -- no --> F["reject the slot, store the rollback DTC"]
    C -- no --> G
    F --> G{"confirmed slot verifies and is at or above the floor?"}
    G -- yes --> H["boot it"]
    G -- no --> I{"other slot confirmed, verifies, at or above the floor?"}
    I -- yes --> J["boot it as fallback"]
    I -- no --> K["stay in the bootloader and accept reprogramming"]
```

### The programming sequence

```mermaid
sequenceDiagram
    participant T as Tester
    participant A as ECU application
    participant B as ECU bootloader
    T->>A: 10 03 extended session, 85 02 DTC off, 28 03 01 silence bus
    T->>A: 10 02 programming session
    A-->>T: 7F 10 78 response pending
    Note over A,B: journal flag, reset
    B-->>T: 50 02 00 32 01 F4
    T->>B: 27 11 request seed, 27 12 send key
    T->>B: 2E F184 fingerprint
    T->>B: 31 01 FF00 erase inactive slot
    B-->>T: 7F 31 78 while erasing, then 71 01 FF 00 00
    T->>B: 34 request download, B returns block size 1026
    loop every block
        T->>B: 36 counter data
    end
    T->>B: 37 transfer exit
    T->>B: 31 01 0202 checkMemory
    B-->>T: 7F 31 78 while hashing, then status 00
    T->>B: 31 01 FF01 activate
    T->>B: 11 01 hard reset
    Note over B: trial boot of the new image, confirmed after its self-test
```

Supported services: 0x10 DiagnosticSessionControl, 0x11 ECUReset, 0x14 ClearDiagnosticInformation,
0x19 ReadDTCInformation (0x01, 0x02), 0x22 ReadDataByIdentifier, 0x27 SecurityAccess, 0x28
CommunicationControl, 0x2E WriteDataByIdentifier, 0x31 RoutineControl, 0x34 RequestDownload, 0x36
TransferData, 0x37 RequestTransferExit, 0x3E TesterPresent, 0x85 ControlDTCSetting. Routines: 0xFF00
eraseMemory, 0x0202 checkMemory, 0xFF01 checkProgrammingDependencies (activation). Timing: P2server
50 ms, P2\*server 5 s, S3 5 s. Identification: DIDs 0xF180, 0xF181, 0xF184, 0xF186, 0xF18C, 0xF190 and
a boot-status DID 0xFD00.

### Security design

- **Signed images** (ECDSA P-256, SHA-256): authenticity is established before any header field is believed ([ADR-0003](docs/adr/0003-signed-image-format.md)); the check repeats at every boot, which closes the window between download and execution.
- **Anti-rollback floor** in the journal, raised only when an image proves itself, so a broken release can neither lower nor prematurely raise it ([ADR-0004](docs/adr/0004-trial-boot-and-anti-rollback.md)).
- **SecurityAccess**: HMAC-SHA256 over a random single-use seed, one key per ECU derived from a backend master, three attempts then a 10 s delay, counter stored *before* the key is judged ([ADR-0005](docs/adr/0005-security-access.md)).
- Threats, treatments and the test that demonstrates each: [docs/tara.md](docs/tara.md).

## Quick start

Ubuntu 24.04 or any Linux with CMake, a C and C++ compiler, mbed TLS and GoogleTest:

```bash
sudo apt-get install -y build-essential cmake ninja-build libmbedtls-dev libgtest-dev python3-venv
python3 -m venv .venv && . .venv/bin/activate && pip install -r requirements.txt

cmake -S . -B build -G Ninja && cmake --build build        # warnings are errors
./build/unit_tests                                          # 75 tests, includes the power-cut sweep
AEGIS_BUILD_DIR=build python -m pytest -q                   # 21 tests, separate processes
python tools/trace_check.py                                 # requirement traceability
scripts/demo.sh                                             # the story below, end to end
```

`make test` does the first four steps. Running it by hand:

```bash
export PYTHONPATH=$PWD/tools
python -m aegis_tool keygen --out keys
python -m aegis_tool derive-key --master keys/sa_master.hex --serial AEGIS-SN-0001 --out ecu_key.hex
python -m aegis_tool build-image --key keys/signing_key.pem --version 1.0.0 --security-version 1 --out factory.afw
./build/vecu provision --flash flash.bin --hw-id 0x00A10001 --serial AEGIS-SN-0001 \
    --vin AEGSFBL0000000001 --pubkey keys/signing_pub.hex --sa-key ecu_key.hex --image factory.afw

./build/vecu run --flash flash.bin --bus unix:/tmp/aegis.sock --trace      # terminal 1: candump-style log

python -m aegis_tool build-image --key keys/signing_key.pem --version 1.1.0 --security-version 2 --out update.afw
python -m aegis_tool flash  --bus unix:/tmp/aegis.sock --image update.afw --master keys/sa_master.hex
python -m aegis_tool status --bus unix:/tmp/aegis.sock
python -m aegis_tool dtc    --bus unix:/tmp/aegis.sock
python -m aegis_tool monitor --bus unix:/tmp/aegis.sock --seconds 2        # raw bus traffic
```

`vecu info --flash flash.bin` prints the persistent state (journal sequence, slots, floor) of a
stopped ECU. Add `--fd` to `vecu run` and `--can-fd` to `flash` for CAN FD.

### Linux SocketCAN

The same binaries speak SocketCAN; only the bus argument changes:

```bash
sudo modprobe vcan && sudo ip link add dev vcan0 type vcan
sudo ip link set vcan0 mtu 72 && sudo ip link set up vcan0     # mtu 72 so CAN FD frames fit
./build/vecu run --flash flash.bin --bus socketcan:vcan0
python -m aegis_tool status --bus socketcan:vcan0              # and: candump vcan0
AEGIS_BUS=socketcan:vcan0 scripts/demo.sh                      # or AEGIS_BUS=... pytest
```

No root or no CAN in your kernel (containers, some cloud images)? `scripts/qemu_vcan_test.sh` boots
an installed Ubuntu kernel under QEMU, shares your root file system read-only, creates `vcan0`
there and runs the demo and the integration suite on it.

## Verification

The figures below come from runs of the commands shown. [VERIFICATION.md](VERIFICATION.md) says which of them were re-run for this package and which date from the first release run.

| Claim | Check | Result |
|-------|-------|--------|
| Power loss at any flash operation never bricks the ECU | `./build/unit_tests --gtest_filter='*PowerFail*'` | 306 + 307 + 307 cut points, 0 bricked |
| Logic is correct at unit level | `./build/unit_tests` | 75 tests in 17 suites pass |
| ECU and tester interoperate as separate processes | `AEGIS_BUILD_DIR=build python -m pytest -q` | 21 tests pass in 18 s |
| The SocketCAN backend works on a real kernel interface | `scripts/qemu_vcan_test.sh` | demo + 20 integration tests pass on `vcan0` (kernel 6.8.0-155) |
| The tests would notice real bugs | `make seeded-faults` | 9 of 9 seeded defects caught |
| No memory errors or undefined behaviour | `make sanitize` | all 96 tests pass under ASan + UBSan, ECU exits cleanly |
| Hostile input does not break the parsers | `make fuzz` | no findings; 647 581 + 5 173 executions in 40 s each |
| Code is clean under CERT, bugprone and MISRA C:2012 checks | `make analyze` | clang-tidy 0 findings; MISRA addon clean apart from 6 documented deviations |
| Requirements are all tested | `python tools/trace_check.py` | 25 requirements, each with at least one test |

### 1. Exhaustive power-loss injection

`tests/unit/test_powerfail.cpp` takes a complete update (erase, 2 KiB download, verification, activation,
first boot, confirmation) and repeats it once per flash operation, **cutting power exactly there**. The
interrupted operation is torn: half a phrase, or half a sector, is written. Power returns, the ECU boots,
and the test asserts that an application runs, that it is either the old or the new version, and that the
update can simply be tried again.

```text
[ power-fail ] journal prefill  0: 306 cut points, rebooted old=294 new=12, bricked=0
[ power-fail ] journal prefill 82: 307 cut points, rebooted old=295 new=12, bricked=0
[ power-fail ] journal prefill 84: 307 cut points, rebooted old=295 new=12, bricked=0
```

Twelve cut points per run lie *after* the commit point and come back with the new version; all the
others come back with the old one, which is exactly the property wanted. The "prefill" moves the
journal's sector compaction (erase of the other sector, then first record) to three different places: not
during the update, right at the commit point, and at the first journal write of the update.

### 2. Seeded-fault check

A suite that passes proves little until it fails when it should. `tools/seeded_faults.py` re-introduces
nine realistic defects into a scratch copy of the code, one at a time, and runs the unit tests:

```text
caught  journal compaction erases the live sector
caught  journal accepts records with a bad CRC
caught  anti-rollback check removed
caught  signature result ignored
caught  key judged although the attempt was not stored
caught  functional frame overwrites the physical buffer
caught  trial attempts never count down
caught  anti-rollback floor raised before confirmation
caught  repeated TransferData block not recognised
9/9 seeded defects caught
```

The first run caught 8 of 9. The survivor ("key judged although the attempt was not stored") exposed a
weak test that only tried the *correct* key when the counter could not be written; it now also tries a
wrong key and checks that no "invalid key" answer leaks.

### 3. Fuzzing

`tests/fuzz` holds two libFuzzer targets built with ASan and UBSan: `fuzz_isotp` (arbitrary frames,
timer ticks, transmissions and *streams* of consecutive frames after a first frame of any declared length)
and `fuzz_uds` (a whole ECU driven by a script of requests, raw frames, power cycles and time jumps, with a
legitimate unlock step so the programming services behind SecurityAccess are reachable).

```text
=== fuzz_isotp for 40s ===   647581 executions, 15794/s, coverage 145 edges, no findings
=== fuzz_uds for 40s ===       5173 executions,   126/s, coverage 514 edges, no findings
```

The harness was itself tested. With the bound on the first-frame length removed from `isotp.c`,
`fuzz_isotp` aborts within a minute. An earlier version of the harness did **not** find that bug (a 4 KiB
reassembly needs hundreds of frames, more than a short fuzz input can carry, and the overflow stays inside
the link structure where AddressSanitizer is silent). The stream operation and the invariant checks exist
because of that.

### 4. Static analysis

`scripts/static_analysis.sh` runs clang-tidy (`bugprone-*`, `cert-*`, `clang-analyzer-*` and more, warnings
as errors) over all C sources and cppcheck's MISRA C:2012 addon over the portable code. The gate was
checked to fail on a planted violation. Findings it led to are fixed in the code (an unbounded `for`, a
side effect in an increment, a `memcmp` against a string literal, over-wide scopes); six documented
deviations remain ([docs/misra.md](docs/misra.md)). This is **not** a MISRA compliance claim: the open-source
checker covers only part of the guidelines.

### 5. Coverage including MC/DC

`scripts/coverage.sh`: Clang source-based coverage with `-fcoverage-mcdc`, combining the unit tests and the
integration tests (the ECU process is instrumented too). MC/DC is the structural coverage metric that ISO 26262-6 highly recommends at ASIL D.

```text
file                                lines  branches    MC/DC   MC/DC conditions
src/core/boot.c                    98.35%    88.89%   75.00%   9/12
src/core/diag.c                    95.34%    91.49%   82.14%   23/28
src/core/ecu.c                     93.88%    83.33%   70.00%   14/20
src/core/image.c                   91.84%    87.50%   81.25%   13/16
src/core/isotp.c                   95.45%    90.77%   79.17%   19/24
src/core/nvm.c                    100.00%    91.30%   71.43%   10/14
src/core/provisioning.c           100.00%    92.86%   66.67%   2/3
src/core/secacc.c                  95.35%    88.24%   50.00%   1/2
src/core/uds.c                     93.67%    83.78%   70.59%   12/17
src/core/update.c                  93.78%    87.18%   76.92%   10/13
src/crypto/crypto_mbedtls.c       100.00%    66.67%   27.27%   3/11
TOTAL                              95.58%    88.13%   73.01%   119/163
```

The gap to 100 % is mostly defensive checks of mbed TLS return codes that cannot fail with valid inputs
(the crypto adapter holds 8 of the 44 uncovered conditions) and a few flash-error combinations. A project
that needs ASIL D would either test them with a faulting crypto stub or justify them; this one reports them.

### 6. Timing and the SocketCAN run

Physical requests are answered in a median 0.01 ms and at most 0.06 ms over 50 round trips on the local
bus (limit: 50 ms). That is a property of the software on a fast host, not a real-time guarantee.

The SocketCAN backend cannot run in many containers, so it was verified in a virtual machine: an
unmodified Ubuntu 6.8.0-155 kernel under QEMU, `vcan0` created with `ip link add ... type vcan`, the ECU on
`socketcan:vcan0` and the Python tester on an `AF_CAN` socket. The demo and 20 of the 21 integration tests
passed there (the 50 ms latency test is excluded under software emulation). CI repeats this on a hosted
runner in the `socketcan` job.

### What the tests do not show

They do not show real flash behaviour, timing on an MCU, EMC or bus-load effects, a hardware root of trust,
or resistance to physical attacks. They show that the *logic* is correct, safe under every interruption
modelled, and consistent with an independent UDS stack.

## Demo output

`scripts/demo.sh`, as run (temporary paths removed):

```text
=== 1. Backend: keys and signed images ===
wrote signing_key.pem, signing_pub.hex and sa_master.hex to keys
derived the SecurityAccess key of ECU AEGIS-SN-0001
factory.afw: v1.0.0, security version 1, 32896 bytes
update.afw: v1.1.0, security version 2, 32896 bytes
faulty.afw: v1.2.0, security version 2, 32896 bytes

=== 2. Factory: provision the ECU and power it on ===
provisioned flash.bin: hw 0x00A10001, slots 2 x 256 KiB, factory v1.0.0

=== 3. Update 1.0.0 -> 1.1.0 over UDS ===
  pre-programming: extended session, DTC recording and normal communication off
  programming session (the ECU restarts into the bootloader)
  security access
  erasing the inactive slot
  transferring 32896 bytes in 33 blocks
  checkMemory: OK
  activated, hard reset into the trial boot
SUCCESS: v1.1.0 confirmed in slot B after 0.5 s
VIN / serial           AEGSFBL0000000001 / AEGIS-SN-0001
mode                   application
running                slot B, v1.1.0
confirmed / trial      B / -
slot A / slot B        confirmed / confirmed
min security version   2

=== 4. Correctly signed but broken 1.2.0: trial fails, automatic rollback ===
  pre-programming: extended session, DTC recording and normal communication off
  programming session (the ECU restarts into the bootloader)
  security access
  erasing the inactive slot
  transferring 32896 bytes in 33 blocks
  checkMemory: OK
  activated, hard reset into the trial boot
FAILED: rolled back: the new software failed its trial, the ECU runs v1.1.0
0x1F0100  status 0x09  software rollback performed

=== 5. Downgrade attempt back to the factory 1.0.0 ===
  pre-programming: extended session, DTC recording and normal communication off
  programming session (the ECU restarts into the bootloader)
  security access
  erasing the inactive slot
  transferring 32896 bytes in 33 blocks
  checkMemory: rollback refused
FAILED: the ECU rejected the image: rollback refused
VIN / serial           AEGSFBL0000000001 / AEGIS-SN-0001
mode                   application
running                slot B, v1.1.0
confirmed / trial      B / -
slot A / slot B        rejected / confirmed
min security version   2

=== Virtual ECU log ===
[    0.003] BOOT  slot A v1.0.0 (confirmed)
[    0.003] ECU   listening on unix:can.sock
[    0.103] ECU   reset
[    0.103] BOOT  staying in bootloader (programming request)
[    0.166] FBL   checkMemory slot B: OK
[    0.166] FBL   slot B armed for trial boot
[    0.166] ECU   reset
[    0.168] BOOT  slot B v1.1.0 (trial)
[    0.469] APP   slot B v1.1.0 self-test passed: CONFIRMED
[    0.875] ECU   reset
[    0.875] BOOT  staying in bootloader (programming request)
[    0.942] FBL   checkMemory slot A: OK
[    0.943] FBL   slot A armed for trial boot
[    0.943] ECU   reset
[    0.945] BOOT  slot A v1.2.0 (trial)
[    0.945] APP   slot A v1.2.0 failed start-up, watchdog reset
[    0.947] BOOT  slot A v1.2.0 (trial)
[    0.947] APP   slot A v1.2.0 failed start-up, watchdog reset
[    0.949] BOOT  slot A v1.2.0 (trial)
[    0.949] APP   slot A v1.2.0 failed start-up, watchdog reset
[    0.951] BOOT  trial abandoned, ROLLBACK
[    0.951] BOOT  slot B v1.1.0 (confirmed)
[    1.348] ECU   reset
[    1.348] BOOT  staying in bootloader (programming request)
[    1.411] FBL   checkMemory slot A: rollback refused
[    1.411] ECU   reset
[    1.413] BOOT  slot B v1.1.0 (confirmed)
```

Read the ECU log from the top: the factory image boots; `programming request` reboots into the bootloader;
the new image runs *on trial* and is confirmed 300 ms later; the faulty 1.2.0 fails three times, is rolled
back and leaves a DTC; the downgrade is refused by the anti-rollback floor and the ECU keeps running 1.1.0.

## Design decisions and trade-offs

| Choice | Why | Cost or alternative |
|--------|-----|---------------------|
| Portable C11 for the ECU, injected hardware | What bootloaders are written in; MISRA tooling exists; no heap | More plumbing than C++ with templates |
| Journal of CRC-protected records over two sectors | Atomic on ECC flash, no single point to tear, spreads wear | Boot scans two sectors; compaction logic needs the torn-erase tests it has |
| Trial boot with application-side confirmation | Catches software that is valid but broken | The application must call confirm; a hung application is rolled back by attempts, not by a watchdog model |
| mbed TLS for ECDSA P-256 and SHA-256 | Common in embedded; no hand-written crypto; builds with 2.28 and 3.x | OpenSSL is heavier; an HSM replaces it in production |
| SecurityAccess 0x27 with HMAC | What most ECUs in the field implement | 0x29 with certificates is stronger and removes the shared master secret |
| GoogleTest for C code | Industry standard for unit testing C in automotive; parameterised tests drive the power-loss sweep | C++ toolchain needed for the tests only |
| `udsoncan` + `can-isotp` as tester | Independent implementations of the same standards expose shared misreadings | The tests inherit those libraries' timing behaviour |
| AF_UNIX bus with the SocketCAN wire layout | No root, no kernel module, same frames as `vcan0` | No arbitration or bit timing |
| Clang for MC/DC and libFuzzer, GCC and Clang in CI | MC/DC support is in Clang 18; two compilers find different warnings | Needs `clang-18` and `llvm-18` |
| clang-tidy and cppcheck instead of commercial analysers | Free, scriptable, enforceable in CI | Partial MISRA coverage, stated openly |

## Limitations: what a production ECU adds

- **Silicon:** a real flash driver and its timing, ECC fault handling, dual-bank or read-while-write flash, a watchdog and a boot ROM that verifies the bootloader, debug lock.
- **Keys:** an HSM for the update public key and the ECU key; key rotation and revocation; the backend side of signing and key derivation.
- **Protocol breadth:** UDS 0x29 authentication, 0x38 file transfer or compressed/encrypted data formats, DoIP, multiple logical blocks, OEM-specific DIDs and routines, a full DTC memory with snapshots.
- **System level:** coordination of several ECUs (the update campaign, vehicle conditions such as battery and standstill, user consent), SecOC on the bus, an update server and OTA gateway, fleet reporting for R156.
- **Process:** formal safety case, hazard analysis, tool qualification and a complete MISRA compliance record. This repository supplies practices and evidence of that kind; it is not a work product certified to ISO 26262.

## Repository layout

```text
include/aegis/       public interfaces of the portable code
src/core/            ISO-TP, UDS, diagnostics, journal, boot, update, SecurityAccess, ECU runtime
src/crypto/          mbed TLS binding
src/host/            Linux adaptation: flash model, CAN transports, vecu
tests/unit/          GoogleTest: ISO-TP, journal, boot and update, UDS, power loss, robustness
tests/support/       signing keys, image factory, simulated ECU on a fake bus and clock
tests/fuzz/          libFuzzer targets
tests/integration/   pytest: separate ECU process, independent tester stack
tools/aegis_tool/    keys, images, tester, reprogramming sequence, CLI
tools/               seeded_faults.py, trace_check.py, coverage_summary.py
scripts/             demo, static analysis, coverage, fuzzing, QEMU vcan run
docs/                requirements, traceability, threat analysis, MISRA status, ADR-0001..0007
CONTEXT.md           glossary, invariants, decision index
.github/workflows/   CI: gcc and clang, sanitizers, analysis, coverage, fuzzing, seeded faults, vcan
```

About 3 460 lines of ECU and host code, 910 of interfaces, 2 670 of C++ tests and test support, 430 of integration tests and 870 of Python tooling.

## License

Apache License 2.0, see [LICENSE](LICENSE) and [NOTICE](NOTICE).
