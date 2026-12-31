# Verification status of this package

Date: 31 December 2026.

## Re-run for this package

Run on an unpacked copy of the package, Ubuntu 24.04, GCC 13.3, mbed TLS 2.28.8, GoogleTest 1.14.

| Check | Status | Result |
|-------|--------|--------|
| Build with warnings as errors | PASS | 0 warnings, 0 errors |
| Unit tests (`unit_tests`) | PASS | 75 of 75 in 17 suites |
| Power-loss sweep (part of the unit tests) | PASS | 306, 307 and 307 cut points, 0 bricked |
| Integration tests (`pytest`) | PASS | 21 of 21 |
| Requirement traceability (`tools/trace_check.py`) | PASS | 25 of 25 requirements covered |
| End-to-end demo (`scripts/demo.sh`) | PASS | update confirmed, rollback, downgrade refused |

## Additional checks re-run locally (31 December 2026)

Re-run locally on Zorin OS (Ubuntu 24.04 base), GCC 13.3.0, Clang 18.1.3, cppcheck 2.13.0, mbed TLS 2.28.8, GoogleTest 1.14.0.

| Check | Status | Result | Command |
|-------|--------|--------|---------|
| AddressSanitizer and UBSan | PASS | 96 of 96 tests passed (75 unit + 21 integration) | `make sanitize` |
| Fuzzing (`libFuzzer`) | PASS | no findings; `fuzz_isotp` 604,825 runs, `fuzz_uds` 7,979 runs (61 s each) | `make fuzz` |
| Coverage (Clang 18) | PASS | lines 95.58 %, branches 88.13 %, MC/DC 73.01 % (119/163) | `make coverage` |
| Static analysis | PASS | `static analysis: clean` (clang-tidy + cppcheck MISRA C:2012 addon) | `make analyze` |
| Fault injection (seeded defects) | PASS | 9 of 9 caught | `make seeded-faults` |
| SocketCAN on native `vcan0` (MTU 72) | PASS | demo and 21 of 21 integration tests passed | `AEGIS_BUS=socketcan:vcan0` |
| GitHub Actions workflow | see CI | `.github/workflows/ci.yml` (runs on GitHub push) | `.github/workflows/ci.yml` |

## Known issues and what is not included

- After the first release, more work was started: extra edge-case and recovery tests, a completeness
  audit tool, environment and vcan setup scripts, CMake presets, a staged release gate and a rewritten
  README. The sandbox was reset before that work was packaged. **None of it is in this package**, and
  no result obtained with it applies here.
- There is no script that creates the Python virtual environment; `README.md` gives the commands.
- MC/DC coverage is well below 100 %. This is not an ASIL D work product, and the MISRA result is not a
  compliance claim (see `docs/misra.md`).
- There is no per-file checksum list; `SHA256SUMS` covers the two archives.

## Changes to the package since the first release

`README.md` (the demo transcript is now complete instead of abbreviated, plus one sentence pointing
here), `VERIFICATION.md` (new) and the executable bit of `tools/coverage_summary.py`. No source, test
or build file changed.
