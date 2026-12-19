# ADR-0007: Independent tester stack

Status: accepted (D-07)

## Context
If the tester used this project's ISO-TP and UDS code, a misreading of the standard would be
implemented on both sides and every test would still pass.

## Decision
The tester (`tools/aegis_tool`) uses the open-source `can-isotp` and `udsoncan` libraries, written by
someone else against the same standards. The in-repository unit tests of the ISO-TP and UDS code remain
the place for edge cases; the integration tests are the interoperability check.

## Consequences
- Disagreements about timing, padding, flow control or service formats show up as failing integration tests.
- The tester inherits those libraries' behaviour, e.g. their response-timeout handling, which the tests configure explicitly.

Verified by: `tests/integration/*`, `scripts/demo.sh`.
