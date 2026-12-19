# MISRA C:2012 status

The portable ECU code (`src/core`, `src/crypto`) is written to MISRA C:2012 style: fixed-width
types, explicit conversions, `U` suffixes, braces everywhere, no recursion, no dynamic
allocation, no `stdio`, no `goto`, no function-like macros.

`scripts/static_analysis.sh` runs cppcheck's MISRA C:2012 addon and clang-tidy (CERT, bugprone,
Clang Static Analyzer) and fails on any finding that is not a documented deviation below.

**This is not a claim of MISRA compliance.** The open-source checker implements only part of the
guidelines (no rule text is included, and decidable-in-principle rules such as 1.3, 9.1 and 18.x are
only partly covered). A compliance claim needs a full analyser, a deviation process and a compliance
matrix. What is shown here is a clean run of the checkable subset with the exceptions listed.

## Deviations

| Rule | Category | Where | Reason |
|------|----------|-------|--------|
| 15.5 single exit point | Advisory | project wide | Guard clauses with early returns keep the error handling of the flash and protocol code flat and readable. |
| 11.5 `void *` to object pointer | Advisory | callbacks in `diag.c`, `ecu.c`, `uds.c` | `void *ctx` is the context argument of the injected interfaces (ADR-0001); each callback converts it once to its known type. |
| 11.8 removing `const` | Required | `boot.c`, `update.c` | False positive of the addon: `ctx->nvm` is a constant pointer to a non-constant journal; no qualifier is removed. |
| 8.7 external linkage used once | Advisory | `isotp_st_min_to_us` | Part of the module interface and tested directly. |
| 2.5 unused macro | Advisory | `ECU_DEFAULT_SECURITY_DELAY_US` | Used by the host layer, which is outside the analysis scope. |
| 1.4 emergent language features | Required | `crypto_mbedtls.c` | `_Static_assert` and `_Alignof` are compile-time checks with no runtime effect. |

The same list is in `misra-suppressions.txt`, which the script reads.

## Fixed during the analysis

An unbounded `for (;;)` in the start-up loop (14.2), a post-increment with a side effect (13.3),
`memcmp` against a string literal (21.14), a typedef and two tables with needlessly wide scope
(2.3, 8.9), and an internal function with external linkage (8.7).
