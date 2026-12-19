#!/usr/bin/env python3
"""Seeded-fault check: do the tests actually catch the bugs they are meant to?

Each entry re-introduces one realistic defect into a scratch copy of the sources,
rebuilds, and runs the unit tests. A defect that no test notices is a test gap.
"""
import pathlib
import shutil
import subprocess
import sys
import tempfile

ROOT = pathlib.Path(__file__).resolve().parents[1]

FAULTS = [
    ("journal compaction erases the live sector", "src/core/nvm.c",
     "sector = 1U - sector;", "sector = sector;"),
    ("journal accepts records with a bad CRC", "src/core/nvm.c",
     "(aegis_get_le32(&raw[NVM_OFFSET_CRC]) != aegis_crc32(raw, NVM_OFFSET_CRC))", "false"),
    ("anti-rollback check removed", "src/core/image.c",
     "verifier->header.security_version < policy->min_security_version", "false"),
    ("signature result ignored", "src/core/image.c",
     "!crypto_ecdsa_p256_verify(policy->public_key, digest, verifier->header.signature)",
     "false"),
    ("key judged although the attempt was not stored", "src/core/secacc.c",
     "if (!store_attempts(sa, attempts)) {",
     "if (!store_attempts(sa, attempts) && false) {"),
    ("functional frame overwrites the physical buffer", "src/core/isotp.c",
     "if (addressing == ISOTP_FUNCTIONAL) {\n        (void)memcpy(link->functional_buf",
     "if (false) {\n        (void)memcpy(link->functional_buf"),
    ("trial attempts never count down", "src/core/boot.c",
     "record->trial_attempts_left--;", ""),
    ("anti-rollback floor raised before confirmation", "src/core/update.c",
     "record.trial_slot = update->target;",
     "record.min_security_version = header.security_version;\n"
     "    record.trial_slot = update->target;"),
    ("repeated TransferData block not recognised", "src/core/diag.c",
     "ecu->block_accepted && (counter == (uint8_t)(ecu->next_block - 1U));", "false;"),
]


def run(command, cwd):
    return subprocess.run(command, cwd=cwd, capture_output=True, text=True, timeout=600)


def main():
    with tempfile.TemporaryDirectory(prefix="aegis-faults-") as scratch:
        work = pathlib.Path(scratch)
        for name in ("include", "src", "tests"):
            shutil.copytree(ROOT / name, work / name)
        shutil.copy(ROOT / "CMakeLists.txt", work)
        for command in (["cmake", "-S", ".", "-B", "build", "-DAEGIS_WERROR=OFF"],
                        ["cmake", "--build", "build", "--target", "unit_tests"]):
            result = run(command, work)
            if result.returncode != 0:
                sys.exit(result.stdout + result.stderr)

        caught = 0
        for title, relative, before, after in FAULTS:
            path = work / relative
            original = path.read_text()
            if original.count(before) != 1:
                sys.exit(f"fault '{title}' no longer matches {relative}: update this script")
            path.write_text(original.replace(before, after))
            build = run(["cmake", "--build", "build", "--target", "unit_tests"], work)
            if build.returncode != 0:
                sys.exit(f"fault '{title}' does not compile:\n{build.stdout}")
            tests = run(["./build/unit_tests", "--gtest_brief=1"], work)
            path.write_text(original)
            detected = tests.returncode != 0
            caught += detected
            print(f"{'caught' if detected else 'MISSED'}  {title}")

    print(f"{caught}/{len(FAULTS)} seeded defects caught")
    return 0 if caught == len(FAULTS) else 1


if __name__ == "__main__":
    sys.exit(main())
