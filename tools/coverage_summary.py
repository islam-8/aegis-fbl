#!/usr/bin/env python3
"""Condenses the llvm-cov report into one line per file: lines, branches and MC/DC."""
import sys

COLUMNS = 15  # regions, functions, lines, branches and MC/DC conditions: 3 numbers each


def main(path: str) -> int:
    print(f"{'file':32}{'lines':>9}{'branches':>10}{'MC/DC':>9}   MC/DC conditions")
    for line in open(path):
        fields = line.split()
        if not fields or not (fields[0].startswith(("src/", "include/")) or fields[0] == "TOTAL"):
            continue
        numbers = fields[1:]
        if len(numbers) < COLUMNS or numbers[12] == "0":
            continue
        total, missed = int(numbers[12]), int(numbers[13])
        print(f"{fields[0]:32}{numbers[8]:>9}{numbers[11]:>10}{numbers[14]:>9}   "
              f"{total - missed}/{total} shown to act independently")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1]))
