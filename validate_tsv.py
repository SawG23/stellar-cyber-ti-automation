#!/usr/bin/env python3
# validate_tsv.py — Validate the structure of the allthreat.tsv file
import sys

VALID_TYPES = {"ip", "domain", "url"}
errors = 0
ok = 0

with open(sys.argv[1] if len(sys.argv) > 1 else "allthreat.tsv", encoding="utf-8") as f:
    for i, line in enumerate(f, 1):
        line = line.rstrip("\n")
        parts = line.split("\t")
        if len(parts) != 4:
            print(f"[LINE {i}] Invalid column count: {repr(line)}")
            errors += 1
            continue
        ioc_type, value, source, score = parts
        if ioc_type not in VALID_TYPES:
            print(f"[LINE {i}] Invalid type: {ioc_type!r}")
            errors += 1
            continue
        if not score.isdigit() or not (0 <= int(score) <= 100):
            print(f"[LINE {i}] Invalid score: {score!r}")
            errors += 1
            continue
        import re
        if not re.fullmatch(r"[A-Za-z0-9_\-]+", source):
            print(f"[LINE {i}] Source contains invalid characters: {source!r}")
            errors += 1
            continue
        ok += 1

print(f"\n Valid: {ok} lines | Errors: {errors} lines")
sys.exit(1 if errors > 0 else 0)