# SPDX-License-Identifier: BSD-3-Clause
# Copyright (c) 2023-2026 Octra Labs <dev@octra.org>

import re
import sys

import measure_scan

OWNER = ("lib/core/transaction.ml", "lib/core/transaction.mli")
NAME = r"[A-Za-z_][\w'.]*"
SIGNED = rf"\(?\s*{NAME}\.ou\b(?!\.)"
RULES = (
    ("floor", OWNER, re.compile(r"\.\s*ou_cost\b|\bou_cost\s+[a-z(]")),
    ("env_floor", OWNER, re.compile(r"\bstealth_min_ou_of\b")),
    ("debit", (), re.compile(r"\.\s*debit\b|\b(?:Ledger|L)\s*\.\s*transfer\b")),
    ("signed", (), re.compile(
        rf"\b(?:fee|charge)\s*[:=]\s*{SIGNED}"
        rf"|\b(?:Ok|return_ok|Confirmed|with_debited_fee|reject_after_fee)\s+{SIGNED}"
        rf"|\badd\s+{NAME}\.amount\s+{NAME}\.ou\b")),
    ("balance", (), re.compile(rf"\bbalance\s+{SIGNED}|{NAME}\.ou\s+(?:{NAME}\.)?balance\b")),
)

def found(root):
    for path in measure_scan.sources(root):
        name = path.relative_to(root).as_posix()
        for number, line in enumerate(path.read_text(encoding = "utf-8").splitlines(), 1):
            kinds = [kind for kind, owners, pattern in RULES if name not in owners and pattern.search(line)]
            if kinds:
                yield name, " ".join(line.split()), number, ",".join(kinds)

if __name__ == "__main__":
    sys.exit(measure_scan.command(sys.argv[1:], found, "fee"))