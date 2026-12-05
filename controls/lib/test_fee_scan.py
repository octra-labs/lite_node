# SPDX-License-Identifier: BSD-3-Clause
# Copyright (c) 2023-2026 Octra Labs <dev@octra.org>

import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import unittest
import uuid

ROOT = Path(__file__).resolve().parents[2]
AREAS = ("lib", "node_runtime", "bin", "net", "circle_runtime")
DEBIT = "match backend.ops.debit tx.from tx.ou tx.nonce with\n"

class FeeTests(unittest.TestCase):
    def setUp(self):
        self.work = ROOT / "runtime_data/fee_gate" / uuid.uuid4().hex
        (self.work / "controls/lib").mkdir(parents = True)
        for area in AREAS:
            (self.work / area).mkdir()
        for name in ("fee_gate.sh", "lib/fee_scan.py", "lib/measure_scan.py"):
            shutil.copyfile(ROOT / "controls" / name, self.work / "controls" / name)
        self.sites = self.work / "controls/fee_sites.txt"
        self.sites.write_text("", encoding = "utf-8")
        self.entry = self.work / "lib/entry.ml"
        self.index = 0

    def gate(self, code, reason):
        self.index += 1
        result = subprocess.run(["sh", "controls/fee_gate.sh"], cwd = self.work, capture_output = True, text = True,
            env = {**os.environ, "PYTHONDONTWRITEBYTECODE": "1"}, check = False)
        (self.work / f"run_{self.index}.json").write_text(json.dumps({
            "exit": result.returncode, "stdout": result.stdout, "stderr": result.stderr}, indent = 2) + "\n",
            encoding = "utf-8")
        self.assertEqual(result.returncode, code, result.stdout + result.stderr)
        self.assertIn(reason, result.stdout + result.stderr)

    def test_empty(self):
        self.gate(0, "status = pass check = fee sites = 0")

    def test_rules(self):
        for source, rule in (
            (DEBIT, "debit"),
            ("match Ledger.debit ledger tx.from fee tx.nonce with\n", "debit"),
            ("Ledger.Overlay.debit\n  overlay tx.from fee tx.nonce\n", "debit"),
            ("K.Ledger.transfer ledger ~from ~to_ ~amount ~fee nonce\n", "debit"),
            ("let least = Transaction.ou_cost tx\n", "floor"),
            ("let least = ou_cost tx\n", "floor"),
            ("let least = Transaction.stealth_min_ou_of Sys.getenv_opt\n", "env_floor"),
            ("let fee = tx.ou in\n", "signed"),
            ("apply ~fee:tx.T.ou ledger tx\n", "signed"),
            ("Ok {required; charge = tx.ou}\n", "signed"),
            ("Lwt.return_ok tx.ou\n", "signed"),
            ("finish (Ok (Confirmed tx.Transaction.ou))\n", "signed"),
            ("let total = Z.add tx.amount tx.ou in\n", "signed"),
            ("Z.lt account.balance tx.ou || tx.nonce <> account.nonce + 1) payer then\n", "balance"),
            ("&& Z.geq account.balance tx.ou\n", "balance"),
            ("if Z.gt tx.ou payer.balance then refused else\n", "balance"),
        ):
            with self.subTest(source = source):
                self.entry.write_text(source, encoding = "utf-8")
                self.gate(1, "rule = " + rule)

    def test_other_lines(self):
        self.entry.write_text(
            "match backend.ops.debit_amount_only escrow amount with\n"
            "let reply ~ou_cost = [\"ou_cost\", `String (Z.to_string ou_cost)]\n"
            "let room = Z.leq quote.required tx.ou.max_fee\n"
            "let room = Z.geq account.balance tx.ou.max_fee\n"
            "let public_balance_cost (tx : Transaction.t) = balance_cost tx.ou tx\n"
            "if Z.lt account.balance due.required then refused else\n"
            "let input = prepare store ~max_fee:tx.ou ~header\n"
            "match pay ~amount:tx.amount ~backend tx with\n", encoding = "utf-8")
        self.gate(0, "sites = 0")

    def test_owner(self):
        (self.work / "lib/core").mkdir()
        source = "let ou_cost tx = stealth_min_ou_of Sys.getenv_opt\nlet least = ou_cost tx\n"
        (self.work / "lib/core/transaction.ml").write_text(source, encoding = "utf-8")
        self.gate(0, "sites = 0")
        self.entry.write_text(source, encoding = "utf-8")
        self.gate(1, "file = lib/entry.ml")

    def test_listed(self):
        self.entry.write_text(DEBIT, encoding = "utf-8")
        self.sites.write_text("pay lib/entry.ml " + DEBIT, encoding = "utf-8")
        self.gate(0, "sites = 1")
        self.entry.write_text(DEBIT * 2, encoding = "utf-8")
        self.gate(1, "reason = site")
        self.entry.write_text(DEBIT, encoding = "utf-8")
        (self.work / "node_runtime/entry.ml").write_text(DEBIT, encoding = "utf-8")
        self.gate(1, "file = node_runtime/entry.ml")
        (self.work / "node_runtime/entry.ml").write_text("", encoding = "utf-8")
        self.entry.write_text("", encoding = "utf-8")
        self.gate(1, "reason = unused")

    def test_output(self):
        self.entry.write_text(DEBIT, encoding = "utf-8")
        result = subprocess.run([sys.executable, "controls/lib/fee_scan.py", "."], cwd = self.work,
            capture_output = True, text = True, env = {**os.environ, "PYTHONDONTWRITEBYTECODE": "1"}, check = False)
        self.assertEqual((result.returncode, result.stdout), (0, "debit lib/entry.ml " + DEBIT))

if __name__ == "__main__":
    unittest.main()