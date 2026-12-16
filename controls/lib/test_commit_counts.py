# SPDX-License-Identifier: BSD-3-Clause
# Copyright (c) 2023-2026 Octra Labs <dev@octra.org>

import unittest

from commit_counts import tally

def event(h, saved, included):
    return f"node = val0 module = driver event = local_commit chain = test epoch = {h} round = 0 proposal = {'a' * 64} recorded = {saved} included = {included}"

class CommitCounts(unittest.TestCase):
    def counts(self, lines):
        return tally(lines, first = 1, last = 5, chain = "test", nodes = ["val0", "val1"])

    def test_missing(self):
        line = event(1, "yes", "false")
        result = self.counts([line, line, event(2, "no", "false"), event(3, "unknown", "false"),
                              event(4, "no", "true"), event(5, "yes", "true").replace("chain = test", "chain = other")])
        self.assertEqual(result["val0"], {"signed": 2, "missing": 1, "unknown": 1,
                                       "unobserved": 1, "outside_local_certificate": 1,
                                       "before": 0, "after": 0, "order_unknown": 2})
        self.assertEqual(result["val1"]["unobserved"], 5)

    def test_sign_order(self):
        def signed(h, floor):
            return f"node = val0 event = precommit_signed chain = test epoch = {h} round = 0 proposal = {'a' * 64} final_height = {floor}"
        lines = [event(1, "yes", "false"), signed(1, 0), signed(1, 0),
                 event(2, "yes", "true"), signed(2, 2), event(3, "yes", "true"),
                 signed(3, 2).replace("round = 0", "round = 1")]
        row = self.counts(reversed(lines))["val0"]
        self.assertEqual(tuple(row.get(k) for k in ("before", "after", "order_unknown")), (1, 1, 1))

    def test_second_view(self):
        a, b = event(1, "no", "false"), event(1, "yes", "true")
        for lines in ([a, b], [b, a]):
            row = self.counts(lines)["val0"]
            self.assertEqual((row["signed"], row["outside_local_certificate"], row["order_unknown"]), (1, 0, 1))

    def test_conflict(self):
        line = event(1, "yes", "true")
        with self.assertRaisesRegex(ValueError, "conflicting"):
            self.counts([line, line.replace("a" * 64, "b" * 64)])