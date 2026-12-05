# SPDX-License-Identifier: BSD-3-Clause
# Copyright (c) 2023-2026 Octra Labs <dev@octra.org>

import argparse
import json
import re
import sys

def tally(lines, *, first, last, chain, nodes):
    if not nodes or len(set(nodes)) != len(nodes) or first < 0 or last < first:
        raise ValueError("invalid node list or height range")
    rows = {node: {} for node in nodes}
    order = {}
    for line in lines:
        if "event = local_commit " not in line and "event = precommit_signed " not in line:
            continue
        fields = dict(re.findall(r"(\w+) = (\S+)", line))
        if fields.get("chain") != chain or fields.get("node") not in rows:
            continue
        epoch = int(fields["epoch"])
        if not first <= epoch <= last:
            continue
        pid, turn = fields["proposal"], int(fields["round"])
        if not re.fullmatch("[0-9a-f]{64}", pid) or turn < 0:
            raise ValueError("invalid commit identity")
        if fields["event"] == "precommit_signed":
            floor = int(fields["final_height"])
            if floor < -1:
                raise ValueError("invalid final height at signing")
            key = fields["node"], epoch, turn, pid
            order.setdefault(key, set()).add("before" if floor < epoch else "after")
            continue
        recorded, included = fields["recorded"], fields["included"]
        if recorded not in ("yes", "no", "unknown") or included not in ("true", "false"):
            raise ValueError("invalid local vote observation")
        heights = rows[fields["node"]]
        prior = heights.get(epoch)
        if prior is not None:
            if prior[:2] != (turn, pid):
                raise ValueError("conflicting local vote observations at " + str(epoch))
            states = (recorded, prior[2])
            recorded = next(value for value in ("yes", "no", "unknown") if value in states)
            if prior[3] == "true":
                included = "true"
        heights[epoch] = turn, pid, recorded, included
    output = {}
    for node, heights in rows.items():
        counts = {"signed": 0, "missing": 0, "unknown": 0, "outside_local_certificate": 0,
                  "before": 0, "after": 0, "order_unknown": 0, "unobserved": last - first + 1 - len(heights)}
        for h, (turn, pid, recorded, included) in heights.items():
            when = order.get((node, h, turn, pid), set())
            if when or included == "true" or recorded == "yes":
                counts["before"] += "before" in when
                counts["after"] += "after" in when
                counts["order_unknown"] += not when
                counts["signed"] += 1
                counts["outside_local_certificate"] += included == "false"
            else:
                counts["unknown" if recorded == "unknown" else "missing"] += 1
        output[node] = counts
    return output

if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--first", type = int, required = True)
    parser.add_argument("--last", type = int, required = True)
    parser.add_argument("--chain", required = True)
    parser.add_argument("--nodes", nargs = "+", required = True)
    print(json.dumps(tally(sys.stdin, **vars(parser.parse_args())), sort_keys = True))