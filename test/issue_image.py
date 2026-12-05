# SPDX-License-Identifier: BSD-3-Clause
# Copyright (c) 2023-2026 Octra Labs <dev@octra.org>

import re
import subprocess
import sys

def check(path):
    result = subprocess.run(["nm", "-g", path], check = True, capture_output = True, text = True)
    names = {line.split()[-1].lstrip("_") for line in result.stdout.splitlines()
        if len(line.split()) == 3 and line.split()[1] == "T"}
    def contains(rule):
        return any(re.fullmatch(rule, name) for name in names)
    retired = (r"caml(?:Octra_core__Emission_schedule|Issue_source)__(?:cumulative|curve_reward)_\d+",
        r"camlOctra_core__(?:Reward_policy__compute_base|Epoch_exec__compute_base_reward)_\d+")
    if any(contains(rule) for rule in retired):
        raise ValueError("epoch issuance calculation in node")
    for rule in (r"camlIssue_source__bind_\d+", r"camlOctra_core__Reward_epoch__apply_with_\d+"):
        if not contains(rule):
            raise ValueError("node issuance symbol missing: " + rule)
    print("status = pass check = node_issue_image")

if __name__ == "__main__":
    check(sys.argv[1])