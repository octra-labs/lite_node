# SPDX-License-Identifier: BSD-3-Clause
# Copyright (c) 2023-2026 Octra Labs <dev@octra.org>

import re

from circle_limit import ROOT, check, lane_budget


def refuses(reason, action):
    try:
        action()
    except ValueError as error:
        if str(error) != reason:
            raise AssertionError(f"unexpected Circle rule refusal: {error}") from error
        return
    raise AssertionError("broken Circle rule was accepted")

def increase(text, prefix):
    pattern = re.escape(prefix) + r"([0-9][0-9_]*)"
    changed, count = re.subn(pattern, lambda m: prefix + str(int(m[1]) + 1), text)
    if count != 1:
        raise AssertionError(f"expected one price field: {prefix}")
    return changed


sample = ("  | Circle_compute -> {\n"
           "    max_ou = Z.of_int 20_000_000;\n"
           "  }\n"
           "  | Circle_metadata -> {\n"
           "    max_ou = Z.of_int 5_000_000;\n"
           "  }\n")
assert lane_budget(sample) == 20_000_000
refuses("Circle fuel source differs: Circle_compute",
    lambda: lane_budget(sample.replace("Z.of_int 20_000_000", "unknown")))

read = lambda path: (ROOT / path).read_text(encoding="utf-8")
lanes = read("lib/core/resource_lanes.ml")
rust = read("lib/core/circle_wasm_native/src/lib.rs")
profile = read("node_runtime/consensus_profile.ml")
call_step = read("lib/core/circle_wasm_native/src/call_step.rs")
storage = read("lib/core/circle_storage_work.ml")
assert check(lanes, rust, profile, call_step, storage)[0] == 20_000_000
sources = dict(lanes=lanes, rust=rust, profile=profile, call_step=call_step, storage=storage)
write_diff = "Circle guest write work differs from profile"
storage_diff = "Circle active storage work differs across hosts"
for source, prefix, reason in [
    ("rust", "const MAX_UPDATE_FUEL_LIMIT: u64 = ", "Circle work and native update fuel differ"),
    ("rust", "const MAX_ACTIVE_UPDATE_FUEL_LIMIT: u64 = ", "Circle active work and native update fuel differ"),
    ("rust", "bytes.len().saturating_add(", write_diff),
    ("profile", 'write_work:"byte_plus_', write_diff),
    ("call_step", "response.len().saturating_add(", write_diff),
    ("call_step", "ACTIVE_STORAGE_ENTRY_WORK: u64 = ", storage_diff),
    ("call_step", "ACTIVE_STORAGE_BYTE_WORK: u64 = ", storage_diff),
    ("storage", "let byte_chunk = ", storage_diff),
]:
    changed = sources | {source: increase(sources[source], prefix)}
    refuses(reason, lambda: check(**changed))
print("event = circle_limit_negative status = pass")