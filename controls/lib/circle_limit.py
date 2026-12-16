# SPDX-License-Identifier: BSD-3-Clause
# Copyright (c) 2023-2026 Octra Labs <dev@octra.org>

import re
from pathlib import Path


ROOT = Path(__file__).resolve().parents[2]


def one_number(text, pattern, source):
    values = re.findall(pattern, text, flags=re.MULTILINE)
    if len(values) != 1:
        raise ValueError("Circle fuel source differs: " + source)
    return int(values[0].replace("_", ""))


def lane_budget(text):
    blocks = re.findall(
        r"(?m)^  \| Circle_compute -> \{\n((?:(?!^  \| |^  \})[^\n]*\n)*)^  \}", text)
    if len(blocks) != 1:
        raise ValueError("Circle_compute block differs")
    return one_number(blocks[0], r"^    max_ou = Z\.of_int ([0-9][0-9_]*);$", "Circle_compute")


def check(lanes, rust, profile, call_step, storage):
    lane = lane_budget(lanes)
    native = one_number(rust, r"^const MAX_UPDATE_FUEL_LIMIT: u64 = ([0-9][0-9_]*);$", "native fuel")
    if lane != native:
        raise ValueError("Circle work and native update fuel differ")
    active = one_number(lanes,
        r"^let circle_update_max_ou = Z\.of_int ([0-9][0-9_]*)$", "active lane fuel")
    active_native = one_number(rust,
        r"^const MAX_ACTIVE_UPDATE_FUEL_LIMIT: u64 = ([0-9][0-9_]*);$", "active native fuel")
    if active != active_native:
        raise ValueError("Circle active work and native update fuel differ")
    entry = one_number(storage, r"^let entry_work = ([0-9][0-9_]*)$", "active entry work")
    native_entry = one_number(call_step,
        r"^pub\(super\) const ACTIVE_STORAGE_ENTRY_WORK: u64 = ([0-9][0-9_]*);$",
        "native active entry work")
    byte_work = one_number(storage, r"^let byte_work = ([0-9][0-9_]*)$", "active byte work")
    native_byte_work = one_number(call_step,
        r"^pub\(super\) const ACTIVE_STORAGE_BYTE_WORK: u64 = ([0-9][0-9_]*);$",
        "native active byte work")
    chunk = one_number(storage, r"^let byte_chunk = ([0-9][0-9_]*)$", "active byte chunk")
    native_chunk = one_number(call_step,
        r"^pub\(super\) const ACTIVE_STORAGE_BYTE_CHUNK: u64 = ([0-9][0-9_]*);$",
        "native active byte chunk")
    if entry != native_entry or byte_work != native_byte_work or chunk != native_chunk:
        raise ValueError("Circle active storage work differs across hosts")
    start = rust.find("fn write_guest_bytes(")
    end = rust.find("fn session_namespaced_key(", start)
    if start < 0 or end < 0:
        raise ValueError("Circle guest write path differs")
    write = one_number(rust[start:end],
        r"^        charge_host_work\(caller, bytes\.len\(\)\.saturating_add\(([0-9][0-9_]*)\)\)\?;$",
        "guest write work")
    resumed = one_number(call_step,
        r"^                        let cost = u64::try_from\(response\.len\(\)\.saturating_add\(([0-9][0-9_]*)\)\)",
        "resumed write work")
    pinned = one_number(profile, r'~write_work:"byte_plus_([0-9][0-9_]*)"', "profile write work")
    if write != resumed or write != pinned:
        raise ValueError("Circle guest write work differs from profile")
    return lane, native, active, active_native, entry, byte_work, chunk, write


def main():
    read = lambda path: (ROOT / path).read_text(encoding="utf-8")
    try:
        lane, native, active, active_native, entry, byte_work, chunk, write = check(
            read("lib/core/resource_lanes.ml"),
            read("lib/core/circle_wasm_native/src/lib.rs"),
            read("node_runtime/consensus_profile.ml"),
            read("lib/core/circle_wasm_native/src/call_step.rs"),
            read("lib/core/circle_storage_work.ml"))
    except ValueError as error:
        raise SystemExit(str(error)) from error
    print(f"event = circle_limit status = pass lane = {lane} native = {native} active = {active} active_native = {active_native} entry = {entry} byte_work = {byte_work} chunk = {chunk} write = {write}")


if __name__ == "__main__":
    main()