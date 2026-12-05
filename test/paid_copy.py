# SPDX-License-Identifier: BSD-3-Clause
# Copyright (c) 2023-2026 Octra Labs <dev@octra.org>

import json
from pathlib import Path
import subprocess
import sys
import tempfile

from opening_bins import digest
from store_money import inventory

def read_head(data):
    return json.loads((data / "HEAD.json").read_bytes())

def run(args, folder, code = 0, message = ""):
    proc = subprocess.run(args, cwd = folder, capture_output = True, text = True, timeout = 90)
    if proc.returncode != code or message not in (proc.stdout + proc.stderr):
        raise ValueError((args[1:], proc.returncode, (proc.stdout + proc.stderr)[-4000:]))
    return proc.stdout

def check(home, lab, tool):
    live, cold = home / "live", home / "cold"
    packet, prior = home / "opening", home / "before"
    run([lab, "--paid-store", cold, prior, "11"], home)
    run([lab, "--paid-store", live, packet, "12"], home)
    if prior.read_bytes() != packet.read_bytes():
        raise ValueError("two opening files differ")
    pin = digest(packet.read_bytes())
    def inspect(data, epoch):
        before = inventory(data)
        run([tool, "--strict", data, "--opening", packet, pin], home,
            message = f"action = stay epoch = {epoch} readonly = true mode = strict opening = {pin}\n")
        if inventory(data) != before:
            raise ValueError("paid inspection changed the copy")
    inspect(cold, 11)
    inspect(live, 12)
    before = inventory(live)
    parent = inventory(cold)
    run([lab, "--paid-apply", cold, live, packet, "false"], home, 2, "join finality qc is invalid")
    if inventory(cold) != parent:
        raise ValueError("missing votes changed the parent")
    print("case = missing_votes epoch = 11 code = 2 unchanged = true")
    run([lab, "--paid-apply", cold, live, packet, "true"], home)
    if inventory(live) != before:
        raise ValueError("replay changed the signed source")
    inspect(cold, 12)
    a, b = read_head(live), read_head(cold)
    for key in ("state_root", "ledger_state_root", "epoch_index_root", "epoch_index_hash", "epoch_id", "txid_hi"):
        if a[key] != b[key]:
            raise ValueError("paid HEAD differs: " + key)
    def amounts(data):
        before = inventory(data)
        out = run([lab, "--paid-accounts", data, packet], home, message = "event = paid_copy")
        if inventory(data) != before:
            raise ValueError("reading payout changed the copy")
        line, = [row for row in out.splitlines() if row.startswith("event = paid_copy ")]
        return line
    result = amounts(live)
    if amounts(cold) != result:
        raise ValueError("cold reward cursor or balances differ")
    before = inventory(cold)
    run([lab, "--paid-apply", cold, live, packet, "true"], home, 2, "join epoch break expected = 13 got = 12")
    if inventory(cold) != before:
        raise ValueError("repeated replay changed the paid copy")
    print("case = repeated_block epoch = 12 code = 2 unchanged = true")
    print(result)

if __name__ == "__main__":
    with tempfile.TemporaryDirectory(dir = Path.cwd(), prefix = "paid-copy-") as path:
        check(Path(path), *(Path(arg).resolve() for arg in sys.argv[1:]))