# SPDX-License-Identifier: BSD-3-Clause
# Copyright (c) 2023-2026 Octra Labs <dev@octra.org>

import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile

from opening_bins import digest, pack

def inventory(root):
    return {p.relative_to(root): None if p.is_dir() else digest(p.read_bytes()) for p in root.rglob("*")}

def check(root, tool, lab, sample, priced_sample):
    parent = root / "parent"
    packet = root / "opening"
    env = {k: v for k, v in os.environ.items() if not k.startswith("OCTRA_")}
    env["OCTRA_PROGRAM_RELEASE_KEYS"] = "lab=" + "+kg0FH9uaQw2k+/2EzYEZAPNiuKhTzGzxAc1hWkjlWU="
    def run(args, code, message, settings = None):
        proc = subprocess.run(args, cwd = root, env = env if settings is None else settings,
            text = True, capture_output = True, timeout = 45)
        output = proc.stdout + proc.stderr
        assert proc.returncode == code and message in output, (args, proc.returncode, output)
        return output
    def inspect(data, args, code, why, settings = None):
        before = inventory(data)
        output = run([tool, "--strict", data, *args], code, why, settings)
        assert before == inventory(data), "inspection changed database"
        return output
    run([lab, "tagged", parent], 0, "")
    pack(sample, parent / "HEAD.json", packet)
    pin = digest(packet.read_bytes())
    args = ["--opening", packet, pin]
    inspect(parent, [], 0, "epoch = 0 readonly = true mode = strict\n")
    inspect(parent, args, 2, "reward windows not active")
    old = json.loads((parent / "HEAD.json").read_bytes())
    old["state_root"] = digest(b"another opening")
    other = root / "other"
    head = root / "head"
    head.write_text(json.dumps(old))
    pack(sample, head, other)
    expected = None
    for name, why in [("valid", ""), ("reserve", "restart value differs: emission_remaining"),
        ("fee_pool", "reward escrow balance differs"), ("deposits", "reward escrow balance differs"),
        ("saved_funds", "reward escrow balance differs"), ("no_pool", "missing reward_fee_pool"),
        ("profile", "execution profile hash differs"), ("mark_epoch", "execution profile epoch differs"),
        ("no_marker", "execution profile marker is missing"), ("next_epoch", "execution profile current epoch differs"),
        ("sum", "reward supply sum differs"), ("terms", "restart reward terms differ"),
        ("missing", "restart missing reward_cycle"), ("height", "restart value differs: reward_epoch"),
        ("no_money", "restart missing reward_profile")]:
        data = root / name
        shutil.copytree(parent, data)
        prepared = run([lab, "offline", data, packet, name], 0, "")
        inspect(data, [], 2, "offline reward rules required")
        if why:
            output = inspect(data, args, 2, why)
            if name == "profile":
                stored = bytes(byte ^ 1 for byte in bytes.fromhex(expected)).hex()
                assert f"epoch = 1 stored = {stored} expected = {expected}" in output, output
            else:
                assert " stored = " not in output, output
        else:
            expected = re.search(r"^event = prepared_profile hash = ([0-9a-f]{64})$", prepared, re.M)[1]
            accepted = "epoch = 1 readonly = true mode = strict opening = " + pin + "\n"
            inspect(data, args, 0, accepted)
            inspect(data, args, 0, accepted, {**env, "OCTRA_BFT_RELEASE_PROFILE": "unused"})
            inspect(data, ["--opening", other, pin], 2, "opening file digest differs")
            inspect(data, ["--opening", other, digest(other.read_bytes())], 2, "offline opening root differs")
        print("case = " + name + " status = checked")
    priced = root / "priced"
    pack(priced_sample, parent / "HEAD.json", priced)
    price_pin = digest(priced.read_bytes())
    for name, reason in [("valid", ""), ("omit_circle_compute", "fee window missing"),
        ("omit_pvac", "fee window missing"), ("omit_fhe", "fee window missing"),
        ("price_floor", "stored fee window differs"), ("price_height", "stored fee window differs"),
        ("price_slot", "stored fee window differs"), ("price_series", "stored fee window differs")]:
        data = root / ("priced-" + name)
        shutil.copytree(parent, data)
        run([lab, "offline", data, priced, name], 0, "")
        if reason:
            lane = name.removeprefix("omit_") if name.startswith("omit_") else "pvac"
            reason += ": work_price:" + lane
        inspect(data, ["--opening", priced, price_pin], 2 if reason else 0,
            reason or ("epoch = 1 readonly = true mode = strict opening = " + price_pin))
        before = inventory(data)
        run([lab, "reserve-prices", data, priced], 2 if reason else 0, reason or "restart = checked")
        assert before == inventory(data), "restart check changed the priced copy"
        if not reason:
            inspect(data, ["--opening", priced, pin], 2, "opening file digest differs")
        print("case = priced_" + name + " status = checked")

if __name__ == "__main__":
    with tempfile.TemporaryDirectory(prefix = "store-money-", dir = Path.cwd()) as temp:
        check(Path(temp), *(Path(arg).resolve() for arg in sys.argv[1:]))