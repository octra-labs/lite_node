# SPDX-License-Identifier: BSD-3-Clause
# Copyright (c) 2023-2026 Octra Labs <dev@octra.org>

import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile

from check import inventory, stores

def check(binary, package, pins, source, plain, devices, work):
    stores(source, work, () if devices else ("first-pending", "first-signed"))
    data = work / "old"
    before = inventory(data)
    raw = (data / "HEAD.json").read_bytes()
    packet = json.loads(package.read_bytes())
    roster = json.loads((work / "voters").read_bytes())
    head = json.loads(raw)
    h = hashlib.sha256(raw).hexdigest()
    p = hashlib.sha256(package.read_bytes()).hexdigest()
    s = roster["digest"]
    if (packet["head"].encode() != raw or len(packet.get("devices", {})) != devices
        or json.loads(pins.read_bytes()) != {"package_sha256": p, "opening_set_hash": s}):
        raise ValueError("test archive inputs differ")
    def run(node, anchor, package_hash, voters, code, line):
        observed = subprocess.run([node, "--check-archive", data, "--pinned", anchor, package_hash, "--stopped", voters],
            env = {"PATH": os.defpath, "OCTRA_CHAIN_ID": packet["chain"]}, capture_output = True, text = True, timeout = 30)
        if observed.returncode != code or line not in observed.stdout + observed.stderr or inventory(data) != before:
            raise ValueError(("archive pin check differs", code, line, observed.returncode, observed.stdout, observed.stderr))
        print("devices =", devices, "exit =", code, line, flush = True)
    if not devices:
        run(binary, h, p, s, 2, "opening devices are not assigned")
        return
    at = head["epoch_id"]
    run(binary, h, p, s, 0, f"height = {at} epoch = {at + 1} parent = {head['state_root']} funded = {(work / 'funded-root').read_text()}")
    run(binary, p, p, s, 2, "opening HEAD digest differs")
    run(binary, h, h, s, 2, "opening file digest differs")
    run(binary, h, p, p, 2, "opening signer set differs")
    run(plain, h, p, s, 2, "mainnet rule plan missing")

if __name__ == "__main__":
    paths = [Path(p).resolve(strict = True) for p in sys.argv[1:]]
    for devices, group in [(7, paths[:4]), (0, paths[4:8])]:
        with tempfile.TemporaryDirectory(dir = Path.cwd()) as folder:
            check(*group, paths[8], devices, Path(folder))