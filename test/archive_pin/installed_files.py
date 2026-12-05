# SPDX-License-Identifier: BSD-3-Clause
# Copyright (c) 2023-2026 Octra Labs <dev@octra.org>

from hashlib import sha256
import json
from pathlib import Path
import tempfile
from stopped import release_check

def check(work):
    image = work / "program"
    original = bytes(range(256)) * 16
    image.write_bytes(original)
    image.chmod(0o500)
    env = dict.fromkeys(("OCTRA_CHAIN_ID", "OCTRA_PEERS", "OCTRA_CONSENSUS_CONFIG_HASH",
        "OCTRA_VALIDATORS", "OCTRA_CONSENSUS_MODE", "OCTRA_ADVERTISE_ENDPOINT",
        "OCTRA_API_PORT", "OCTRA_P2P_PORT", "OCTRA_CONSENSUS_PORT"), "1")
    paths = [image]
    for name in ("first", "second"):
        site = work / name
        release_check(work / "start.sh", site, image, image, image, work, env, endpoints = {})
        pins = json.loads((site / "pins.json").read_bytes())
        for label, binary in (("node", "octra_node"), ("worker", "octra_pvac_worker"), ("store", "check_store")):
            installed = site / "bin" / (binary + ".exe")
            if installed.read_bytes() != original or pins[label + "_sha256"] != sha256(original).hexdigest():
                raise ValueError("installed program bytes differ")
            paths.append(installed)
    if len({(p.stat().st_dev, p.stat().st_ino) for p in paths}) != len(paths) or any(
        p.stat().st_nlink != 1 or not p.stat().st_mode & 0o100 for p in paths):
        raise ValueError("installed programs do not have independent executable files")
    first = paths.pop(1)
    first.chmod(0o700)
    first.write_bytes(b"updated")
    if any(p.read_bytes() != original for p in paths):
        raise ValueError("changing one installation changed another")
    print("event = roster_install programs = 6 sources = 1 independent = true")

if __name__ == "__main__":
    with tempfile.TemporaryDirectory(dir = Path.cwd()) as folder:
        check(Path(folder))