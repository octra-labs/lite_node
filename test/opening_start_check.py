# SPDX-License-Identifier: BSD-3-Clause
# Copyright (c) 2023-2026 Octra Labs <dev@octra.org>

import json
import os
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory


def reject(binary, work, reason):
    data = work / "store"
    data.write_bytes(b"not a ledger")
    env = {k: v for k, v in os.environ.items() if not k.startswith("OCTRA_")}
    env.update({"OCTRA_CHAIN_ID": "octra-devnet-9871-cluster", "OCTRA_DATA_DIR": str(data),
        "OCTRA_API_PORT": "0", "OCTRA_P2P_PORT": "0"})
    run = subprocess.run([binary, "--observer"], cwd=work, env=env, capture_output=True, text=True, timeout=20)
    lines = (run.stdout + run.stderr).splitlines()
    refusal = "event = rule_plan status = rejected reason = " + reason + " chain ="
    if run.returncode != 1 or not any(refusal in line for line in lines):
        raise AssertionError((run.returncode, reason, lines[-4:]))
    if data.read_bytes() != b"not a ledger" or set(work.iterdir()) != {data}:
        raise AssertionError("rejected startup wrote state")
    data.unlink()
    print("event = opening_start status = refused reason =", reason)


if __name__ == "__main__":
    node, assigned, packet = (Path(p).resolve() for p in sys.argv[1:])
    with TemporaryDirectory(prefix="opening-start.", dir=".") as directory:
        work = Path(directory).resolve()
        missing = json.loads(packet.read_bytes()) is None
        reject(node, work, "mainnet rule plan missing" if missing else "opening release network differs")
        reject(assigned, work, "opening release network differs")