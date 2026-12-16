# SPDX-License-Identifier: BSD-3-Clause
# Copyright (c) 2023-2026 Octra Labs <dev@octra.org>

import hashlib
import json
from pathlib import Path
import signal
import sys
from tempfile import TemporaryDirectory

from check import roster, stores
from snapshot_observer import observer_env, ports
from test_rule_start import node_stop
from validator_common import ensure_wallet

def check(binary, worker, package, pins, archive, work):
    raw = package.read_bytes()
    plan = json.loads(raw)
    if plan["chain"] != "octra-mainnet" or hashlib.sha256(raw).hexdigest() != json.loads(pins.read_bytes())["package_sha256"]:
        raise ValueError("test opening differs from its pin")
    stores(archive, work)
    data = work / "opening-start-first"
    roster(plan, work / "old", data)
    ensure_wallet(data / "wallet.json")
    height = json.loads((data / "HEAD.json").read_bytes())["epoch_id"]
    if height != json.loads(plan["head"])["epoch_id"] + 1:
        raise ValueError("stop requires the first certified successor")
    paths = [data / name for name in ("HEAD.json", "commit_journal.log", "chaindata/epochlog/epochs.dat",
        f"finality/committed/{height}.json")]
    def history():
        return [p.read_bytes() if p.exists() else None for p in paths]
    before = history()
    values = {"OCTRA_CHAIN_ID": plan["chain"], "OCTRA_VALIDATORS": json.loads((work / "voters").read_bytes())["entries"],
        "OCTRA_CONSENSUS_CONFIG_HASH": plan["config"], "OCTRA_PVAC_VERIFY_WORKER": str(worker)}
    for signum, fault in [(signal.SIGTERM, None), (signal.SIGINT, None),
        (signal.SIGTERM, "wal"), (signal.SIGTERM, "marker")]:
        node_stop(binary, work, observer_env(data, values, *ports()), data, signum, fault)
        if history() != before:
            raise ValueError("stop changed certified history")
    print("status = pass test = node_stop boots = 4 height =", height)

if __name__ == "__main__":
    with TemporaryDirectory(prefix = "stop.", dir = ".") as directory:
        work = Path(directory).resolve() / ".keys"
        work.mkdir(mode = 0o700)
        check(*(Path(name).resolve(strict = True) for name in sys.argv[1:]), work)