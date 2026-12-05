# SPDX-License-Identifier: BSD-3-Clause
# Copyright (c) 2023-2026 Octra Labs <dev@octra.org>

import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory

binary, worker, release, good, other = map(Path, sys.argv[1:6])
voters, exporters, sample = sys.argv[6:]
assigned = json.loads(release.read_bytes()) is not None
env = {k: v for k, v in os.environ.items() if not k.startswith("OCTRA_")}
env.update({"OCTRA_CHAIN_ID": "octra-mainnet", "OCTRA_PVAC_VERIFY_WORKER": str(worker.resolve()),
    "OCTRA_VALIDATORS": voters, "OCTRA_STATE_SYNC_EXPORTERS": exporters,
    "OCTRA_CONSENSUS_CONFIG_HASH": "f" * 64})

def check(path, values, reason = None):
    run = subprocess.run([binary.resolve(), "--check", path], env = values, capture_output = True, text = True, timeout = 40)
    if reason is None:
        digest = hashlib.sha256(worker.read_bytes()).hexdigest()
        manifest = json.loads(path.read_bytes())["manifest_hash"]
        expected = f"event = replay_check status = pass manifest = {manifest} worker_sha256 = {digest}"
        if run.returncode != 0 or expected not in run.stdout.splitlines():
            raise ValueError(("valid replay certificate refused", run.stdout, run.stderr))
    elif run.returncode != 1 or f'Failure("{reason}")' not in run.stderr or "status = pass" in run.stdout:
        raise ValueError(("unexpected replay certificate result", reason, run.stdout, run.stderr))

if assigned:
    check(good, env)
    check(other, env, "signature belongs to an unknown signer")
    check(good, {**env, "OCTRA_VALIDATORS": "missing", "OCTRA_STATE_SYNC_EXPORTERS": "missing"})
    check(good, {**env, "OCTRA_FEE_RECIPIENT": "different"}, "snapshot ready configuration differs")
else:
    check(good, env, "mainnet rule plan missing")
check(good, {**env, "OCTRA_CHAIN_ID": "octra-devnet"}, "replay chain configuration differs")
row = json.loads(subprocess.check_output([Path(sample).resolve(), "--replay-sample"], timeout = 20))
with TemporaryDirectory(dir = binary.resolve().parent, prefix = "replay-input-") as directory:
    prior = Path(directory) / "certificate.json"
    with prior.open("x") as target:
        json.dump(row["certificate"], target)
    checkpoint = row["certificate"]["checkpoint"]
    previous = {**env, "OCTRA_CHAIN_ID": checkpoint["chain_id"], "OCTRA_CONSENSUS_CONFIG_HASH": checkpoint["config_hash"],
        "OCTRA_VALIDATORS": row["validators"], "OCTRA_STATE_SYNC_EXPORTERS": row["exporters"]}
    check(prior, previous)
    check(prior, {**previous, "OCTRA_STATE_SYNC_EXPORTERS": row["other"]}, "signature belongs to an unknown signer")
    check(prior, {**previous, "OCTRA_CONSENSUS_CONFIG_HASH": "f" * 64}, "replay configured identity differs from checkpoint")
print("status = pass test = replay_inputs assigned =", assigned)