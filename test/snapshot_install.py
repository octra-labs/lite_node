# SPDX-License-Identifier: BSD-3-Clause
# Copyright (c) 2023-2026 Octra Labs <dev@octra.org>

import hashlib
import json
import os
import subprocess
import sys
from pathlib import Path

lib, binary, node, target, source, chain, config, voters, exporters, epoch, root, txid = sys.argv[1:]
sys.path.insert(0, lib)
from validator_config import sync_snapshot

home = Path(target).resolve()
values = {
    "OCTRA_CHAIN_ID": chain,
    "OCTRA_CONSENSUS_CONFIG_HASH": config,
    "OCTRA_VALIDATORS": voters,
    "OCTRA_STATE_SYNC_EXPORTERS": exporters,
    "OCTRA_CHECKPOINT_EPOCH": epoch,
    "OCTRA_CHECKPOINT_STATE_ROOT": root,
    "OCTRA_CHECKPOINT_TXID_HI": txid,
}
data = home / "data"
voter = home / "voter"
votes = voter / "vote_log"
votes.mkdir(parents=True)
floor = votes / "floor"
floor.write_text(str(int(epoch) - 1) + "\n")
before_votes = voter.stat().st_ino, floor.stat().st_ino, floor.read_bytes()
staged = sync_snapshot(Path(binary).resolve(), home / "stage", voter, values, [source], 2, 2, stage_only=True)
marker = json.loads((staged / "snapshot_verified.json").read_bytes())
certificate = (staged / "certificate.json").read_bytes()
assert marker["snapshot_epoch"] == epoch and marker["state_root"] == root and marker["voting"] is False
assert sorted(voter.iterdir()) == [votes] and sorted(votes.iterdir()) == [floor]
assert (voter.stat().st_ino, floor.stat().st_ino, floor.read_bytes()) == before_votes
assert not (staged / "data/wallet.json").exists() and not (staged / "data/vote_log").exists()
sync_snapshot(Path(binary).resolve(), home / "stage", data, values, [source], 2, 2)
assert (data / ".state_sync/certificate.json").read_bytes() == certificate
assert json.loads((data / ".state_sync/snapshot_verified.json").read_bytes())["manifest_hash"] == marker["manifest_hash"]

def inventory():
    return {path.relative_to(data): hashlib.sha256(path.read_bytes()).digest() if path.is_file() else None
        for path in data.rglob("*")}

before = inventory()
env = {**values, "PATH": os.defpath, "OCTRA_DATA_DIR": str(data), "OCTRA_CONSENSUS_MODE": "observer",
    "OCTRA_CONSENSUS_PORT": "19100", "OCTRA_ADVERTISE_ENDPOINT": "127.0.0.1:19100", "OCTRA_PEERS": "127.0.0.1:19101"}
result = subprocess.run([node, "--observer"], cwd = home, env = env, capture_output = True, text = True, timeout = 15)
output = result.stdout + result.stderr
package = json.loads((Path(lib).resolve().parents[1] / "node_runtime/opening.json").read_bytes())
if package is None:
    refusal = "rule_plan status = rejected reason = mainnet rule plan missing"
else:
    assert package["config"] != config, "receiver and package use the same network profile"
    refusal = 'startup_inputs status = refused reason = "snapshot signer list differs from release"'
assert result.returncode == 1 and refusal in output, output
assert "wallet loaded" not in output and "event = storage_ready" not in output, output
assert before == inventory(), "unassigned node changed installed data"