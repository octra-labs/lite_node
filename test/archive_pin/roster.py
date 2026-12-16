# SPDX-License-Identifier: BSD-3-Clause
# Copyright (c) 2023-2026 Octra Labs <dev@octra.org>

from contextlib import ExitStack
import base64
import hashlib
from itertools import combinations
import json
import os
from pathlib import Path
import re
import shutil
import sys
import tempfile
import time

from check import inventory, stores
from roster_start import ports, wallet
from snapshot_observer import node_process, read_head, rpc
from validator_common import signer_entries

def check(node, worker, archive, package, pins, work):
    stores(archive, work)
    old = work / "old"
    original = inventory(old)
    packet = json.loads(package.read_bytes())
    seal = json.loads(pins.read_bytes())
    voters = json.loads((work / "voters").read_bytes())
    entries = dict(signer_entries(voters["entries"]))
    head = json.loads(packet["head"])
    expected = head["epoch_id"], head["state_root"], head["txid_hi"]
    if (len(entries) != 7 or packet["predecessor"] != "stopped_ledger" or head["quorum_cert_hash"] is not None
        or (old / "HEAD.json").read_bytes() != packet["head"].encode() or (old / "vote_log").exists()
        or (old / "wallet.json").exists() or (old / "finality").exists()
        or seal != {"package_sha256": hashlib.sha256(package.read_bytes()).hexdigest(), "opening_set_hash": voters["digest"]}):
        raise ValueError("expected a sealed unsigned parent and seven distinct members")
    env = {"PATH": os.defpath, "OCTRA_CHAIN_ID": packet["chain"], "OCTRA_CONSENSUS_MODE": "bft",
        "OCTRA_STATE_SYNC_ENABLE": "1", "OCTRA_CONSENSUS_CONFIG_HASH": packet["config"],
        "OCTRA_VALIDATORS": voters["entries"], "OCTRA_PVAC_VERIFY_WORKER": str(worker)}
    endpoints = ports(3 * len(entries))
    nodes = {}
    owners = {hashlib.sha256(b"octra:peer_identity\x00" + base64.b64decode(pub, validate = True)).hexdigest(): addr
        for addr, pub in entries.items()}
    links = set(combinations(sorted(entries), 2))
    with ExitStack() as group:
        for i in range(len(entries)):
            api, p2p, consensus = endpoints[3 * i:3 * i + 3]
            data = work / str(i) / "data"
            shutil.copytree(old, data)
            local = wallet(data, i)
            if local not in entries or local in nodes:
                raise ValueError("local wallet is not a distinct opening member")
            peers = ",".join(f"127.0.0.1:{p}" for p in endpoints[2::3] if p != consensus)
            values = {**env, "OCTRA_DATA_DIR": str(data), "OCTRA_PEERS": peers,
                "OCTRA_ADVERTISE_ENDPOINT": f"127.0.0.1:{consensus}", "OCTRA_API_PORT": str(api),
                "OCTRA_P2P_PORT": str(p2p), "OCTRA_CONSENSUS_PORT": str(consensus)}
            _, proc, log = group.enter_context(node_process([node], values, data, api, "parent"))
            nodes[local] = api, proc, log, data
        end = time.monotonic() + 60
        while True:
            connected = {}
            seen = set()
            for local, (api, proc, log, _) in nodes.items():
                if proc.poll() is not None:
                    raise ValueError(("roster process stopped", local, proc.returncode, log.read_text()[-1000:]))
                if read_head(api) is None:
                    continue
                state = rpc(api, "octra_consensusPeerStates", [])
                if state["voting_reason"] == "vote_log_bootstrap" and state["voting"] is False:
                    connected[local] = state["p2p_diagnostics"]["connected"]
                for remote in re.findall(r"event = connected peer = ([0-9a-f]{64}) addr = ", log.read_text()):
                    seen.add(tuple(sorted((local, owners[remote]))))
            if len(connected) == 7 and set(connected.values()) == {6} and seen == links:
                break
            if time.monotonic() >= end:
                raise ValueError(("roster did not connect and hold", connected, sorted(links - seen)))
            time.sleep(0.1)
        for local, (api, _, _, _) in nodes.items():
            proof = rpc(api, "octra_validatorSetProof", [])
            weights = {v["address"]: (v["pubkey"], int(v["weight"])) for v in proof["validators"]}
            if (weights != {addr: (pub, 1000000) for addr, pub in entries.items()} or proof["n"] != 7
                or int(proof["total_weight"]) != 7000000 or int(proof["quorum_weight"]) != 4666667
                or proof["quorum"] != 5 or proof["f"] != 2
                or proof["validator_set_hash"] != voters["digest"] or rpc(api, "node_status", [])["validator"] != local
                or read_head(api) != expected):
                raise ValueError(("served opening roster or parent differs", local, proof))
    for _, proc, _, data in nodes.values():
        if (proc.returncode != 0 or (data / "HEAD.json").read_bytes() != packet["head"].encode()
            or list(data.glob("vote_log/*.vote")) or (data / "vote_log/floor").exists()
            or list(data.glob("finality/committed/*.json")) or (data / "finality/pending_finalized.json").exists()
            or list(data.glob("wal/*.pending"))):
            raise ValueError("unauthorized first vote or parent movement")
    if inventory(old) != original:
        raise ValueError("rehearsal changed its source")
    print("event = opening_roster processes = 7 links = 21 quorum_weight = 4666667 first_votes = 0", flush = True)

if __name__ == "__main__":
    with tempfile.TemporaryDirectory(dir = Path.cwd()) as folder:
        work = Path(folder) / ".keys"
        work.mkdir(mode = 0o700)
        check(*(Path(p).resolve(strict = True) for p in sys.argv[1:]), work)