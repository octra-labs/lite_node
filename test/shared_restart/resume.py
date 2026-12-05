# SPDX-License-Identifier: BSD-3-Clause
# Copyright (c) 2023-2026 Octra Labs <dev@octra.org>

from contextlib import ExitStack
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import time

from check import ready, recorded, stored
from roster_reopen import launch
from roster_start import close, ports, wallet
from snapshot_observer import running
from validator_common import ensure_wallet

def sockets(data, group, index):
    api, p2p, consensus = group[index]
    others = [row[2] for i, row in enumerate(group) if i != index]
    return {"OCTRA_DATA_DIR": data.name, "OCTRA_API_PORT": str(api), "OCTRA_P2P_PORT": str(p2p),
        "OCTRA_CONSENSUS_PORT": str(consensus), "OCTRA_ADVERTISE_ENDPOINT": f"127.0.0.1:{consensus}",
        "OCTRA_PEERS": ",".join(f"127.0.0.1:{port}" for port in others)}

def finalize(binary, bft, paths, names, group):
    with ExitStack() as stack:
        starts = [launch(stack, binary, path, {**bft, **sockets(path, group, i)}, "quorum-" + str(i), close)
            for i, path in enumerate(paths)]
        end = time.monotonic() + 90
        while True:
            for (proc, log), name in zip(starts, names, strict = True):
                if proc.poll() is not None or time.monotonic() >= end:
                    raise ValueError(("shared quorum did not advance", name, proc.poll(), log.read_text()[-4200:]))
            if all((path / "finality" / "committed" / "14.json").is_file() and stored(path)["epoch_id"] >= 14 for path in paths):
                break
            time.sleep(0.05)
    if any(proc.returncode != 0 for proc, _ in starts):
        raise ValueError("shared quorum did not close")

def recover(binary, worker, source, prior, config, voters, page, inspect, initial):
    parent = stored(prior)
    signed, = json.loads(page.read_bytes())["records"]
    root = signed["state_root"]
    head = stored(source)
    if (".keys" not in prior.parts or not (source.parent == prior.parent == initial.parent) or stored(initial)["epoch_id"] != 11
        or parent["epoch_id"] != 12 or (head["epoch_id"], head["state_root"]) != (13, root)
        or parent["state_root"] != signed["prev_state_root"]):
        raise ValueError("shared recovery parent differs")
    expected = 13, root, str(head["txid_hi"])
    env = {"PATH": os.defpath, "OCTRA_CHAIN_ID": "octra-mainnet", "OCTRA_CONSENSUS_CONFIG_HASH": config,
        "OCTRA_STATE_SYNC_ENABLE": "1", "OCTRA_PVAC_VERIFY_WORKER": str(worker), "OCTRA_VALIDATORS": voters}
    bft = {**env, "OCTRA_CONSENSUS_MODE": "bft"}
    paths = []
    for key in (4, 1, 2):
        path = source.parent / f"shared-member-{key}" / "data"
        shutil.copytree(initial, path)
        paths.append(path)
    names = [wallet(p, key) for p, key in zip(paths, (4, 1, 2), strict = True)]
    if any((path / "finality" / "committed" / "14.json").exists() for path in paths):
        raise ValueError("next shared certificate already exists")
    available = ports(3 * len(paths))
    group = [available[i:i + 3] for i in range(0, len(available), 3)]
    ensure_wallet(prior / "wallet.json")
    with running(binary, prior, env, "signed-previous") as donor:
        previous = 12, parent["state_root"], str(parent["txid_hi"])
        ready(donor, previous, "event = observer_mode")
        for i, path in enumerate(paths):
            with running(binary, path, {**bft, "OCTRA_JOIN_RPC": f"http://127.0.0.1:{donor[0]}"},
                "seed-" + str(i), observer = False) as member:
                ready(member, previous, "vote_floor_seeded head = 12", "event = driver_start node = " + names[i])
    pending = paths[0]
    before = stored(pending)
    journal = pending / "finality"
    record = journal / "pending_finalized.json"
    if record.exists() or (journal / "committed" / "13.json").exists():
        raise ValueError("shared record already exists")
    checkpoint = "after_prepare"
    with running(binary, source, env, "signed-parent") as donor:
        ready(donor, expected, "event = observer_mode")
        result = subprocess.run([binary], cwd = pending.parent, env = {**bft, **sockets(pending, group, 0),
            "OCTRA_JOIN_RPC": f"http://127.0.0.1:{donor[0]}", "OCTRA_CHAOS_KILL_AT": checkpoint},
            stdin = subprocess.DEVNULL, capture_output = True, text = True, timeout = 45)
        if result.returncode != 137 or "event = kill phase = " + checkpoint not in result.stdout + result.stderr:
            raise ValueError(("shared process did not stop before apply", result.returncode, (result.stdout + result.stderr)[-2800:]))
        for i, path in enumerate(paths[1:], 1):
            with running(binary, path, {**bft, "OCTRA_JOIN_RPC": f"http://127.0.0.1:{donor[0]}"},
                "advance-" + str(i), observer = False) as member:
                ready(member, expected, "event = driver_start node = " + names[i])
                if not recorded(member[0], signed):
                    raise ValueError("peer did not accept the shared certificate")
    saved = json.loads(record.read_bytes())
    if (stored(pending) != before or (journal / "committed" / "13.json").exists() or len(signed["receipts_json"]) != 2
        or saved["finalize"] != signed["finality"]["finalize"] or saved["validator_set"] != signed["finality"]["validator_set"]
        or saved["bundle"]["tx_hashes"] != signed["tx_hashes"] or saved["bundle"]["receipts_json"] != signed["receipts_json"]
        or saved["bundle"]["txs"] != [json.loads(tx) for tx in signed["txs_json"]]):
        raise ValueError("shared stop did not preserve the signed parent and body")
    subprocess.run([inspect, "--shared-head", pending, "12", before["ledger_state_root"], "2"], check = True, timeout = 15)
    with running(binary, pending, bft, "resume", observer = False) as solo:
        ready(solo, expected, "finality_journal_recovery action = arm epoch = 13",
            f"event = driver_start node = {names[0]} height = 14 n = 4 quorum = 3")
        if record.exists() or not (journal / "committed" / "13.json").is_file():
            raise ValueError("shared driver started before certificate publication")
        if not recorded(solo[0], signed):
            raise ValueError("shared local replay differs")
    if record.exists() or stored(pending)["epoch_id"] != 13:
        raise ValueError("shared replay did not finish")
    subprocess.run([inspect, "--shared-head", pending, "13", head["ledger_state_root"], "5"], check = True, timeout = 15)
    print("event = shared_local_replay epoch = 13 root =", root, "receipts = 2", flush = True)
    finalize(binary, bft, paths, names, group)

if __name__ == "__main__":
    recover(*(Path(arg).resolve() for arg in sys.argv[1:5]), *sys.argv[5:7], *(Path(arg).resolve() for arg in sys.argv[7:]))