# SPDX-License-Identifier: BSD-3-Clause
# Copyright (c) 2023-2026 Octra Labs <dev@octra.org>

import http.client
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import time
from urllib.parse import urlencode

test = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(test))
sys.path.insert(0, str(test.parent / "controls" / "lib"))
from snapshot_observer import ports, read_head, running
from validator_common import ensure_wallet

def stored(data):
    return json.loads((data / "HEAD.json").read_bytes())

def ready(instance, expected, *events):
    api, child, log = instance
    stop = time.monotonic() + 40
    while child.poll() is None and time.monotonic() < stop:
        output = log.read_text()
        if all(event in output for event in events) and read_head(api) == expected:
            return
        time.sleep(0.05)
    raise ValueError(("shared node did not reach head", expected[0], events, child.poll()))

def recorded(api, signed):
    epoch = signed["epoch_id"]
    channel = http.client.HTTPConnection("127.0.0.1", api, timeout = 3)
    try:
        query = urlencode({"from_epoch": epoch, "max_epochs": 1})
        channel.request("GET", "/state-sync/range?" + query)
        reply = channel.getresponse()
        body = json.loads(reply.read())
        if reply.status != 200 or body["status"] != "ok":
            raise ValueError(("signed range unavailable", epoch, reply.status))
        return body["records"] == [signed]
    finally:
        channel.close()

def seed(parent, source, receiver, pending):
    if ".keys" not in parent.parts or stored(parent)["epoch_id"] != 11:
        raise ValueError("private H11 copy required")
    for path in (source, receiver, pending):
        if path.parent != parent.parent:
            raise ValueError("shared copy location differs")
        shutil.copytree(parent, path)
    ensure_wallet(source / "wallet.json")

def phase(height, binary, plain, pin, worker, source, receiver, config, voters, root, txid, page):
    before = stored(receiver)
    if before["epoch_id"] != (11 if height == 13 else 13) or stored(source)["epoch_id"] != height:
        raise ValueError("shared history height differs")
    signed, = json.loads(page.read_bytes())["records"]
    if int(signed["epoch_id"]) != height or signed["state_root"] != root or len(signed["tx_hashes"]) != (3 if height == 13 else 0):
        raise ValueError("shared signed page differs")
    expected = height, root, txid
    owner = json.loads((receiver / "wallet.json").read_bytes())["address"]
    attested = f"startup_state_attested head = {height} root = {root}"
    env = {"OCTRA_CHAIN_ID": "octra-mainnet", "OCTRA_CONSENSUS_CONFIG_HASH": config, "OCTRA_VALIDATORS": voters,
        "OCTRA_PVAC_VERIFY_WORKER": str(worker)}
    if height == 13:
        with (receiver / "opening.json").open("xb") as decoy:
            decoy.write(pin.read_bytes())
        api, p2p, consensus, peer = ports()
        result = subprocess.run([plain, "--observer"], cwd = receiver.parent,
            env = {**env, "PATH": os.defpath, "OCTRA_DATA_DIR": receiver.name, "OCTRA_CONSENSUS_PORT": str(consensus),
                "OCTRA_API_PORT": str(api), "OCTRA_P2P_PORT": str(p2p), "OCTRA_PEERS": f"127.0.0.1:{peer}",
                "OCTRA_ADVERTISE_ENDPOINT": f"127.0.0.1:{consensus}"},
            capture_output = True, text = True, timeout = 20)
        if result.returncode != 1 or "mainnet rule plan missing" not in result.stdout + result.stderr or stored(receiver) != before:
            raise ValueError(("unassigned binary accepted local opening", result.returncode))
    with running(binary, source, env, "serve") as donor:
        ready(donor, expected, attested)
        if not recorded(donor[0], signed):
            raise ValueError("source signed record differs")
        base = f"http://127.0.0.1:{donor[0]}"
        with running(binary, receiver, {**env, "OCTRA_JOIN_RPC": base}, "receive") as target:
            ready(target, expected, "event = observer_mode epoch_production = false")
            if not recorded(target[0], signed):
                raise ValueError("receiver signed record differs")
            if height == 13 and recorded(target[0], {**signed, "tx_hashes": signed["tx_hashes"][::-1]}):
                raise ValueError("receiver record matched a different transaction order")
            mark = json.loads((receiver / "ready_to_vote.json").read_bytes())
            evidence = (mark["ready_epoch"], mark["state_root"], mark["leader_rpc"], mark["consensus_role"],
                mark["validator"], mark["catchup_records_verified"])
            if evidence != (str(height), root, base, "observer", owner, height - before["epoch_id"]):
                raise ValueError("shared join evidence differs")
    after = stored(receiver)
    with running(binary, receiver, {**env, "OCTRA_CONSENSUS_MODE": "bft"}, "voter", observer = False) as voter:
        ready(voter, expected, attested, f"event = driver_start node = {owner} height = {height + 1} n = 4 quorum = 3")
        if not recorded(voter[0], signed):
            raise ValueError("restarted signed record differs")
    if after != stored(receiver):
        raise ValueError("shared restart changed committed head")
    print("event = shared_restart epoch =", height, "transactions =", len(signed["tx_hashes"]), "root =", root, flush = True)

if __name__ == "__main__":
    if sys.argv[1] == "seed":
        seed(*(Path(arg).resolve() for arg in sys.argv[2:]))
    else:
        phase(int(sys.argv[1]), *(Path(arg).resolve() for arg in sys.argv[2:8]), *sys.argv[8:12], Path(sys.argv[12]))