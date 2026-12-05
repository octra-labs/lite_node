# SPDX-License-Identifier: BSD-3-Clause
# Copyright (c) 2023-2026 Octra Labs <dev@octra.org>

import json
import os
import prior_peer
import re

from roster_start import ports, wallet
from snapshot_observer import node_process, rpc
from stopped import release_check
from validator_config import sync_snapshot

def read_row(api, at):
    if rpc(api, "node_status", [])["head_epoch"] < at:
        return None
    rows = rpc(api, "octra_epochPage", {"start": at, "limit": 1})["epochs"]
    if len(rows) != 1 or rows[0]["id"] != at:
        raise ValueError(("archive height differs", at, rows))
    return rows[0]

def check(change, sites, nodes, compact, group, env, peers, work, first, client, node, worker, store, start, wait, keep_early, continue_early, peer, exchange):
    at = change["epoch"]
    donor = sites[1][1]
    def row(api, epoch):
        return wait(nodes, lambda: read_row(api, epoch), f"no committed row at {epoch}")
    env = dict(env, OCTRA_CHECKPOINT_EPOCH = str(first["id"]), OCTRA_CHECKPOINT_STATE_ROOT = first["state_root"],
        OCTRA_CHECKPOINT_TXID_HI = str(int(first["start_txid"]) + first["tx_count"] - 1))
    def reached(api, epoch):
        try:
            return rpc(api, "node_status", [])["head_epoch"] >= epoch
        except ConnectionRefusedError:
            return False
    saved = {}
    def certificate(i):
        path = sites[i][0] / "state_sync/certificate.json"
        return json.loads(path.read_bytes())["checkpoint"] if path.is_file() else None
    def restore(name, index, writers, minimum, resume = None):
        def sources():
            return [f"http://127.0.0.1:{sites[i][1]}" for i in writers
                if (sites[i][0] / "state_sync/certificate.json").is_file()]
        host = work / name
        host.mkdir(mode = 0o700)
        target = host / "data"
        urls = wait(nodes, sources, "no signed snapshot: " + name)
        sync_snapshot(client, host / "download", target, env, urls, 2, 2, min_epoch = minimum)
        floor = json.loads((target / "HEAD.json").read_bytes())
        h = floor["epoch_id"]
        if name == "renewed" and h != at:
            raise ValueError(("downloaded table snapshot height differs", h, at))
        if (h < at) != (name == "before") or floor["state_root"] != row(donor, h)["state_root"]:
            raise ValueError(("snapshot height or root differs", name, h, at))
        if resume:
            for i in writers:
                checkpoint = certificate(i)
                if checkpoint and int(checkpoint["epoch"]) < at:
                    saved[i] = int(checkpoint["epoch"])
            if not saved:
                raise ValueError("no continuing publisher had an early certificate")
            resume()
        wallet(target, index)
        api, p2p, port = ports(3)
        settings = {"OCTRA_API_PORT": str(api), "OCTRA_P2P_PORT": str(p2p), "OCTRA_CONSENSUS_PORT": str(port),
            "OCTRA_ADVERTISE_ENDPOINT": f"127.0.0.1:{port}", "OCTRA_PEERS": ",".join(f"127.0.0.1:{p}" for p in peers)}
        cmd, _ = release_check(start, host / "release", node, worker, store, target, env, endpoints = settings)
        nodes[index] = group.enter_context(node_process(cmd, {"PATH": os.defpath}, target, api, name, shared_group = True))
        wait(nodes, lambda: reached(api, h + 1), "clean receiver did not finalize a successor: " + name)
        if row(api, h + 1) != row(donor, h + 1):
            raise ValueError("snapshot successor differs: " + name)
        print("event = table_snapshot phase =", name, "epoch =", h, "root =", floor["state_root"],
            "child_root =", row(api, h + 1)["state_root"], flush = True)
        return api
    def profiles(after):
        return wait(nodes, lambda: prior_peer.member_profiles(sites, first["id"], change, env["OCTRA_CHAIN_ID"], after),
            "no stable member profile read")
    announced = profiles(False)
    keep_early()
    wait(nodes, lambda: reached(peer[0], first["id"]), "observer without the plan did not read the opening")
    initial = wait(nodes, lambda: prior_peer.before(peer[0], donor, row, first["id"], exchange, peers[1]),
        "no stable opening profile read")
    early = restore("before", 7, list(nodes), first["id"], continue_early)
    for epoch in range(first["id"] + 1, at + 2):
        wait(nodes, lambda: all(reached(api, epoch) for api, _, _ in nodes.values()), f"table receivers did not pass {epoch}")
        if epoch >= at - 1:
            block = row(donor, epoch)
            if any(row(api, epoch) != block for _, api, _ in sites.values()) or row(early, epoch) != block:
                raise ValueError(("table transition roots differ", epoch))
            print("event = table_block epoch =", epoch, "root =", block["state_root"], flush = True)
    if profiles(True) != announced:
        raise ValueError("announced member profiles changed at the switch")
    compact.close()
    del nodes[6]
    data, api, cmd = sites[6]
    head = json.loads((data / "HEAD.json").read_bytes())
    if (data / "state_sync/certificate.json").exists():
        raise ValueError("late publisher was already publishing")
    with (data.parent / "release/host.env").open("a") as stream:
        stream.write("OCTRA_STATE_SYNC_ENABLE='1'\nOCTRA_STATE_SYNC_FORCE_PUBLISH='1'\n")
    nodes[6] = group.enter_context(node_process(cmd, {"PATH": os.defpath}, data, api, "cold", shared_group = True))
    wait(nodes, lambda: reached(api, head["epoch_id"] + 1), "compact cold restart stalled")
    if row(api, head["epoch_id"])["state_root"] != head["state_root"] or row(donor, head["epoch_id"]) != row(api, head["epoch_id"]):
        raise ValueError("compact cold root differs")
    print("event = table_cold epoch =", head["epoch_id"], "root =", head["state_root"], flush = True)
    restore("after", 8, [6], at)
    def renewed():
        for i, old in saved.items():
            checkpoint = certificate(i)
            if not checkpoint or int(checkpoint["epoch"]) <= old:
                continue
            h = int(checkpoint["epoch"])
            if h != at:
                continue
            log = nodes[i][2].read_text()
            if not re.search(rf"event = sync_capture_complete target_epoch = {at} published_epoch = {h}(?: |$)", log):
                continue
            if row(donor, h)["state_root"] != checkpoint["state_root"]:
                raise ValueError("renewed publisher certificate differs from the archive")
            print("event = table_publisher site =", i, "previous =", old, "target =", at, "published =", h, flush = True)
            return [i]
        return None
    writers = wait(nodes, renewed, "no continuing publisher captured the table change")
    restore("renewed", 10, writers, at)
    prior_peer.stop(peer, donor, nodes, at, initial, row, wait, exchange, peers[1])