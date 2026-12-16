# SPDX-License-Identifier: BSD-3-Clause
# Copyright (c) 2023-2026 Octra Labs <dev@octra.org>

import base64
import json
import os
import subprocess

import roster_funds
from roster_start import ports, wallet
from snapshot_observer import node_process, rpc
from stopped import release_check

def scan_report(first, through, donor, receiver, address):
    print("event = member_scan first =", first, "scanned_through =", through, flush = True)
    for api, method, params, fields in (
        (receiver, "octra_consensusPeerStates", [], ("voting_reason", "round_state")),
        (receiver, "octra_validatorEnrollment", [], ("head_epoch", "membership", "duty")),
        (donor, "octra_balance", [address], ("balance_raw", "nonce")),
    ):
        try:
            result = rpc(api, method, params)
            record = {field: result[field] for field in fields}
        except (OSError, ValueError, KeyError, TypeError) as error:
            print("event = member_read method =", method, "unavailable =", type(error).__name__, flush = True)
        else:
            print("event = member_read method =", method, "record =", record, flush = True)

def follow(target, env, peers, release, payment, nodes, group, wait_for, *, certificate):
    start, node, worker, store, verify, package, pins = release
    address = wallet(target, 7)
    if address != payment[2]:
        raise ValueError("receiver is not the funded operator")
    first = json.loads((target / "HEAD.json").read_bytes())
    floor = first["epoch_id"]
    api, p2p, port = ports(3)
    settings = {"OCTRA_API_PORT": str(api), "OCTRA_P2P_PORT": str(p2p), "OCTRA_CONSENSUS_PORT": str(port),
        "OCTRA_ADVERTISE_ENDPOINT": f"127.0.0.1:{port}", "OCTRA_PEERS": ",".join(f"127.0.0.1:{p}" for p in peers)}
    command, _ = release_check(start, target.parent / "receiver-release", node, worker, store, target, env,
        endpoints = settings, points = certificate is not None)
    nodes[7] = group.enter_context(node_process(command, {"PATH": os.defpath}, target, api, "receiver", shared_group = True))
    def advanced():
        try:
            head = rpc(api, "node_status", [])
        except ConnectionRefusedError:
            return False
        return head["head_epoch"] > floor
    wait_for(nodes, advanced, "receiver did not advance past the snapshot")
    query = {"start": floor + 1, "limit": 1, "previous_root": first["state_root"]}
    def agreed():
        if rpc(nodes[0][0], "node_status", [])["head_epoch"] <= floor:
            return False
        ours, = rpc(api, "octra_epochPage", query)["epochs"]
        theirs, = rpc(nodes[0][0], "octra_epochPage", query)["epochs"]
        if ours != theirs or ours["id"] != floor + 1 or ours["prev_state_root"] != first["state_root"]:
            raise ValueError("receiver successor differs from finalized history")
        return True
    wait_for(nodes, agreed, "receiver did not confirm the snapshot successor")
    print("event = receiver_advanced floor =", floor, "successor =", floor + 1, flush = True)
    tx = roster_funds.bond(verify, nodes[0][0], address, package, pins)
    def funded():
        rows = rpc(nodes[0][0], "octra_transactionsByAddress", [address])["transactions"]
        if not any(row["hash"] == tx[0] for row in rows):
            return None
        bond = rpc(nodes[0][0], "octra_transaction", [tx[0]])
        if bond["status"] != "confirmed":
            return None
        if (bond["from"], bond["to"], bond["amount_raw"], bond["ou"], bond["nonce"]) != (address, tx[2], "1000000", "1000", 1):
            raise ValueError("receiver bond differs from its signed terms")
        return bond["epoch"]
    bonded_at = wait_for(nodes, funded, "receiver bond was not finalized")
    print("event = receiver_bond epoch =", bonded_at, flush = True)
    def marked():
        rows = rpc(nodes[0][0], "octra_transactionsByAddress", [address])["transactions"]
        for brief in rows:
            if brief["from"] == address and brief.get("op_type") == "validator_ready":
                row = rpc(nodes[0][0], "octra_transaction", [brief["hash"]])
                if (row["from"], row["nonce"], row["status"], row["tx_hash"]) == (address, 2, "confirmed", brief["hash"]):
                    return row["epoch"], row["tx_hash"]
        return None
    try:
        pulse, digest = wait_for(nodes, marked, "first operator pulse not finalized after snapshot start")
    except ValueError:
        for i in (0, 7):
            _, _, log = nodes[i]
            lines = log.read_text().splitlines()
            for tag in ("snapshot_scheduled", "snapshot_skipped", "set_actor_control_failed", "ready_sender", "head has expired", "epoch_finalized"):
                last = next((line for line in reversed(lines) if tag in line), None)
                if last:
                    print("event = receiver_progress member =", i, "record =", last[:400], flush = True)
        raise
    if not floor < bonded_at < pulse:
        raise ValueError("first pulse did not follow its finalized bond")
    print("event = receiver_pulse epoch =", pulse, "bond =", bonded_at, "transaction =", digest, flush = True)
    if certificate is None:
        return
    last = None
    def recorded():
        nonlocal last
        last = rpc(api, "octra_validatorEnrollment", [])
        return roster_funds.ready_height(last, address, bonded_at, pulse)
    try:
        at = wait_for(nodes, recorded, "snapshot member did not record effective readiness")
    except ValueError:
        if last is not None:
            print("event = receiver_enrollment head =", last["head_epoch"], "ready =", last["ready_epoch"],
                "duty =", last["duty"], flush = True)
        raise
    print("event = receiver_ready epoch =", at, "first_pulse =", pulse, "bond =", bonded_at, flush = True)
    command = [verify, "--member-precommit", *certificate]
    cursor = at + 1
    def signed():
        nonlocal cursor
        limit = min(cursor + 31, rpc(nodes[0][0], "node_status", [])["head_epoch"] - 1)
        while cursor <= limit:
            path = certificate[0] / "finality/committed" / f"{cursor}.json"
            if not path.is_file():
                return None
            wire = base64.b64decode(json.loads(path.read_bytes())["finalize"], validate = True)
            if address.encode("ascii") in wire:
                result = subprocess.run([*command, "7", str(cursor)], capture_output = True, text = True, timeout = 30)
                if result.returncode == 0:
                    height, round_id, proposal, root = result.stdout.strip().split()
                    return int(height), int(round_id), proposal, root
                if result.returncode != 3:
                    raise ValueError(("certificate read failed", cursor, result.returncode, result.stderr[-600:]))
            cursor += 1
        return None
    try:
        height, round_id, proposal, root = wait_for(nodes, signed, "member precommit absent after readiness")
    except ValueError:
        scan_report(at + 1, cursor - 1, nodes[0][0], api, address)
        for i in (0, 7):
            lines = nodes[i][2].read_text().splitlines()
            for tag in ("set_fold_snapshot", "snapshot_skipped", "snapshot_scheduled", "validator_set_activated", "set_actor_control_failed"):
                line = next((s for s in reversed(lines) if tag in s), None)
                if line:
                    print("event = member_progress member =", i, "record =", line[:400], flush = True)
        raise
    def applied():
        if rpc(api, "node_status", [])["head_epoch"] < height:
            return None
        query = {"start": height, "limit": 1}
        ours, = rpc(api, "octra_epochPage", query)["epochs"]
        theirs, = rpc(nodes[0][0], "octra_epochPage", query)["epochs"]
        if ours != theirs or ours["id"] != height or ours["state_root"] != root:
            raise ValueError("member certificate differs from applied history")
        return True
    wait_for(nodes, applied, "receiver did not apply its certified epoch")
    other = subprocess.run([*command, "8", str(height)], capture_output = True, timeout = 15)
    if other.returncode != 3:
        raise ValueError("certificate check did not distinguish an absent signer")
    print("event = receiver_precommit epoch =", height, "round =", round_id, "proposal =", proposal, "root =", root, flush = True)