# SPDX-License-Identifier: BSD-3-Clause
# Copyright (c) 2023-2026 Octra Labs <dev@octra.org>

import json
import subprocess
import struct
from base64 import b64decode
from hashlib import sha256
from datetime import datetime, timezone

from snapshot_observer import rpc
from opening_cut import saved_vote

def layout(verify, package, pin, at):
    leaders = json.loads(subprocess.check_output([verify, "--mark-leaders", package, pin, str(at)], timeout = 10))
    first = leaders[0]
    following = next(i for i in leaders if i != first)
    owner = next(i for i in (0, 1, 2, 3) if i not in (first, following))
    spare = next(i for i in (5, 6, 4) if i not in (first, following, owner))
    print("event = mark_roles leaders =", leaders, "prior_members =", [first, owner, spare], flush = True)
    return first, owner, spare

def opening(height, owner, sites, nodes, launch, wait):
    for i in range(5):
        if i != owner:
            launch(i)
    launch(6)
    wait(nodes, lambda: all(any((sites[i][0] / "vote_log").glob(f"{height:020d}_*.vote"))
        for i in range(5) if i != owner), "four opening members did not record their votes")
    held = saved_vote(sites[owner][2], height)
    round_id, kind, proposal = struct.unpack(">IB32s", held.journal[-69:-32])
    if kind != 2 or held.round != round_id or sha256(b64decode(held.signature, validate = True)).hexdigest() != held.digest:
        raise ValueError("withheld opening response differs from the saved decision")
    if any((folder / f"finality/committed/{height}.json").exists() for folder, _, _ in sites.values()):
        raise ValueError("opening already finalized before the held signature")
    print("event = saved_opening_vote member =", owner, "epoch =", height, "round =", round_id, "proposal =", proposal.hex(), flush = True)
    launch(5, device = True)
    return {"epoch": height, "round": round_id, "proposal_id": proposal.hex(), "signature": held.signature}

def refused(api, tx, check):
    try:
        result = rpc(api, "octra_submit", [tx])
    except ValueError as fault:
        detail = fault.args[0][2]["error"]
        if check(detail):
            return detail
        raise
    raise ValueError(("unexpected claim acceptance", result))

def pending(api, tx):
    row = rpc(api, "octra_transaction", [tx], wait_tx = True)
    if (row.get("status"), row.get("tx_hash")) != ("pending", tx):
        raise ValueError(("claim is not pending on a planned peer", row))
    return row

def certified(before, after, offer):
    fee = int(offer["tx"]["ou"])
    if (after[0] != after[1] or sum(tx["hash"] == offer["id"] for tx in after[0]["txs"]) != 1 or after[0]["marks"] != 1
        or after[0]["nonce"] != offer["nonce"] + 1 or int(before[0]["balance"]) - int(after[0]["balance"]) != fee):
        raise ValueError(("certified claim or raw debit differs", offer["id"], before, after))
    print("event = certified_mark member_vote =", offer["vote"], "fee =", fee, "balance_before =", before[0]["balance"],
        "balance_after =", after[0]["balance"], "nonce_before =", before[0]["nonce"], "nonce_after =", after[0]["nonce"],
        "parent_root =", before[0]["root"], "root =", after[0]["root"], "mark_count = 1", flush = True)

def successor(previous, copies, txid):
    left, right = copies
    balance, nonce = int(previous["balance"]), previous["nonce"]
    for tx in left["txs"]:
        if tx["hash"] == txid:
            raise ValueError("repeated signed claim in a certified successor")
        if tx["own"]:
            nonce += 1
            if tx["nonce"] != nonce:
                raise ValueError(("other wallet transaction nonce differs", tx))
            balance -= int(tx["fee"])
        if left["author"]:
            balance += int(tx["author_fee"])
    if left != right or (left["marks"], left["nonce"], int(left["balance"])) != (1, nonce, balance):
        raise ValueError(("unexplained successor mark, nonce or balance", previous, copies))
    return left

def check(at, height, old, sites, nodes, launch, stop, wait, verify, package, pin):
    planned = [i for i in sites if i not in old]
    first, second = planned[:2]
    donor, api, _ = sites[first]
    parent = at - 1
    def head(port):
        try:
            return rpc(port, "node_status", [])["head_epoch"]
        except ConnectionRefusedError:
            return -1
    def committed(i, h):
        folder, port, _ = sites[i]
        return (folder / "finality/committed" / f"{h}.json").is_file() and head(port) >= h
    def read(action, data, i, *args):
        return json.loads(subprocess.check_output([verify, action, data, package, pin, str(i), *map(str, args)], timeout = 30))
    owner = old[1]
    proof = opening(height, owner, sites, nodes, launch, wait)
    wait(nodes, lambda: head(api) >= height + 1, "child did not finalize the omitted participation")
    launch(owner, following = True)
    for h in range(height, at):
        wait(nodes, lambda: all(committed(i, h) for i in nodes), f"claim members stopped before {h}")
    if any(head(sites[i][1]) != parent for i in nodes):
        raise ValueError("claim parent was not held by the two peer profiles")
    offer = read("--mark-offer", donor, owner, json.dumps(proof), parent)
    def receipt(folder, height):
        return read("--mark-receipt", folder, owner, height, offer["vote"])
    folders = (donor, sites[second][0])
    before = [receipt(folder, parent) for folder in folders]
    if before[0] != before[1] or (before[0]["marks"], before[0]["balance"], before[0]["nonce"]) != (0, offer["balance"], offer["nonce"]):
        raise ValueError("claim parent states differ or the precommit already has credit")
    prior = refused(sites[old[0]][1], offer["tx"], lambda e: e.get("data") == "invalid reward ready fields")
    print("event = prior_mark parent =", parent, "rpc =", prior, flush = True)
    stop()
    reply = rpc(api, "octra_submit", [offer["tx"]])
    if (reply.get("status"), reply.get("tx_hash")) != ("accepted", offer["id"]):
        raise ValueError(("paid claim did not enter the pool", reply))
    print("event = staged_mark time =", datetime.now(timezone.utc).isoformat(), "parent =", parent, "member =", owner, "vote =", offer["vote"], "hash =", offer["id"], flush = True)
    for i in planned:
        seen = wait(nodes, lambda: pending(sites[i][1], offer["id"]), f"planned member {i} did not receive the staged claim")
        print("event = staged_seen site =", i, "status =", seen.get("status"), flush = True)
    launch(old[-1], certified = True)
    launch(owner, certified = True)
    try:
        wait(nodes, lambda: committed(first, at), "paid claim did not reach the table change")
    except ValueError:
        for i in nodes:
            state = rpc(sites[i][1], "octra_consensusPeerStates", [])
            print("event = mark_wait member =", i, "state =", {key: state.get(key) for key in
                ("voting", "voting_reason", "round_state", "round_votes", "round_agreed")}, flush = True)
        raise
    duplicate = refused(api, offer["tx"], lambda e: (e.get("code"), e.get("message")) in
        ((102, "invalid nonce"), (106, "duplicate transaction")) or
        (e.get("code"), e.get("message"), e.get("data")) == (105, "malformed transaction", "validator ready head has expired"))
    h = max(at + 1, head(api) + 1)
    wait(nodes, lambda: all(committed(i, at) for i in nodes), "peers did not commit the same claim height")
    after = [receipt(folder, at) for folder in folders]
    certified(before, after, offer)
    wait(nodes, lambda: all(committed(i, h) for i in planned[:2]), "no certified successor after the duplicate")
    later = after[0]
    for n in range(at + 1, h + 1):
        copies = [receipt(folder, n) for folder in folders]
        if n == h:
            changed = [dict(row, balance = str(int(row["balance"]) - 1)) for row in copies]
            try:
                successor(later, changed, offer["id"])
            except ValueError as error:
                if error.args[0][0] != "unexplained successor mark, nonce or balance":
                    raise
            else:
                raise ValueError("extra raw debit passed successor accounting")
        later = successor(later, copies, offer["id"])
    print("event = duplicate_mark epoch =", h, "rpc =", duplicate, "root =", later["root"], "balance =", later["balance"],
        "nonce =", later["nonce"], "extra_charge = 0 marks_added = 0", flush = True)
    launch(old[0], certified = True)
    wait(nodes, lambda: all(committed(i, at) for i in sites), "restarted members did not receive the certified claim")
    if any(receipt(folder, at) != after[0] for folder, _, _ in sites.values()):
        raise ValueError("certified paid mark differs after the seven members joined")
    print("event = paid_members count = 7 epoch =", at, "root =", after[0]["root"], flush = True)