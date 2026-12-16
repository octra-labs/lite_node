# SPDX-License-Identifier: BSD-3-Clause
# Copyright (c) 2023-2026 Octra Labs <dev@octra.org>

import json
import subprocess

from nacl.signing import SigningKey
from snapshot_observer import rpc
from validator_common import address_from_pubkey

def ready_height(row, owner, bond, pulse):
    if row["address"] != owner or pulse <= bond:
        raise ValueError("readiness does not belong to the funded bond")
    if row["head_epoch"] < bond and row["bonded_epoch"] is None and row["ready_epoch"] is None:
        return None
    if row["bonded_epoch"] != str(bond):
        raise ValueError("readiness does not belong to the funded bond")
    if row["ready_epoch"] is None:
        return None
    height = int(row["ready_epoch"])
    if not pulse < height <= row["head_epoch"]:
        raise ValueError("effective readiness is outside the certified interval")
    return height

def prepare(tool, action, package, pins):
    return json.loads(subprocess.check_output([tool, action, package, pins], timeout = 60))

def offer(prepared, api, members, *, signing = False):
    tx, digest = prepared
    recipient = address_from_pubkey(bytes(SigningKey(b"H" * 32).verify_key))
    if tx["to_"] != recipient or recipient in members or tx["from"] not in members:
        raise ValueError("funding identities differ")
    try:
        rpc(api, "octra_balance", [recipient])
    except ValueError as exc:
        error = exc.args[0][2]["error"]
        if (error["code"], error["message"]) != (100, "sender not found"):
            raise
    else:
        raise ValueError("operator account exists before funding")
    reply = rpc(api, "octra_submit", [tx])
    if (reply.get("status"), reply.get("tx_hash")) != ("accepted", digest):
        raise ValueError(("operator funding not accepted", reply))
    return digest, tx["from"], recipient, 1064000 if signing else 1004000

def confirmed(api, payment, first, last, *, bonded = False):
    digest, sender, receiver, funds = payment
    row = rpc(api, "octra_transaction", [digest])
    account = rpc(api, "octra_balance", [receiver])
    if ((row["status"], row["tx_hash"], row["from"], row["to"], row["amount_raw"], row["ou"]) !=
        ("confirmed", digest, sender, receiver, str(funds), "1000") or not first <= row["epoch"] <= last
        or (account["address"], account["balance_raw"], account["nonce"]) !=
        ((receiver, str(funds - 1001000), 1) if bonded else (receiver, str(funds), 0))):
        raise ValueError("finalized operator funding differs")
    return row["epoch"]

def bond(tool, api, owner, package, pins):
    tx, digest = prepare(tool, "--bond-wallet", package, pins)
    if tx["from"] != owner:
        raise ValueError("bond owner differs from funded wallet")
    reply = rpc(api, "octra_submit", [tx])
    if (reply.get("status"), reply.get("tx_hash")) != ("accepted", digest):
        raise ValueError(("operator bond not accepted", reply))
    return digest, owner, tx["to_"]

def bonded(api, deposit, funds):
    digest, owner, escrow = deposit
    wallet = rpc(api, "octra_balance", [owner])
    if (wallet["nonce"], wallet["balance_raw"]) == (0, str(funds)):
        return None
    row = rpc(api, "octra_transaction", [digest])
    if ((wallet["nonce"], wallet["balance_raw"]) != (1, str(funds - 1001000))
        or (row["status"], row["tx_hash"], row["from"], row["to"], row["amount_raw"], row["ou"]) !=
        ("confirmed", digest, owner, escrow, "1000000", "1000")):
        raise ValueError("confirmed bond terms differ")
    return row["epoch"]