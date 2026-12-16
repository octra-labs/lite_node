# SPDX-License-Identifier: BSD-3-Clause
# Copyright (c) 2023-2026 Octra Labs <dev@octra.org>

import http.client
import json
from pathlib import Path
import subprocess
import sys
import time
from urllib.parse import urlencode

from snapshot_observer import observer_env, ports, read_head, read_supply, reject_setting, running

def wait(instance, expected):
    api, proc, log = instance
    until = time.monotonic() + 45
    while proc.poll() is None and time.monotonic() < until:
        text = log.read_text()
        if "event = join_source_unavailable" in text or "startup_state_attestation status = held" in text:
            raise ValueError("observer refused the signed history")
        if "event = observer_mode epoch_production = false" in text and read_head(api) == expected:
            return
        time.sleep(0.05)
    raise ValueError(("observer did not reach head", expected, proc.poll()))

def check_certificate(row, epoch, reference):
    fields = ("state_root", "tx_hashes", "receipts_json")
    proof = {key: value for key, value in reference.items() if key not in fields}
    if (row["epoch_id"] != str(epoch) or not proof or row.get("finality") != proof
            or any(row[key] != reference[key] for key in fields)):
        raise ValueError(("observer certificate differs", epoch))

def certificates(api, signed):
    conn = http.client.HTTPConnection("127.0.0.1", api, timeout = 5)
    try:
        query = urlencode({"from_epoch": 12, "max_epochs": 2})
        conn.request("GET", "/state-sync/range?" + query)
        reply = conn.getresponse()
        body = json.loads(reply.read())
        if reply.status != 200 or body["status"] != "ok" or len(body["records"]) != 2:
            raise ValueError(("observer range missing", reply.status, body.get("status")))
        for epoch, (row, reference) in enumerate(zip(body["records"], signed, strict = True), 12):
            check_certificate(row, epoch, reference)
    finally:
        conn.close()

def main():
    node, lib, origin, target, chain, config, voters, root, txid, index, ledger, author, inspect, rows, prior_index, prior_ledger, mode, leader = sys.argv[1:]
    scheduled = mode == "scheduled"
    if scheduled:
        mode = "paid"
    if mode not in ("empty", "paid", "circle", "window"):
        raise ValueError("unknown payment check")
    paid = mode == "paid"
    origin, target = map(Path, (origin, target))
    sys.path.insert(0, lib)
    from validator_common import ensure_wallet
    for path in (origin, target):
        if not any(p.name == ".keys" for p in path.parents):
            raise ValueError("private observer directory required")
        ensure_wallet(path / "wallet.json")
    head = json.loads((target / "HEAD.json").read_bytes())
    if head["epoch_id"] != 11 or (target / "ready_to_vote.json").exists():
        raise ValueError("receiver did not start from snapshot")
    values = {"OCTRA_CHAIN_ID": chain, "OCTRA_CONSENSUS_CONFIG_HASH": config, "OCTRA_VALIDATORS": voters}
    expected = (13, root, txid)
    signed = json.loads(rows)
    count = {"empty": 0, "paid": 2, "circle": 1, "window": 0}[mode]
    if [len(row["tx_hashes"]) for row in signed] != [6, count] or [len(row["receipts_json"]) for row in signed] != [0, count]:
        raise ValueError("signed payment inputs differ")
    source = values
    target_env = dict(values)
    if paid:
        from payment_profile import refused, setting
        for key in ("OCTRA_FHE_MAX_PER_EPOCH", "OCTRA_STEALTH_MAX_PER_EPOCH"):
            reject_setting(node, target, values, key, "128")
        refused(target, [Path(node).resolve(), "--observer"], observer_env(target,
            {**target_env, "OCTRA_GRPC_ENABLE": "invalid"}, *ports()),
            78, "private result schedule differs" if scheduled else "restart ready configuration differs")
        target_env[setting] = "7" if scheduled else "0"
    with running(node, origin, source, "source") as server:
        wait(server, expected)
        certificates(server[0], signed)
        base = f"http://127.0.0.1:{server[0]}"
        try:
            with running(node, target, {**target_env, "OCTRA_JOIN_RPC": base}, "join") as receiver:
                wait(receiver, expected)
                certificates(receiver[0], signed)
                read_supply(receiver[0], 13, paid = paid, circle = mode == "circle")
                marker = json.loads((target / "ready_to_vote.json").read_bytes())
                evidence = (marker["consensus_role"], marker["leader_rpc"], marker["ready_epoch"],
                    marker["state_root"], marker["catchup_records_verified"])
                if evidence != ("observer", base, "13", root, 2):
                    raise ValueError("join evidence differs")
        except ValueError:
            if json.loads((target / "HEAD.json").read_bytes())["epoch_id"] == 12:
                subprocess.run([inspect, "--page-roster", target, "12", prior_index, prior_ledger], check = True, timeout = 20)
                if paid:
                    subprocess.run([inspect, "--payment-accounts", target, author, leader, "false", prior_ledger], check = True, timeout = 60)
                if mode == "circle":
                    subprocess.run([inspect, "--circle-money", target, "12", prior_ledger, author], check = True, timeout = 30)
                print("status = checked epoch = 12", flush = True)
            raise
    with running(node, target, source, "reopen") as receiver:
        wait(receiver, expected)
        certificates(receiver[0], signed)
        read_supply(receiver[0], 13, paid = paid, circle = mode == "circle")
    for data in (origin, target):
        if mode != "empty":
            subprocess.run([inspect, "--page-roster", data, "13", index, ledger], check = True, timeout = 20)
        if paid:
            subprocess.run([inspect, "--payment-accounts", data, author, leader, "true", ledger], check = True, timeout = 60)
        elif mode == "circle":
            subprocess.run([inspect, "--circle-money", data, "13", ledger, leader], check = True, timeout = 30)
        else:
            check = "--window-money" if mode == "window" else "--link-money"
            subprocess.run([inspect, check, data, index, ledger, author], check = True, timeout = 20)
    print("status = pass test = observer_link epoch = 13 mode =", mode, flush = True)

if __name__ == "__main__":
    main()