# SPDX-License-Identifier: BSD-3-Clause
# Copyright (c) 2023-2026 Octra Labs <dev@octra.org>

from contextlib import ExitStack
import base64
import http.client
import json
import os
from pathlib import Path
import shutil
import signal
import subprocess
import sys
import time
from urllib.parse import urlencode

import observer_link
from snapshot_observer import ports, reserve_ports, rpc, running

def wallet(path, index):
    from nacl.signing import SigningKey
    from validator_common import address_from_pubkey, write_private_json
    if ".keys" not in path.parts or (path / "wallet.json").exists():
        raise ValueError("unused local signer directory required")
    key = SigningKey(bytes([65 + index]) * 32)
    public = bytes(key.verify_key)
    address = address_from_pubkey(public)
    write_private_json(path / "wallet.json", {"address": address, "priv": base64.b64encode(bytes(key)).decode(),
        "pub": base64.b64encode(public).decode()})
    return address

def close(proc):
    if proc.poll() is None:
        proc.terminate()
        try:
            proc.wait(timeout = 12)
        except subprocess.TimeoutExpired:
            os.killpg(proc.pid, signal.SIGKILL)
            proc.wait(timeout = 5)
            raise ValueError("validator did not stop")

def check_stops(entries):
    states = [(proc, log, address, "event = node_stop status = closed" in log.read_text())
        for proc, log, _, address in entries]
    if all(proc.returncode == 0 and closed for proc, _, _, closed in states):
        return
    for proc, log, address, closed in states:
        print("case = roster_stop address =", address, "pid =", proc.pid, "exit =", proc.returncode,
            "closed =", closed, file = sys.stderr)
        print(log.read_bytes()[-5200:].decode(errors = "replace"), file = sys.stderr)
    raise ValueError("validator exit differs")

def records(api, start, count, *, committed = False):
    query = urlencode({"from_epoch": start, "max_epochs": count})
    deadline = time.monotonic() + 3
    while True:
        conn = http.client.HTTPConnection("127.0.0.1", api, timeout = 3)
        try:
            conn.request("GET", "/state-sync/range?" + query)
            reply = conn.getresponse()
            raw = reply.read()
        finally:
            conn.close()
        if reply.status != 503:
            break
        if not committed:
            return []
        if time.monotonic() >= deadline:
            raise ValueError(("committed history unavailable", start, raw[:240]))
        time.sleep(0.05)
    if reply.status != 200:
        raise ValueError(("history response differs", reply.status))
    page = json.loads(raw)
    if page["status"] == "not_found" and not committed:
        return []
    if page["status"] != "ok":
        raise ValueError(("committed history missing", start, page["status"]))
    return page["records"]

def published(api, height):
    rows = records(api, height, 1)
    if not rows:
        return None
    if len(rows) != 1 or int(rows[0]["epoch_id"]) != height or not rows[0]["finality"]:
        raise ValueError(("payout certificate differs", height))
    return rows[0]["state_root"]

def funded_start(seconds):
    minute = int(seconds) // 60 + 1
    if minute % 4 == 3:
        minute += 1
    return minute * 60 + 3

def funded_clock():
    began = time.monotonic()
    wall = time.time()
    start = funded_start(wall)
    delay = start - wall
    if not 0 < delay <= 123:
        raise ValueError("wallet alignment outside schedule")
    time.sleep(delay)
    now = time.monotonic()
    wall = time.time()
    if now - began >= 128 or not start <= wall < start + 5:
        raise ValueError(("funded window start missed", start, wall))
    print("event = funded_start minute =", start // 60, "offset_s =", round(wall % 60, 3), flush = True)
    return now + 360

def member_ready(data, address, api, root, reference):
    if "event = consensus_start role = validator" not in data or "wallet loaded addr = " + address not in data:
        return False
    if reference is None:
        return "vote_floor_seeded head = 13" in data
    if reference["state_root"] != root:
        raise ValueError("wallet opening root differs")
    rows = records(api, 13, 1)
    if not rows:
        return False
    if len(rows) != 1:
        raise ValueError("wallet opening range differs")
    observer_link.check_certificate(rows[0], 13, reference)
    return True

def funded_window(seen, weights, seconds, certified):
    slot, elapsed = divmod(int(seconds), 60)
    period, window = divmod(slot, 4)
    return (certified is not None and int(certified) // 60 == slot and 3 <= elapsed < 15
        and seen.get(("work", str(period), window)) == weights.keys())

def window_block(api, start, count, seen, weights, payout):
    certified = None
    for row in records(api, start, count):
        height = int(row["epoch_id"])
        certified = row["epoch_ts"]
        if height != start:
            raise ValueError("history height differs")
        for text in row["txs_json"]:
            tx = json.loads(text)
            if tx.get("op_type") == "validator_ready":
                message = json.loads(tx["message"])
                if "reward_resume" in message or "reward_close" in message or "reward_window" in message:
                    kind, fields = next(iter(message.items()))
                    print("epoch =", height, "duty =", kind, "scope =", fields[:2], flush = True)
                if "reward_window" in message:
                    scope = ("work", *message["reward_window"][:2])
                    members = seen.setdefault(scope, set())
                    members.add(tx["from"])
                    if not payout and (not weights or 3 * sum(weights[name] for name in members) > 2 * sum(weights.values())):
                        return height + 1, height, certified
                elif payout and ("reward_close" in message or "reward_resume" in message) and fields[1] >= 4:
                    period = fields[0]
                    closing = seen.setdefault(("close", period), set())
                    closing.add(tx["from"])
                    def enough(owners):
                        return 3 * sum(weights[name] for name in owners) > 2 * sum(weights.values())
                    if enough(closing) and any(enough(seen.get(("work", period, i), set())) for i in range(4)):
                        return height + 1, height, certified
        start += 1
    return start, None, certified

def main():
    node, lib, first, second, chain, config, voters, root, txid = sys.argv[1:10]
    sys.path.insert(0, lib)
    paths = [Path(first), Path(second)]
    mode = os.environ["OCTRA_TEST_ROSTER"]
    if mode not in ("member", "window", "payout", "funded", "distinct", "pair", "pace", "fees", "reopen", "former", "settings"):
        raise ValueError("unknown roster case")
    payout = mode in ("payout", "funded", "distinct")
    payment = None
    requests = sys.argv[19:]
    del sys.argv[19:]
    if (mode == "distinct" and len(requests) != 2) or (mode != "distinct" and requests):
        raise ValueError("range references differ")
    marked_at = 13
    origin, target = paths
    active = payout or mode in ("member", "window", "pair", "pace", "fees", "reopen")
    keys = [0, 1, 2, 3] if active else {"former": [5, 6], "settings": [1, 2]}[mode]
    if active:
        paths = [target.parent.parent / ("member-" + str(key)) / "data" for key in keys]
        for path in paths:
            shutil.copytree(target, path)
    names = [wallet(path, key) for path, key in zip(paths, keys, strict = True)]
    weights = dict(zip(names, [120000, 100000, 100000, 80000], strict = True)) if payout or mode == "window" else {}
    seen = {}
    if any((name + ":" in voters) != (mode == "former") for name in names):
        raise ValueError("opening membership differs")
    observer_link.main()
    def votes(path):
        return list((path / "vote_log").glob("*.vote"))
    if any(votes(path) for path in paths):
        raise ValueError("observer already has signed votes")
    with ExitStack() as group:
        join = {}
        if active:
            source = {"OCTRA_CHAIN_ID": chain, "OCTRA_CONSENSUS_CONFIG_HASH": config, "OCTRA_VALIDATORS": voters}
            server = group.enter_context(running(node, origin, source, "roster-source"))
            observer_link.wait(server, (13, root, txid))
            join = {"OCTRA_JOIN_RPC": f"http://127.0.0.1:{server[0]}"}
        entries = []
        plans = []
        funded = mode in ("funded", "distinct")
        reference = json.loads(sys.argv[14])[1] if funded else None
        funded_deadline = funded_clock() if funded else None
        if mode == "pace":
            if json.loads((origin / "HEAD.json").read_bytes())["epoch_id"] != 13 or any(
                json.loads((p / "HEAD.json").read_bytes())["epoch_id"] >= 14 for p in paths):
                raise ValueError("new pace certificates already present")
            started = time.monotonic_ns()
        held = reserve_ports(group, 3 * len(paths))
        sockets = [sock.getsockname()[1] for sock in held]
        def release(i):
            for sock in held[3 * i:3 * i + 3]:
                sock.close()
        for i, path in enumerate(paths):
            api, p2p, port = sockets[3 * i:3 * i + 3]
            log = path.parent / ("signer-" + str(i) + ".log")
            env = {**join, "PATH": os.defpath, "OCTRA_CHAIN_ID": chain, "OCTRA_CONSENSUS_CONFIG_HASH": config,
                "OCTRA_VALIDATORS": voters, "OCTRA_DATA_DIR": path.name, "OCTRA_STATE_SYNC_ENABLE": "1",
                "OCTRA_CONSENSUS_MODE": "bft", "OCTRA_CONSENSUS_PORT": str(port), "OCTRA_API_PORT": str(api),
                "OCTRA_P2P_PORT": str(p2p), "OCTRA_ADVERTISE_ENDPOINT": f"127.0.0.1:{port}",
                "OCTRA_PEERS": ",".join("127.0.0.1:" + str(sockets[3 * j + 2]) for j in range(len(paths)) if j != i)}
            if mode == "settings":
                if i == 0:
                    env["OCTRA_VALIDATORS"] = voters.split(",", 1)[1]
                else:
                    env["OCTRA_VALIDATORS_NEXT"] = voters
            if mode == "reopen":
                plans.append((path, env, api))
                continue
            out = group.enter_context(log.open("w"))
            release(i)
            proc = subprocess.Popen([node], cwd = path.parent, env = env, stdin = subprocess.DEVNULL,
                stdout = out, stderr = subprocess.STDOUT, start_new_session = True)
            group.callback(close, proc)
            entries.append((proc, log, api, names[i]))
        if mode == "reopen":
            from roster_reopen import check_reopen
            check_reopen(node, plans, records, close, root, sys.argv[13], release)
            return
        end = funded_deadline if funded else time.monotonic() + (360 if payout else 145)
        started_nodes = set()
        cursor, last = 14, None
        split = False
        observed = None
        height = None
        parent = None
        while True:
            if payout and shutil.disk_usage(target).free < 12 * 1024 ** 3:
                raise ValueError("local disk reserve reached")
            ready = 0
            heads = []
            for i, (proc, log, api, address) in enumerate(entries):
                if split and i in (0, 3):
                    continue
                data = "" if i in started_nodes else log.read_text()
                refused = "reason = validator_membership_missing" if mode == "former" else (
                    "snapshot signer list differs from release" if i == 0 else "mainnet rejects OCTRA_VALIDATORS_NEXT")
                if not active and proc.poll() == 1 and refused in data:
                    if "event = consensus_start role = validator" in data:
                        raise ValueError("refused voter started the driver")
                    ready += 1
                    continue
                if proc.poll() is not None or time.monotonic() >= end:
                    if active:
                        heights = [json.loads((p / "HEAD.json").read_bytes())["epoch_id"] for p in paths]
                        print("case =", mode, "heads =", heights, "cursor =", cursor, "selected =", last, file = sys.stderr)
                    for other, file, _, who in entries:
                        print("validator", who, other.poll(), file.read_text()[-5200:], file = sys.stderr)
                    raise ValueError(("validator did not reach expected state", address, proc.poll()))
                if active and i not in started_nodes and member_ready(data, address, api, root, reference):
                    started_nodes.add(i)
                if i in started_nodes:
                    head = json.loads((log.parent / "data" / "HEAD.json").read_bytes())
                    heads.append(head["epoch_id"])
            if mode == "pair" and not split and len(heads) == 4 and min(heads) >= 14:
                for i in (0, 3):
                    entries[i][0].terminate()
                for i in (0, 3):
                    close(entries[i][0])
                split = True
                continue
            if split and len(heads) == 2 and heads[0] == heads[1]:
                if height != heads[0] + 1:
                    height = heads[0] + 1
                    observed = None
                rounds = [{p.name.split("_")[1] for p in votes(paths[i]) if p.name.startswith(f"{height:020}_")} for i in (1, 2)]
                if rounds[0] & rounds[1]:
                    if observed is None:
                        observed = time.monotonic()
                    elif time.monotonic() - observed >= 10:
                        break
            if len(heads) == len(entries):
                high = min(heads)
                if mode == "pace":
                    elapsed = time.monotonic_ns() - started
                    if elapsed >= 70_000_000_000:
                        raise ValueError(("wall time floor not excluded", high, elapsed))
                    if high >= 21 and all(published(api, 21) is not None for _, _, api, _ in entries):
                        print("case = pace epochs = 8 wall_ms =", elapsed // 1_000_000, flush = True)
                        break
                if (payout or mode in ("member", "window")) and not last and high >= cursor:
                    cursor, last, certified = window_block(entries[0][2], cursor, min(8, high - cursor + 1), seen, weights, payout)
                    if funded and payment is None and funded_window(seen, weights, time.time(), certified):
                        digest, tx = json.loads(subprocess.check_output([sys.argv[13], "--funded-call"], timeout = 10))
                        submitted = time.time()
                        if not funded_window(seen, weights, submitted, certified):
                            continue
                        reply = rpc(entries[0][2], "octra_submit", [tx])
                        if reply.get("status") != "accepted" or reply.get("tx_hash") != digest:
                            raise ValueError(("circle submission differs", reply))
                        payment = digest
                        marked_at = cursor - 1
                        print("case = live_call observed =", marked_at, "head =", high, "certified_s =", certified,
                            "submitted_s =", submitted, "hash =", payment, flush = True)
                if mode == "fees":
                    last = 29
                if last and high >= last:
                    roots = [published(api, last) for _, _, api, _ in entries]
                    if None not in roots:
                        if len(set(roots)) > 1:
                            raise ValueError(("published payout roots differ", last, roots))
                        break
            if ready == len(entries):
                break
            time.sleep(0.05)
    def payout_rows(path):
        if mode in ("funded", "distinct") and not payment:
            raise ValueError("circle was not submitted")
        args = ["--funded-rows", path, str(last), root, payment] if payment else ["--payout-rows", path, str(last), root]
        report = subprocess.check_output([sys.argv[13], *args, *requests], timeout = 180)
        if requests and path == target:
            for refs in (requests[::-1], [requests[0], "0" * 64]):
                wrong = subprocess.run([sys.argv[13], *args, *refs],
                    capture_output = True, text = True, timeout = 180)
                if wrong.returncode == 0 or 'Failure("funded circle receipt differs")' not in wrong.stderr:
                    raise ValueError("other range reference accepted")
        return report
    reports = []
    if active:
        check_stops(entries)
    for i, (proc, log, _, _) in enumerate(entries):
        if active:
            if mode == "pair":
                if i in (1, 2):
                    report = subprocess.check_output([sys.argv[13], "--pair-votes", paths[i], str(keys[i]), root, str(height)], timeout = 60)
                    previous, rounds = json.loads(report)
                    if parent is not None and previous != parent:
                        raise ValueError("signed parents differ")
                    parent = previous
                    reports.append(rounds)
            elif mode == "pace":
                reports.append(subprocess.check_output([sys.argv[13], "--roster-pace", paths[i], root], timeout = 60))
            else:
                check = "--roster-fees" if mode == "fees" else "--roster-blocks"
                if mode == "window":
                    check = "--wallet-marks"
                if payout:
                    import roster_cash
                    report = payout_rows(paths[i])
                    roster_cash.verify(report, names, payment, marked_at)
                else:
                    report = subprocess.check_output([sys.argv[13], check, paths[i], str(last), root], timeout = 60)
                reports.append(report)
        elif proc.returncode != 1 or votes(paths[i]):
            raise ValueError("refused voter signed")
    if mode == "pair":
        common = sorted(set(reports[0]) & set(reports[1]))
        if not common:
            raise ValueError(("no shared signed round", reports))
        print("case = pair epoch =", height, "parent =", parent, "rounds =", common, "weight = 200000 total = 400000", flush = True)
    elif reports:
        if len(set(reports)) != 1:
            raise ValueError("committed roots or marks differ")
        if payout:
            from snapshot_observer import read_head
            start = json.loads((target / "HEAD.json").read_bytes())
            if start["epoch_id"] != 13 or start["state_root"] != root:
                raise ValueError("payout replay did not start at parent")
            tip = json.loads((paths[0] / "HEAD.json").read_bytes())
            expected = tip["epoch_id"], tip["state_root"], str(tip["txid_hi"])
            if expected[0] < last:
                raise ValueError("payout source is behind")
            with running(node, paths[0], source, "payout-source") as server:
                observer_link.wait(server, expected)
                base = f"http://127.0.0.1:{server[0]}"
                marker = target / "ready_to_vote.json"
                def verified():
                    row = json.loads(marker.read_bytes())
                    return (row["consensus_role"], row["leader_rpc"], row["ready_epoch"], row["state_root"],
                        row["catchup_records_verified"]) == ("observer", base, str(expected[0]), expected[1], expected[0] - 13)
                if verified():
                    raise ValueError("old replay record accepted")
                with running(node, target, {**source, "OCTRA_JOIN_RPC": base}, "payout-replay") as receiver:
                    until = time.monotonic() + 180
                    while read_head(receiver[0]) != expected or not verified():
                        if receiver[1].poll() is not None or time.monotonic() > until:
                            raise ValueError(("payout replay stopped", read_head(receiver[0]), expected))
                        time.sleep(0.15)
            restored = payout_rows(target)
            if restored != reports[0]:
                raise ValueError("replayed payout differs")
            if payment:
                roster_cash.verify(restored, names, payment, marked_at)
            print("case = payout_replay start = 13 paid =", last, "head =", expected[0], "records =", expected[0] - 13, flush = True)
        print(reports[0].decode(), flush = True)
    if not active and any(json.loads((path / "HEAD.json").read_bytes())["epoch_id"] != 13 for path in paths):
        raise ValueError("refused voter advanced")
    print("status = pass test = roster_start case =", mode, "voting nodes =", len(reports) if active else 0, flush = True)

if __name__ == "__main__":
    main()