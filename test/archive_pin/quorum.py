# SPDX-License-Identifier: BSD-3-Clause
# Copyright (c) 2023-2026 Octra Labs <dev@octra.org>

from contextlib import ExitStack
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import time

from check import inventory, observed, startup, stopped_phase, stores
from roster_start import close, ports, records, wallet
from snapshot_observer import read_head, rpc, running
from validator_common import ensure_wallet

def price(api, parent):
    quote = rpc(api, "octra_recommendedFee", ["encrypt"])
    if (quote["base_fee"], quote["surcharge"], quote["minimum"], quote["parent_epoch"], quote["parent_root"]) != (
        "1300", "0", "1300", parent["epoch_id"], parent["state_root"]):
        raise ValueError(("opening fee quote differs", quote))

def submit(api, offers, end):
    low, exact, digest = offers
    try:
        rpc(api, "octra_submit", [low])
    except ValueError as exc:
        if "verification fee is insufficient" not in str(exc):
            raise
    else:
        raise ValueError("opening queue accepted less than the tariff")
    started = time.monotonic()
    if started >= end:
        raise TimeoutError("archive offer deadline reached before submission")
    reply = rpc(api, "octra_submit", [exact], timeout = end - started)
    if reply.get("status") != "accepted" or reply.get("tx_hash") != digest:
        raise ValueError(("opening queue did not accept the signed offer", reply))
    print("event = archive_offer_reply elapsed_ms =", round((time.monotonic() - started) * 1000), flush = True)
    return digest

def joined(binary, env, source, paths):
    head = json.loads((source / "HEAD.json").read_bytes())
    ensure_wallet(source / "wallet.json")
    with running(binary, source, env, "opening-source") as donor:
        api = observed(donor, (11, head["state_root"], head["txid_hi"]))
        signed, = records(api, 11, 1)
        for path in paths:
            values = {**env, "OCTRA_CONSENSUS_MODE": "bft", "OCTRA_JOIN_RPC": f"http://127.0.0.1:{api}"}
            with running(binary, path, values, "opening-join", observer = False, archive = True) as node:
                member = observed(node, (11, head["state_root"], head["txid_hi"]), "event = driver_start")
                if "vote_floor_seeded head = 11" not in node[2].read_text() or records(member, 11, 1) != [signed]:
                    raise ValueError("archive signer did not record its verified payment")
    return head["state_root"]

def check_local_members(binary, store, data, env, voters):
    disk = inventory(data)
    values = {**startup(data, env), "OCTRA_DATA_DIR": str(data), "OCTRA_CONSENSUS_MODE": "observer"}
    for local, why in [("", "mainnet requires an explicit validator set"),
        (voters.split(",")[0], "snapshot signer list differs from release"),
        (voters + "," + voters.split(",")[0], "mainnet validator set is invalid")]:
        for cmd, code, reason in [([binary, "--observer"], 1, f'event = startup_inputs status = refused reason = "{why}"'),
            ([store, "--restart", data], 2, why)]:
            result = subprocess.run(cmd, cwd = data.parent, env = {**values, "OCTRA_VALIDATORS": local},
                capture_output = True, text = True, timeout = 15)
            if result.returncode != code or reason not in result.stdout + result.stderr:
                raise ValueError(("local signer list did not stop startup", reason, result.returncode, result.stdout, result.stderr))
            if inventory(data) != disk:
                raise ValueError("refused signer list changed storage")

def cold_ledger(reader, paths, epoch, certified, index, mode):
    roots = set()
    for path in paths:
        command = [reader, "--inventory", path / "irmin_store", str(epoch)]
        out = subprocess.check_output([*command, certified, "--index-root", index], timeout = 30)
        rows = [json.loads(line) for line in out.splitlines()]
        if (rows[0]["kind"], rows[0]["readonly"], rows[0]["epoch"],
            rows[-1]["kind"], rows[-1]["traversal_complete"]) != (
            "inventory_start", True, str(epoch), "inventory_result", True):
            raise ValueError("reopened ledger inventory differs")
        roots.add(bytes.fromhex(rows[0]["ledger_root"]))
    if len(roots) != 1 or len(full := next(iter(roots))) != 64:
        raise ValueError("complete successor ledger roots differ")
    direct = [reader, "--inventory", paths[0] / "irmin_store", str(epoch)]
    accepted = subprocess.check_output([*direct, full.hex()], timeout = 30).splitlines()
    if json.loads(accepted[0])["ledger_root"] != full.hex() or json.loads(accepted[-1])["traversal_complete"] is not True:
        raise ValueError("complete ledger read did not finish")
    altered = (full[:-1] + bytes([full[-1] ^ 1])).hex()
    refused = subprocess.run([*direct, altered],
        capture_output = True, text = True, timeout = 30)
    if refused.returncode != 2 or json.loads(refused.stdout).get("reason") != "store snapshot root differs":
        raise ValueError("changed complete successor root did not give a root refusal")
    print("event = archive_ledger route =", mode, "epoch =", epoch, "readers =", len(paths), "refused = 1 root =", full.hex(), flush = True)

def certify(mode, binary, worker, package, archive, work, check = None, pins = None, deposit = None, store = None, *, interrupted = None, reader = None):
    stops = {"restart": "before_head_write", "cut": "after_chaindata_committed"}
    first = mode == "first" or mode in stops
    members = tuple(map(str, range(5))) if first else ()
    stores(archive, work, members)
    plan = json.loads(package.read_bytes())
    pin = json.loads(pins.read_bytes())["package_sha256"] if first else None
    prior = json.loads(plan["head"])
    roster = json.loads((work / "voters").read_bytes())
    voters = roster["entries"]
    seats = roster["seats"] if first else [0, 1, 3]
    if len(seats) != 3 or len(set(seats)) != 3 or any(type(i) is not int or i not in range(4) for i in seats):
        raise ValueError("archive signer seats differ")
    old = work / "old"
    heights = [prior["epoch_id"] + 1, prior["epoch_id"] + 2]
    if prior != json.loads((old / "HEAD.json").read_bytes()) or heights != [11, 12]:
        raise ValueError("archive quorum parent differs")
    env = {"PATH": os.defpath, "OCTRA_CHAIN_ID": plan["chain"], "OCTRA_PVAC_VERIFY_WORKER": str(worker),
        "OCTRA_STATE_SYNC_ENABLE": "1", "OCTRA_CONSENSUS_CONFIG_HASH": plan["config"]}
    if mode != "first":
        env["OCTRA_VALIDATORS"] = voters
    if first or mode == "parent":
        expected = {"old", "voters", "funded-root"}
        if first:
            expected.update(map(str, [*seats, 4]))
        if {p.name for p in work.iterdir()} != expected:
            raise ValueError("first signing archive contains another store")
        if (not first and {p.name for p in (old / "finality/committed").iterdir()} != {"10.json"}) or (old / "vote_log").exists():
            raise ValueError("first signing requires only the historical certificate and no signer log")
    if mode == "parent":
        data = work / "held" / "data"
        shutil.copytree(old, data)
        key = wallet(data, 0)
        head = (data / "HEAD.json").read_bytes()
        with running(binary, data, {**env, "OCTRA_CONSENSUS_MODE": "bft"}, "held-signer", observer = False, archive = True) as node:
            api = observed(node, (10, prior["state_root"], prior["txid_hi"]), "vote log bootstrap required")
            if records(api, 11, 1):
                raise ValueError("signer served a successor without a vote log")
        lines = node[2].read_text().splitlines()
        if not any(f"node = {key} " in line and "event = refuse_local_vote" in line and "vote log bootstrap required" in line for line in lines):
            raise ValueError("historical signer did not hold its vote")
        journal = data / "vote_log"
        if (journal / "floor").exists() or any(journal.glob("*.vote")):
            raise ValueError("held signer wrote a vote or a floor")
        if (data / "HEAD.json").read_bytes() != head or (data / "finality/committed/11.json").exists():
            raise ValueError("missing signer log changed the historical head")
        print("event = archive_parent epoch = 10 successor = absent vote = held", flush = True)
        return
    paths = [work / str(i) / "data" for i in (seats if first else range(3))]
    if mode == "first":
        check_local_members(binary, store, paths[0], env, voters)
    if first:
        trial = work / "verify" / "data"
        shutil.copytree(paths[0], trial)
        def refused(owner, reason):
            result = subprocess.run([check, "--signer-history", trial, package, pin, owner, "10"],
                capture_output = True, text = True, timeout = 30)
            if result.returncode == 0 or reason not in result.stderr:
                raise ValueError(("historical check did not refuse", owner, result.returncode, result.stderr))
        refused(str(seats[1]), "own historical votes missing")
        next((trial / "vote_log").glob("*.vote")).unlink()
        refused(str(seats[0]), "unexpected signing records at historical stop")
    for i, path in zip(seats, paths, strict = True):
        if first:
            if json.loads((path / "HEAD.json").read_bytes()) != prior:
                raise ValueError("stopped signer has another head")
            subprocess.run([check, "--signer-history", path, package, pin, str(i), "10"], check = True, timeout = 30)
        else:
            shutil.copytree(old, path)
        if (path / "ready_to_vote.json").exists() or (path / "finality/committed/11.json").exists():
            raise ValueError("archive quorum requires only the historical parent")
    names = [wallet(path, key) for path, key in zip(paths, seats, strict = True)]
    parent = prior["state_root"]
    if mode == "join":
        parent = joined(binary, env, work / "opening-start-first", paths)
        heights = [12, 13]
    elif not first:
        raise ValueError("unknown archive voter route")
    offers = json.loads(subprocess.check_output([check, "--opening-offers", package, pins, deposit], timeout = 15)) if first else None
    certified = advance(binary, env, paths, names, heights, plan["validators"], parent, prior = prior if first else None,
        cut_at = stops.get(mode), interrupted = interrupted, offers = offers)
    if first:
        through = heights[-1]
        for i, path in zip(seats, paths, strict = True):
            subprocess.run([check, "--signer-history", path, package, pin, str(i), str(through)], check = True, timeout = 30)
        parent = json.loads((paths[0] / "HEAD.json").read_bytes())
        with running(binary, paths[0], env, "opening-fee-restart") as receiver:
            api = observed(receiver, (parent["epoch_id"], parent["state_root"], parent["txid_hi"]))
            if mode in stops:
                proof = rpc(api, "octra_epochProof", [through])["epoch"]
                if int(proof["epoch_id"]) != through or proof["chain_id"] != plan["chain"]:
                    raise ValueError("successor index describes another epoch")
            price(api, parent)
            row = rpc(api, "octra_supply", [])
            if int(row["encrypted_supply_raw"]) != 600010:
                raise ValueError(("priced deposit did not survive restart", row))
            print("event = opening_deposit first = 11 encrypted = 600010 quoted_parent =", parent["epoch_id"], flush = True)
        if mode in stops:
            cold_ledger(reader, paths, through, certified[-1][0], proof["epoch_index_root"], mode)
        if mode == "first":
            disk = inventory(paths[0])
            values = {**startup(paths[0], env), "OCTRA_DATA_DIR": str(paths[0]), "OCTRA_CONSENSUS_MODE": "observer"}
            result = subprocess.run([store, "--restart", paths[0]], cwd = paths[0].parent, env = values,
                capture_output = True, text = True, timeout = 20)
            if result.returncode != 0 or "restart_inputs status = verified readonly = true" not in result.stdout or inventory(paths[0]) != disk:
                raise ValueError(("restart inspector did not verify the funded set", result.returncode, result.stdout, result.stderr))
            same = {**env, "OCTRA_VALIDATORS": ",".join(reversed(voters.split(",")))}
            with running(binary, paths[0], same, "opening-member-order") as receiver:
                api = observed(receiver, (parent["epoch_id"], parent["state_root"], parent["txid_hi"]))
                if records(api, heights[0], 1)[0]["finality"]["validator_set"] != plan["validators"]:
                    raise ValueError("local signer order changed the certified set")
    print("event = archive_quorum route =", mode, "first =", heights[0], "next =", heights[1], "voters = 3", flush = True)

def advance(binary, env, paths, names, heights, validators, parent, *, prior = None, cut_at = None, interrupted = None,
        offers = None):
    first = prior is not None
    group = ports(9)
    history = []
    starts = []
    end = time.monotonic() + 60
    with ExitStack() as stack:
        for i, path in enumerate(paths):
            api, p2p, consensus = group[3 * i:3 * i + 3]
            peers = ",".join("127.0.0.1:" + str(port) for port in group[2::3] if port != consensus)
            values = {**env, "OCTRA_CONSENSUS_MODE": "bft", "OCTRA_DATA_DIR": path.name,
                "OCTRA_ADVERTISE_ENDPOINT": f"127.0.0.1:{consensus}", "OCTRA_PEERS": peers,
                "OCTRA_API_PORT": str(api), "OCTRA_P2P_PORT": str(p2p), "OCTRA_CONSENSUS_PORT": str(consensus)}
            log = path.parent / "signer.log"
            out = stack.enter_context(log.open("w"))
            args = [binary, "--open-archive"] if first else [binary]
            cut = cut_at if i == 2 else None
            proc = subprocess.Popen([interrupted, *args[1:]] if cut else args, cwd = path.parent, env = values,
                stdin = subprocess.PIPE if cut else subprocess.DEVNULL,
                stdout = out, stderr = subprocess.STDOUT, start_new_session = True)
            stack.callback(close, proc)
            if cut:
                proc.stdin.write((cut + "\n").encode())
                proc.stdin.close()
                if (proc.wait(timeout = max(0, end - time.monotonic())) != 137 or f"event = interrupted_write phase = {cut}" not in log.read_text()
                    or json.loads((path / "HEAD.json").read_bytes()) != prior):
                    raise ValueError(("signer did not stop before the first HEAD", log.read_text()[-1800:]))
                stopped_phase(path, heights[0], cut)
                row = json.loads((path / "finality/pending_finalized.json").read_bytes())
                if digest not in row["bundle"]["tx_hashes"]:
                    raise ValueError("interrupted signer lacks the signed deposit")
                proc = subprocess.Popen([binary], cwd = path.parent, env = values, stdin = subprocess.DEVNULL,
                    stdout = out, stderr = subprocess.STDOUT, start_new_session = True)
                stack.callback(close, proc)
            starts.append((proc, log, path, api))
            if first and i == 0:
                observed((api, proc, log), (10, prior["state_root"], prior["txid_hi"]), "event = driver_start")
                price(api, prior)
                digest = submit(api, offers, end)
                if read_head(api) != (10, prior["state_root"], prior["txid_hi"]):
                    raise ValueError("staging published the opening")
                print("event = opening_offer epoch = 10 fee = 1300 hash =", digest, flush = True)
        def available(path, api):
            if not (path / f"finality/committed/{heights[-1]}.json").is_file():
                return False
            served = read_head(api, wait_commit = True)
            return served is not None and served[0] >= heights[-1]
        while not all(available(path, api) for _, _, path, api in starts):
            if any(proc.poll() is not None for proc, _, _, _ in starts) or time.monotonic() >= end:
                for proc, log, _, _ in starts:
                    rows = log.read_text().splitlines()
                    print("signer exit =", proc.poll(), *[line for line in rows if any(k in line for k in
                        ("held", "refus", "vote_floor", "quarantine", "driver_start"))][:14], *rows[-8:], sep = "\n", file = sys.stderr)
                raise ValueError("archive voters did not finalize the opening and successor")
            time.sleep(0.05)
        remaining = end - time.monotonic()
        if remaining <= 0:
            raise TimeoutError("archive successor reached after the deadline")
        print("event = archive_quorum_time first =", heights[0], "next =", heights[1], "remaining_ms =", int(remaining * 1000), flush = True)
        for (_, log, _, api), name in zip(starts, names, strict = True):
            saved = log.read_text()
            for height in heights:
                if f"node = {name} module = engine event = local_finalize_vote height = {height} " not in saved:
                    raise ValueError(("missing local opening vote", name, height))
            rows = records(api, heights[0], 2, committed = True)
            if [int(row["epoch_id"]) for row in rows] != heights:
                raise ValueError(("archive quorum history differs", name, heights, [row["epoch_id"] for row in rows]))
            if first:
                opening = rows[0]
                receipts = [json.loads(raw) for raw in opening["receipts_json"]]
                if digest not in opening["tx_hashes"] or not any(r.get("tx_hash") == digest and r.get("lane") == "pvac"
                    and r.get("ok") is True for r in receipts):
                    notes = [line for line in saved.splitlines() if any(word in line for word in
                        ("skipped", "preview_failed", "preverify", "staging", "defer proposal"))]
                    raise ValueError(("opening did not confirm the priced deposit", opening["tx_hashes"],
                        [(r.get("tx_hash"), r.get("reason")) for r in receipts], notes[-15:]))
            if not all(row["finality"]["validator_set"] == validators for row in rows):
                raise ValueError("archive quorum history or membership differs")
            if rows[0]["prev_state_root"] != parent or rows[1]["prev_state_root"] != rows[0]["state_root"]:
                raise ValueError("archive quorum history is not consecutive")
            history.append([(row["state_root"], row["finality"]["finalize"]) for row in rows])
    if any(proc.returncode != 0 for proc, _, _, _ in starts) or not all(row == history[0] for row in history) or len(set(names)) != 3:
        raise ValueError("archive voters did not agree or stop cleanly")
    return history[0]

if __name__ == "__main__":
    with tempfile.TemporaryDirectory(dir = Path.cwd()) as folder:
        work = Path(folder) / ".keys"
        work.mkdir(mode = 0o700)
        args = [Path(arg).resolve(strict = True) for arg in sys.argv[2:]]
        if sys.argv[1] in ("restart", "cut"):
            certify(sys.argv[1], *args[:4], work, *args[4:-2], interrupted = args[-2], reader = args[-1])
        else:
            certify(sys.argv[1], *args[:4], work, *args[4:])