# SPDX-License-Identifier: BSD-3-Clause
# Copyright (c) 2023-2026 Octra Labs <dev@octra.org>

from contextlib import ExitStack
from hashlib import sha256
import json
import os
from pathlib import Path
import shutil
import struct
import subprocess
import sys
import time
from unittest.mock import patch

from check import inventory, stores
from nacl.signing import SigningKey
from opening_cut import interrupt
import roster_funds
from roster_start import ports, wallet
from signer_birth import identity
from snapshot_observer import ReadPending, node_process, rpc
from stopped import install_area, release_check
from validator_common import signer_entries

def wait_for(nodes, check, reason):
    end = time.monotonic() + 150
    retries = 0
    while time.monotonic() < end:
        if any(proc.poll() is not None for _, proc, _ in nodes.values()):
            raise ValueError("opening process stopped: " + reason)
        try:
            result = check()
        except ReadPending as error:
            method, cause = error.args
            retries += 1
            print("event = roster_read_retry method =", method, "reason =", cause, "attempt =", retries, flush = True)
            result = None
        if result:
            return result
        time.sleep(0.1)
    raise ValueError(reason)

def committed_head(api):
    try:
        status = rpc(api, "node_status", [])
    except ConnectionRefusedError:
        return None
    return status["head_epoch"], status["state_root"], status["txid_hi"]

def opening_row(api, chain, height, parent):
    page = rpc(api, "octra_epochPage", {"start": height, "limit": 1, "previous_root": parent})
    row, = page["epochs"]
    anchor = page["anchor"]
    if (anchor["chain_id"] != chain or anchor["epoch"] < height
        or page["stop"] != ("complete" if anchor["epoch"] == height else "more")
        or anchor["epoch"] == height and anchor["state_root"] != row["state_root"]
        or page["next_epoch"] != height + 1
        or row["id"] != height or row["prev_state_root"] != parent):
        raise ValueError("first epoch page differs from the stopped chain")
    return row

def certified_append(saved, current, position, round_id, proposal, *, include_last = False):
    if not current.startswith(saved) or len(saved) < 69 or (len(current) - len(saved)) % 69:
        raise ValueError("resumed signer did not extend its history")
    digest = saved[-32:]
    last = saved[-69:-64]
    expected = struct.pack(">IB", round_id, 2) + proposal
    found = int(include_last and saved[-69:-32] == expected)
    marks = bytearray()
    for offset in range(len(saved), len(current), 69):
        row = current[offset:offset + 37]
        digest = sha256(digest + row).digest()
        if row[:5] <= last or row[4] not in (1, 2) or current[offset + 37:offset + 69] != digest:
            raise ValueError("resumed decision is not an ordered continuation")
        found += row == expected
        marks.extend(digest)
        last = row[:5]
    if found != 1 or position != marks:
        raise ValueError("resumed device did not retain the certified precommit")

def rehearse(node, worker, store, verify, start, archive, package, pins, work, *, resume, cut, join, client = None, receive = False, signing = False, switch = False, prior_node = None, exchange = None, cold_store = None, paid = False):
    stores(archive, work)
    old = work / "old"
    prior = inventory(old)
    raw = package.read_bytes()
    packet = json.loads(raw)
    pin = sha256(raw).hexdigest()
    seal = json.loads(pins.read_bytes())
    change = seal.pop("paid_marks") if switch else None
    old_sites = (0,)
    if paid:
        from paid_vote import layout
        old_sites = layout(verify, package, pin, change["epoch"])
    voters = json.loads((work / "voters").read_bytes())
    members = dict(signer_entries(voters["entries"]))
    head = json.loads((old / "HEAD.json").read_bytes())
    height = head["epoch_id"] + 1
    if (len(members) != 7 or set(packet["devices"]) != set(members) or packet["predecessor"] != "stopped_ledger"
        or (old / "HEAD.json").read_bytes() != packet["head"].encode() or head["quorum_cert_hash"] is not None
        or any((old / p).exists() for p in ("wallet.json", "vote_log", "wal", "finality/committed"))
        or seal != {"package_sha256": pin, "opening_set_hash": voters["digest"]}):
        raise ValueError("expected seven members and an unsigned parent")
    env = {"OCTRA_CHAIN_ID": packet["chain"], "OCTRA_CONSENSUS_MODE": "bft",
        "OCTRA_CONSENSUS_CONFIG_HASH": packet["config"], "OCTRA_VALIDATORS": voters["entries"]}
    visitor_needed = join or (prior_node and not cold_store)
    ports_used = ports(24 if visitor_needed else 21)
    cluster = ports_used[:21] if prior_node else ports_used
    if client:
        from validator_common import address_from_pubkey
        writers = [address_from_pubkey(bytes(SigningKey(bytes([65 + i]) * 32).verify_key)) for i in (0, 1, 2, 4)]
        env["OCTRA_STATE_SYNC_EXPORTERS"] = ",".join(w + ":" + members[w] for w in writers)
        if switch:
            env["OCTRA_STATE_SYNC_EXPORTERS"] = voters["entries"]
        env["OCTRA_STATE_SYNC_SOURCES"] = ",".join(f"http://127.0.0.1:{p}" for p in cluster[::3])
    channel = start.parent / "lib/opening_channel.py"
    sites = {}
    for i in range(len(ports_used) // 3):
        api, p2p, consensus = ports_used[3 * i:3 * i + 3]
        host = work / str(i)
        host.mkdir(mode = 0o700)
        data = host / "data"
        if switch and i == 6:
            subprocess.run([switch, "--receive-stopped-tree", old, data, sha256((old / "HEAD.json").read_bytes()).hexdigest(),
                pin, seal["opening_set_hash"]], check = True, timeout = 30)
        else:
            shutil.copytree(old, data)
        address = wallet(data, 9 if i == 7 and prior_node else i)
        peers = ",".join(f"127.0.0.1:{p}" for p in cluster[2::3] if p != consensus)
        endpoints = {"OCTRA_API_PORT": str(api), "OCTRA_P2P_PORT": str(p2p), "OCTRA_CONSENSUS_PORT": str(consensus),
            "OCTRA_ADVERTISE_ENDPOINT": f"127.0.0.1:{consensus}", "OCTRA_PEERS": peers}
        if cold_store and i >= 5 and not paid:
            endpoints["OCTRA_CONSENSUS_MODE"] = "observer"
        release = host / "release"
        binary = prior_node if i == 7 and prior_node else node
        if join and i == 7:
            endpoints["OCTRA_STATE_SYNC_SOURCES"] = ",".join(f"http://127.0.0.1:{p}" for p in ports_used[:21:3])
            endpoints["OCTRA_STATE_SYNC_EXPORTERS"] = voters["entries"]
        cmd, _ = release_check(start, release, binary, worker, store, data, env, endpoints = endpoints, points = signing or join)
        if join and i < 7:
            with (release / "host.env").open("a") as stream:
                stream.write("OCTRA_STATE_SYNC_ENABLE='1'\n")
        if cold_store and i in old_sites:
            release = host / "unchanged"
            cmd, _ = release_check(start, release, prior_node, worker, cold_store, data, env, endpoints = endpoints)
        if cold_store and i >= 5 and not paid:
            sites[i] = data, api, cmd
            continue
        if i == 7:
            if address in members:
                raise ValueError("external wallet is an opening signer")
            visitor = data, api, cmd
            continue
        signer = host / "signer"
        with patch.object(SigningKey, "generate", return_value = SigningKey(bytes([65 + i]) * 32)), patch.object(
            os, "urandom", return_value = bytes([81 + i]) * 32):
            entry = identity("create", signer, data)
        if entry != address + ":" + members[address] or identity("device", signer, data) != packet["devices"][address]:
            raise ValueError("opening signer does not match installed member and device")
        identity("bind", signer, data, release, pin)
        if i == 0:
            other = host / "other"
            with patch.object(SigningKey, "generate", return_value = SigningKey(bytes([65]) * 32)):
                identity("create", other, data)
            identity("bind", other, data, release, pin)
            unused = sha256(other.read_bytes()).digest()
            refused = subprocess.run([sys.executable, "-IB", channel, "--first", other, data, release, pin],
                env = {"PATH": os.defpath}, capture_output = True, timeout = 45)
            if (refused.returncode == 0 or b"opening signer did not confirm the local state" not in refused.stderr + refused.stdout
                or sha256(other.read_bytes()).digest() != unused or list(data.glob("vote_log/*.vote"))
                or (data / "vote_log/floor").exists() or (data / "HEAD.json").read_bytes() != packet["head"].encode()):
                raise ValueError("validator wallet with an unlisted device was not refused before voting")
        command = [sys.executable, "-IB", channel, "--first", signer, data, release, pin] if i < 5 else cmd
        sites[i] = data, api, command
    funding = None if resume or cut or switch else roster_funds.prepare(verify,
        "--fund-member" if signing or join else "--fund-wallet", package, pins)
    nodes = {}
    with ExitStack() as group:
        member = group.enter_context(ExitStack())
        compact = group.enter_context(ExitStack()) if switch else group
        spare = group.enter_context(ExitStack()) if switch else group
        held = {i: group.enter_context(ExitStack()) for i in old_sites} if paid else {}
        def launch(i, *, restart = False, certified = False, device = False, following = False):
            data, api, command = sites[i]
            if certified or following:
                if certified and not (data / f"finality/committed/{height}.json").is_file():
                    raise ValueError("ordinary restart requires the opening certificate")
                command = ["sh", start, data.parent / ("unchanged" if following else "release")]
            elif device:
                release = data.parent / ("unchanged" if i in old_sites else "release")
                command = [sys.executable, "-IB", channel, "--first", data.parent / "signer", data, release, pin]
            elif restart:
                command = ["--resume" if arg == "--first" else arg for arg in command]
            owner = held.get(i, group) if paid else {0: member, 5: spare, 6: compact}.get(i, group)
            nodes[i] = owner.enter_context(node_process(command, {"PATH": os.defpath}, data, api,
                "resumed" if restart else "quorum", shared_group = True))
        if paid:
            from paid_vote import check
            def stop_prior():
                for i in old_sites:
                    if i in nodes:
                        held[i].close()
                        del nodes[i]
            check(change["epoch"], height, old_sites, sites, nodes, launch, stop_prior, wait_for, verify, package, pin)
            if prior != inventory(old):
                raise ValueError("paid vote changed the stopped archive")
            return
        for i in (0, 1, 2, 3, 5, 6):
            launch(i)
            if signing or join:
                wait_for(nodes, lambda: "event = pvac_worker status = ready" in nodes[i][2].read_text(),
                    "proof worker did not finish startup for member " + str(i))
        if prior_node and not cold_store:
            import prior_peer
            data, api, command = visitor
            peer = group.enter_context(prior_peer.observe(command, data, api))
        def votes(i):
            return sorted(sites[i][0].glob(f"vote_log/{height:020d}_*.vote"))
        wait_for(nodes, lambda: all(votes(i) for i in range(4)), "four members did not record opening votes")
        for i in range(4):
            subprocess.run([verify, "--roster-vote", votes(i)[0], str(i), str(height)], check = True, timeout = 20)
        for i in nodes:
            data, _, _ = sites[i]
            if ((data / "HEAD.json").read_bytes() != packet["head"].encode()
                or (data / f"finality/committed/{height}.json").exists() or (data / "finality/pending_finalized.json").exists()
                or (data / "vote_log/floor").exists() or i >= 5 and votes(i)):
                raise ValueError("four members advanced the parent or an unassigned signer voted")
        print("event = opening_minority signers = 4 certificate = absent", flush = True)
        payment = roster_funds.offer(funding, sites[0][1], members, signing = signing or join) if funding is not None else None
        if resume:
            member.close()
            del nodes[0]
            data, api, first = sites[0]
            journal = data.parent / "signer"
            retained = data.parent / "signer.first"
            saved = journal.read_bytes()
            position = retained.read_bytes()
            refused = subprocess.run(first, env = {"PATH": os.defpath}, capture_output = True, timeout = 45)
            if (refused.returncode != 2 or b"first vote requires an unused signing device" not in refused.stderr
                or journal.read_bytes() != saved or retained.read_bytes() != position or (data / "vote_log/floor").exists()):
                raise ValueError("used member did not refuse a second first start")
            launch(0, restart = True)
            wait_for(nodes, lambda: (committed_head(api) or (None,))[0] == height - 1,
                "resumed member did not reopen its parent")
        if cut:
            cut_round, saved, position, withheld = interrupt(sites[4][2], height)
            journal = sites[4][0].parent / "signer"
            retained = journal.with_name("signer.first")
        if cold_store and not paid:
            from prior_peer import version
            for i, expected in ((0, False), (1, True)):
                profile = wait_for(nodes, lambda: version(sites[i][1]), "no stable opening profile")
                if any(plan["from_epoch"] == change["epoch"] for plan in profile["runtime_profiles"]) != expected:
                    raise ValueError("unexpected plan before the cold vote")
        launch(4, restart = cut)
        def committed(i, at):
            data, api, _ = sites[i]
            if not (data / f"finality/committed/{at}.json").is_file():
                return False
            tip = committed_head(api)
            return tip is not None and tip[0] >= at
        history = []
        through = height if resume or cut else height + 2
        try:
            parent = head["state_root"]
            for at in range(height, through + 1):
                wait_for(nodes, lambda: all(committed(i, at) for i in nodes), f"seven nodes did not apply height {at}")
                rows = wait_for(nodes, lambda: [opening_row(api, packet["chain"], at, parent)
                    for _, api, _ in sites.values()], f"no stable read at height {at}")
                if any(row != rows[0] for row in rows[1:]):
                    raise ValueError(f"applied epoch rows differ at {at}")
                history.append(rows[0])
                parent = rows[0]["state_root"]
                print("event = applied_epoch receivers = 7 epoch =", at, "root =", parent, flush = True)
            data, _, _ = sites[0]
            read = [verify, "--member-precommit", data, package, pin]
            signed = subprocess.check_output([*read, "0", str(height)], text = True, timeout = 30).split()
            absent = subprocess.run([*read, "7", str(height)], capture_output = True, timeout = 20)
            if len(signed) != 4 or int(signed[0]) != height or signed[3] != history[0]["state_root"] or absent.returncode != 3:
                raise ValueError("certificate did not distinguish opening and external signers")
            print("event = opening_member_vote epoch =", height, "round =", signed[1], "absent =", absent.returncode, flush = True)
            if cold_store:
                from cold_vote import check
                check(change["epoch"], sites, nodes, member, lambda: launch(0, certified = True), wait_for, verify, package, pin,
                    lambda port, height, parent: opening_row(port, packet["chain"], height, parent))
                if prior != inventory(old):
                    raise ValueError("cold voter changed the stopped archive")
                return
            if switch:
                from switch_join import check
                def keep_early():
                    for i, stack in ((5, spare), (6, compact), (0, member)):
                        stack.close()
                        del nodes[i]
                def continue_early():
                    for i in (0, 5, 6):
                        launch(i, certified = True)
                check(change, sites, nodes, compact, group, env, cluster[2::3], work, history[0],
                    client, node, worker, store, start, wait_for, keep_early, continue_early, peer, exchange)
                if prior != inventory(old):
                    raise ValueError("table rehearsal changed the archive")
                return
            if payment:
                if client:
                    def sources():
                        return [f"http://127.0.0.1:{api}" for data, api, _ in sites.values()
                            if (data / "state_sync/certificate.json").is_file()]
                    exporters = wait_for(nodes, sources, "signed snapshot not published")
                    from validator_config import sync_snapshot
                    first = history[0]
                    cursor = int(first["start_txid"]) + first["tx_count"] - 1
                    env.update(OCTRA_CHECKPOINT_EPOCH = str(height), OCTRA_CHECKPOINT_STATE_ROOT = first["state_root"],
                        OCTRA_CHECKPOINT_TXID_HI = str(cursor))
                    target = work / "external"
                    sync_snapshot(client, work / "download", target, env, exporters, 2, 2)
                    restored = json.loads((target / "HEAD.json").read_bytes())
                    at = restored["epoch_id"]
                    page = wait_for(nodes, lambda: rpc(sites[0][1], "octra_epochPage", {"start": at, "limit": 1}),
                        "snapshot epoch page did not settle")
                    row, = page["epochs"]
                    if (at < height or row["id"] != at or row["state_root"] != restored["state_root"]
                        or int(restored["txid_hi"]) != int(row["start_txid"]) + row["tx_count"] - 1
                        or inventory(old) != prior):
                        raise ValueError("downloaded state differs from finalized epoch")
                    print("event = operator_snapshot epoch =", at, "root =", restored["state_root"], flush = True)
                    if receive:
                        from snapshot_join import follow
                        follow(target, env, ports_used[2::3], (start, node, worker, store, verify, package, pins), payment, nodes, group, wait_for,
                            certificate = (sites[0][0], package, pin) if signing else None)
                    return
                heights = wait_for(nodes, lambda: [roster_funds.confirmed(api, payment, height, through)
                    for _, api, _ in sites.values()], "funding read did not settle")
                if len(set(heights)) != 1:
                    raise ValueError("operator funding height differs between nodes")
                funded_at = heights[0]
                deposit = roster_funds.bond(verify, sites[0][1], payment[2], package, pins)
                def included():
                    heights = [roster_funds.bonded(api, deposit, payment[3]) for _, api, _ in sites.values()]
                    if None in heights:
                        return None
                    if len(set(heights)) != 1 or heights[0] <= through:
                        raise ValueError("bond height differs between nodes")
                    return heights[0] if all(committed(i, heights[0]) for i in nodes) else None
                bonded_at = wait_for(nodes, included, "operator bond did not reach all seven stores")
                if join:
                    data, api, command = visitor
                    nodes[7] = group.enter_context(node_process(command, {"PATH": os.defpath}, data, api, "join", shared_group = True))
                    def copied(at):
                        return all((folder / "finality/committed" / f"{at}.json").is_file()
                            and json.loads((folder / "HEAD.json").read_bytes())["epoch_id"] >= at
                            for folder, _, _ in [*sites.values(), visitor])
                    def pulse():
                        page = rpc(sites[0][1], "octra_transactionsByAddress", [payment[2]])
                        rows = []
                        for brief in page["transactions"]:
                            if brief.get("op_type") != "validator_ready" or brief["from"] != payment[2]:
                                continue
                            row = rpc(sites[0][1], "octra_transaction", [brief["hash"]])
                            if row["status"] != "confirmed" or row["nonce"] != 2:
                                continue
                            if (row["tx_hash"], row["epoch"], row["from"], row["op_type"]) != (
                                brief["hash"], brief["epoch"], payment[2], "validator_ready"):
                                raise ValueError("readiness history differs from transaction")
                            rows.append(row)
                        if not rows:
                            return None
                        row, = rows
                        at = row["epoch"]
                        if page["address"] != payment[2] or at <= bonded_at:
                            raise ValueError("external readiness does not follow its bond")
                        return at if copied(at) else None
                    pulse_at = wait_for(nodes, pulse, "external node did not confirm its first pulse")
                    print("event = operator_pulse epoch =", pulse_at, "bonded =", bonded_at, flush = True)
                    def ready():
                        row = rpc(api, "octra_validatorEnrollment", [])
                        at = roster_funds.ready_height(row, payment[2], bonded_at, pulse_at)
                        return at if at is not None and copied(at) else None
                    ready_at = wait_for(nodes, ready, "external node did not record effective readiness")
        except ValueError:
            if client:
                for i, (_, _, log) in nodes.items():
                    captures = [line for line in log.read_text().splitlines() if "sync_capture_" in line]
                    print("event = capture_progress member =", i, "recent =", captures[-3:], flush = True)
            if 7 in nodes:
                log = nodes[7][2].read_text().splitlines()
                for event in ("set_actor", "reward_sender", "ready_sender", "catchup", "epoch_finalized", "opening"):
                    print("event = operator_trace", event, next((line for line in reversed(log) if event in line), "absent"), flush = True)
            for i, (api, _, _) in sorted(nodes.items()):
                try:
                    view = rpc(api, "octra_consensusPeerStates", [])
                    state = {k: view[k] for k in ("voting", "voting_reason", "round_state", "round_votes", "round_agreed")}
                except (KeyError, OSError, ValueError) as error:
                    state = {"unavailable": str(error)}
                print("event = opening_wait member =", i, "state =", json.dumps(state, sort_keys = True), flush = True)
            raise
    root = history[0]["state_root"]
    if join:
        for folder, _, _ in [*sites.values(), visitor]:
            subprocess.run([verify, "--pulse-wallet", folder, package, pin, str(pulse_at), str(bonded_at)], check = True, timeout = 30)
            subprocess.run([verify, "--ready-wallet", folder, package, pin, str(ready_at), str(bonded_at)], check = True, timeout = 30)
        early = subprocess.run([verify, "--ready-wallet", visitor[0], package, pin, str(pulse_at), str(bonded_at)],
            capture_output = True, timeout = 30)
        if early.returncode != 2 or b"certified readiness differs" not in early.stderr:
            raise ValueError("first pulse passed as effective readiness")
        refused = subprocess.run([verify, "--ready-wallet", visitor[0], package, pin, str(ready_at), str(bonded_at - 1)],
            capture_output = True, timeout = 30)
        if refused.returncode != 2 or b"certified readiness differs" not in refused.stderr or inventory(old) != prior:
            raise ValueError("external readiness accepted another bond height or changed the source")
        print("event = operator_ready receivers = 8 bonded =", bonded_at, "ready =", ready_at, "changed =", refused.returncode, flush = True)
        return
    cursor = int(history[0]["start_txid"]) + history[0]["tx_count"] - 1
    witness = [withheld] if cut else []
    proposals = {subprocess.check_output([verify, "--roster-certificate", package, data, root, str(cursor), *witness], timeout = 30).strip()
        for data, _, _ in sites.values()}
    if len(proposals) != 1 or not next(iter(proposals)):
        raise ValueError("stored opening certificates differ")
    if cut or resume:
        round_id, proposal = proposals.pop().decode("ascii").split()
        marks = retained.read_bytes()
        if not marks.startswith(position):
            raise ValueError("resumed device changed its retained position")
        current = journal.read_bytes()
        suffix = marks[len(position):]
        pid = bytes.fromhex(proposal)
        certified_append(saved, current, suffix, int(round_id), pid, include_last = cut)
        for other, recorded in ((bytes([pid[0] ^ 1]) + pid[1:], suffix), (pid, suffix + bytes(32))):
            try:
                certified_append(saved, current, recorded, int(round_id), other, include_last = cut)
            except ValueError as error:
                if str(error) != "resumed device did not retain the certified precommit":
                    raise
            else:
                raise ValueError("resumed signature check accepted different evidence")
        if cut:
            changed = ("1" if withheld[0] == "0" else "0") + withheld[1:]
            refused = subprocess.run([verify, "--roster-certificate", package, sites[4][0], root, str(cursor), changed],
                capture_output = True, timeout = 30)
            if refused.returncode == 0 or b"withheld signature differs" not in refused.stderr:
                raise ValueError("certificate did not distinguish the changed signature digest")
            print("event = opening_signature receivers = 7 changed =", refused.returncode, "sha256 =", withheld, flush = True)
            evidence = sites[4][0].parent / "resumed.log"
            if f"action = restore_lock epoch = {height} round = {cut_round} head = {height - 1}" not in evidence.read_text():
                raise ValueError("resumed member did not recover the withheld block lock")
        print("event = opening_resume certified_member =", 4 if cut else 0, "round =", round_id, flush = True)
    data, api, _ = sites[0]
    if through > height:
        last = history[-1]["state_root"]
        for folder, _, _ in sites.values():
            subprocess.run([verify, "--ordinary-history", folder, package, pin, last], check = True, timeout = 30)
            subprocess.run([verify, "--funded-wallet", folder, package, pin, str(funded_at), payment[0], "1004000"],
                check = True, timeout = 30)
            subprocess.run([verify, "--bonded-wallet", folder, package, pin, str(bonded_at), deposit[0], "1000000"],
                check = True, timeout = 30)
        refused = subprocess.run([verify, "--bonded-wallet", data, package, pin, str(bonded_at), deposit[0], "999999"],
            capture_output = True, timeout = 30)
        if refused.returncode != 2 or b"certified bond differs" not in refused.stderr:
            raise ValueError("bond evidence did not distinguish the registry amount")
        print("event = certified_bond epoch =", bonded_at, "raw = 1000000 receivers = 7 changed =", refused.returncode, flush = True)
        command = [verify, "--funded-wallet", data, package, pin, str(funded_at)]
        other_hash = ("1" if payment[0][0] == "0" else "0") + payment[0][1:]
        for digest, amount, why in ((other_hash, "1004000", b"funding hash not in certificate"),
            (payment[0], "1003999", b"certified recipient balance differs")):
            refused = subprocess.run([*command, digest, amount], capture_output = True, timeout = 30)
            if refused.returncode != 2 or why not in refused.stderr:
                raise ValueError("funding check did not distinguish payment evidence")
        print("event = funded_wallet epoch =", funded_at, "raw = 1004000 receivers = 7 hash =", payment[0], flush = True)
        other = last[:-1] + ("1" if last[-1] == "0" else "0")
        refused = subprocess.run([verify, "--ordinary-history", data, package, pin, other], capture_output = True, timeout = 30)
        if refused.returncode == 0 or b"ordinary ledger root differs" not in refused.stderr:
            raise ValueError("ordinary history accepted another ledger root or refused for another reason")
        print("event = ordinary_history changed_root =", refused.returncode, flush = True)
    changed = ("1" if root[0] == "0" else "0") + root[1:]
    for value, txid in ((changed, cursor), (root, cursor + 1)):
        result = subprocess.run([verify, "--roster-certificate", package, data, value, str(txid)],
            capture_output = True, timeout = 30)
        if result.returncode == 0 or b"certified root or transaction cursor differs" not in result.stderr:
            raise ValueError("certificate check did not distinguish the changed epoch row")
    tip = json.loads((data / "HEAD.json").read_bytes())
    expected = tip["epoch_id"], tip["state_root"], str(tip["txid_hi"])
    with node_process(["sh", start, data.parent / "release"], {"PATH": os.defpath}, data, api, "cold", shared_group = True) as server:
        wait_for({0: server}, lambda: committed_head(api) == expected, "reopened member did not serve the saved head")
        for row in history:
            if opening_row(api, packet["chain"], row["id"], row["prev_state_root"]) != row:
                raise ValueError("reopened member served another applied block")
        if through > height:
            if roster_funds.bonded(api, deposit, payment[3]) != bonded_at or roster_funds.confirmed(api, payment, height, through, bonded = True) != funded_at:
                raise ValueError("reopened wallet funding height differs")
            parent = history[-1]["prev_state_root"]
            other = parent[:-1] + ("1" if parent[-1] == "0" else "0")
            try:
                wait_for({0: server}, lambda: opening_row(api, packet["chain"], through, other), "wrong parent kept retrying")
            except ValueError as error:
                refused = ("history RPC refused", "octra_epochPage", {"jsonrpc": "2.0", "id": 1,
                    "error": {"code": -32012, "message": "epoch chain is inconsistent"}})
                if error.args != (refused,):
                    raise
            else:
                raise ValueError("ordinary history returned a page for another parent")
    if inventory(old) != prior:
        raise ValueError("rehearsal changed its source")
    print("event = opening_quorum signers = 5 receivers = 7 restarts = 1 root =", root, flush = True)

if __name__ == "__main__":
    with install_area() as folder:
        work = Path(folder)
        if sys.argv[1:2] in (["--cold-vote"], ["--paid-vote"]):
            old, reader, copy, *args = [Path(arg).resolve(strict = True) for arg in sys.argv[2:]]
            rehearse(*args, work, resume = False, cut = False, join = False, switch = copy, prior_node = old, cold_store = reader,
                paid = sys.argv[1] == "--paid-vote")
            sys.exit(0)
        resume = sys.argv[1:2] == ["--resume"]
        cut = sys.argv[1:2] == ["--cut"]
        join = sys.argv[1:2] == ["--join"]
        signing = sys.argv[1:2] == ["--member"]
        receive = signing or sys.argv[1:2] == ["--receive"]
        switch = Path(sys.argv[3]).resolve(strict = True) if sys.argv[1:2] == ["--table"] else None
        client = Path(sys.argv[2]).resolve(strict = True) if switch or receive or sys.argv[1:2] == ["--download"] else None
        prior_node = Path(sys.argv[4]).resolve(strict = True) if switch else None
        exchange = Path(sys.argv[5]).resolve(strict = True) if switch else None
        rehearse(*(Path(arg).resolve(strict = True) for arg in sys.argv[6 if switch else 3 if client else 2 if resume or cut or join else 1:]),
            work, resume = resume, cut = cut, join = join, client = client, receive = receive, signing = signing, switch = switch, prior_node = prior_node, exchange = exchange)