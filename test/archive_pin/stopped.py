# SPDX-License-Identifier: BSD-3-Clause
# Copyright (c) 2023-2026 Octra Labs <dev@octra.org>

from contextlib import ExitStack
import hashlib
import json
import os
from pathlib import Path
import shutil
import stat
import subprocess
import sys
import tempfile
import time

from check import applied, ensure_wallet, inventory, observed, read_head, refused, rpc, running, startup, stopped_phase, stores
from member import binding, daemon, saved_choice
from quorum import advance, joined
from roster_start import records, wallet
from snapshot_observer import node_process, observer_env, reserve_ports

def install_area():
    root = Path(os.environ.get("DUNE_SOURCEROOT", os.getcwd())).resolve(strict = True)
    if "_build" in root.parts or ("DUNE_SOURCEROOT" in os.environ and not (root / "dune-project").is_file()):
        raise ValueError("expected installation outside the build tree")
    area = root / ".keys"
    area.mkdir(mode = 0o700, exist_ok = True)
    info = area.lstat()
    if not stat.S_ISDIR(info.st_mode) or info.st_uid != os.getuid() or stat.S_IMODE(info.st_mode) != 0o700:
        raise ValueError("private installation directory required")
    return tempfile.TemporaryDirectory(prefix = "roster-", dir = area)

def release_check(start, root, node, worker, store, data, env, *, endpoints = None, points = False):
    root.mkdir(mode = 0o700)
    bins = root / "bin"
    bins.mkdir(mode = 0o700)
    def put(name, value):
        path = root / name
        path.write_text(value)
        path.chmod(0o600)
        return hashlib.sha256(path.read_bytes()).hexdigest()
    network = startup(data, env) if endpoints is None else {**env, **endpoints}
    values = {**network, "OCTRA_DATA_DIR": str(data.resolve()), "OCTRA_GC_KEEP_EPOCHS": "8192"}
    def settings(file, names):
        return put(file, "".join(key + "='" + values[key] + "'\n" for key in names))
    sync = [name for name in ("OCTRA_STATE_SYNC_EXPORTERS", "OCTRA_STATE_SYNC_SOURCES") if name in network]
    digest = settings("network.env", ["OCTRA_CHAIN_ID", "OCTRA_PEERS", "OCTRA_CONSENSUS_CONFIG_HASH", "OCTRA_GC_KEEP_EPOCHS", "OCTRA_VALIDATORS", *sync])
    settings("host.env", ["OCTRA_DATA_DIR", "OCTRA_CONSENSUS_MODE", "OCTRA_ADVERTISE_ENDPOINT",
        "OCTRA_API_PORT", "OCTRA_P2P_PORT", "OCTRA_CONSENSUS_PORT"])
    hashes = {"network_sha256": digest}
    for key, path, name in [("node_sha256", node, "octra_node.exe"), ("worker_sha256", worker, "octra_pvac_worker.exe"),
        ("store_sha256", store, "check_store.exe")]:
        target = bins / name
        if sys.platform == "darwin":
            subprocess.run(["/bin/cp", "-c", path, target], check = True)
        else:
            shutil.copy(path, target)
        with target.open("rb") as source:
            value = hashlib.sha256()
            for block in iter(lambda: source.read(1024 * 1024), b""):
                value.update(block)
            hashes[key] = value.hexdigest()
    if points:
        from validator_config import check_point_file
        shutil.copyfile(worker.with_name("proof_points.img"), bins / "proof_points.img")
        check_point_file(bins)
    put("pins.json", json.dumps(hashes))
    return ["sh", str(start), str(root)], int(values["OCTRA_API_PORT"])

def restart_release(start, root, node, worker, store, data, env, peer):
    def endpoints(held):
        ports = [sock.getsockname()[1] for sock in reserve_ports(held, 3)]
        return observer_env(data, env, *ports, peer)
    with ExitStack() as held:
        command, _ = release_check(start, root, node, worker, store, data, env, endpoints = endpoints(held))
    def next_api():
        with ExitStack() as held:
            fresh = endpoints(held)
            host = root / "host.env"
            lines = host.read_bytes().splitlines(keepends = True)
            for key in ("OCTRA_API_PORT", "OCTRA_P2P_PORT", "OCTRA_CONSENSUS_PORT", "OCTRA_ADVERTISE_ENDPOINT"):
                matches = [i for i, line in enumerate(lines) if line.startswith((key + "=").encode())]
                if len(matches) != 1:
                    raise ValueError(("expected one host port setting", key, len(matches)))
                lines[matches[0]] = f"{key}='{fresh[key]}'\n".encode()
            host.write_bytes(b"".join(lines))
            return int(fresh["OCTRA_API_PORT"])
    return command, next_api

def pending_restart(binary, plain, worker, inspector, start, package, set_hash, old, env, expected, work, peer):
    data = work / "pending-restart" / "data"
    shutil.copytree(old, data)
    signer = wallet(data, 0)
    command, next_api = restart_release(start, work / "release", binary, worker, inspector, data, env, peer)
    initial = inventory(data)
    binding(start, Path(command[-1]), data, work, hashlib.sha256(package.read_bytes()).hexdigest())
    if inventory(data) != initial:
        raise ValueError("signer binding changed the ledger")
    daemon(start, Path(command[-1]), data, work, hashlib.sha256(package.read_bytes()).hexdigest(), next_api)
    saved_choice(start, Path(command[-1]), data, work, hashlib.sha256(package.read_bytes()).hexdigest(), next_api)
    def inspect(code, expected, case = "inspection"):
        before = inventory(data)
        result = subprocess.run([*command[:-1], "--check", command[-1]], env = {"PATH": os.defpath}, cwd = data.parent,
            capture_output = True, text = True, timeout = 30)
        if result.returncode != code or expected not in result.stdout + result.stderr or before != inventory(data):
            raise ValueError(("first restart inspection differs", case, result.returncode, result.stdout, result.stderr))
    inspect(0, "restart_inputs status = verified")
    retained = work / "first-pending"
    folder = data / "vote_log"
    folder.mkdir(mode = 0o700, exist_ok = True)
    floor = folder / "floor"
    def denial(why):
        inspect(2, why)
        refused(binary, data, env, [], why)
    floor.write_text(f"{expected[0]}\n")
    denial("opening signer requires independent vote history")
    floor.unlink()
    item, = (retained / "prevote/vote_log").glob("*.vote")
    early = folder / item.name
    raw = item.read_bytes()
    early.write_bytes(raw[:-1] + bytes([raw[-1] ^ 1]))
    denial("opening vote signature differs")
    early.write_bytes(raw)
    inspect(0, "restart_inputs status = verified")
    local = data / "wallet.json"
    previous = work / "prior-wallet.json"
    local.rename(previous)
    wallet(data, 1)
    denial("opening pending signer differs")
    previous.replace(local)
    with node_process(command, {"PATH": os.defpath}, data, next_api(), "prevote-only") as (_, proc, log):
        end = time.monotonic() + 30
        while proc.poll() is None and time.monotonic() < end:
            if "vote log bootstrap required" in log.read_text():
                break
            time.sleep(0.05)
        else:
            raise ValueError(("prevote alone enabled signing", proc.poll(), log.read_text()[-1000:]))
    if (early.read_bytes() != raw or list(folder.glob("*.vote")) != [early] or floor.exists()
        or list(data.glob("wal/*.pending")) or (data / "HEAD.json").read_bytes() != (old / "HEAD.json").read_bytes()):
        raise ValueError("prevote restart changed the signing history")
    early.unlink()
    for name in ("vote_log", "wal"):
        shutil.copytree(retained / name, data / name, dirs_exist_ok = True)
    vote, = (data / "vote_log").glob("*.vote")
    record, = (data / "wal").glob("*.pending")
    saved = {p: p.read_bytes() for p in (vote, record, data / "HEAD.json")}
    if floor.exists():
        raise ValueError("first precommit starts with a vote floor")
    inspect(0, "restart_inputs status = verified")
    other = work / "other-opening.json"
    other.write_bytes(package.read_bytes() + b"\n")
    before = inventory(data)
    result = subprocess.run([plain, "--check-archive", data, other, hashlib.sha256(other.read_bytes()).hexdigest(), "--stopped", set_hash],
        env = env, cwd = work, capture_output = True, text = True, timeout = 30)
    if result.returncode != 2 or "opening successor predecessor differs" not in result.stderr or inventory(data) != before:
        raise ValueError(("signed vote accepted for another opening", result.returncode, result.stderr))
    for missing in (vote, record):
        missing.unlink()
        inspect(2, "opening pending votes differ from signer history")
        refused(binary, data, env, [], "opening pending votes differ from signer history")
        missing.write_bytes(saved[missing])
    if json.loads(saved[record])["validator_addr"] != signer:
        raise ValueError("first precommit has another owner")
    local.rename(previous)
    wallet(data, 1)
    inspect(2, "opening pending signer differs")
    refused(binary, data, env, [], "opening pending signer differs")
    previous.replace(local)
    vote.unlink()
    for sample in ("empty-choice", "later-choice", "empty-final"):
        if sample != "empty-choice":
            early.write_bytes(raw)
        alternate, = (retained / sample / "vote_log").glob("*.vote")
        entry = folder / alternate.name
        entry.write_bytes(alternate.read_bytes())
        inspect(2, "opening pending votes differ from signer history", sample)
        entry.unlink()
        early.unlink(missing_ok = True)
    early.write_bytes(raw)
    inspect(0, "restart_inputs status = verified")
    member = work / "signers/two-votes"
    before = member.read_bytes()
    attached = [sys.executable, "-IB", start.parent / "lib/opening_channel.py", member,
        data, command[-1], hashlib.sha256(package.read_bytes()).hexdigest()]
    behind = work / "signers/returned-vote"
    unchanged = inventory(data), behind.read_bytes()
    other = subprocess.run([sys.executable, "-B", start.parent / "lib/signer_birth.py", "bind", behind, *attached[4:]], env = {"PATH": os.defpath},
        capture_output = True, timeout = 30)
    if (other.returncode != 2 or b"opening vote histories differ" not in other.stderr
        or (inventory(data), behind.read_bytes()) != unchanged):
        raise ValueError("signer behind pending precommit did not refuse before startup")
    for attempt in range(2):
        with node_process(command if attempt else attached, {"PATH": os.defpath}, data, next_api(), f"pending-{attempt}") as (api, proc, log):
            end = time.monotonic() + 30
            height = expected[0]
            round_id = json.loads(saved[record])["round"]
            restored = f"pending_commit_recovery action = restore_lock epoch = {height + 1} round = {round_id} head = {height}"
            while proc.poll() is None and time.monotonic() < end:
                events = log.read_text()
                if (restored in events and "restart_inputs status = verified" in events and vote.exists()
                    and (attempt or "event = opening_channel status = attached" in events)):
                    try:
                        page = rpc(api, "octra_epochPage", {"start": height, "limit": 1})
                    except ConnectionRefusedError:
                        time.sleep(0.05)
                        continue
                    row, = page["epochs"]
                    cursor = int(row["start_txid"]) + row["tx_count"] - 1
                    if (page["anchor"] != {"chain_id": env["OCTRA_CHAIN_ID"], "epoch": height, "state_root": expected[1]}
                        or (row["id"], row["state_root"], cursor) != (height, expected[1], int(expected[2]))):
                        raise ValueError(("restarted service reported another ledger", page["anchor"], row, expected))
                    break
                time.sleep(0.05)
            else:
                raise ValueError(("first vote did not restore its lock", proc.poll(), log.read_text()[-2000:]))
        if (any(p.read_bytes() != raw for p, raw in saved.items()) or member.read_bytes() != before
            or early.read_bytes() != raw or floor.exists() or list(data.glob("finality/*finalized.json"))
            or list(data.glob("finality/committed/*.json"))
            or set(folder.glob("*.vote")) != {early, vote}):
            raise ValueError("restart replaced the vote or committed without peers")
    print("event = first_precommit restarts = 2 recovered_file = exact additional_votes = 0 launcher_check = passed", flush = True)

def check(binary, plain, worker, package, pins, source, writer, reader, inspector, start, work):
    stores(source, work, ("first-signed", "first-pending"))
    data = work / "old"
    head = data / "HEAD.json"
    raw = head.read_bytes()
    spec = json.loads(package.read_bytes())
    old = json.loads(raw)
    if (spec["head"].encode() != raw or old["quorum_cert_hash"] is not None or len(old["state_root"]) != 128
        or old["epoch_index_root"] is not None or old["state_root"] != old["ledger_state_root"]):
        raise ValueError("expected unindexed account tree without votes")
    expected = old["epoch_id"], old["state_root"], old["txid_hi"]
    voters = json.loads((work / "voters").read_bytes())
    released = json.loads(pins.read_bytes())
    pin = released["package_sha256"]
    if released["opening_set_hash"] != voters["digest"]:
        raise ValueError("operator set differs from the release")
    env = {"PATH": os.defpath, "OCTRA_CHAIN_ID": spec["chain"], "OCTRA_VALIDATORS": voters["entries"],
        "OCTRA_PVAC_VERIFY_WORKER": str(worker), "OCTRA_CONSENSUS_CONFIG_HASH": spec["config"]}
    def inspect(node, args, code, line):
        disk = inventory(data)
        proc = subprocess.run([node, "--check-archive", data, *args], env = env, cwd = work,
            capture_output = True, text = True, timeout = 30)
        if proc.returncode != code or line not in proc.stdout + proc.stderr:
            raise ValueError(("opening verdict differs", code, line, proc.returncode, proc.stdout, proc.stderr))
        if inventory(data) != disk:
            raise ValueError("inspection changed archived files")
    valid = f'event = archive_check status = checked height = {expected[0]} epoch = {expected[0] + 1} parent = {expected[1]} funded = {(work / "funded-root").read_text()}'
    inspect(binary, [], 0, valid)
    inspect(plain, [package, pin, "--stopped", voters["digest"]], 0, valid)
    inspect(plain, [package, pin, "--stopped", "0" * 64], 2, "opening signer set differs")
    inspect(plain, [package, pin, voters["digest"]], 2, "opening release fields differ")
    head.write_bytes(raw + b" ")
    inspect(binary, [], 2, "opening HEAD bytes differ")
    head.write_bytes(raw)
    paths = [work / f"joining-{i}" / "data" for i in range(3)]
    names = []
    for i, path in enumerate(paths):
        shutil.copytree(data, path)
        names.append(wallet(path, i))
    peer, name = paths[0], names[0]
    member = {**env, "OCTRA_CONSENSUS_MODE": "bft"}
    with ExitStack() as held:
        dummy, = reserve_ports(held, 1)
        pending_restart(binary, plain, worker, inspector, start, package, voters["digest"], data, member, expected, work,
            dummy.getsockname()[1])
    with running(binary, peer, member, "held-first", observer = False, archive = True) as (api, proc, log):
        end = time.monotonic() + 30
        while proc.poll() is None and time.monotonic() < end:
            if (f"node = {name} " in log.read_text() and "vote log bootstrap required" in log.read_text()
                and read_head(api) == expected):
                break
            time.sleep(0.05)
        else:
            raise ValueError("signer did not hold its first vote")
        if f"event = opening_vote_source epoch = {expected[0] + 1} source = signer" not in log.read_text():
            raise ValueError("stopped node selected the wallet for its first vote")
    if (peer / "HEAD.json").read_bytes() != raw or (peer / "vote_log/floor").exists() or list(peer.glob("vote_log/*.vote")):
        raise ValueError("unconfirmed opening changed signer state")
    ensure_wallet(data / "wallet.json")
    for attempt in range(2):
        with running(binary, data, env, f"stopped-{attempt}", archive = True) as (api, proc, log):
            end = time.monotonic() + 30
            while proc.poll() is None and time.monotonic() < end:
                if "event = observer_mode epoch_production = false" in log.read_text() and read_head(api) == expected:
                    break
                time.sleep(0.05)
            else:
                raise ValueError(("observer did not serve the stopped HEAD", proc.poll()))
        artifacts = ["finality/committed/*.json", "finality/pending_finalized.json", "finality/committed_finalized.json",
            "finality/finality.log", "vote_log/*.vote"]
        if head.read_bytes() != raw or any(list(data.glob(path)) for path in artifacts):
            raise ValueError("observer changed the stopped history")
    journal = data / "finality"
    shutil.copytree(work / "first-signed/finality", journal, dirs_exist_ok = True)
    pending = journal / "pending_finalized.json"
    saved = pending.read_bytes()
    entry, = (journal / "finality.log").read_text().splitlines()
    signed = json.loads(entry)
    epoch = old["epoch_id"] + 1
    tip = epoch, signed["state_root"], old["txid_hi"]
    if signed["height"] != epoch or str(signed["txid_hi"]) != str(old["txid_hi"]):
        raise ValueError("signed opening cursor differs")
    pending.write_text(json.dumps({**json.loads(saved), "bundle": None}))
    refused(binary, data, env, [], "opening restart body missing")
    pending.write_bytes(saved)
    root = old["state_root"]
    other = root[:-1] + ("0" if root[-1] != "0" else "1")
    head.write_bytes(raw.replace(root.encode(), other.encode()))
    refused(binary, data, env, [], "opening HEAD bytes differ")
    head.write_bytes(raw)
    before = inventory(data)
    for point in ("after_chaindata_committed", "before_head_write", "after_head_write"):
        trial = work / point
        shutil.copytree(data, trial)
        stopped = subprocess.run([writer, "--observer"], cwd = work, env = startup(trial, env),
            input = point + "\n", capture_output = True, text = True, timeout = 45)
        if stopped.returncode != 137 or f"event = interrupted_write phase = {point}" not in stopped.stdout + stopped.stderr:
            raise ValueError(("first write did not stop", point, stopped.returncode, (stopped.stdout + stopped.stderr)[-1600:]))
        stopped_phase(trial, epoch, point)
        disk = (trial / "HEAD.json").read_bytes()
        if point == "after_head_write":
            if json.loads(disk)["state_root"] != tip[1] or json.loads(disk)["epoch_id"] != epoch:
                raise ValueError("published HEAD differs from signed block")
        elif disk != raw:
            raise ValueError("first write published HEAD too early")
        if (trial / "finality/pending_finalized.json").read_bytes() != saved:
            raise ValueError("interrupted first write lost the signed body")
        if point == "after_chaindata_committed":
            retired_cut(binary, writer, trial, env, raw, tip, saved)
        reopen(binary, trial, env, tip, saved, point == "after_chaindata_committed")
    if inventory(data) != before:
        raise ValueError("interrupted copies changed the source")
    reopen(binary, data, env, tip, saved, True)
    if joined(binary, env, data, paths) != tip[1] or any((path / "finality/committed_finalized.json").read_bytes() != saved for path in paths):
        raise ValueError("joining signer saved another first block")
    prior = (peer / "HEAD.json").read_bytes()
    floor = peer / "vote_log/floor"
    if floor.read_text() != f"{epoch}\n" or list(peer.glob(f"vote_log/{epoch:020d}_*.vote")):
        raise ValueError("joining signer did not keep its certified vote floor")
    with running(binary, peer, member, "joined-restart", observer = False) as node:
        api = observed(node, tip, "event = driver_start")
        marker = json.loads((peer / "ready_to_vote.json").read_bytes())
        amounts = rpc(api, "octra_supply", [])
        if (marker["catchup_records_verified"], marker["state_root"], int(amounts["total_supply_raw"]),
            int(amounts["encrypted_supply_raw"])) != (1, tip[1], 9000000, 600000):
            raise ValueError("joined state differs after restart")
    if (peer / "HEAD.json").read_bytes() != prior or (peer / f'finality/committed/{old["epoch_id"]}.json').exists():
        raise ValueError("standalone restart changed the certified history")
    before = inventory(data)
    heights = [epoch + 1, epoch + 2]
    history = advance(binary, {**env, "OCTRA_STATE_SYNC_ENABLE": "1"}, paths, names, heights, spec["validators"], tip[1])
    def inspect_votes(path, third):
        return subprocess.run([reader, "--joined-history", path, package, pin, "0", "1", third], capture_output = True,
            text = True, timeout = 30)
    wrong = inspect_votes(peer, "3")
    if not wrong.returncode or "joined vote owners differ" not in wrong.stderr:
        raise ValueError(("unseen signer did not fail the cold check", wrong.returncode, wrong.stderr))
    for path in paths:
        votes = inspect_votes(path, "2")
        if votes.returncode != 0 or f"joined_history first = {epoch} through = {heights[-1]} voters = 3" not in votes.stdout:
            raise ValueError(("cold votes differ", votes.returncode, votes.stdout, votes.stderr))
        parent = json.loads((path / "HEAD.json").read_bytes())
        current = parent["epoch_id"], parent["state_root"], parent["txid_hi"]
        with running(binary, path, env, "successor-restart") as node:
            api = observed(node, current)
            rows = records(api, heights[0], 2)
            if [(r["state_root"], r["finality"]["finalize"]) for r in rows] != history:
                raise ValueError("cold node lost the signed successors")
        if (path / f'finality/committed/{old["epoch_id"]}.json').exists():
            raise ValueError("successor created a historical certificate")
    if inventory(data) != before:
        raise ValueError("successors changed the stopped donor")
    print("event = stopped_archive write_cuts = 3 historical_certificate = absent first_commit = checked successors =", heights, "status = passed")

def retired_cut(binary, writer, data, env, parent, tip, saved):
    stopped = subprocess.run([writer, "--observer"], env = startup(data, env), cwd = data.parent,
        input = "parent_restored\n", capture_output = True, text = True, timeout = 45)
    if stopped.returncode != 137 or "event = interrupted_write phase = parent_restored" not in stopped.stdout + stopped.stderr:
        raise ValueError(("parent recovery did not stop", stopped.returncode, (stopped.stdout + stopped.stderr)[-1800:]))
    pending = data / "finality/pending_finalized.json"
    if ((data / "HEAD.json").read_bytes() != parent or pending.read_bytes() != saved
        or (data / "recovery_required").read_bytes() != b"required\n" or (data / "epoch_commit_in_progress.json").exists()
        or list(data.glob("wal/*.wal")) or (data / f"finality/committed/{tip[0]}.json").exists()):
        raise ValueError("retired write differs from pending signed parent")
    journal = [json.loads(row) for row in (data / "commit_journal.log").read_bytes().splitlines()]
    entry, = [r for r in journal if r["type"] == "PREPARE" and r["epoch_id"] == tip[0]]
    if (entry["planned_state_root"] != tip[1] or int(entry["planned_txid_hi"]) != int(tip[2])
        or journal[-1] != {"type": "ABORT", "commit_id": entry["commit_id"], "reason": "recovery_to_head", "ts": json.loads(parent)["ts"]}):
        raise ValueError("journal did not retire the signed write")
    pending.write_text(json.dumps({**json.loads(saved), "bundle": None}))
    refused(binary, data, env, [], "opening restart body missing")
    pending.write_bytes(saved)

def reopen(binary, data, env, tip, saved, replay):
    epoch = tip[0]
    head = data / "HEAD.json"
    journal = data / "finality"
    pending = journal / "pending_finalized.json"
    previous = None
    for attempt in range(2):
        with running(binary, data, env, f"{data.name}-signed-{attempt}") as receiver:
            api = applied(receiver, data, tip) if attempt == 0 and replay else observed(receiver, tip)
            amounts = rpc(api, "octra_supply", [])
            if (int(amounts["total_supply_raw"]), int(amounts["encrypted_supply_raw"])) != (9000000, 600000):
                raise ValueError(("first block supply differs", amounts))
        current = head.read_bytes()
        committed = journal / f"committed/{epoch}.json"
        if (journal / "committed_finalized.json").read_bytes() != saved:
            raise ValueError("committed certificate or body differs from signed input")
        if json.loads(committed.read_bytes()) != {**json.loads(saved), "bundle": None}:
            raise ValueError("first history proof differs from signed input")
        if (pending.exists() or (data / "recovery_required").exists() or (journal / f"committed/{epoch - 1}.json").exists()
            or previous is not None and current != previous):
            raise ValueError("unexpected journal or reopened HEAD")
        previous = current

def received_cut(binary, writer, worker, reader, package, pins, source, work):
    stores(source, work, ("first-signed", "first-pending"))
    old, data = work / "old", work / "received"
    original = inventory(old)
    data.mkdir(mode = 0o700)
    head = old / "HEAD.json"
    shutil.copyfile(head, data / head.name)
    shutil.copytree(old / "irmin_store", data / "irmin_store")
    pin = json.loads(pins.read_bytes())
    subprocess.run([reader, "--receive-parent", data, package, pin["package_sha256"], pin["opening_set_hash"]],
        cwd = work, check = True, timeout = 30)
    if (data / "HEAD.json").read_bytes() != head.read_bytes():
        raise ValueError("received parent changed")
    journal = data / "finality"
    shutil.copytree(work / "first-signed/finality", journal)
    pending = journal / "pending_finalized.json"
    saved = pending.read_bytes()
    leaf, = (journal / "finality.log").read_text().splitlines()
    signed, parent = json.loads(leaf), json.loads(head.read_bytes())
    tip = parent["epoch_id"] + 1, signed["state_root"], parent["txid_hi"]
    if signed["height"] != tip[0] or int(signed["txid_hi"]) != int(tip[2]):
        raise ValueError("received certificate height or cursor differs")
    spec = json.loads(package.read_bytes())
    env = {"PATH": os.defpath, "OCTRA_CHAIN_ID": spec["chain"], "OCTRA_CONSENSUS_CONFIG_HASH": spec["config"],
        "OCTRA_VALIDATORS": json.loads((work / "voters").read_bytes())["entries"], "OCTRA_PVAC_VERIFY_WORKER": str(worker)}
    ensure_wallet(data / "wallet.json")
    point = "after_chaindata_committed"
    stopped = subprocess.run([writer, "--observer"], env = startup(data, env), cwd = work,
        input = point + "\n", capture_output = True, text = True, timeout = 45)
    if stopped.returncode != 137 or f"event = interrupted_write phase = {point}" not in stopped.stdout + stopped.stderr:
        raise ValueError(("received writer did not reach the cut", stopped.returncode, (stopped.stdout + stopped.stderr)[-1800:]))
    stopped_phase(data, tip[0], point)
    if (data / head.name).read_bytes() != head.read_bytes() or pending.read_bytes() != saved:
        raise ValueError("received write changed the parent or certificate before recovery")
    retired_cut(binary, writer, data, env, head.read_bytes(), tip, saved)
    log = data / "commit_journal.log"
    records = log.read_bytes().splitlines(keepends = True)
    abort = json.loads(records[-1])
    for change in ({"reason": "recovery_before_head"}, {"ts": abort["ts"] + 1}):
        log.write_bytes(b"".join(records[:-1]) + json.dumps({**abort, **change}).encode() + b"\n")
        try:
            refused(binary, data, env, [], "received journal contains commit work")
        except subprocess.TimeoutExpired:
            if json.loads((data / head.name).read_bytes())["state_root"] == tip[1] and (journal / "committed_finalized.json").read_bytes() == saved:
                raise ValueError(("received observer published despite different abort", change)) from None
            raise
    log.write_bytes(b"".join(records))
    reopen(binary, data, env, tip, saved, True)
    if inventory(old) != original:
        raise ValueError("received recovery changed the donor")
    print("event = received_recovery height =", tip[0], "cold_starts = 2 root =", tip[1], "status = passed", flush = True)

if __name__ == "__main__":
    with install_area() as folder:
        work = Path(folder)
        received = sys.argv[1:2] == ["--received"]
        action, args = (received_cut, sys.argv[2:]) if received else (check, sys.argv[1:])
        action(*(Path(arg).resolve(strict = True) for arg in args), work)