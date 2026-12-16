# SPDX-License-Identifier: BSD-3-Clause
# Copyright (c) 2023-2026 Octra Labs <dev@octra.org>

import hashlib
import json
import os
from pathlib import Path
import shutil
import signal
import subprocess
import sys
import tarfile
import tempfile
import time

test = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(test))
sys.path.insert(0, str(test.parent / "controls/lib"))
from snapshot_observer import read_head, rpc, running
from roster_start import ports, records
from validator_common import ensure_wallet

def stores(source, target, members = ()):
    allowed = {"old", "opening-start-first", "funded-root", "voters", *members}
    with tarfile.open(source, "r:gz") as packed:
        for item in packed:
            name = Path(item.name)
            if not name.parts or name.parts[0] not in allowed or ".." in name.parts:
                raise ValueError("unexpected test archive path")
            path = target / name
            if item.isdir():
                path.mkdir(mode = 0o700)
            elif item.isfile():
                with packed.extractfile(item) as src, path.open("xb") as dst:
                    shutil.copyfileobj(src, dst)
            else:
                raise ValueError("unexpected test archive entry")

def inventory(data):
    return {p: hashlib.sha256(p.read_bytes()).digest() for p in data.rglob("*") if p.is_file()}

def roster(package, old, first):
    prior = json.loads((old / "finality/committed/10.json").read_bytes())["validator_set"]
    active = json.loads((first / "finality/committed/11.json").read_bytes())["validator_set"]
    if prior == active or package["validators"] != active:
        raise ValueError("opening voters differ from the first certificate")

def observed(instance, expected, mark = "event = observer_mode epoch_production = false"):
    api, proc, log = instance
    end = time.monotonic() + 45
    while proc.poll() is None and time.monotonic() < end:
        events = log.read_text()
        if "startup_state_attestation status = held" in events:
            raise ValueError(("archive head was not attested", events[-2200:]))
        ready = f'startup_state_attested head = {expected[0]} root = {expected[1]}' in events
        actual = read_head(api) if ready and mark in events else None
        if actual is not None:
            if actual != expected:
                raise ValueError(("archive observer head differs", actual, expected))
            return api
        time.sleep(0.05)
    raise ValueError(("archive observer did not reach head", expected, proc.poll(), log.read_text()[-2200:]))

def refused(binary, data, env, args, reason, code = 78):
    before = inventory(data)
    proc = subprocess.run([binary, "--observer", *args], cwd = data.parent, env = startup(data, env),
        capture_output = True, text = True, timeout = 20)
    if proc.returncode != code or reason not in proc.stdout + proc.stderr:
        raise ValueError(("unexpected startup refusal", reason, proc.returncode, (proc.stdout + proc.stderr)[-1800:]))
    if inventory(data) != before:
        raise ValueError("refused startup changed archive files")

def supply(api):
    row = rpc(api, "octra_supply", [])
    if (int(row["total_supply_raw"]), int(row["encrypted_supply_raw"])) != (8999799, 600000):
        raise ValueError(("first payment supply differs", row))

def applied(instance, data, expected):
    api, proc, log = instance
    epoch = expected[0]
    committed = data / f"finality/committed/{epoch}.json"
    pending = data / "finality/pending_finalized.json"
    end = time.monotonic() + 45
    while proc.poll() is None and time.monotonic() < end:
        events = log.read_text()
        if committed.is_file() and not pending.exists() and read_head(api) == expected:
            if (f"stashed_replay_apply epoch = {epoch} source = startup_finality" not in events
                or "event = observer_mode epoch_production = false" not in events):
                raise ValueError("observer did not apply its saved certificate")
            return api
        time.sleep(0.05)
    raise ValueError(("observer did not commit the saved payment", proc.poll(), log.read_text()[-2200:]))

def startup(data, env):
    api, p2p, consensus, peer = ports(4)
    return {**env, "OCTRA_DATA_DIR": data.name, "OCTRA_STATE_SYNC_ENABLE": "1", "OCTRA_API_PORT": str(api),
        "OCTRA_P2P_PORT": str(p2p), "OCTRA_CONSENSUS_PORT": str(consensus), "OCTRA_PEERS": f"127.0.0.1:{peer}",
        "OCTRA_ADVERTISE_ENDPOINT": f"127.0.0.1:{consensus}"}

def cut_recovery(binary, data, env):
    gate = data / "HEAD.json.staged"
    mark = data / "recovery_required"
    def key():
        return mark.stat().st_ino if mark.exists() else None
    prior = key()
    os.mkfifo(gate, 0o600)
    try:
        with (data.parent / "interrupted-recovery.log").open("w") as out:
            proc = subprocess.Popen([binary, "--observer"], env = startup(data, env), cwd = data.parent,
                stdout = out, stderr = subprocess.STDOUT, start_new_session = True)
            try:
                end = time.monotonic() + 30
                while key() == prior and proc.poll() is None and time.monotonic() < end:
                    time.sleep(0.01)
                if key() == prior or proc.poll() is not None:
                    raise ValueError(("restart never entered store recovery", proc.poll(), Path(out.name).read_text()[-2000:]))
            finally:
                if proc.poll() is None:
                    os.killpg(proc.pid, signal.SIGKILL)
                code = proc.wait(timeout = 10)
            if code != -signal.SIGKILL:
                raise ValueError("store recovery was not interrupted")
    finally:
        gate.unlink()

def stopped_phase(data, epoch, point):
    marker = json.loads((data / "epoch_commit_in_progress.json").read_bytes())
    phase = {"after_chaindata_committed": "chaindata_committed", "before_head_write": "irmin_committed",
        "after_head_write": "irmin_committed"}[point]
    if (marker["epoch_id"], marker["phase"]) != (epoch, phase):
        raise ValueError(("durable commit step differs", point, epoch, marker))

def cut_first(binary, interrupted, source, join, env, signed, expected, point):
    data = source.parent / point
    shutil.copytree(source, data)
    def stop(phase, values, args):
        halted = subprocess.run([interrupted, "--observer", *args], cwd = data.parent, env = startup(data, values),
            input = phase + "\n", capture_output = True, text = True, timeout = 45)
        if halted.returncode != 137 or f"event = interrupted_write phase = {phase}" not in halted.stdout + halted.stderr:
            raise ValueError(("write did not stop", phase, halted.returncode, (halted.stdout + halted.stderr)[-1800:]))
    stop(point, join, ["--open-archive"])
    stopped_phase(data, expected[0], point)
    before = point != "after_head_write"
    height = json.loads((data / "HEAD.json").read_bytes())["epoch_id"]
    journal = data / "finality/pending_finalized.json"
    record = json.loads(journal.read_bytes())
    if (height != (10 if before else 11) or record["finalize"] != signed["finality"]["finalize"]
        or record["bundle"]["tx_hashes"] != signed["tx_hashes"] or record["bundle"]["txs"] != [json.loads(tx) for tx in signed["txs_json"]]
        or record["bundle"]["receipts_json"] != signed["receipts_json"]):
        raise ValueError(("first write did not stop on the certified payment", point, height))
    if before:
        head = data / "HEAD.json"
        parent, pending = head.read_bytes(), journal.read_bytes()
        head.write_bytes(parent + b" ")
        refused(binary, data, env, [], "opening HEAD bytes differ")
        head.write_bytes(parent)
        journal.write_text(json.dumps({**record, "bundle": None}))
        refused(binary, data, env, [], "opening restart body missing")
        journal.write_bytes(pending)
        history = data / "finality/finality.log"
        saved = history.read_bytes()
        rows = saved.splitlines(keepends = True)
        if len(rows) < 2 or [json.loads(line)["height"] for line in rows[-2:]] != [10, 11]:
            raise ValueError(("unexpected archived finality order", [json.loads(line)["height"] for line in rows]))
        history.write_bytes(b"".join([*rows, rows[-1]]))
        refused(binary, data, env, [], "opening parent finality height differs")
        history.write_bytes(saved)
        if point == "after_chaindata_committed":
            wal, = (data / "wal").glob("*.wal")
            raw = wal.read_bytes()
            entry = json.loads(raw)
            wal.write_text(json.dumps({**entry, "tx_count": entry["tx_count"] + 1}))
            refused(binary, data, env, [], "opening restart staged certificate differs")
            wal.write_text(json.dumps({**entry, "post_state_root": "0" * 64}))
            refused(binary, data, env, [], "committed index chain differs from folded HEAD root")
            wal.write_bytes(raw)
            stop("after_opening_cut", env, [])
        else:
            cut_recovery(binary, data, env)
        if head.read_bytes() != parent or journal.read_bytes() != pending or (data / "finality/committed/11.json").exists():
            raise ValueError("interrupted recovery published the first block")
    for attempt in range(2):
        with running(binary, data, env, point + str(attempt)) as receiver:
            api = applied(receiver, data, expected) if point == "after_chaindata_committed" and attempt == 0 else observed(receiver, expected)
            supply(api)
            if records(api, 11, 1) != [signed]:
                raise ValueError("first write recovery changed the signed payment")
        if journal.exists() or not (data / "finality/committed/11.json").is_file():
            raise ValueError("first write recovery left an unfinished certificate")
    print("event = first_process_restart point =", point, "height = 11 starts = 2", flush = True)

def check(binary, plain, worker, package, pins, source, embed, inspector, interrupted, prior, work):
    stores(source, work)
    spec = json.loads(package.read_bytes())
    historical = json.loads(spec["head"])
    env = {"OCTRA_CHAIN_ID": spec["chain"], "PATH": os.defpath}
    def run(args, code, wanted, values = None):
        proc = subprocess.run(args, env = env if values is None else values, cwd = work, capture_output = True, text = True, timeout = 30)
        if proc.returncode != code or wanted not in (proc.stdout + proc.stderr).splitlines():
            raise ValueError((args[0], code, wanted, proc.returncode, proc.stdout, proc.stderr))
    data = work / "old"
    next_dir = work / "opening-start-first"
    roster(spec, data, next_dir)
    shutil.copyfile(package, data / "opening.json")
    shutil.copyfile(pins, data / "opening_pins.json")
    before = inventory(data)
    pin = json.loads(pins.read_bytes())["package_sha256"]
    run([inspector, "--window", data / "opening.json", pin, "0", "1"], 2,
        f"event = reward_window status = no_window room_ms = -68001 sha256 = {pin} error_ms = 0 delay_ms = 1")
    actual = (work / "funded-root").read_text()
    line = f'event = archive_check status = checked height = 10 epoch = 11 parent = {historical["state_root"]} funded = {actual}'
    run([binary, "--check-archive", data], 0, line)
    previous = json.loads(prior.read_bytes())
    saved = json.loads((data / "finality/committed_finalized.json").read_bytes())
    if saved["validator_set"] != previous["validator_set"]:
        raise ValueError("checkpoint signer set differs")
    run([plain, "--check-archive", data, package, pin, previous["signers"]], 2,
        'event = archive_check status = refused reason = "Failure(\\"opening parent signer set differs\\")"')
    voters = json.loads((work / "voters").read_bytes())
    entries = voters["entries"].split(",")
    run([binary, "--check-archive", data], 0, line, {**env, "OCTRA_VALIDATORS": ",".join(reversed(entries))})
    for raw, reason in [(",".join(entries[:-1]), "snapshot signer list differs from release"), ("", "invalid signer entry")]:
        run([binary, "--check-archive", data], 2, f'event = archive_check status = refused reason = "Failure(\\"{reason}\\")"',
            {**env, "OCTRA_VALIDATORS": raw})
    run([plain, "--check-archive", data], 2, 'event = archive_check status = refused reason = "Failure(\\"mainnet rule plan missing\\")"')
    if before != inventory(data):
        raise ValueError("installed inspection changed the archive")
    bad = work / "other.json"
    bad.write_bytes(package.read_bytes() + b" ")
    run([sys.executable, "-B", embed, bad, pins], 1, "opening file digest differs")
    run([sys.executable, "-B", embed, package], 1, "opening funding has no release pins")
    bad.write_text('{"package_sha256":"x"}')
    run([sys.executable, "-B", embed, package, bad], 1, "opening pin fields differ")
    saved = (next_dir / "HEAD.json").read_bytes()
    head = json.loads(saved)
    expected = 11, head["state_root"], head["txid_hi"]
    ensure_wallet(next_dir / "wallet.json")
    env.update({"OCTRA_VALIDATORS": voters["entries"], "OCTRA_CONSENSUS_CONFIG_HASH": spec["config"],
        "OCTRA_PVAC_VERIFY_WORKER": str(worker)})
    ensure_wallet(data / "wallet.json")
    prior = (data / "HEAD.json").read_bytes()
    refused(binary, data, env, [], "ordinary restart requires HEAD after the transition anchor")
    for field in ["OCTRA_SKIP_RECOVERY", "OCTRA_SKIP_INDEX_MATCH"]:
        refused(binary, data, {**env, field: "1"}, ["--open-archive"], "mainnet rejects " + field, code = 1)
    refused(binary, data, {**env, "OCTRA_CHAOS_KILL_AT": "before_head_write"}, ["--open-archive"], "mainnet rejects OCTRA_CHAOS_KILL_AT", code = 1)
    recovery = data / "recovery"
    recovery.mkdir(exist_ok = True)
    for name, cause in [("sync_need.json", "root"), ("sync_conflict.json", "conflict")]:
        notice = recovery / name
        raw = {"schema": "octra_sync_need_v2", "chain_id": spec["chain"], "cause": cause, "epoch": 11, "head": 10, "target": None}
        with notice.open("x") as out:
            json.dump(raw, out)
        marked = inventory(data)
        run([binary, "--check-archive", data], 2, 'event = archive_check status = refused reason = "Failure(\\"opening requires completed sync recovery\\")"')
        refused(binary, data, env, ["--open-archive"], "opening requires completed sync recovery")
        if inventory(data) != marked:
            raise ValueError("archive check consumed the sync recovery record")
        notice.unlink()
    with running(binary, data, env, "writer-parent", archive = True) as receiver:
        observed(receiver, (10, historical["state_root"], historical["txid_hi"]))
        if "event = history_strict_verify status = clean" not in receiver[2].read_text():
            raise ValueError("archive history index was not verified")
    if (data / "HEAD.json").read_bytes() != prior or (data / "finality/committed/11.json").exists():
        raise ValueError("startup published the opening before a certified payment")
    refused(binary, next_dir, env, ["--open-archive"], "opening HEAD bytes differ")
    with running(binary, next_dir, env, "funded-restart") as source_node:
        api = observed(source_node, expected)
        proof = rpc(api, "octra_validatorSetProof", [])
        if proof["chain_id"] != spec["chain"] or proof["validator_set_hash"] != voters["digest"]:
            raise ValueError("restarted voting set differs from the assigned set")
        supply(api)
        signed, = records(api, 11, 1)
        tx, = map(json.loads, signed["txs_json"])
        if (int(tx["amount"]), int(tx["ou"]), len(signed["tx_hashes"])) != (13, 1001, 1) or not tx["signature"]:
            raise ValueError("archive payment input differs")
        join = {**env, "OCTRA_JOIN_RPC": f"http://127.0.0.1:{api}"}
        for point in ("after_head_write", "before_head_write", "after_chaindata_committed"):
            cut_first(binary, interrupted, data, join, env, signed, expected, point)
        with running(binary, data, join, "first-writer", archive = True) as receiver:
            if records(observed(receiver, expected), 11, 1) != [signed]:
                raise ValueError("archive join payment body differs")
            marker = json.loads((data / "ready_to_vote.json").read_bytes())
            if (marker["catchup_records_verified"], marker["state_root"]) != (1, expected[1]):
                raise ValueError("archive join did not verify the signed payment")
    for name in ("epoch_id", "state_root", "txid_hi", "ledger_state_root", "epoch_index_root"):
        if json.loads((data / "HEAD.json").read_bytes())[name] != head[name]:
            raise ValueError(("archive payment differs", name))
    committed = "finality/committed/11.json"
    if json.loads((data / committed).read_bytes()) != json.loads((next_dir / committed).read_bytes()):
        raise ValueError("first payment certificate differs after catchup")
    with running(binary, data, env, "writer-restart") as receiver:
        api = observed(receiver, expected)
        supply(api)
        if records(api, 11, 1) != [signed]:
            raise ValueError("archived payment body differs after restart")
    if (next_dir / "HEAD.json").read_bytes() != saved:
        raise ValueError("funded restart changed committed HEAD")
    print("event = installed_archive height = 10 restarted = 11 encrypted = 600000")

if __name__ == "__main__":
    with tempfile.TemporaryDirectory(dir = Path.cwd()) as folder:
        work = Path(folder) / ".keys"
        work.mkdir(mode = 0o700)
        check(*(Path(arg).resolve(strict = True) for arg in sys.argv[1:]), work)