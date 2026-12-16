# SPDX-License-Identifier: BSD-3-Clause
# Copyright (c) 2023-2026 Octra Labs <dev@octra.org>

from contextlib import ExitStack
import json
import os
from pathlib import Path
import shutil
import socket
import subprocess
import time

def head(path):
    return json.loads((path / "HEAD.json").read_bytes())

def launch(group, node, path, env, name, close, phase = None):
    log = path.parent / (name + ".log")
    out = group.enter_context(log.open("w"))
    proc = subprocess.Popen([node], cwd = path.parent, env = env, stdin = subprocess.DEVNULL if phase is None else subprocess.PIPE,
        stdout = out, stderr = subprocess.STDOUT, start_new_session = True)
    group.callback(close, proc)
    if phase is not None:
        with proc.stdin as pipe:
            pipe.write(phase.encode() + b"\n")
    return proc, log

def check_reopen(node, plans, records, close, root, inspect, release):
    with ExitStack() as group:
        idle = group.enter_context(socket.socket())
        idle.bind(("127.0.0.1", 0))
        peer = "127.0.0.1:" + str(idle.getsockname()[1])
        starts = []
        for index, (path, env, _) in enumerate(plans):
            release(index)
            starts.append(launch(group, node, path, {**env, "OCTRA_PEERS": peer}, "seed", close))
        end = time.monotonic() + 90
        for (path, _, _), (proc, log) in zip(plans, starts, strict = True):
            while "vote_floor_seeded head = 13" not in log.read_text():
                if proc.poll() is not None or time.monotonic() >= end:
                    raise ValueError(("voter did not seed its journal", proc.poll(), log.read_text()[-2500:]))
                time.sleep(0.05)
            if head(path)["state_root"] != root or head(path)["epoch_id"] != 13:
                raise ValueError("voter did not reach the common signed parent")
    with ExitStack() as group:
        step = Path(os.environ["OCTRA_TEST_COMMIT_STEP"]).resolve(strict = True)
        path, env, api = plans[3]
        target = launch(group, step, path, env, "commit", close, "after_head_write")
        for peer_path, peer_env, _ in plans[:2]:
            launch(group, node, peer_path, peer_env, "commit", close)
        saved, point = interrupted(path, target, root, plans[0][2], records)
        peer_path, peer_env, peer_api = plans[2]
        peer, log = launch(group, node, peer_path, peer_env, "commit", close)
        end = time.monotonic() + 30
        while time.monotonic() < end and peer.poll() is None:
            try:
                rows = records(peer_api, 14, 1)
            except ConnectionRefusedError:
                rows = []
            if rows:
                if len(rows) != 1 or rows[0]["prev_state_root"] != root or not matches(rows[0], point, saved):
                    raise ValueError("fourth copy of certified block differs")
                break
            time.sleep(0.05)
        else:
            raise ValueError(("peer did not publish certified block", peer.poll(), log.read_text()[-1200:]))
    restart = {k: v for k, v in env.items() if k != "OCTRA_JOIN_RPC"}
    with socket.socket() as idle:
        idle.bind(("127.0.0.1", 0))
        restart["OCTRA_PEERS"] = "127.0.0.1:" + str(idle.getsockname()[1])
        reopen(node, path, restart, api, records, close, root, inspect, saved, point)

def interrupted(path, started, root, peer, records):
    proc, log = started
    proc.wait(timeout = 80)
    text = log.read_text()
    if proc.returncode != 137 or "event = interrupted_write phase = after_head_write" not in text or "event = precommit_signed chain = octra-mainnet epoch = 14 " not in text:
        raise ValueError(("validator did not reach the commit step", proc.returncode, text[-2400:]))
    point = head(path)
    if point["epoch_id"] != 14 or point["state_root"] == root:
        raise ValueError(("unexpected stop height or root", point["epoch_id"], point["state_root"]))
    journal = path / "finality"
    pending = journal / "pending_finalized.json"
    saved = json.loads(pending.read_bytes())
    parent = json.loads((journal / "committed_finalized.json").read_bytes())
    if not saved["bundle"] or parent["finalize"] == saved["finalize"] or (journal / "committed" / "14.json").exists():
        raise ValueError("stop did not precede certificate publication")
    until = time.monotonic() + 30
    while True:
        rows = records(peer, 14, 1)
        if rows:
            break
        if time.monotonic() >= until:
            raise ValueError("peer did not serve height 14")
        time.sleep(0.05)
    if len(rows) != 1 or rows[0]["prev_state_root"] != root or not matches(rows[0], point, saved):
        raise ValueError("peer certificate or parent differs")
    return saved, point

def matches(row, point, saved):
    body = saved["bundle"]
    return (int(row["epoch_id"]) == point["epoch_id"] and row["state_root"] == point["state_root"]
        and row["tx_hashes"] == body["tx_hashes"] and row["receipts_json"] == body["receipts_json"]
        and row["finality"] and row["finality"]["validator_set"] == saved["validator_set"])

def votes(data):
    return {p.name: p.read_bytes() for p in (data / "vote_log").glob("*.vote")}

def promoted(data, saved):
    journal = data / "finality"
    current = journal / "committed_finalized.json"
    archive = journal / "committed" / "14.json"
    if (journal / "pending_finalized.json").exists() or not archive.is_file() or json.loads(current.read_bytes()) != saved:
        raise ValueError("signed head record was not published")
    archived = json.loads(archive.read_bytes())
    if any(archived[field] != saved[field] for field in ("schema", "finalize", "validator_set")):
        raise ValueError("archived certificate differs")

def reopen(node, path, env, api, records, close, root, inspect, saved, point):
    if shutil.disk_usage(path).free < 12 * 1024 ** 3:
        raise ValueError("local disk reserve reached")
    for name in ("intact", "missing", "changed", "previous"):
        data = path.parent.parent / ("reopen-" + name) / path.name
        shutil.copytree(path, data, ignore = lambda folder, names: [
            name for name in names if Path(folder) == path / "control" and name == "sync.sock" and (Path(folder) / name).is_socket()])
        if name != "intact":
            record = data / "finality" / "pending_finalized.json"
            if name == "missing":
                record.rename(data.parent / "removed.json")
            elif name == "changed":
                record.write_text(json.dumps({**saved, "finalize": "AA=="}))
            else:
                prior = record.parent / "committed_finalized.json"
                shutil.copyfile(prior, record)
        before = votes(data)
        log = data.parent / ("boot-" + name + ".log")
        with log.open("w") as out:
            started = subprocess.Popen([node], cwd = data.parent, env = env, stdin = subprocess.DEVNULL,
                stdout = out, stderr = subprocess.STDOUT, start_new_session = True)
            try:
                wait_reopen(started, log, api, records, data, point, saved, name)
            finally:
                close(started)
        if head(data) != point:
            raise ValueError("restart changed the committed head")
        if name != "intact" and votes(data) != before:
            raise ValueError("refused restart signed a vote")
        check = subprocess.run([inspect, "--reopen-head", data, root], capture_output = True, text = True, timeout = 30)
        if name == "intact":
            promoted(data, saved)
            if check.returncode != 0 or "epoch = 14 proposal = " not in check.stdout or point["state_root"] not in check.stdout:
                raise ValueError(("cold certificate differs", check.stdout, check.stderr[-1600:]))
        elif check.returncode == 0 or "pace certificate missing" not in check.stderr:
            raise ValueError(("cold reader accepted missing proof", name, check.returncode, check.stderr[-1600:]))
        print("case = head_reopen state =", name, "height = 14 root =", point["state_root"], flush = True)

def wait_reopen(proc, log, api, records, data, point, saved, name):
    end = time.monotonic() + 40
    while time.monotonic() < end:
        text = log.read_text()
        status = proc.poll()
        if name == "intact" and "action = commit_applied epoch = 14" in text:
            promoted(data, saved)
        if name == "intact" and "event = startup_state_attested head = 14 " in text:
            try:
                rows = records(api, 14, 1)
            except ConnectionRefusedError:
                rows = []
            if rows:
                proof = rows[0]["finality"]
                if len(rows) != 1 or not matches(rows[0], point, saved) or proof["finalize"] != saved["finalize"]:
                    raise ValueError("restored certificate differs from signed record")
                return
        if name != "intact" and status == 1 and "event = consensus_start role = validator" not in text:
            reason = "validator source journal is invalid:" if name == "changed" else "validator source floor differs from durable head"
            if "event = p2p_start_refused reason = " + reason in text:
                print("case = refused_start state =", name, "exit =", status, flush = True)
                return
        if status is not None:
            break
        time.sleep(0.05)
    raise ValueError(("restart result differs", name, proc.poll(), log.read_text()[-4000:]))