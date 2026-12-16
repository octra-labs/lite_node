# SPDX-License-Identifier: BSD-3-Clause
# Copyright (c) 2023-2026 Octra Labs <dev@octra.org>

import hashlib
import asyncio
import json
import os
from pathlib import Path
import signal
import subprocess
import sys
import time
from unittest.mock import patch

from nacl.signing import SigningKey
from signer_birth import identity, opening_votes, record
from decisions import check
from engines import exchange
from positions import positions
from snapshot_observer import node_process, rpc

def lost_parent(args, path, data, release, pin, next_api, address, head):
    expected = address, head["epoch_id"], head["state_root"], str(head["txid_hi"]), head["irmin_commit"]
    def serving():
        try:
            status = rpc(port, "node_status", [])
        except ConnectionRefusedError:
            return False
        actual = tuple(status[key] for key in ("validator", "head_epoch", "state_root", "txid_hi", "irmin_commit"))
        if actual != expected:
            raise ValueError(("opening validator or parent differs", actual, expected))
        return True
    log = data.parent / "opening-owner.log"
    with log.open("w") as out:
        port = next_api()
        parent = subprocess.Popen(args, cwd = data.parent, env = {"PATH": os.defpath},
            stdin = subprocess.DEVNULL, stdout = out, stderr = subprocess.STDOUT, start_new_session = True)
        try:
            end = time.monotonic() + 30
            while parent.poll() is None and time.monotonic() < end:
                if "event = opening_channel status = attached" in log.read_text() and serving():
                    break
                time.sleep(0.05)
            else:
                raise ValueError("node did not attach before launcher stop")
            parent.kill()
            if parent.wait(timeout = 5) != -signal.SIGKILL or not serving():
                raise ValueError("expected a live node without its launcher")
            try:
                with record("votes", path, data):
                    raise ValueError("signer reopened while its node was alive")
            except BlockingIOError:
                pass
        finally:
            try:
                os.killpg(parent.pid, signal.SIGTERM)
                end = time.monotonic() + 12
                while time.monotonic() < end and "event = node_stop status = closed" not in log.read_text():
                    time.sleep(0.05)
            finally:
                try:
                    os.killpg(parent.pid, signal.SIGKILL)
                except ProcessLookupError:
                    pass
                parent.wait(timeout = 5)
    if "event = node_stop status = closed" not in log.read_text():
        raise ValueError("remaining node did not shut down")
    end = time.monotonic() + 5
    while True:
        try:
            with opening_votes(path, data, release, pin):
                return
        except BlockingIOError:
            if time.monotonic() >= end:
                raise
            time.sleep(0.05)

def daemon(start, release, data, home, pin, next_api):
    script = start.parent / "lib/opening_channel.py"
    def member(i):
        path = home / "signers" / ("service-" + str(i))
        with patch.object(SigningKey, "generate", return_value = SigningKey(bytes([65 + i]) * 32)):
            identity("create", path, data)
        identity("bind", path, data, release, pin)
        return path
    head = (data / "HEAD.json").read_bytes()
    def command(path):
        return [sys.executable, "-IB", script, path, data, release, pin]
    wrong = member(1)
    before = wrong.read_bytes()
    other = subprocess.run(command(wrong), env = {"PATH": os.defpath}, capture_output = True, timeout = 45)
    if other.returncode != 2 or b"opening session inputs differ" not in other.stderr or wrong.read_bytes() != before:
        raise ValueError(("signer accepted another node wallet", other.returncode, other.stderr[-500:]))
    path = member(0)
    before = path.read_bytes()
    with node_process(command(path), {"PATH": os.defpath}, data, next_api(), "signer-attached") as (_, proc, log):
        end = time.monotonic() + 30
        while proc.poll() is None and time.monotonic() < end:
            events = log.read_text()
            if "event = opening_channel status = attached" in events and "vote log bootstrap required" in events:
                break
            time.sleep(0.05)
        else:
            raise ValueError("daemon did not hold its checked opening session")
        repeat = subprocess.run(command(path), env = {"PATH": os.defpath}, capture_output = True, timeout = 5)
        if repeat.returncode != 2 or b"opening session refused:" not in repeat.stderr:
            raise ValueError("second process acquired the live signing record")
    address, _ = identity("public", path, data).split(":")
    lost_parent(command(path), path, data, release, pin, next_api, address, json.loads(head))
    if (path.read_bytes() != before or (data / "HEAD.json").read_bytes() != head
        or list(data.glob("vote_log/*.vote")) or (data / "vote_log/floor").exists()):
        raise ValueError("attaching a signer enabled voting")
    print("event = opening_daemon session = checked second_owner = refused floor = absent", flush = True)

def saved_choice(start, release, data, home, pin, next_api):
    native = home / "first-pending"
    head = (data / "HEAD.json").read_bytes()
    logs = data / "vote_log"
    def command(path):
        return [sys.executable, "-IB", start.parent / "lib/opening_channel.py", path, data, release, pin]
    for name, sample in (("returned-vote", "prevote"), ("nil-signing", "empty-final")):
        path = home / "signers" / name
        saved = path.read_bytes()
        prior, = (native / sample / "vote_log").glob("*.vote")
        target = logs / prior.name
        if list(logs.glob("*.vote")):
            raise ValueError("expected no local opening votes")
        for attempt in range(2):
            with node_process(command(path), {"PATH": os.defpath}, data, next_api(), f"{name}-{attempt}") as (_, proc, log):
                end = time.monotonic() + 30
                while proc.poll() is None and time.monotonic() < end:
                    if "vote log bootstrap required" in log.read_text():
                        break
                    time.sleep(0.05)
                else:
                    raise ValueError("opening restart did not hold voting")
            if (list(logs.glob("*.vote")) != [target] or target.read_bytes() != prior.read_bytes()
                or path.read_bytes() != saved or (data / "HEAD.json").read_bytes() != head
                or (logs / "floor").exists() or list(data.glob("wal/*.pending"))):
                raise ValueError(("recorded opening choice was not restored exactly", sample, attempt))
        target.unlink()
    path = home / "signers/returned-vote"
    saved = path.read_bytes()
    for mode, reason in (("digest", b"opening signer history differs"), ("signature", b"opening vote signature differs")):
        result = subprocess.run([sys.executable, "-IB", Path(__file__).with_name("decisions.py"),
            mode, path, data, release, pin, native], capture_output = True, timeout = 30)
        if (result.returncode != 1 or reason not in result.stdout + result.stderr or list(logs.glob("*.vote"))
            or (logs / "floor").exists() or list(data.glob("wal/*.pending")) or (data / "HEAD.json").read_bytes() != head
            or saved != path.read_bytes()):
            raise ValueError(("opening restart refusal differs", mode, result.returncode, result.stderr[-500:]))
    prior, = (native / "prevote/vote_log").glob("*.vote")
    target = logs / prior.name
    target.write_bytes(prior.read_bytes())
    path = home / "signers/two-votes"
    saved = path.read_bytes()
    try:
        result = subprocess.run(command(path), capture_output = True, timeout = 30)
        if (result.returncode != 2 or b"opening precommit requires its saved proposal" not in result.stderr
            or list(logs.glob("*.vote")) != [target] or target.read_bytes() != prior.read_bytes()
            or path.read_bytes() != saved or (data / "HEAD.json").read_bytes() != head
            or (logs / "floor").exists() or list(data.glob("wal/*.pending"))):
            raise ValueError("restart used a precommit without its proposal")
    finally:
        target.unlink()
    print("event = opening_choice restored = 2 restarts = 4 missing_proposal = refused", flush = True)

def binding(start, release, data, home, pin):
    script = start.parent / "lib" / "signer_birth.py"
    folder = home / "signers"
    folder.mkdir(mode = 0o700)
    path = folder / "member"
    with patch.object(SigningKey, "generate", return_value = SigningKey(bytes([65]) * 32)):
        entry = identity("create", path, data)
    def bind(path, code, why = None, expected = pin):
        run = subprocess.run([sys.executable, "-B", script, "bind", path, data, release, expected],
            capture_output = True, text = True, timeout = 60)
        if (run.returncode != code or run.stdout != (entry + "\n" if code == 0 else "")
            or why is not None and why not in run.stderr):
            raise ValueError(("binding verdict differs", why, run.returncode, run.stderr[-800:]))
    def digest(record):
        return hashlib.sha256(record.read_bytes()).digest()
    other = folder / "other"
    identity("create", other, data)
    unused = digest(other)
    bind(other, 2, "signer is not an opening member")
    if digest(other) != unused:
        raise ValueError("nonmember record changed")
    before = path.read_bytes()
    other_pin = ("1" if pin[0] == "0" else "0") + pin[1:]
    bind(path, 2, "installed and reviewed openings differ", expected = other_pin)
    head = data / "HEAD.json"
    saved = head.read_bytes()
    head.write_bytes(saved + b" ")
    try:
        bind(path, 2, "opening HEAD bytes differ")
    finally:
        head.write_bytes(saved)
    if path.read_bytes() != before:
        raise ValueError("unchecked parent changed signer")
    bind(path, 0)
    assigned = path.read_bytes()
    if assigned != before + b"octra:signer:opening\x00" + bytes.fromhex(pin):
        raise ValueError("wrong opening record")
    bind(path, 0)
    if path.read_bytes() != assigned or identity("public", path, data) != entry:
        raise ValueError("repeat changed signer")
    prior = assigned[:-1] + bytes([assigned[-1] ^ 1])
    path.write_bytes(prior)
    bind(path, 2, "signer is assigned to another opening")
    if path.read_bytes() != prior:
        raise ValueError("other opening overwritten")
    path.write_bytes(assigned[:-1])
    bind(path, 2, "incomplete signer binding")
    if path.read_bytes() != assigned[:-1]:
        raise ValueError("partial opening overwritten")
    path.write_bytes(assigned)
    check(home, path, data, release, pin)
    asyncio.run(exchange(home, data, release, pin, folder))
    positions(home, data, release, pin, folder, start)
    print("event = opening_binding member = verified repeat = unchanged", flush = True)