# SPDX-License-Identifier: BSD-3-Clause
# Copyright (c) 2023-2026 Octra Labs <dev@octra.org>

import base64
from hashlib import sha256
import json
import subprocess
import sys
from unittest.mock import patch

from nacl.signing import SigningKey
from check import inventory
from signer_birth import identity, opening_votes
from signer_decision import Step

def public_history(start, store, release, pin, member, other, meta, early):
    wallet = store / "wallet.json"
    held = store.parent / "held-wallet.json"
    floor = store / "vote_log/floor"
    if held.exists() or floor.exists():
        raise ValueError("expected an unused wallet location and no floor")
    epoch = meta["epoch_id"]
    pub = base64.b64decode(member.split(":")[1], validate = True)
    digest = sha256(b"octra:signer:decisions\x00" + pub + bytes.fromhex(pin)).digest()
    for phase in (1, 2):
        digest = sha256(digest + meta["round"].to_bytes(4, "big") + bytes([phase])
            + bytes.fromhex(meta["proposal_id"])).digest()
    answer = f"{pin} {epoch} {digest.hex()}\n".encode()
    def inspect(entry, code, reason = b""):
        before = inventory(store)
        run = subprocess.run(["sh", start, "--opening-member", store, entry, release],
            capture_output = True, timeout = 30)
        if (run.returncode != code or run.stdout != (answer if code == 0 else b"")
            or reason not in run.stderr or inventory(store) != before):
            raise ValueError(("public opening inspection differs", code, run.returncode, run.stderr[-400:]))
    saved = early.read_bytes()
    wallet.rename(held)
    try:
        inspect(member, 0)
        inspect(other, 2, b"signer does not own opening votes")
        early.write_bytes(saved[:-1] + bytes([saved[-1] ^ 1]))
        inspect(member, 2, b"opening vote signature differs")
        early.write_bytes(saved)
        floor.write_text(str(epoch - 1) + "\n")
        inspect(member, 2, b"opening signer requires independent vote history")
    finally:
        floor.unlink(missing_ok = True)
        early.write_bytes(saved)
        held.replace(wallet)
    print("event = public_opening wallet = absent signed_rows = 2 history = checked", flush = True)

def positions(home, store, release, pin, folder, start):
    native = home / "first-pending"
    prior, = (native / "prevote/vote_log").glob("*.vote")
    final, = (native / "vote_log").glob("*.vote")
    pending, = (native / "wal").glob("*.pending")
    record = json.loads(pending.read_bytes())
    slot = record["round"]
    pid = bytes.fromhex(record["proposal_id"])
    def new(name, n = 0, assign = True):
        path = folder / name
        with patch.object(SigningKey, "generate", return_value = SigningKey(bytes([65 + n]) * 32)):
            entry = identity("create", path, store)
        if assign:
            identity("bind", path, store, release, pin)
        return path, entry
    fresh, _ = new("empty-signing")
    empty, _ = new("nil-signing")
    unused, _ = new("unassigned-signing", assign = False)
    moved, _ = new("two-votes")
    changed, _ = new("different-choice")
    cut, _ = new("returned-vote")
    _, other = new("separate-member", 1)
    def session(path):
        return opening_votes(path, store, release, pin)
    def repeat(path, kind, saved):
        before = path.read_bytes()
        with session(path) as issue:
            if issue(slot, kind, pid) != saved.read_bytes()[-64:]:
                raise ValueError("replayed signature differs from native vote")
        if path.read_bytes() != before:
            raise ValueError("replay appended another decision")
    def denied(path, label, bind = False):
        before = path.read_bytes()
        try:
            if bind:
                identity("bind", path, store, release, pin)
            else:
                with session(path):
                    pass
        except ValueError as error:
            if str(error) != "opening vote histories differ":
                raise
        else:
            raise ValueError("unchecked opening history: " + label)
        if path.read_bytes() != before:
            raise ValueError("refusal changed signer history")
    with session(moved) as issue:
        for step, source in ((Step.PREVOTE, prior), (Step.PRECOMMIT, final)):
            if issue(slot, step, pid) != source.read_bytes()[-64:]:
                raise ValueError("signer and recorded votes differ")
    with session(changed) as issue:
        issue(slot, Step.PREVOTE, bytes(32))
    with session(empty) as issue:
        issue(slot, Step.PRECOMMIT, bytes(32))
    child = subprocess.run([sys.executable, "-B", str(start.parents[1] / "test/archive_pin/decisions.py"),
        "returned", cut, store, release, pin, native], capture_output = True, timeout = 60)
    if child.returncode != 73 or child.stdout:
        raise ValueError(("first signature was not interrupted", child.returncode, child.stderr[-800:]))
    repeat(cut, Step.PREVOTE, prior)
    denied(moved, "two missing votes")
    logs = store / "vote_log"
    logs.mkdir(exist_ok = True)
    wal = store / "wal"
    wal.mkdir(exist_ok = True)
    early, late, body = logs / prior.name, logs / final.name, wal / pending.name
    if any(p.exists() for p in (early, late, body)):
        raise ValueError("expected empty opening vote files")
    early.write_bytes(prior.read_bytes())
    repeat(cut, Step.PREVOTE, prior)
    repeat(moved, Step.PRECOMMIT, final)
    denied(fresh, "node ahead")
    denied(unused, "unassigned with node votes", bind = True)
    denied(changed, "different decision at same position")
    result = subprocess.run(["sh", start, "--opening-member", store, other, release],
        capture_output = True, timeout = 60)
    if result.returncode != 2 or result.stdout or b"signer does not own opening votes" not in result.stderr:
        raise ValueError("another member used recorded votes")
    late.write_bytes(final.read_bytes())
    body.write_bytes(pending.read_bytes())
    repeat(moved, Step.PRECOMMIT, final)
    public_history(start, store, release, pin, identity("public", moved, store), other, record, early)
    early.unlink()
    denied(moved, "missing previous phase")
    if late.read_bytes() != final.read_bytes() or body.read_bytes() != pending.read_bytes():
        raise ValueError("opening inspection changed pending vote")
    late.unlink()
    body.unlink()
    print("event = opening_histories exact = checked interrupted = replayed divergent = refused", flush = True)