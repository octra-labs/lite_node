# SPDX-License-Identifier: BSD-3-Clause
# Copyright (c) 2023-2026 Octra Labs <dev@octra.org>

import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
from contextlib import contextmanager
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "controls/lib"))
from nacl.signing import SigningKey
import opening_channel
from signer_birth import identity, opening_session, opening_votes
from signer_decision import Step

def changed_reply(mode, path, data, release, pin):
    @contextmanager
    def changed(*inputs, **options):
        with opening_session(*inputs, **options) as (confirm, issue, owner):
            def reply(request):
                raw = confirm(request)
                body = bytearray(raw[:-64])
                offset = {"digest": 0, "signature": -1}[mode]
                body[offset] ^= 1
                key = SigningKey(bytes([65]) * 32)
                proof = key.sign(hashlib.sha256(b"octra:opening:history\x00" + request + body).digest()).signature
                return bytes(body) + proof
            yield reply, issue, owner
    with patch.object(opening_channel, "opening_session", changed):
        return opening_channel.launch(path, data, release, pin)

def attempt(mode, path, data, release, pin, native):
    def signature(folder):
        row, = folder.glob("*.vote")
        return row.read_bytes()[-64:]
    record, = (native / "wal").glob("*.pending")
    pending = json.loads(record.read_bytes())
    proposal = bytes.fromhex(pending["proposal_id"])
    round_id = pending["round"]
    first = signature(native / "prevote" / "vote_log")
    second = signature(native / "vote_log")
    def require(ok, reason):
        if not ok:
            raise ValueError(reason)
    def refused(run, why):
        with patch.object(SigningKey, "sign", side_effect = AssertionError("refused vote reached key")):
            try:
                run()
            except ValueError as error:
                require(str(error) == why, "unexpected vote refusal: " + str(error))
                return
            raise ValueError("opening decision unexpectedly signed")
    with opening_votes(path, data, release, pin) as issue:
        prevote = lambda: issue(round_id, Step.PREVOTE, proposal)
        precommit = lambda: issue(round_id, Step.PRECOMMIT, proposal)
        if mode == "sync":
            with patch.object(os, "fsync", side_effect = OSError("write not synced")), patch.object(
                SigningKey, "sign", side_effect = AssertionError("unsynced vote reached key")):
                try:
                    prevote()
                except OSError as error:
                    require(str(error) == "write not synced", "unexpected sync error")
                else:
                    raise ValueError("failed sync returned a signature")
            refused(prevote, "signer session closed")
        elif mode == "cut":
            with patch.object(SigningKey, "sign", side_effect = lambda _: os._exit(71)):
                prevote()
        elif mode == "returned":
            require(prevote() == first, "interrupted prevote differs from engine")
            os._exit(73)
        elif mode == "recover":
            before = hashlib.sha256(path.read_bytes()).digest()
            require(prevote() == first, "reopened prevote differs from engine")
            require(hashlib.sha256(path.read_bytes()).digest() == before, "recovery appended a missing decision")
            refused(lambda: issue(round_id, Step.PREVOTE, bytes(32)), "opening vote conflicts with saved position")
            refused(precommit, "new vote requires restored consensus state")
            require(hashlib.sha256(path.read_bytes()).digest() == before, "recovery changed signer record")
        elif mode == "both":
            require(prevote() == first, "opening prevote differs from engine")
            refused(lambda: issue(round_id, Step.PREVOTE, bytes(32)), "opening vote conflicts with saved position")
            require(precommit() == second, "opening precommit differs from engine")
            require(precommit() == second, "repeated precommit differs")
            refused(prevote, "opening vote conflicts with saved position")
        else:
            raise ValueError("unexpected decision case")
    refused(prevote, "signer session closed")

def check(home, path, data, release, pin):
    native = home / "first-pending"
    def run(mode, path, code):
        result = subprocess.run([sys.executable, "-B", __file__, mode, path, data, release, pin, native],
            stdin = subprocess.DEVNULL, capture_output = True, text = True, timeout = 60)
        if result.returncode != code or result.stdout:
            raise ValueError(("opening decision verdict differs", mode, result.returncode, result.stderr[-900:]))
    run("both", path, 0)
    for mode in ("cut", "sync"):
        member = path.with_name(mode)
        with patch.object(SigningKey, "generate", return_value = SigningKey(bytes([65]) * 32)):
            identity("create", member, data)
        identity("bind", member, data, release, pin)
        run(mode, member, 71 if mode == "cut" else 0)
        run("recover", member, 0)
    damaged = path.read_bytes()
    with path.open("r+b") as stream:
        stream.seek(-1, os.SEEK_END)
        stream.write(bytes([damaged[-1] ^ 1]))
    try:
        identity("public", path, data)
    except ValueError as error:
        if str(error) != "signer decision history differs":
            raise
    else:
        raise ValueError("damaged decision accepted")
    print("event = opening_decisions native_votes = 2 restart = checked refused_before_key = true", flush = True)

if __name__ == "__main__":
    mode, path, data, release, pin, native = sys.argv[1:]
    if mode in ("digest", "signature"):
        sys.exit(changed_reply(mode, Path(path), Path(data), Path(release), pin))
    attempt(mode, Path(path), Path(data), Path(release), pin, Path(native))