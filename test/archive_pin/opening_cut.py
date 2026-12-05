# SPDX-License-Identifier: BSD-3-Clause
# Copyright (c) 2023-2026 Octra Labs <dev@octra.org>

from contextlib import contextmanager
from base64 import b64encode
from typing import NamedTuple
from hashlib import sha256
import json
import os
from pathlib import Path
import struct
import subprocess
import sys
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "controls/lib"))
import opening_channel
from signer_birth import opening_session
from signer_decision import Step

class ReplyWithheld(Exception):
    pass

class Decision(NamedTuple):
    round: int
    journal: bytes
    position: bytes
    digest: str
    signature: str
    proposal: bytes
    head: bytes
    votes: list
    pending: Path

@contextmanager
def withheld(*inputs, **options):
    with opening_session(*inputs, **options) as (confirm, issue, owner):
        def decide(round_id, step, pid):
            signature = issue(round_id, step, pid)
            if step == Step.PRECOMMIT and any(pid):
                print("event = withheld_vote signature_sha256 =", sha256(signature).hexdigest(), flush = True)
                print("event = signed_vote public_signature =", b64encode(signature).decode("ascii"), flush = True)
                raise ReplyWithheld
            return signature
        yield confirm, decide, owner

def stopped(command, data, label, seconds):
    log = data.parent / (label + ".log")
    with log.open("wb") as stream:
        with subprocess.Popen(command, stdin = subprocess.DEVNULL, stdout = stream, stderr = subprocess.STDOUT,
            cwd = data.parent, env = {"PATH": os.defpath}) as proc:
            try:
                status = proc.wait(timeout = seconds)
            finally:
                if proc.poll() is None:
                    proc.terminate()
                    try:
                        proc.wait(timeout = 15)
                    except subprocess.TimeoutExpired:
                        proc.kill()
                        proc.wait(timeout = 5)
    return status, log.read_text()

def saved_vote(command, height):
    path, data, release, pin = command[-4:]
    status, output = stopped([sys.executable, "-IB", __file__, path, data, release, pin], data, "withheld", 150)
    if status != 71 or "event = withheld_vote signature_sha256 = " not in output:
        raise ValueError(("opening precommit did not reach the retained decision", status, output[-900:]))
    signature = output.split("event = withheld_vote signature_sha256 = ", 1)[1].splitlines()[0]
    saved = path.read_bytes()
    position = path.with_name(path.name + ".first").read_bytes()
    round_id, kind, pid = struct.unpack(">IB32s", saved[-69:-32])
    prepared = data / "opening_proposal"
    raw = prepared.read_bytes()
    proposal = json.loads(raw)
    head = (data / "HEAD.json").read_bytes()
    votes = sorted(p.read_bytes() for p in (data / "vote_log").glob("*.vote"))
    pending = data / "wal" / f"{height:010d}_{round_id:04d}.pending"
    if (kind != 2 or not any(pid) or position[-32:] != saved[-32:] or proposal["vote_b64"] is not None
        or not proposal["proposal_b64"] or (proposal["epoch_id"], proposal["round"], proposal["proposal_id"])
        != (height, round_id, pid.hex()) or json.loads(head)["epoch_id"] != height - 1
        or not votes or any(sha256(v[-64:]).hexdigest() == signature for v in votes) or pending.exists()):
        raise ValueError("interruption was not between the stored decision and its signed node record")
    encoded = output.split("event = signed_vote public_signature = ", 1)[1].splitlines()[0]
    return Decision(round_id, saved, position, signature, encoded, raw, head, votes, pending)

def interrupt(command, height):
    path, data, _, _ = command[-4:]
    held = saved_vote(command, height)
    proposal = json.loads(held.proposal)
    prepared = data / "opening_proposal"
    restart = ["--resume" if arg == "--first" else arg for arg in command]
    for label, reason in (("absent", "opening precommit requires its saved proposal"),
        ("receipt", "pending bundle bundle receipt_root mismatch")):
        try:
            if label == "absent":
                prepared.unlink()
            else:
                prepared.write_text(json.dumps(dict(proposal, receipts_json = [*proposal["receipts_json"], "{}"])))
            status, output = stopped(restart, data, label, 45)
            if (status == 0 or reason not in output or path.read_bytes() != held.journal
                or path.with_name(path.name + ".first").read_bytes() != held.position
                or sorted(p.read_bytes() for p in (data / "vote_log").glob("*.vote")) != held.votes
                or held.pending.exists() or (data / "vote_log/floor").exists() or (data / "HEAD.json").read_bytes() != held.head):
                raise ValueError(("opening restart accepted different proposal data", label, status, output[-900:]))
        finally:
            prepared.write_bytes(held.proposal)
            prepared.chmod(0o600)
    return held.round, held.journal, held.position, held.digest

if __name__ == "__main__":
    path, data, release, pin = sys.argv[1:]
    try:
        with patch.object(opening_channel, "opening_session", withheld):
            sys.exit(opening_channel.launch(Path(path), Path(data), Path(release), pin, first = True))
    except ReplyWithheld:
        sys.exit(71)