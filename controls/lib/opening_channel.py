# SPDX-License-Identifier: BSD-3-Clause
# Copyright (c) 2023-2026 Octra Labs <dev@octra.org>

import os
from contextlib import ExitStack
from pathlib import Path
import signal
import stat
import subprocess
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent))
from signer_birth import opening_session, opening_votes
from signer_decision import CHOICE, Step

def serve(path, data, release, pin, reader, writer):
    if not all(stat.S_ISFIFO(os.fstat(stream.fileno()).st_mode) for stream in (reader, writer)):
        raise ValueError("opening signer requires pipes")
    with opening_votes(path, data, release, pin) as issue:
        decisions(reader, writer, issue)

def decisions(reader, writer, issue):
    while row := reader.read(CHOICE.size):
        if len(row) != CHOICE.size:
            raise ValueError("incomplete opening vote request")
        round_id, step, proposal = CHOICE.unpack(row)
        if step in (65, 66):
            nonce = reader.read(32)
            if len(nonce) != 32:
                raise ValueError("incomplete opening receipt request")
            reply = issue(round_id, Step(step - 64), proposal, receipt = nonce)
        else:
            reply = issue(round_id, Step(step), proposal)
        try:
            if writer.write(reply) != len(reply):
                raise OSError("incomplete opening vote reply")
            writer.flush()
        except BrokenPipeError:
            return

def launch(path, data, release, pin, *, first = False, resume = False):
    start = Path(__file__).resolve().parents[1] / "start.sh"
    child = None
    received = None
    def stop(number, frame):
        nonlocal received
        received = number
        if child is not None:
            child.send_signal(number)
    def reap():
        if child.poll() is None:
            child.terminate()
            try:
                child.wait(timeout = 10)
            except subprocess.TimeoutExpired:
                child.kill()
                child.wait()
    with ExitStack() as run:
        for number in (signal.SIGTERM, signal.SIGINT):
            run.callback(signal.signal, number, signal.signal(number, stop))
        session = opening_session(path, data, release, pin, first = first, resume = resume)
        confirm, issue, owner = run.enter_context(session)
        with ExitStack() as pipes:
            def pair():
                r, w = os.pipe()
                return pipes.enter_context(os.fdopen(r, "rb")), pipes.enter_context(os.fdopen(w, "wb", buffering = 0))
            source, writer = pair()
            reader, sink = pair()
            ends = source.fileno(), sink.fileno(), owner
            if received is not None:
                return 128 + received
            child = subprocess.Popen(["/bin/sh", start, "--opening-session", *map(str, ends), release],
                stdin = subprocess.DEVNULL, pass_fds = ends, env = {"PATH": os.defpath})
            run.callback(reap)
            source.close()
            sink.close()
            if received is not None:
                child.send_signal(received)
            reply = confirm(reader.read(64))
            writer.write(reply)
            writer.flush()
            if resume and reply[36] in (129, 130):
                writer.write(confirm(reader.read(64)))
                writer.flush()
            decisions(reader, writer, issue)
        code = child.wait()
        return code if code >= 0 else 128 - code

if __name__ == "__main__":
    first = sys.argv[1:2] == ["--first"]
    resume = sys.argv[1:2] == ["--resume"]
    args = sys.argv[2:] if first or resume else sys.argv[1:]
    if len(args) != 4:
        sys.exit("usage: opening_channel.py [--first|--resume] SIGNER DATA RELEASE PACKAGE_SHA256")
    try:
        sys.exit(launch(*map(Path, args[:3]), args[3], first = first, resume = resume))
    except (OSError, ValueError) as error:
        print("opening session refused:", error, file = sys.stderr)
        sys.exit(2)