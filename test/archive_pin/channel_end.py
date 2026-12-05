# SPDX-License-Identifier: BSD-3-Clause
# Copyright (c) 2023-2026 Octra Labs <dev@octra.org>

from contextlib import contextmanager
import os
from pathlib import Path
import signal
import subprocess
import sys
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "controls/lib"))
import opening_channel as channel
from signer_decision import CHOICE, Step

def member(mode, source, sink, code):
    if mode == "hello":
        os.close(source)
        os.write(sink, bytes(64))
        return code
    os.write(sink, bytes(64))
    if os.read(source, 1) != b"H":
        raise ValueError("missing handshake reply")
    os.close(source)
    row = CHOICE.pack(0, Step.PREVOTE, bytes(32))
    os.write(sink, row[:1] if mode == "short" else row)
    return code

def check(mode, code):
    popen = subprocess.Popen
    calls = []
    def issue(round_id, step, proposal):
        calls.append((round_id, step, proposal))
        if mode == "record":
            raise BrokenPipeError("record refused")
        return bytes(64)
    @contextmanager
    def session(*args, **options):
        with open(os.devnull, "rb") as owner:
            yield lambda hello: b"H" if hello == bytes(64) else b"N", issue, owner.fileno()
    def spawn(args, **options):
        return popen([sys.executable, "-B", __file__, mode, *args[3:5], str(code)], **options)
    with patch.object(channel, "opening_session", session), patch.object(subprocess, "Popen", spawn):
        try:
            result = channel.launch(None, None, Path("."), None)
        except ValueError as error:
            if mode != "short" or str(error) != "incomplete opening vote request":
                raise
        except BrokenPipeError as error:
            if mode != "hello" and (mode != "record" or str(error) != "record refused"):
                raise
        else:
            if mode != "end" or result != code:
                raise ValueError(("incorrect child verdict", mode, result))
    expected = [(0, Step.PREVOTE, bytes(32))] if mode in ("record", "end") else []
    if calls != expected:
        raise ValueError("incorrect decision count")

if __name__ == "__main__":
    if len(sys.argv) > 1:
        sys.exit(member(sys.argv[1], *map(int, sys.argv[2:])))
    signal.alarm(20)
    for mode, code in (("end", 0), ("end", 17), ("record", 0), ("short", 0), ("hello", 0)):
        check(mode, code)
    print("channel end: child status 0/17, record error, short request and handshake checked")