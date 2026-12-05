# SPDX-License-Identifier: BSD-3-Clause
# Copyright (c) 2023-2026 Octra Labs <dev@octra.org>

import fcntl
import os
from pathlib import Path
import signal
import subprocess
import sys
import tempfile
import time

from opening_cut import stopped
from roster_job import run
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from snapshot_observer import node_process

script = Path(__file__).resolve()

def held(path):
    try:
        with path.open("rb") as stream:
            fcntl.flock(stream, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except FileNotFoundError:
        return False
    except BlockingIOError:
        return True
    return False

def until(check, seconds, reason):
    end = time.monotonic() + seconds
    while not check():
        if time.monotonic() >= end:
            raise ValueError(reason)
        time.sleep(0.05)

def child(area, name):
    with (area / name).open("xb") as stream:
        fcntl.flock(stream, fcntl.LOCK_EX)
        if name == "child":
            signal.signal(signal.SIGTERM, signal.SIG_IGN)
        until(lambda: (area / "done").exists(), 25, "test release missing")

def service(area):
    with subprocess.Popen([sys.executable, "-B", script, "child", area]) as worker:
        child(area, "member")
        worker.wait(timeout = 5)

def rehearsal(area, mode):
    command = [sys.executable, "-B", script, "service", area]
    if mode == "cut":
        stopped(command, area / "data", "cut", 30)
    else:
        with node_process(command, {"PATH": os.defpath}, area / "data", 0, "member", shared_group = True):
            until(lambda: (area / "done").exists(), 25, "test release missing")

def check(area, mode):
    command = [sys.executable, "-B", script.with_name("roster_job.py"), script, mode, area]
    both = [area / "member", area / "child"]
    with (area / "other").open("xb") as outside, subprocess.Popen(command) as owner:
        fcntl.flock(outside, fcntl.LOCK_EX)
        try:
            until(lambda: all(map(held, both)), 10, "group did not acquire rehearsal files")
            owner.kill()
            if owner.wait(timeout = 5) != -signal.SIGKILL:
                raise ValueError("rehearsal owner did not stop")
            until(lambda: not any(map(held, both)), 8, "owned processes kept rehearsal files")
            if not held(area / "other"):
                raise ValueError("unrelated lock released")
        finally:
            (area / "done").touch()
            until(lambda: not any(map(held, both)), 5, "test cleanup incomplete")
    print("event = roster_stop mode =", mode, "locks = released")

if __name__ == "__main__":
    if len(sys.argv) == 1:
        for mode in ("node", "cut"):
            with tempfile.TemporaryDirectory(dir = Path.cwd()) as folder:
                check(Path(folder), mode)
        for code in (0, 17):
            if run([sys.executable, "-c", "import sys; sys.exit(" + str(code) + ")"]) != code:
                raise ValueError("rehearsal exit code differs")
    else:
        mode, folder = sys.argv[1:]
        area = Path(folder)
        if mode == "child":
            child(area, mode)
        elif mode == "service":
            service(area)
        else:
            rehearsal(area, mode)