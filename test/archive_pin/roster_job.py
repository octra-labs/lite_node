# SPDX-License-Identifier: BSD-3-Clause
# Copyright (c) 2023-2026 Octra Labs <dev@octra.org>

import os
from pathlib import Path
import select
import signal
import subprocess
import sys
import time

def group():
    mask = signal.pthread_sigmask(signal.SIG_BLOCK, [signal.SIGTERM])
    try:
        return subprocess.Popen([sys.executable, "-ISc", "import sys; sys.stdin.buffer.read()"],
            stdin = subprocess.PIPE, process_group = 0)
    finally:
        signal.pthread_sigmask(signal.SIG_SETMASK, mask)

def watch(reader, command):
    if os.getsid(0) != os.getpid() or os.getpgrp() != os.getpid():
        raise ValueError("private rehearsal session required")
    if select.select([reader], [], [], 0)[0]:
        return 2
    with group() as anchor:
        child = None
        try:
            child = subprocess.Popen(command, process_group = anchor.pid)
            while child.poll() is None:
                if select.select([reader], [], [], 0.1)[0]:
                    return 2
            code = child.returncode
        finally:
            try:
                os.killpg(anchor.pid, signal.SIGTERM)
                time.sleep(3)
            finally:
                os.killpg(anchor.pid, signal.SIGKILL)
                if child is not None:
                    child.wait()
    return code if code >= 0 else 128 - code

def run(command):
    reader, writer = os.pipe()
    try:
        with os.fdopen(reader, "rb", buffering = 0) as lease:
            owner = subprocess.Popen([sys.executable, "-IB", Path(__file__).resolve(), "--watch",
                str(reader), *command], pass_fds = (lease.fileno(),), start_new_session = True)
        try:
            return owner.wait()
        except BaseException:
            os.close(writer)
            writer = -1
            owner.wait()
            raise
    finally:
        if writer >= 0:
            os.close(writer)

if __name__ == "__main__":
    if sys.argv[1:2] == ["--watch"]:
        sys.exit(watch(int(sys.argv[2]), sys.argv[3:]))
    sys.exit(run([sys.executable, "-B", *sys.argv[1:]]))