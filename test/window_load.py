# SPDX-License-Identifier: BSD-3-Clause
# Copyright (c) 2023-2026 Octra Labs <dev@octra.org>

import asyncio
from contextlib import asynccontextmanager, suppress
import hashlib
import json
import os
from pathlib import Path
import re
import signal
import sys

sample = re.compile(r"event = window_sample tx = ([0-9a-f]{64}) first_ns = (\d+) close_ns = (\d+)"
    + r" clock_ns = (\d+) send_ns = (\d+) stage_ns = (\d+) applied_ns = (\d+)")
receipt = re.compile(r"event = window_receipt tx = ([0-9a-f]{64}) root = ([0-9a-f]+)")
paid = re.compile(r"event = window_paid root = ([0-9a-f]+) at_ns = (\d+)")
proof = re.compile(r"event = proof_sample phase = (first|last) child = (\d+) at_ns = (\d+)")

def read_run(out):
    lines = out.decode().splitlines()
    marks = {}
    records = {}
    finishes = []
    for line in lines:
        if match := sample.fullmatch(line):
            tx, *stamps = match.groups()
            stamps = list(map(int, stamps))
            if tx in marks or stamps[0] <= 0 or stamps != sorted(stamps):
                raise ValueError("window measurement order differs")
            marks[tx] = stamps
        elif match := receipt.fullmatch(line):
            tx, root = match.groups()
            if tx in records:
                raise ValueError("recorded mark repeated")
            records[tx] = root
        elif match := paid.fullmatch(line):
            finishes.append((match[1], int(match[2])))
    if len(marks) != 3 or marks.keys() != records.keys():
        raise ValueError("window measurements do not match cold records")
    if len(finishes) != 1 or set(records.values()) != {finishes[0][0]}:
        raise ValueError("window payment root differs")
    if len({(row[0], row[1], row[5]) for row in marks.values()}) != 1 or finishes[0][1] < max(row[5] for row in marks.values()):
        raise ValueError("window commit times differ")
    if lines.count("event = first_payout epoch = 15 weight = 280000 issuance = 70000 fees = 4536 supply = 9140656") != 1:
        raise ValueError("window payment amounts differ")
    if lines.count("status = pass test = window_money") != 1:
        raise ValueError("cold payment check did not finish")
    return {"marks": marks, "root": finishes[0][0], "paid_ns": finishes[0][1]}

@asynccontextmanager
async def process(argv, env):
    task = await asyncio.create_subprocess_exec(*argv, env = env, start_new_session = True,
        stdout = asyncio.subprocess.PIPE, stderr = asyncio.subprocess.STDOUT)
    try:
        yield task
    finally:
        if task.returncode is None:
            with suppress(ProcessLookupError):
                os.killpg(task.pid, signal.SIGTERM)
            try:
                await asyncio.wait_for(task.communicate(), 5)
            except asyncio.TimeoutError:
                with suppress(ProcessLookupError):
                    os.killpg(task.pid, signal.SIGKILL)
                await task.communicate()

async def measure(paths):
    ready, reader, replay, worker, opening, observer, case = paths
    env = {**os.environ, "OCTRA_PVAC_VERIFY_WORKER": str(worker)}
    async def work():
        async with process([ready, "--paid-window", reader, replay, worker, opening], env) as task:
            out, _ = await task.communicate()
            if task.returncode != 0:
                raise ValueError(("wallet payment failed", out.decode()[-3000:]))
            return read_run(out)
    idle = await work()
    first = last = loaded = None
    passed = 0
    async with process([observer, "--observe", case], env) as task:
        async for raw in task.stdout:
            line = raw.decode().strip()
            if match := proof.fullmatch(line):
                point = int(match[2]), int(match[3])
                if match[1] == "first" and first is None and last is None:
                    first = point
                    loaded = await work()
                elif match[1] == "last" and first is not None and last is None:
                    last = point
                else:
                    raise ValueError("unexpected proof child observation")
            elif line == "event = hfhe_large status = passed":
                passed += 1
            else:
                print(line, file = sys.stderr)
        if await task.wait() != 0 or passed != 1 or loaded is None or last is None:
            raise ValueError("complete proof verification required")
    if first[0] != last[0] or not 0 < first[1] < last[1]:
        raise ValueError("observed proof child differs")
    if idle["root"] != loaded["root"] or idle["marks"].keys() != loaded["marks"].keys():
        raise ValueError("idle and loaded payments differ")
    start = min(row[0] for row in loaded["marks"].values())
    if not first[1] <= start <= loaded["paid_ns"] <= last[1]:
        raise ValueError("window payment outside observed proof interval")
    return {"idle": idle, "loaded": loaded, "child": first[0], "first_ns": first[1], "last_ns": last[1]}

if __name__ == "__main__":
    paths = [Path(arg).resolve(strict = True) for arg in sys.argv[1:]]
    result = asyncio.run(asyncio.wait_for(measure(paths), 180))
    hashes = {}
    for path in paths:
        digest = hashlib.sha256()
        with path.open("rb") as stream:
            for chunk in iter(lambda: stream.read(1048576), b""):
                digest.update(chunk)
        hashes[path.name] = digest.hexdigest()
    result["sha256"] = hashes
    print(json.dumps(result, sort_keys = True))