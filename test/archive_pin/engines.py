# SPDX-License-Identifier: BSD-3-Clause
# Copyright (c) 2023-2026 Octra Labs <dev@octra.org>

import asyncio
import base64
import json
from pathlib import Path
import sys
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "controls/lib"))
from nacl.signing import SigningKey
from opening_channel import serve
from signer_birth import identity
from signer_decision import CHOICE

async def exchange(home, store, release, pin, folder):
    root = Path(__file__).resolve().parents[2]
    native = home / "first-pending"
    saved, = (native / "wal").glob("*.pending")
    row = json.loads(saved.read_bytes())
    processes = []
    members = []
    async def start(*cmd):
        process = await asyncio.create_subprocess_exec(*cmd, stdin = asyncio.subprocess.PIPE,
            stdout = asyncio.subprocess.PIPE)
        processes.append(process)
        return process
    async def line(proc, name):
        raw = await proc.stdout.readline()
        if not raw.startswith(name + b" ") or not raw.endswith(b"\n"):
            raise ValueError(("opening engine output differs", name, raw[:160]))
        return raw[len(name) + 1:-1]
    async def signature(pair, kind):
        _, node, signer = pair
        r, step, pid = (await line(node, b"ask")).decode("ascii").split(" ")
        if int(r) != row["round"] or int(step) != kind or pid != row["proposal_id"]:
            raise ValueError("opening engine asked for another decision")
        signer.stdin.write(CHOICE.pack(int(r), int(step), bytes.fromhex(pid)))
        await signer.stdin.drain()
        return await signer.stdout.readexactly(64)
    async def signed(node, other, own):
        node.stdin.writelines(base64.b64encode(s) + b"\n" for s in (other, own))
        await node.stdin.drain()
        return await line(node, b"vote")
    async def run():
        prevotes = []
        for i in range(3):
            path = folder / ("engine-" + str(i))
            with patch.object(SigningKey, "generate", return_value = SigningKey(bytes([65 + i]) * 32)):
                address = identity("create", path, store).split(":")[0]
            identity("bind", path, store, release, pin)
            signer = await start(sys.executable, "-B", __file__, path, store, release, pin)
            node = await start(root / "test/opening_engine.exe", native, address)
            members.append((address, node, signer))
            prevotes.append(await signature(members[-1], 1))
        for kind in (1, 2):
            proofs = prevotes if kind == 1 else await asyncio.gather(*(signature(m, kind) for m in members))
            votes = await asyncio.gather(*(signed(node, proofs[(i + 1) % len(proofs)], proofs[i])
                for i, (_, node, _) in enumerate(members)))
            for i, (_, node, _) in enumerate(members):
                node.stdin.writelines(v + b"\n" for j, v in enumerate(votes) if j != i)
                await node.stdin.drain()
        addresses = sorted(address for address, _, _ in members)
        for _, node, signer in members:
            if (await line(node, b"cert")).decode("ascii").split(",") != addresses:
                raise ValueError("opening certificate participants differ")
            signer.stdin.close()
            node.stdin.close()
        if any(await asyncio.gather(*(p.wait() for p in processes))):
            raise ValueError("opening signer or engine failed")
    try:
        await asyncio.wait_for(run(), timeout = 60)
    finally:
        for p in processes:
            if p.returncode is None:
                try:
                    p.kill()
                except ProcessLookupError:
                    pass
        await asyncio.gather(*(p.wait() for p in processes))
    print("event = opening_engines engines = 3 signers = 3 members = 4 certificate = verified", flush = True)

if __name__ == "__main__":
    path, store, release, pin = sys.argv[1:]
    serve(Path(path), Path(store), Path(release), pin, sys.stdin.buffer, sys.stdout.buffer)