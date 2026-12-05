# SPDX-License-Identifier: BSD-3-Clause
# Copyright (c) 2023-2026 Octra Labs <dev@octra.org>

import base64
import hashlib
import json
import os
from pathlib import Path
import shutil
import struct
import subprocess
import sys

def field(data):
    if isinstance(data, str):
        data = data.encode()
    return struct.pack(">I", len(data)) + data

def height(n):
    return struct.pack(">Q", n)

def digest(data):
    return hashlib.sha256(data).hexdigest()

def record(spec, root, epoch, table):
    values = [field(spec["chain"]), height(epoch), field(digest(spec["head"].encode())), field(root),
        height(epoch + 1), field(digest(b"octra:continuation_rules\0" + table)), field(spec["ready"]),
        field(digest(spec["profile"].encode())), bytes([spec["encrypt"], spec["decrypt"]])]
    prior = digest(b"octra:balance_continuation\0" + b"".join(values))
    return digest(b"octra:wallet_renewal\0" + prior.encode("ascii")) if spec.get("renew") is True else prior

def pack(sample, parent, output):
    spec = json.loads(sample.read_bytes())
    old = json.loads(spec["head"])
    table = base64.b64decode(spec["table"], validate = True)
    def prefix(head):
        n = head["epoch_id"]
        return field(spec["chain"]) + height(n) + field(head["state_root"]) + height(n + 1) + b"\x01" + height(n + 1)
    assert table.startswith(prefix(old)) and record(spec, old["state_root"], old["epoch_id"], table) == spec["record"]
    spec["head"] = parent.read_bytes().decode()
    new = json.loads(spec["head"])
    assert new["epoch_id"] == 0 and new["commit_id"] == "wal-phase"
    table = prefix(new) + table[len(prefix(old)):]
    spec["table"] = base64.b64encode(table).decode()
    spec["ready"] = "96684434c238810962db9504f58d8ee0594b16aa652c7fd88844165fcc183a51"
    spec["record"] = record(spec, new["state_root"], 0, table)
    with output.open("x") as stream:
        json.dump(spec, stream)

def entries(spec):
    data = base64.b64decode(spec["validators"], validate = True)
    count = int.from_bytes(data[1:5], "big")
    pos = 5
    def take():
        nonlocal pos
        size = int.from_bytes(data[pos:pos + 4], "big")
        pos += 4 + size
        return data[pos - size:pos]
    rows = []
    for _ in range(count):
        address, key, weight = take(), take(), int(take())
        assert len(key) == 32 and weight > 0
        rows.append(address.decode() + ":" + base64.b64encode(key).decode())
    assert pos == len(data) and rows
    return ",".join(rows)

def check(plain, built, data, packet):
    spec = json.loads(packet.read_bytes())
    key = "lab=" + "+kg0FH9uaQw2k+/2EzYEZAPNiuKhTzGzxAc1hWkjlWU="
    env = {k: v for k, v in os.environ.items() if not k.startswith("OCTRA_")}
    env.update({"OCTRA_CHAIN_ID": spec["chain"], "OCTRA_DATA_DIR": str(data), "OCTRA_CONSENSUS_MODE": "observer",
        "OCTRA_VALIDATORS": entries(spec), "OCTRA_CONSENSUS_PORT": "19101", "OCTRA_ADVERTISE_HOST": "127.0.0.1",
        "OCTRA_PEERS": "127.0.0.1:19102", "OCTRA_GRPC_ENABLE": "invalid", "OCTRA_PROGRAM_RELEASE_KEYS": key})
    def files():
        names = ["HEAD.json", "chaindata/epochlog/epochs.dat", "chaindata/index/data.mdb"]
        ledger = data / "irmin_store"
        paths = [data / n for n in names] + sorted(p for p in ledger.rglob("*") if p.is_file())
        return [(p.relative_to(data), digest(p.read_bytes())) for p in paths]
    def run(build, program, args, code, why, keys):
        result = subprocess.run([build / program, *args], cwd = data.parent, env = {**env, "OCTRA_PROGRAM_RELEASE_KEYS": keys},
            capture_output = True, text = True, timeout = 45)
        output = result.stdout + result.stderr
        assert result.returncode == code and why in output, (program, result.returncode, output)
        if why:
            line = next(line for line in output.splitlines() if why in line)
            print("binary =", program, "code =", result.returncode, "observed =", line, flush = True)
    def both(build, codes, reasons, keys = key):
        before = files()
        run(build, "bin/check_store.exe", ["--restart", data], codes[0], reasons[0], keys)
        run(build, "bin/octra_node.exe", [], codes[1], reasons[1], keys)
        assert files() == before
    assert (data / "HEAD.json").read_bytes() == spec["head"].encode()
    assert data.parent.name == ".keys" and json.loads(spec["head"])["commit_id"] == "wal-phase"
    with (data / "opening.json").open("xb") as decoy:
        decoy.write(packet.read_bytes())
    both(plain, [2, 1], ["mainnet rule plan missing"] * 2)
    both(built, [2, 78], ["ordinary restart requires HEAD after the transition anchor"] * 2)
    parent = data
    for state, reason in [("missing", "restart missing reward_cycle"), ("reserve", "restart value differs: emission_remaining"),
        ("fee_pool", "reward escrow balance differs"), ("deposits", "reward escrow balance differs"),
        ("saved_funds", "reward escrow balance differs"), ("no_pool", "missing reward_fee_pool"),
        ("supply", "restart value differs: total_supply"), ("sum", "reward supply sum differs"), ("terms", "restart reward terms differ")]:
        data = parent.with_name(parent.name + "-" + state)
        shutil.copytree(parent, data)
        env["OCTRA_DATA_DIR"] = str(data)
        run(built, "test/restart_store.exe", ["next", data, packet, state], 0, "", key)
        both(built, [2, 78], [reason] * 2)
    data = parent
    env["OCTRA_DATA_DIR"] = str(data)
    run(built, "test/restart_store.exe", ["next", data, packet], 0, "", key)
    assert json.loads((data / "HEAD.json").read_bytes())["epoch_id"] == 1
    both(built, [2, 78], ["restart ready configuration differs"] * 2, key.replace("lab=", "other="))
    both(built, [0, 1], ["restart_inputs status = verified", "OCTRA_GRPC_ENABLE is invalid"])
    print("event = opening_process status = checked parent = 0 next = 1")

if __name__ == "__main__":
    action, *args = sys.argv[1:]
    if action == "pack" and len(args) == 3:
        pack(*(Path(a).resolve() for a in args))
    elif action == "check" and len(args) == 4:
        check(*(Path(a).resolve() for a in args))
    else:
        raise SystemExit("expected pack or check and paths")