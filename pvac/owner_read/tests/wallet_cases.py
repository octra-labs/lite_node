# SPDX-License-Identifier: BSD-3-Clause
# Copyright (c) 2023-2026 Octra Labs <dev@octra.org>

import base64
import hashlib
import json
import os
from pathlib import Path
import sys
import subprocess

from guest_run import run

def wallet_case(writer, cpu, elf, folder, wallet, amount):
    name = f"owner-{wallet}"
    path = folder / (name + ".bin")
    result = subprocess.run([writer, "--sample", path, str(wallet), str(amount)], check = True,
        text = True, stdout = subprocess.PIPE)
    signer, point, matrix, tag = result.stdout.splitlines()
    cipher = path.read_bytes()
    stored = hashlib.sha256(b"hfhe_v1|" + base64.b64encode(cipher)).digest()
    public = bytes.fromhex(signer) + stored + bytes.fromhex(point) + int(tag, 16).to_bytes(8, "little") + bytes.fromhex(matrix)
    witness = bytes([63]) + bytes(31) + bytes.fromhex(matrix) + cipher
    right = run(cpu, elf, folder, name, bytes([wallet]) * 32 + witness, public)
    other = run(cpu, elf, folder, name + "-other", bytes([wallet ^ 1]) * 32 + witness, None)
    return {"raw": amount, "public_signer": signer, "read": right, "other_owner": other}

if __name__ == "__main__":
    os.umask(0o077)
    writer, cpu, elf, folder = (Path(arg).resolve() for arg in sys.argv[1:])
    folder.mkdir(mode = 0o700, exist_ok = False)
    checks = [wallet_case(writer, cpu, elf, folder, seed, raw) for seed, raw in
        [(42, 0), (77, 1), (93, 1000000)]]
    if len({row["public_signer"] for row in checks}) != len(checks):
        raise ValueError("independent signers required")
    report = {"wallet_cases": checks, "elf_sha256": hashlib.sha256(elf.read_bytes()).hexdigest(),
        "owner_proofs": False, "finalized_transactions": False}
    (folder / "reads.json").write_text(json.dumps(report, indent = 2) + "\n")