# SPDX-License-Identifier: BSD-3-Clause
# Copyright (c) 2023-2026 Octra Labs <dev@octra.org>

import hashlib
import json
import os
import subprocess
import sys
from pathlib import Path


def digest(data):
    return hashlib.sha256(data).hexdigest()


def run(cpu, elf, folder, name, payload, expected):
    source = folder / (name + ".input")
    output = folder / name
    source.write_bytes(payload)
    result = subprocess.run([cpu, "execute", elf, source, output], capture_output = True, timeout = 300)
    log = result.stdout + result.stderr
    (folder / (name + ".log")).write_bytes(log)
    public = output.with_suffix(".public")
    if expected is None:
        if result.returncode == 0 or public.exists() or b"historical source rejected" not in log:
            raise ValueError(name + " did not refuse the source")
    elif result.returncode != 0 or public.read_bytes() != expected:
        raise ValueError(name + " public statement differs")
    return {"case": name, "exit": result.returncode, "log_sha256": digest(log),
            "public_sha256": digest(public.read_bytes()) if public.exists() else None}


def main():
    cpu, elf, image, folder = (Path(arg).resolve() for arg in sys.argv[1:])
    data = image.read_bytes()
    if digest(data) != "b48553371a9fe9879980d834ec68cfb3dda0cdd761fb9c163f378baeb5c78630":
        raise ValueError("old writer test image differs")
    folder.mkdir(mode = 0o700, exist_ok = False)
    seed = bytes([31]) * 32
    blind = bytes([63]) + bytes(31)
    matrix = bytes.fromhex("a35d9c4afd3f846abd53a542a662a4fc1b0b84050904adbfaf38f1bdd122de19")
    public = bytes.fromhex("43046bfe4092b3e94994eada15dcc20d8aaa07b658fd3954eb8e0efb8bdca5de"
                           "dddc00655f89c131662c7bc860f607b74dc4b2cc57153b6f4675b5b744e19166"
                           "64e271c289f70f17f2cfb015ec4d1717af7cd9ac34c83840581d5b7887e9e961"
                           "fb650ccfe01b06a6") + matrix
    cases = []
    for name, owner, raw, expected in [("other_owner", bytes([32]) * 32, data, None),
                                        ("stored", seed, data, public)]:
        cases.append(run(cpu, elf, folder, name, owner + blind + matrix + raw, expected))
    report = {"elf": digest(elf.read_bytes()), "executor": digest(cpu.read_bytes()),
              "cases": cases, "proof_generated": False, "network_submission": False}
    (folder / "execution.json").write_text(json.dumps(report, indent = 2) + "\n")
    print(json.dumps(report))


if __name__ == "__main__":
    os.umask(0o077)
    main()