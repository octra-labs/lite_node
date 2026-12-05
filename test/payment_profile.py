# SPDX-License-Identifier: BSD-3-Clause
# Copyright (c) 2023-2026 Octra Labs <dev@octra.org>

import hashlib
import json
import subprocess

setting = "OCTRA_PRIVATE_RESULT_ACTIVATION_EPOCH"

def files(data):
    rows = {}
    for path in data.rglob("*"):
        if path.is_symlink():
            raise ValueError("unexpected link in payment store")
        if path.is_dir():
            rows[path.relative_to(data)] = None
        elif path.is_file():
            digest = hashlib.sha256()
            with path.open("rb") as stream:
                for block in iter(lambda: stream.read(262144), b""):
                    digest.update(block)
            rows[path.relative_to(data)] = digest.digest()
        else:
            raise ValueError("unexpected entry in payment store")
    return rows

def refused(data, args, env, code, reason, trace = None):
    head = json.loads((data / "HEAD.json").read_bytes())
    if head["epoch_id"] != 11 or not (data / "irmin_store").is_dir() or not (data / "state_sync" / "anchor.json").is_file():
        raise ValueError("payment checkpoint missing")
    before = files(data)
    run = subprocess.run(args, cwd = data.parent, env = {**env, setting: "100"},
        capture_output = True, text = True, timeout = 100)
    output = run.stdout + run.stderr
    if run.returncode != code or reason not in output:
        raise ValueError(("payment profile refusal differs", run.returncode, output))
    if files(data) != before or (trace is not None and trace.read_bytes() != b""):
        raise ValueError("payment profile refusal changed storage")
    print("payment profile refused before execution:", reason, flush = True)