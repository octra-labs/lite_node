# SPDX-License-Identifier: BSD-3-Clause
# Copyright (c) 2023-2026 Octra Labs <dev@octra.org>

import base64
import json
import os
from pathlib import Path
import subprocess
import sys

from opening_bins import field, record

def main(binary, sample, proof, worker):
    source = json.loads(Path(sample).read_bytes())
    head = json.loads(source["head"])
    raw = base64.b64decode(source["table"], validate = True)
    tag = field("circle")
    if raw.count(tag + bytes([0])) != 1:
        raise ValueError("expected one closed circle rule")
    semantics = raw.replace(tag + bytes([0]), tag + bytes([1]))
    right = field("circle_calls")
    def pack(wire):
        digest = record(source, head["state_root"], head["epoch_id"], wire)
        return {**source, "table": base64.b64encode(wire).decode(), "record": digest}
    if pack(raw) != source:
        raise ValueError("opening reference differs")
    closed = pack(semantics)
    opened = pack(semantics + right)
    if closed["record"] == opened["record"]:
        raise ValueError("circle assignment did not change identity")
    slots = semantics
    for row in ["program_source", "proof_exec", "fhe_work", "program_records", "scalar_work", "wasm_compute", "vm_bytes", "tx_envelope", "program_result"]:
        name = field(row)
        if slots.count(name + bytes([0])) != 1:
            raise ValueError("expected a closed execution rule")
        slots = slots.replace(name + bytes([0]), name + bytes([1]))
    stamp = field("program_slots") + field("a" * 64)
    bundle = [source, closed, opened, {**opened, "record": closed["record"]},
        pack(raw + right), pack(semantics + right + right), pack(slots + stamp),
        pack(slots + stamp + right), pack(slots + right + stamp)]
    for release, allow in [("", ""), ("devnet_full_v1", ""), ("", "circle_call")]:
        env = {**os.environ, "OCTRA_BFT_RELEASE_PROFILE": release, "OCTRA_BFT_ADMIT_OPS": allow}
        command = str(Path(binary).resolve())
        if release:
            env.update({"OCTRA_PREVERIFY_RECEIPT_ACTIVATION_EPOCH": "100", "OCTRA_EMISSION_ACTIVATION_EPOCH": "100",
                "OCTRA_PRIVATE_RESULT_ACTIVATION_EPOCH": "100", "OCTRA_PVAC_MIGRATION_ROOT": "0" * 64,
                "OCTRA_PVAC_VERIFY_WORKER": str(Path(worker).resolve())})
            env.pop("OCTRA_BFT_CRYPTO_PROFILE", None)
            env.pop("OCTRA_EMISSION_GUARD", None)
        mode = "--circle-old-issue" if release else "--circle-right"
        subprocess.run([command, mode], input = json.dumps(bundle), text = True, env = env, check = True, timeout = 45)
        if allow:
            env["OCTRA_PVAC_VERIFY_WORKER"] = str(Path(worker).resolve())
            subprocess.run([command, "--proof-request", proof], env = env, check = True, timeout = 120)

if __name__ == "__main__":
    main(*sys.argv[1:])