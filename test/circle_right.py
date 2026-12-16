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
    def enable(wire, row):
        tag = field(row)
        if wire.count(tag + bytes([0])) != 1:
            raise ValueError("expected one closed rule: " + row)
        return wire.replace(tag + bytes([0]), tag + bytes([1]))
    semantics = enable(raw, "circle")
    metered = enable(semantics, "vm_bytes")
    right = field("circle_calls")
    def pack(wire):
        digest = record(source, head["state_root"], head["epoch_id"], wire)
        return {**source, "table": base64.b64encode(wire).decode(), "record": digest}
    if pack(raw) != source:
        raise ValueError("opening reference differs")
    closed = pack(metered)
    opened = pack(metered + right)
    if closed["record"] == opened["record"]:
        raise ValueError("circle assignment did not change identity")
    slots = metered
    for row in ["program_source", "proof_exec", "fhe_work", "program_records", "scalar_work", "wasm_compute", "tx_envelope", "program_result"]:
        slots = enable(slots, row)
    stamp = field("program_slots") + field("a" * 64)
    bundle = [source, closed, opened, {**opened, "record": closed["record"]},
        pack(enable(raw, "vm_bytes") + right), pack(semantics + right), pack(metered + right + right), pack(slots + stamp),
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