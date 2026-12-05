# SPDX-License-Identifier: BSD-3-Clause
# Copyright (c) 2023-2026 Octra Labs <dev@octra.org>

import base64
import hashlib
import json
from pathlib import Path
import subprocess
import sys

def encode(value):
    return json.dumps(value, separators = (",", ":")).encode()

def check(worker, name, wire, reason):
    reply = subprocess.run([worker], input = wire, capture_output = True, timeout = 90, check = True)
    result = json.loads(reply.stdout)
    wanted = hashlib.sha256(b"octra_pvac_verify\x00" + wire).hexdigest()
    if result != {"schema": "octra_pvac_verify", "accepted": reason == "",
                  "request_hash": wanted, "reason": reason}:
        raise ValueError(name + ": " + str(result))
    print(name + ": " + (reason or "accepted"), flush = True)

def main():
    if len(sys.argv) not in (5, 6):
        raise ValueError("expected maker, worker, reference, image and optional owner receipt")
    maker, worker, case, image = map(Path.resolve, map(Path, sys.argv[1:5]))
    sample = subprocess.run([maker, case, image, "--worker-example"], capture_output = True,
                            timeout = 180, check = True)
    request = json.loads(sample.stdout)
    check(worker, "ping", encode({"schema": "octra_pvac_verify", "op": "ping"}), "")
    check(worker, "other program", encode(request), "owner switch proof rejected")
    for flag in ("math", "proof_key"):
        check(worker, flag, encode({k: v for k, v in request.items() if k != flag}), "owner switch requires current proofs")
    for field, size in (("signer", 32), ("public", 136), ("receipt", 356)):
        for delta in (-3, 3):
            value = base64.b64encode(bytes(size + delta)).decode("ascii")
            check(worker, field + " " + str(delta), encode({**request, field: value, "pubkey": "?"}), field + "_size")
    check(worker, "unexpected field", encode({**request, "strict": False}), "owner_switch_fields")
    check(worker, "duplicate field", encode(request)[:-1] + b',"receipt":""}', "owner_switch_fields")
    if len(sys.argv) == 6:
        receipt = Path(sys.argv[5])
        if receipt.stat().st_size != 356:
            raise ValueError("expected raw owner receipt")
        actual = {**request, "receipt": base64.b64encode(receipt.read_bytes()).decode("ascii")}
        check(worker, "owner proof", encode(actual), "")
        check(worker, "different state", encode({**actual, "stored": actual["stored"] + " "}), "owner switch proof rejected")
        signer = base64.b64decode(actual["signer"])
        other = base64.b64encode(bytes([signer[0] ^ 1]) + signer[1:]).decode("ascii")
        check(worker, "different signer", encode({**actual, "signer": other}), "owner switch proof rejected")

if __name__ == "__main__":
    main()