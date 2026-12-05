# SPDX-License-Identifier: BSD-3-Clause
# Copyright (c) 2023-2026 Octra Labs <dev@octra.org>

import base64
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys

def checked(run, wanted, reason):
    if wanted is None:
        if run.returncode == 0 or run.stdout or reason not in run.stderr:
            raise ValueError("missing refusal: " + reason.decode())
    elif run.returncode != 0 or run.stdout != wanted:
        raise ValueError("wrong public result: " + run.stderr[-300:].decode(errors = "replace"))
    return {"exit": run.returncode, "output_bytes": len(run.stdout)}

def main():
    writer, host, elf, folder = (Path(arg).resolve() for arg in sys.argv[1:5])
    old = Path(sys.argv[5]).resolve() if len(sys.argv) == 6 else None
    folder.mkdir(mode = 0o700, exist_ok = False)
    image = folder / "archived.bin"
    ref = subprocess.run([writer, "--history", image, "42", "7"], capture_output = True,
        timeout = 300, check = True, text = True)
    signer, point, matrix, tag = ref.stdout.splitlines()
    raw = image.read_bytes()
    assert len(raw) > 1024 * 1024
    source = hashlib.sha256(b"hfhe_v1|" + base64.b64encode(raw)).digest()
    public = bytes.fromhex(signer) + source + bytes.fromhex(point) + int(tag, 16).to_bytes(8, "little") + bytes.fromhex(matrix)
    want = hashlib.sha256(public).hexdigest()
    payload = bytes([42]) * 32 + bytes([63]) + bytes(31) + bytes.fromhex(matrix) + raw
    report = {"cipher_bytes": len(raw), "raw": 7, "changes": 26, "public_sha256": want}
    local = {key: os.environ[key] for key in ("HOME", "TMPDIR", "PATH", "RAYON_NUM_THREADS", "TOKIO_WORKER_THREADS")
        if key in os.environ}
    def call(guest, expected, input, env = local):
        return subprocess.run([host, "check", guest, expected], input = input,
            env = env, capture_output = True, timeout = 1800)
    if old:
        original = subprocess.run([old, "execute", elf, "/dev/stdin", folder / "old"], input = payload,
            capture_output = True, timeout = 180)
        report["old"] = checked(original, None, b"Evidence size exceeds limit")
    report["recording"] = checked(call(elf, want, payload, {**local, "SP1_DUMP": "1"}), None, b"clean local environment")
    with image.open("rb") as file:
        result = subprocess.run([host, "check", elf, want], stdin = file, env = local, capture_output = True, timeout = 15)
    report["regular_file"] = checked(result, None, b"expected a local input pipe")
    report["other_guest"] = checked(call(image, want, payload), None, b"guest ELF differs")
    other = call(elf, want, bytes([43]) * 32 + payload[32:])
    report["other_owner"] = checked(other, None, b"guest did not finish")
    if other.stderr != b"guest did not finish\n":
        raise ValueError("guest diagnostics escaped the local prover")
    small = folder / "one.bin"
    subprocess.run([writer, "--sample", small, "42", "7"], check = True, capture_output = True, timeout = 180)
    report["other_state"] = checked(call(elf, want, payload[:96] + small.read_bytes()), None, b"owner statement differs")
    report["history"] = checked(call(elf, want, payload), public, None)
    report["is_proof"] = False
    (folder / "read.json").write_text(json.dumps(report, indent = 2) + "\n")
    print(json.dumps(report))

if __name__ == "__main__":
    main()