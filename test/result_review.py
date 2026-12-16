# SPDX-License-Identifier: BSD-3-Clause
# Copyright (c) 2023-2026 Octra Labs <dev@octra.org>

import base64
import hashlib
import json
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory

from opening_bins import digest, field, height, record

setting = "OCTRA_PRIVATE_RESULT_ACTIVATION_EPOCH"
archive_ready = {
    0: "a0b5a14113b95bebe00b455d8d5bf9d929c66ff5187360eb355ce00ad630fe76",
    7: "13c83a790e2a61315be35ceada92528fc7a3bb3db7569a37af8aaecb3d65e23c",
    10: "8d67ffb5ec5c24e344a8da5e7c86a847a967b730f5ce10bd0d96f5d31c914b6e",
    11: "516b1c6155e80cf77fc0b80126dc4d151113be31d21cf1d9a40b8f8669e8bd2b",
}

assigned_ready = {
    0: "83e7a667f1bf16ded3211d82c2af404a20c521cfb9d2d8d3ffd70885b8252d5f",
    7: "b8d2a7d4f50f8306e6b868d08616c8690db3060207d7c8a2e7cd9442c762f5a4",
    10: "aa83cdc93e8f3fe8161e3cd6dea41b56a59fa9d8459b8eb1b114c8cbdfb22120",
    11: "9b026f0fbad9c95f546999f398a536d53f771585a6ab625b6e7f75b88040c30d",
}

def packet(base, at, config):
    head = json.loads(base["head"])
    wire = base64.b64decode(base["table"], validate = True) + field("private_result_epoch") + height(at)
    spec = {**base, "table": base64.b64encode(wire).decode(), "ready": config}
    spec["record"] = record(spec, head["state_root"], head["epoch_id"], wire)
    return spec

def run(directory, tool, old, new, image, *, archived):
    if archived:
        payment_hash = "5a6c49443409f138fd8b443cc70e268c354a4baa1c259a110f41d3e979a51e78"
        head_hash = "4a77a78cfd8ff36a26af958e3b63a24b5051f37d3219c633d006fe82d0813052"
        ready, other = archive_ready, assigned_ready
    else:
        payment_hash = "0bea7a36bd714b90580906e6dbb6da458d7e22bc01c52f36359a6e3c529881be"
        head_hash = "6d421af46f7373f6145bf70005f8bc8e8bac2ef9def3cba56b07b2fcf46fd1e3"
        ready, other = assigned_ready, archive_ready
    if digest(old.read_bytes()) != payment_hash:
        raise ValueError("historical test package differs")
    base = json.loads(old.read_bytes())
    assigned = json.loads(new.read_bytes())
    sha = hashlib.sha256()
    with image.open("rb") as binary:
        for block in iter(lambda: binary.read(65536), b""):
            sha.update(block)
    image_hash = sha.hexdigest()
    def sample(epoch, at):
        return {"epoch": epoch, "mode": "legacy" if epoch < at else "recoverable",
            "ready": ready[at], "settings": {setting: str(at)}}
    observations = [sample(e, 7) for e in (6, 7, 10)]
    saved = {"chain": "octra-mainnet", "head_sha256": head_hash, "binary_sha256": image_hash,
        "observations": observations}
    opening = directory / "opening.json"
    history = directory / "history.json"
    def check(spec, evidence, reason, *, at = 7, change = None, binary = image):
        opening.write_bytes(json.dumps(spec).encode())
        history.write_bytes(json.dumps(evidence).encode())
        files = [opening, history]
        args = [tool, "--result-epoch"]
        for path in files:
            args.extend([path, digest(path.read_bytes())])
        if change is not None:
            change.write_bytes(change.read_bytes() + b" ")
        done = subprocess.run([*args, binary], cwd = directory, capture_output = True,
            text = True, timeout = 30, env = {setting: "99"})
        expected = f'event = result_schedule status = refused reason = "{reason}"' if reason else (
            f"event = result_schedule status = matched head = 10 epoch = {at}")
        if done.returncode != (2 if reason else 0) or (done.stdout + done.stderr).strip() != expected:
            raise ValueError((expected, done.returncode, done.stdout, done.stderr))
    def rows(*items):
        return {**saved, "observations": list(items)}
    a, b, c = observations
    check(assigned, saved, None)
    check(packet(base, 0, ready[0]), rows(sample(0, 0), sample(10, 0)), None, at = 0)
    check(packet(base, 10, ready[10]), rows(sample(9, 10), sample(10, 10)), None, at = 10)
    check(packet(base, 11, ready[11]), rows(sample(10, 11)), None, at = 11)
    check(base, rows(sample(0, 0), sample(10, 0)), "opening private result epoch missing")
    check(assigned, saved, "input digest differs", change = opening)
    check(assigned, saved, "input digest differs", change = history)
    check(assigned, {**saved, "binary_sha256": "0" * 64}, "historical binary digest differs")
    check(assigned, saved, "historical input unreadable", binary = directory / "absent")
    check(assigned, {**saved, "chain": "other"}, "historical network differs")
    check(assigned, {**saved, "head_sha256": "0" * 64}, "historical HEAD differs")
    check(assigned, rows(a, c), "historical samples missing")
    check(assigned, rows(a, a, c), "historical sample height differs")
    check(assigned, rows({**a, "settings": {}}, b, c), "historical private result epoch missing")
    check(assigned, rows({**a, "settings": {setting: "7", "other": "x"}}, b, c), "unknown historical setting")
    check(assigned, rows({**a, "ready": ready[0]}, b, c), "historical settings differ from recorded digest")
    check(assigned, rows({**a, "mode": "recoverable"}, b, c), "historical observation differs from settings")
    check(assigned, rows(sample(6, 0), b, c), "historical private result mode differs")
    check(packet(base, 7, ready[0]), saved, "opening readiness differs from history")
    check(packet(base, 7, ready[0]), rows(a, b, sample(10, 0)), "opening epoch differs from history")
    check(assigned, rows({**a, "ready": other[7]}, b, c), "historical settings differ from recorded digest")

if __name__ == "__main__":
    args = sys.argv[1:]
    archived = args[:1] == ["--archive"]
    paths = [Path(name).resolve() for name in (args[1:] if archived else args)]
    with TemporaryDirectory(dir = Path.cwd(), prefix = "result-history-") as home:
        run(Path(home), *paths, archived = archived)
    print("status = pass test = result_history")