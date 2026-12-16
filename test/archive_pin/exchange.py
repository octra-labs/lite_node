# SPDX-License-Identifier: BSD-3-Clause
# Copyright (c) 2023-2026 Octra Labs <dev@octra.org>

import base64
from hashlib import sha256
from io import BytesIO
from pathlib import Path
import subprocess
import sys
import tempfile
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "controls/lib"))
from opening_channel import decisions
from signer_birth import identity, opening_session, opening_votes
from signer_decision import Step, choice, initial

def delayed(tool, public, block, issue, path):
    row = choice(2, Step.PREVOTE, block)
    files = path, path.with_suffix(".first")
    def answer(request):
        output = BytesIO()
        decisions(BytesIO(request), output, issue)
        return output.getvalue()
    with subprocess.Popen([tool, "--receipt", public, block.hex()], stdin = subprocess.PIPE,
        stdout = subprocess.PIPE, stderr = subprocess.PIPE) as child:
        try:
            request = child.stdout.read(37)
            if request != row:
                raise ValueError("client requested another vote")
            vote = answer(request)
            stored = tuple(file.read_bytes() for file in files)
            child.stdin.write(vote[:11])
            child.stdin.flush()
            query = child.stdout.read(69)
            if len(query) != 69 or query[:37] != row[:4] + bytes([65]) + row[5:]:
                raise ValueError("client did not query the saved prevote")
            proof = answer(query)
            _, error = child.communicate(vote[11:] + proof, timeout = 4)
            if child.returncode != 0 or stored != tuple(file.read_bytes() for file in files):
                raise ValueError(("recorded reply not verified unchanged", child.returncode, error[-400:]))
            print("case = delayed_recorded exit = 0")
            return vote
        finally:
            if child.poll() is None:
                child.kill()
                child.wait(timeout = 5)

def check(tool, work):
    subprocess.run([tool, "--ordering"], check = True, timeout = 14)
    key = work / ".keys"
    key.mkdir(mode = 0o700)
    path = key / "member"
    data = work / "data"
    data.mkdir()
    entry = identity("create", path, data)
    public = entry.split(":")[1]
    pub = base64.b64decode(public, validate = True)
    device = identity("device", path, data)
    pin = sha256(b"stopped opening").digest()
    origin = initial(pub, pin)
    block = sha256(b"first proposed block").digest()
    prior = sha256(origin + choice(2, Step.PREVOTE, block)).digest()
    final = sha256(prior + choice(2, Step.PRECOMMIT, block)).digest()
    with patch("signer_birth.opening", return_value = (pin, 11, origin)):
        identity("bind", path, data, work, pin.hex())
        with opening_votes(path, data, work, pin.hex()) as issue:
            prevote = delayed(tool, public, block, issue, path)
            precommit = issue(2, Step.PRECOMMIT, block)
    binding = sha256(b"octra:opening:signer_session\x00" + pin + (11).to_bytes(8, "big") + pub + prior).hexdigest()
    before = path.read_bytes(), path.with_suffix(".first").read_bytes()
    for label, reason in (("recorded", None), ("device", "opening signer did not confirm the local state"),
        ("ballot", "recorded vote signature differs"), ("digest", "retained digest differs")):
        args = [tool, binding, public, public if label == "device" else device,
            (prior if label == "digest" else final).hex(), block.hex()]
        with patch("signer_birth.opening", return_value = (pin, 11, prior)), opening_session(
            path, data, work, pin.hex(), resume = True) as (confirm, _, _):
            with subprocess.Popen(args, stdin = subprocess.PIPE, stdout = subprocess.PIPE, stderr = subprocess.PIPE) as child:
                try:
                    request = child.stdout.read(64)
                    child.stdin.write(confirm(request))
                    child.stdin.flush()
                    if label != "device":
                        signed = confirm(child.stdout.read(64))
                        if signed != precommit:
                            raise ValueError("historical precommit differs")
                        child.stdin.write(prevote if label == "ballot" else signed)
                        child.stdin.flush()
                    _, err = child.communicate(timeout = 8)
                finally:
                    if child.poll() is None:
                        child.kill()
                        child.wait(timeout = 5)
                if child.returncode != (2 if reason else 0) or reason is not None and reason.encode() not in err:
                    raise ValueError((label, child.returncode, err[-400:]))
        if before != (path.read_bytes(), path.with_suffix(".first").read_bytes()):
            raise ValueError("reading the recorded vote issued another decision")
        print("case =", label, "exit =", child.returncode)

if __name__ == "__main__":
    with tempfile.TemporaryDirectory(dir = Path.cwd()) as root:
        check(Path(sys.argv[1]).resolve(strict = True), Path(root).resolve())