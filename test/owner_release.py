# SPDX-License-Identifier: BSD-3-Clause
# Copyright (c) 2023-2026 Octra Labs <dev@octra.org>

import hashlib
import json
from pathlib import Path
import subprocess
import sys

def check(reader, packet):
    digest = hashlib.sha256(packet).hexdigest()
    result = subprocess.run([reader, "--entry-profile"], check=True, stdout=subprocess.PIPE)
    if f"event = owner_opening sha256 = {digest}".encode() not in result.stdout.splitlines():
        raise ValueError("owner reader opening differs")
    subprocess.run([reader, "--opening-ledger"], check=True)

if __name__ == "__main__":
    sample, reader, installed, release = map(Path, sys.argv[1:])
    check(reader.resolve(), sample.read_bytes())
    packet = installed.read_bytes()
    if json.loads(packet) is not None:
        check(release.resolve(), packet)