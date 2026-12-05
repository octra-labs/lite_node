# SPDX-License-Identifier: BSD-3-Clause
# Copyright (c) 2023-2026 Octra Labs <dev@octra.org>

from hashlib import sha256
from pathlib import Path
from tempfile import TemporaryDirectory
import shutil
import struct
import subprocess
import sys
from time import monotonic_ns

def session(worker, accepted):
    reply = subprocess.run([worker, "--proof-session"], input = b"", capture_output = True, timeout = 120)
    frame = struct.pack(">4Q", 24, 1, 0, 0) if accepted else b""
    if reply.returncode != (0 if accepted else 1) or reply.stdout != frame:
        raise ValueError(f"point session code = {reply.returncode} reply = {reply.stdout.hex()}")

def check(worker, image):
    expected = "ec9923ec134151b1335dcbdae782490ea2244ff2e23d07a259b8b5a34c792fd0"
    digest = sha256()
    with image.open("rb") as src:
        for block in iter(lambda: src.read(1 << 20), b""):
            digest.update(block)
    if digest.hexdigest() != expected:
        raise ValueError("public points differ")
    with TemporaryDirectory(dir = ".", prefix = "point-image-") as name:
        root = Path(name).resolve()
        exe = root / worker.name
        shutil.copyfile(worker, exe)
        exe.chmod(0o700)
        data = root / "proof_points.img"
        data.symlink_to(image)
        session(exe, False)
        data.unlink()
        data.write_bytes(b"pvac.ready.points")
        session(exe, False)
        shutil.copyfile(image, data)
        start = monotonic_ns()
        session(exe, True)
        elapsed = monotonic_ns() - start
        with data.open("r+b") as dest:
            dest.seek(-1, 2)
            bit = dest.read(1)[0]
            if bit >= 128:
                raise ValueError("point field encoding")
            dest.seek(-1, 2)
            dest.write(bytes([bit | 128]))
        session(exe, False)
    print(f"event = point_image sha256 = {expected} size = {image.stat().st_size} process_ns = {elapsed} checks = 4")

if __name__ == "__main__":
    check(*(Path(arg).resolve(strict = True) for arg in sys.argv[1:]))