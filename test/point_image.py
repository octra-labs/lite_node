# SPDX-License-Identifier: BSD-3-Clause
# Copyright (c) 2023-2026 Octra Labs <dev@octra.org>

from hashlib import sha256
from pathlib import Path
from tempfile import TemporaryDirectory
import os
import resource
import signal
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

def publish(exe, data):
    def short_file():
        signal.signal(signal.SIGXFSZ, signal.SIG_IGN)
        resource.setrlimit(resource.RLIMIT_FSIZE, (65536, 65536))
    def interrupted():
        result = subprocess.run([exe, "--write-proof-points", data], preexec_fn = short_file,
                                capture_output = True, timeout = 120)
        if result.returncode == 0 or list(data.parent.glob(".proof-points-*.staged")):
            raise ValueError("interrupted point write not reported or retained")
    interrupted()
    if data.exists():
        raise ValueError("partial first point image visible")
    data.write_bytes(b"previous")
    with data.open("rb") as prior:
        interrupted()
        if data.read_bytes() != b"previous":
            raise ValueError("failed point write changed published file")
        subprocess.run([exe, "--write-proof-points", data], check = True, timeout = 120)
        if os.fstat(prior.fileno()).st_ino == data.stat().st_ino or prior.read() != b"previous":
            raise ValueError("point file changed in place")
    session(exe, True)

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
        data.unlink()
        publish(exe, data)
    print(f"event = point_image sha256 = {expected} size = {image.stat().st_size} process_ns = {elapsed} publish = passed")

if __name__ == "__main__":
    check(*(Path(arg).resolve(strict = True) for arg in sys.argv[1:]))