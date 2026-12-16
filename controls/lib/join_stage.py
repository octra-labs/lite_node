# SPDX-License-Identifier: BSD-3-Clause
# Copyright (c) 2023-2026 Octra Labs <dev@octra.org>

from contextlib import contextmanager, ExitStack
import fcntl
import json
import os
import stat

from join_install import retain
from validator_config import sync_lock
from mainnet_start import directory, load_file, require
from validator_common import HEX64, ValidatorError
from validator_exit import sync_directory

def record(stage, resume, fields):
    info = stage.lstat()
    require(info.st_uid == os.geteuid() and not info.st_mode & 0o077, "private stage required")
    row = dict(fields, inode = info.st_ino, stage = str(stage))
    raw = json.dumps(row, sort_keys = True, separators = (",", ":")).encode("ascii")
    path = stage / "inputs.json"
    if not resume:
        with path.open("xb") as stream:
            os.fchmod(stream.fileno(), 0o600)
            stream.write(raw)
            stream.flush()
            os.fsync(stream.fileno())
        sync_directory(stage)
        sync_directory(stage.parent)
    require(load_file(path) == raw, "stage inputs differ")

def receipts(stack, stage, current):
    folder = stage / "snapshots"
    previous = set()
    if os.path.lexists(folder):
        directory(folder)
        for item in folder.iterdir():
            directory(item)
            require(HEX64.fullmatch(item.name), "snapshot name differs")
            current()
            retain(stage, item)
            marker = item / "snapshot_verified.json"
            if os.path.lexists(marker):
                fd = os.open(marker, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
                stack.callback(os.close, fd)
                info = os.fstat(fd)
                require(stat.S_ISREG(info.st_mode), "receipt type differs")
                previous.add((info.st_dev, info.st_ino))
    def fresh(marker):
        current()
        directory(marker.parent)
        info = marker.lstat()
        return stat.S_ISREG(info.st_mode) and (info.st_dev, info.st_ino) not in previous
    return fresh

@contextmanager
def attempt(stage, resume, **fields):
    if not resume:
        stage.mkdir(mode = 0o700)
    directory(stage)
    with ExitStack() as stack:
        fd = os.open(stage, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
        stack.callback(os.close, fd)
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError as error:
            raise ValidatorError("stage in use") from error
        def current():
            require(os.path.samestat(os.fstat(fd), stage.lstat()), "stage moved")
        current()
        record(stage, resume, fields)
        with sync_lock(stage):
            current()
            fresh = receipts(stack, stage, current)
        current()
        yield fresh