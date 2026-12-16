# SPDX-License-Identifier: BSD-3-Clause
# Copyright (c) 2023-2026 Octra Labs <dev@octra.org>

import fcntl
import hashlib
import json
import os
import stat

import validator_common as common
from join_install import exclusive, receipt
from join_network import network
from mainnet_start import directory, load_file, require
from validator_exit import sync_directory

def check(root, data, expected, rows):
    for name, raw in rows.items():
        require(load_file(root / name) == raw, "operator settings differ")
    values, anchor = network(load_file(root / "network.env"), expected)
    for folder in (data, data / ".state_sync", data / "state_sync", data / "chaindata", data / "irmin_store"):
        directory(folder)
    require(not os.path.lexists(root / "enrollment.json") and not common.has_vote_journal(data)
        and not any(os.path.lexists(data / name) for name in ("wallet.json", "validator-control", "recovery")),
        "existing operator state")
    head = common.validate_checkpoint(data, values, allow_progress = True)
    receipt(data / ".state_sync", data, None, head, anchor)
    return head

def staged(folder, info, head, rows):
    scope = [folder.as_posix(), info.st_ino, head,
        {name: hashlib.sha256(raw).hexdigest() for name, raw in rows.items()}]
    raw = json.dumps(scope, sort_keys = True, separators = (",", ":")).encode("ascii")
    return folder / (hashlib.sha256(raw).hexdigest() + ".json")

def single(folder, path):
    directory(folder)
    saved = folder.lstat()
    require(saved.st_uid == os.geteuid() and stat.S_IMODE(saved.st_mode) == 0o700
        and list(folder.iterdir()) == [path], "unfinished operator file needs review")
    item = path.lstat()
    require(stat.S_ISREG(item.st_mode) and item.st_nlink == 1 and item.st_uid == os.geteuid()
        and 0 < item.st_size <= 4096 and stat.S_IMODE(item.st_mode) == 0o600, "operator file differs")
    return item

def create(root, data, expected, rows, finish):
    directory(data)
    fd = os.open(data, os.O_RDONLY | os.O_NOFOLLOW | os.O_DIRECTORY)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        info = os.fstat(fd)
        require(os.geteuid() != 0 and info.st_uid == os.geteuid() and not info.st_mode & 0o077
            and os.path.samestat(info, data.lstat()), "private operator directory required")
        before = check(root, data, expected, rows)
        folder = data / ".operator"
        path = staged(folder, info, before, rows)
        if finish:
            item = single(folder, path)
            address = common.load_wallet(path)["address"]
        else:
            require(not os.path.lexists(folder), "unfinished operator file, review before completion")
            folder.mkdir(mode = 0o700)
            sync_directory(data)
            address = common.ensure_wallet(path)["address"]
            item = single(folder, path)
        require(os.path.samestat(info, data.lstat()) and check(root, data, expected, rows) == before,
            "operator data changed")
        require(os.path.samestat(item, single(folder, path)), "operator file changed")
        sync_directory(folder)
        exclusive(path, data / "wallet.json")
        sync_directory(data)
        sync_directory(folder)
        folder.rmdir()
        sync_directory(data)
        return address
    finally:
        os.close(fd)