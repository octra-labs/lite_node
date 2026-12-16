# SPDX-License-Identifier: BSD-3-Clause
# Copyright (c) 2023-2026 Octra Labs <dev@octra.org>

import ctypes
import json
import os
import stat
import sys

from pathlib import Path
from tempfile import mkdtemp
from validator_common import copy_private
from mainnet_start import directory, fields, require
from validator_common import HEX64, ValidatorError, has_vote_journal, validate_checkpoint
from validator_exit import sync_directory

def exclusive(source, target):
    lib = ctypes.CDLL(None, use_errno = True)
    src, dst = os.fsencode(source), os.fsencode(target)
    if sys.platform == "darwin" and hasattr(lib, "renamex_np"):
        rename = lib.renamex_np
        rename.argtypes = (ctypes.c_char_p, ctypes.c_char_p, ctypes.c_uint)
        status = rename(src, dst, 4)
    elif sys.platform == "linux" and hasattr(lib, "renameat2"):
        rename = lib.renameat2
        rename.argtypes = (ctypes.c_int, ctypes.c_char_p, ctypes.c_int, ctypes.c_char_p, ctypes.c_uint)
        status = rename(-100, src, -100, dst, 1)
    else:
        raise ValidatorError("exclusive directory rename unavailable")
    if status != 0:
        code = ctypes.get_errno()
        raise OSError(code, os.strerror(code), target)

def destination(root, stage, target):
    require(target.is_absolute() and target.resolve() == target and target.parent == stage.parent
        and target != stage and not os.path.lexists(target) and root not in target.parents
        and target not in root.parents and target != root, "new data directory beside stage required")
    directory(target.parent)

def read(path, limit):
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, "rb") as source:
        info = os.fstat(fd)
        require(stat.S_ISREG(info.st_mode) and 0 < info.st_size <= limit, "unexpected evidence size")
        data = source.read(limit + 1)
        require(len(data) == info.st_size, "snapshot evidence length differs")
        return data

def receipt(snapshot, source, expected_hash, info, anchor):
    limit = 32 * 1024 * 1024
    raw = read(snapshot / "certificate.json", limit)
    require(read(source / "state_sync/anchor.json", limit) == raw, "snapshot anchor differs")
    cert = json.loads(raw, object_pairs_hook = fields)
    note = json.loads(read(snapshot / "snapshot_verified.json", 65536), object_pairs_hook = fields)
    require(isinstance(cert, dict) and isinstance(note, dict)
        and cert.get("version") == "octra-state-sync", "snapshot evidence format")
    point = cert.get("checkpoint")
    body = cert.get("manifest")
    require(isinstance(point, dict) and isinstance(body, dict), "snapshot evidence incomplete")
    require(point.get("epoch") == str(info["epoch"]) and point.get("state_root") == info["state_root"]
        and point.get("txid_hi") == str(info["txid_hi"]), "snapshot position differs")
    require(point.get("chain_id") == anchor["chain"]
        and point.get("config_hash") == anchor["config"], "snapshot network differs")
    name = cert.get("manifest_hash")
    require(isinstance(name, str) and HEX64.fullmatch(name)
        and (expected_hash is None or name == expected_hash), "snapshot manifest differs")
    expected = dict(status = "snapshot_verified", version = "octra-state-sync-verified",
        chain_id = point["chain_id"], config_hash = point["config_hash"],
        snapshot_epoch = point["epoch"], state_root = point["state_root"],
        ledger_state_root = point["ledger_state_root"], snapshot_id = body["snapshot_id"],
        checkpoint_hash = cert["checkpoint_hash"], manifest_hash = name)
    require(body.get("checkpoint_hash") == cert["checkpoint_hash"] and note.get("voting") is False
        and all(note.get(key) == value for key, value in expected.items()), "snapshot receipt differs")

ITEMS = {"certificate.json": 32 * 1024 * 1024, "snapshot_verified.json": 65536}

def save_snapshot_evidence(snapshot):
    source = snapshot / "data"
    pair = Path(mkdtemp(dir = snapshot, prefix = "evidence-"))
    for name in ITEMS:
        copy_private(snapshot / name, pair / name)
    sync_directory(pair)
    exclusive(pair, source / ".state_sync")
    sync_directory(source)
    sync_directory(snapshot)

def retain(stage, snapshot):
    source = snapshot / "data"
    if not os.path.lexists(source):
        return
    directory(source)
    pair = source / ".state_sync"
    if not os.path.lexists(pair):
        return
    directory(pair)
    require(not has_vote_journal(source) and not any(os.path.lexists(source / name)
        for name in ("wallet.json", "validator-control")), "snapshot contains local state")
    info = pair.lstat()
    require(info.st_uid == os.geteuid() and not info.st_mode & 0o077
        and {file.name for file in pair.iterdir()} == set(ITEMS), "saved evidence incomplete")
    for name, limit in ITEMS.items():
        info = (pair / name).lstat()
        require(info.st_uid == os.geteuid() and not info.st_mode & 0o077 and info.st_nlink == 1
            and stat.S_ISREG(info.st_mode) and read(pair / name, limit) == read(snapshot / name, limit),
            "saved evidence differs")
    folder = Path(mkdtemp(dir = stage, prefix = "previous-"))
    exclusive(pair, folder / "evidence")
    sync_directory(folder)
    sync_directory(stage)
    sync_directory(source)

def protect(source):
    fd = os.open(source, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        info = os.fstat(fd)
        require(info.st_uid == os.geteuid() and os.path.samestat(info, source.lstat())
            and not info.st_mode & 0o022, "staged directory differs")
        os.fchmod(fd, 0o700)
        os.fsync(fd)
        require(stat.S_IMODE(os.fstat(fd).st_mode) == 0o700, "private data directory required")
    finally:
        os.close(fd)

def move(root, stage, target, snapshot, info, client, values):
    destination(root, stage, target)
    source = snapshot / "data"
    require(snapshot.parent == stage / "snapshots", "wrong snapshot directory")
    for folder in (snapshot, source, source / "state_sync", source / "chaindata", source / "irmin_store"):
        directory(folder)
    require(source.stat().st_dev == target.parent.stat().st_dev, "snapshot device differs")
    require(not has_vote_journal(source) and not any(os.path.lexists(source / name)
        for name in ("wallet.json", "validator-control", ".state_sync")), "snapshot contains local state")
    require(validate_checkpoint(source, values, allow_progress = True) == info, "snapshot head changed")
    receipt(snapshot, source, snapshot.name, info, client.anchor)
    protect(source)
    save_snapshot_evidence(snapshot)
    exclusive(source, target)
    sync_directory(snapshot)
    sync_directory(target.parent)
    require(validate_checkpoint(target, values, allow_progress = True) == info, "installed head differs")
    return target