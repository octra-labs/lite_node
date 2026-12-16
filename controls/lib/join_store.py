# SPDX-License-Identifier: BSD-3-Clause
# Copyright (c) 2023-2026 Octra Labs <dev@octra.org>

import hashlib
import json
import os
from pathlib import Path
import stat
import subprocess
from tempfile import NamedTemporaryFile

from join_client import Client, policy
from join_fetch import LIMIT, download
from join_network import network, routes
from mainnet_start import directory, fields, require
from validator_common import ValidatorError

FILE = "verified_rules.json"

def read(path):
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, "rb") as stream:
        info = os.fstat(stream.fileno())
        require(stat.S_ISREG(info.st_mode) and 0 < info.st_size <= LIMIT, "file size or type")
        raw = stream.read(LIMIT + 1)
        require(len(raw) == info.st_size, "size differs")
        return raw

def installed(root, binary, digest, anchor):
    path = root / FILE
    pin = hashlib.sha256(read(path)).hexdigest()
    client = Client(binary, digest, anchor, path, pin)
    policy(client, anchor["height"])
    return client

def place(root, binary, digest, anchor, raw):
    require(0 < len(raw) <= LIMIT, "object size")
    value = json.loads(raw.decode("ascii"), object_pairs_hook = fields)
    require(isinstance(value, dict) and json.dumps(value, ensure_ascii = True, sort_keys = True,
        separators = (",", ":"), allow_nan = False).encode() == raw, "object encoding")
    pin = hashlib.sha256(raw).hexdigest()
    with NamedTemporaryFile(dir = root, prefix = ".rules-") as stream:
        stream.write(raw)
        stream.flush()
        os.fsync(stream.fileno())
        staged = Path(stream.name)
        client = Client(binary, digest, anchor, staged, pin)
        policy(client, anchor["height"])
        os.link(staged, root / FILE)
    fd = os.open(root, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)
    result = installed(root, binary, digest, anchor)
    require(result.pin == pin, "installed data differs")
    return result

def acquire(root, binary, digest, raw, expected, local = None):
    directory(root)
    directory(binary.parent)
    values, anchor = network(raw, expected)
    mirrors, _ = routes(values)
    path = root / FILE
    if os.path.lexists(path):
        return installed(root, binary, digest, anchor)
    if local is not None:
        return place(root, binary, digest, anchor, read(local))
    for source in mirrors:
        try:
            return place(root, binary, digest, anchor, download(source))
        except (ValueError, OSError, ValidatorError, RecursionError, subprocess.TimeoutExpired):
            if os.path.lexists(path):
                raise
    raise ValidatorError("no verified rules available")