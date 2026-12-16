# SPDX-License-Identifier: BSD-3-Clause
# Copyright (c) 2023-2026 Octra Labs <dev@octra.org>

import argparse
from hashlib import sha256
import json
import os
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "controls/lib"))
import join_client
import join_network
import join_store
from mainnet_start import directory, fields, load_file, require
from validator_common import HEX64, ValidatorError

def digest(raw):
    return sha256(raw).hexdigest()

def encode(row):
    return json.dumps(row, sort_keys = True, ensure_ascii = True, allow_nan = False, separators = (",", ":")).encode()

def reading(path, expected):
    raw = join_store.read(path)
    require(digest(raw) == expected, "file digest differs")
    return raw

def validate(client, height, expected):
    row = join_client.policy(client, height)
    require(digest(encode(row)) == expected, "membership policy differs")
    return row

def store(root, source, settings, raw, args):
    target = root / join_store.FILE
    first = join_store.acquire(root, args.client, args.client_sha, settings, args.network_sha, source)
    require(first.pin == args.rules_sha and load_file(target) == raw, "stored rules differ")
    before = target.stat()
    result = validate(first, args.height, args.policy_sha)
    second = join_store.installed(root, args.client, args.client_sha, first.anchor)
    require(second.pin == first.pin and validate(second, args.height, args.policy_sha) == result,
        "second policy differs")
    require(os.path.samestat(before, target.stat()) and load_file(target) == raw, "second read replaced rules")

def examples(raw):
    row = json.loads(raw, object_pairs_hook = fields)
    proofs = row["proofs"]
    require(isinstance(proofs, dict) and len(proofs) == 4, "state evidence missing")
    for key in proofs:
        yield encode(dict(row, proofs = dict(proofs, **{key: ""})))
    for name in ("ledger", "index"):
        value = row[name]
        require(isinstance(value, str) and value, "root missing")
        leading = "1" if value[0] == "0" else "0"
        yield encode(dict(row, **{name: leading + value[1:]}))

def refuse_changed(root, raw, anchor, args):
    for changed in examples(raw):
        try:
            join_store.place(root, args.client, args.client_sha, anchor, changed)
        except ValidatorError as error:
            require(str(error) == "membership evidence refused", "unexpected refusal")
        else:
            raise ValidatorError("incomplete proof accepted")
        require(not os.path.lexists(root / join_store.FILE), "incomplete proof stored")

def check(args):
    directory(args.work)
    directory(args.client.parent)
    require(load_file(args.client, binary = True) == args.client_sha, "sync program differs")
    settings = reading(args.network, args.network_sha)
    values, anchor = join_network.network(settings, args.network_sha)
    join_network.routes(values)
    require(anchor["height"] <= args.height < 2**31 and HEX64.fullmatch(args.policy_sha), "policy input")
    raw = reading(args.rules, args.rules_sha)
    with TemporaryDirectory(dir = args.work, prefix = "membership-") as work:
        root = Path(work)
        store(root, args.rules, settings, raw, args)
        with TemporaryDirectory(dir = root, prefix = "evidence-") as control:
            refuse_changed(Path(control), raw, anchor, args)
        validate(join_store.installed(root, args.client, args.client_sha, anchor), args.height, args.policy_sha)
    print("status = pass check = local_rules height =", args.height)

def empty():
    client = ROOT / "_build/default/bin/octra_state_sync_client.exe"
    for height, reason in (("0", "invalid membership height"), ("1", "missing join context")):
        result = subprocess.run([client, "--join-policy", height], env = {"PATH": os.defpath},
            stdin = subprocess.DEVNULL, capture_output = True, text = True, timeout = 30)
        require(result.returncode == 1 and not result.stdout and result.stderr.strip() == reason,
            "unexpected membership result")
    print("status = pass check = empty_context")
    with TemporaryDirectory(dir = ROOT / "_build", prefix = "import-") as folder:
        parent = Path(folder)
        command = [client, "--stage", parent / "stage", "--chain-id", "octra-mainnet", "--config-hash", "0" * 64]
        result = subprocess.run(command, cwd = parent, env = {"PATH": os.defpath},
            stdin = subprocess.DEVNULL, capture_output = True, text = True, timeout = 30)
        require(result.returncode == 1 and not result.stdout and not list(parent.iterdir())
            and result.stderr.strip() == "error = mainnet rule plan missing", "unexpected import result")
    print("status = pass check = empty_import")

def main():
    if sys.argv[1:] == ["--empty"]:
        empty()
        return
    parser = argparse.ArgumentParser(allow_abbrev = False)
    parser.add_argument("--check", action = "store_true", required = True)
    for name in ("network", "rules", "client"):
        parser.add_argument("--" + name, type = Path, required = True)
        parser.add_argument("--" + name + "-sha", required = True)
    parser.add_argument("--height", type = int, required = True)
    parser.add_argument("--policy-sha", required = True)
    parser.add_argument("--work", type = Path, required = True)
    check(parser.parse_args())

if __name__ == "__main__":
    try:
        main()
    except (KeyError, ValueError, TypeError, OSError, ValidatorError, subprocess.SubprocessError) as error:
        print("status = refused reason =", error, file = sys.stderr)
        raise SystemExit(1)