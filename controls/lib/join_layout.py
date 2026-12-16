# SPDX-License-Identifier: BSD-3-Clause
# Copyright (c) 2023-2026 Octra Labs <dev@octra.org>

import argparse
import hashlib
import json
import os
from pathlib import Path
import shlex
import subprocess
import sys
from tempfile import NamedTemporaryFile

sys.path.insert(0, str(Path(__file__).resolve().parent))
import mainnet_start as start
from join_network import network, routes
from join_store import installed
from validator_common import ValidatorError, endpoint_list

IMAGES = dict(start.PROGRAMS, sync_sha256 = "octra_state_sync_client.exe", control_sha256 = "bft_control_tx.exe")

def encode(values):
    return "".join(key + "=" + shlex.quote(values[key]) + "\n" for key in sorted(values)).encode("ascii")

def settings(root, expected, data, advertised, api, peer, consensus):
    start.directory(root)
    start.directory(root / "bin")
    start.directory(data.parent)
    start.require(data.is_absolute() and data.resolve() == data and data != root
        and root not in data.parents and data not in root.parents, "separate data directory required")
    if data.exists():
        start.directory(data)
    api, peer, consensus = [start.port(item) for item in (api, peer, consensus)]
    start.require(len({api, peer, consensus}) == 3, "service ports overlap")
    start.require(endpoint_list(advertised) == [advertised] and advertised.endswith(":" + consensus),
        "advertised endpoint differs")
    bundle = root / "network.env"
    values, anchor = network(start.load_file(bundle), expected)
    start.require(start.NETWORK | start.SYNC | {"OCTRA_JOIN_RPC"} <= values.keys(), "missing operator settings")
    routes(values)
    paths = {key: root / "bin" / name for key, name in IMAGES.items()}
    images = {key: start.load_file(path, binary = True) for key, path in paths.items()}
    start.require(len(set(images.values())) == len(images), "duplicate program")
    client = installed(root, paths["sync_sha256"], images["sync_sha256"], anchor)
    pins = {key: images[key] for key in start.PROGRAMS}
    pins.update(network_sha256 = expected, rules_sha256 = client.pin)
    host = dict(OCTRA_DATA_DIR = str(data), OCTRA_CONSENSUS_MODE = "bft",
        OCTRA_ADVERTISE_ENDPOINT = advertised, OCTRA_API_PORT = api, OCTRA_P2P_PORT = peer,
        OCTRA_CONSENSUS_PORT = consensus, OCTRA_STATE_SYNC_FORCE_PUBLISH = "0")
    local = dict(values, **host, OCTRA_BINARY_HASH = images["node_sha256"], OCTRA_OPERATOR_ROLE = "validator",
        OCTRA_OPERATOR_NETWORK_BUNDLE = str(bundle), OCTRA_OPERATOR_NETWORK_SHA256 = expected,
        OCTRA_OPERATOR_CONFIG = str(root / "node.env"), OCTRA_OPERATOR_BINARY = str(paths["node_sha256"]),
        OCTRA_OPERATOR_SYNC_BINARY = str(client.path), OCTRA_OPERATOR_SYNC_BINARY_HASH = client.digest,
        OCTRA_OPERATOR_CONTROL_BINARY = str(paths["control_sha256"]),
        OCTRA_OPERATOR_CONTROL_BINARY_HASH = images["control_sha256"],
        OCTRA_PVAC_VERIFY_WORKER = str(paths["worker_sha256"]),
        OCTRA_PVAC_VERIFY_WORKER_HASH = images["worker_sha256"],
        OCTRA_OPERATOR_RPC_URL = f"http://127.0.0.1:{api}/rpc")
    return {"host.env": encode(host), "node.env": encode(local),
        "pins.json": json.dumps(pins, sort_keys = True, separators = (",", ":")).encode("ascii")}

def write(root, rows):
    for name, raw in rows.items():
        path = root / name
        if os.path.lexists(path):
            start.require(start.load_file(path) == raw, "existing settings differ: " + name)
    for name, raw in rows.items():
        path = root / name
        if not os.path.lexists(path):
            with NamedTemporaryFile(dir = root, prefix = ".operator-") as stream:
                stream.write(raw)
                stream.flush()
                os.fsync(stream.fileno())
                os.link(stream.name, path)
        start.require(start.load_file(path) == raw, "operator settings changed")
    fd = os.open(root, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)

def main():
    parser = argparse.ArgumentParser(allow_abbrev = False)
    parser.add_argument("--root", type = Path, required = True)
    parser.add_argument("--network-sha", required = True)
    parser.add_argument("--data", type = Path, required = True)
    for name in ("advertise", "api-port", "p2p-port", "consensus-port"):
        parser.add_argument("--" + name, required = True)
    action = parser.add_mutually_exclusive_group()
    action.add_argument("--write", action = "store_true")
    action.add_argument("--new-identity", action = "store_true")
    action.add_argument("--finish-identity", action = "store_true")
    args = parser.parse_args()
    rows = settings(args.root, args.network_sha, args.data, args.advertise, args.api_port,
        args.p2p_port, args.consensus_port)
    if args.write:
        write(args.root, rows)
    if args.new_identity or args.finish_identity:
        import join_identity
        address = join_identity.create(args.root, args.data, args.network_sha, rows, args.finish_identity)
        print("status = installed address =", address, "path =", args.data / "wallet.json")
        print("note = Back up this wallet privately now, before funding.")
        print("note = Never run this wallet on a second machine while the first can sign.")
    for name, raw in rows.items():
        print("file =", name, "sha256 =", hashlib.sha256(raw).hexdigest())

if __name__ == "__main__":
    try:
        main()
    except (KeyError, ValueError, OSError, ValidatorError, subprocess.SubprocessError) as error:
        print("status = refused reason =", error, file = sys.stderr)
        raise SystemExit(1)