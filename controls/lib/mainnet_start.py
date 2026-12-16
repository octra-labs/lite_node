# SPDX-License-Identifier: BSD-3-Clause
# Copyright (c) 2023-2026 Octra Labs <dev@octra.org>

import argparse
import base64
import errno
import hashlib
import ipaddress
import json
import os
from pathlib import Path
import re
import signal
import stat
import subprocess
import sys
from urllib.parse import urlsplit, urlunsplit

sys.path.insert(0, str(Path(__file__).resolve().parent))
from validator_common import HEX64, ValidatorError, endpoint_list, env_values, exporter_entries, signer_entries, state_sync_sources, validator_entries

NETWORK = {"OCTRA_CHAIN_ID", "OCTRA_PEERS", "OCTRA_CONSENSUS_CONFIG_HASH", "OCTRA_GC_KEEP_EPOCHS"}
SOURCES = "OCTRA_STATE_SYNC_SOURCES"
READS = "OCTRA_STATE_SYNC_MAX_ACTIVE_CHUNK_READS"
EXPORTERS = "OCTRA_STATE_SYNC_EXPORTERS"
SITE = "OCTRA_RELEASE_SITE_IDENTITY"
SYNC = {EXPORTERS, SOURCES}
SERVE = "OCTRA_STATE_SYNC_ENABLE"
PUBLISH = "OCTRA_STATE_SYNC_FORCE_PUBLISH"
HOST = {"OCTRA_DATA_DIR", "OCTRA_CONSENSUS_MODE", "OCTRA_ADVERTISE_ENDPOINT",
    "OCTRA_API_PORT", "OCTRA_P2P_PORT", "OCTRA_CONSENSUS_PORT"}
PROGRAMS = {"node_sha256": "octra_node.exe", "worker_sha256": "octra_pvac_worker.exe",
    "store_sha256": "check_store.exe"}

def require(valid, reason):
    if not valid:
        raise ValidatorError(reason)

def directory(path):
    info = path.lstat()
    require(path.is_absolute() and path.resolve() == path and stat.S_ISDIR(info.st_mode)
        and info.st_uid in {0, os.geteuid()} and not info.st_mode & 0o022, "directory is not protected: " + str(path))

def load_file(path, binary = False):
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, "rb") as stream:
        info = os.fstat(fd)
        require(stat.S_ISREG(info.st_mode) and info.st_uid in {0, os.geteuid()}
            and not info.st_mode & (0o022 if binary else 0o077), "file is not protected: " + str(path))
        if binary:
            require(info.st_nlink == 1 and os.access(path, os.X_OK), "program is not installed: " + str(path))
            digest = hashlib.sha256()
            for block in iter(lambda: stream.read(1024 * 1024), b""):
                digest.update(block)
            value = digest.hexdigest()
        else:
            value = stream.read()
        after = path.lstat()
        require(os.path.samestat(info, after) and info.st_ctime_ns == after.st_ctime_ns,
            "file changed during read: " + str(path))
        return value

def fields(pairs):
    values = dict(pairs)
    require(len(values) == len(pairs), "duplicate release field")
    return values

def port(raw):
    require(raw.isascii() and raw.isdecimal() and len(raw) <= 5 and not raw.startswith("0")
        and int(raw) <= 65535, "invalid service port")
    return raw

def chunk_reads(raw):
    require(raw.isascii() and raw.isdecimal() and len(raw) <= 2 and not raw.startswith("0")
        and int(raw) <= 64, "snapshot chunk reads must be 1 through 64")
    return raw

def site_identity(raw):
    entries = signer_entries(raw)
    require(len(entries) == 1, "one site identity required")
    address, pub = entries[0]
    encoded_key = base64.b64encode(base64.b64decode(pub, validate = True)).decode("ascii")
    require(raw == address + ":" + encoded_key, "expected address:base64-public-key")
    return address, pub

def fleet_sources(raw, count):
    sources = state_sync_sources(raw)
    require(count in (7, 8) and len(sources) == count and ",".join(sources) == raw, "one explicit snapshot URL per site required")
    seen = set()
    for source in sources:
        require(re.fullmatch(r"[A-Za-z0-9.:/_~\[\]-]+", source), "invalid snapshot URL")
        url = urlsplit(source)
        host = url.hostname
        try:
            ip = ipaddress.ip_address(host)
            name = f"[{ip}]" if ip.version == 6 else str(ip)
        except ValueError:
            label = r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?"
            require(len(host) <= 253 and all(re.fullmatch(label, part) for part in host.split(".")),
                "invalid snapshot host")
            name = host
        number = url.port
        authority = name if number is None else f"{name}:{port(str(number))}"
        require(source == urlunsplit((url.scheme, authority, url.path, "", ""))
            and all(re.fullmatch(r"[A-Za-z0-9._~-]+", part) and part not in (".", "..")
                for part in url.path.split("/")[1:]), "invalid snapshot URL")
        endpoint = (url.scheme, name, number or (443 if url.scheme == "https" else 80), url.path)
        require(endpoint not in seen, "duplicate snapshot endpoint")
        seen.add(endpoint)
    return raw

def preflight(args, env):
    child = None
    received = None
    def stop(number, frame):
        nonlocal received
        received = number
        if child is not None:
            child.send_signal(number)
    saved = {number: signal.signal(number, stop) for number in (signal.SIGTERM, signal.SIGINT)}
    try:
        with subprocess.Popen(args, env = env, stdin = subprocess.DEVNULL) as child:
            if received is not None:
                child.send_signal(received)
            code = child.wait()
    finally:
        for number, handler in saved.items():
            signal.signal(number, handler)
    if received is not None:
        sys.exit(0)
    if code != 0:
        sys.exit(code if code > 0 else 128 - code)

def start(root, check, member = None, session = None):
    directory(root)
    require("_build" not in root.parts, "release must not run from a build tree")
    directory(root / "bin")
    pins = json.loads(load_file(root / "pins.json"), object_pairs_hook = fields)
    required = set(PROGRAMS) | {"network_sha256"}
    require(isinstance(pins, dict) and set(pins) in (required, required | {"rules_sha256"})
        and all(isinstance(v, str) and HEX64.fullmatch(v) for v in pins.values()), "invalid release pins")
    raw = load_file(root / "network.env")
    require(hashlib.sha256(raw).hexdigest() == pins["network_sha256"], "network hash differs")
    extra = {}
    if "rules_sha256" in pins:
        import join_network
        require(member is None and session is None, "opening session is unavailable for join")
        values, anchor = join_network.network(raw, pins["network_sha256"])
        runtime = NETWORK | SYNC | {"OCTRA_VALIDATORS"}
        require(runtime | {"OCTRA_JOIN_RPC"} <= values.keys(), "operator settings are incomplete")
        join_network.routes(values)
        network = {key: values[key] for key in runtime}
        path = root / "verified_rules.json"
        require(hashlib.sha256(load_file(path)).hexdigest() == pins["rules_sha256"], "rules digest differs")
        extra = join_network.context(anchor, path, pins["rules_sha256"])
    else:
        network = env_values(raw.decode("utf-8"), NETWORK | SYNC | {"OCTRA_VALIDATORS", SITE})
    host = env_values(load_file(root / "host.env").decode("utf-8"), HOST | {SERVE, PUBLISH, SOURCES, READS})
    template = SITE in network or SOURCES in host or READS in host
    require(not (extra and template), "join cannot use site settings")
    network_fields = set(network) - {"OCTRA_VALIDATORS"}
    require(network_fields in ((NETWORK | SYNC | {SITE},) if template else (NETWORK, NETWORK | SYNC))
        and set(host) - {SERVE, PUBLISH, SOURCES, READS} == HOST, "operator settings are incomplete")
    require(SERVE not in host or host[SERVE] == "1", "invalid snapshot serving option")
    require(PUBLISH not in host or host[PUBLISH] == "0" or
        host[PUBLISH] == "1" and host.get(SERVE) == "1", "snapshot publishing requires serving")
    if template:
        require({SOURCES, READS} <= host.keys() and host.get(SERVE) == "1", "snapshot host settings are incomplete")
        count = 1 + len(endpoint_list(network["OCTRA_PEERS"]))
        require(fleet_sources(host[SOURCES], count) == network[SOURCES], "snapshot sources differ from pinned network")
        chunk_reads(host[READS])
    keep = network["OCTRA_GC_KEEP_EPOCHS"]
    require(template and keep == "all" or keep.isascii() and keep.isdecimal() and not keep.startswith("0"),
        "invalid GC retention")
    if SYNC <= network.keys():
        exporter_entries(network["OCTRA_STATE_SYNC_EXPORTERS"], network["OCTRA_CHAIN_ID"])
        state_sync_sources(network["OCTRA_STATE_SYNC_SOURCES"])
    require(network["OCTRA_CHAIN_ID"] == "octra-mainnet", "mainnet chain is required")
    require(HEX64.fullmatch(network["OCTRA_CONSENSUS_CONFIG_HASH"]), "invalid consensus configuration hash")
    if "OCTRA_VALIDATORS" in network:
        validator_entries(network["OCTRA_VALIDATORS"], network["OCTRA_CHAIN_ID"])
    peers = endpoint_list(network["OCTRA_PEERS"])
    require(",".join(peers) == network["OCTRA_PEERS"], "invalid peer list")
    advertised = host["OCTRA_ADVERTISE_ENDPOINT"]
    require(endpoint_list(advertised) == [advertised], "invalid advertised endpoint")
    require(host["OCTRA_CONSENSUS_MODE"] in {"bft", "observer"}, "invalid mainnet role")
    ports = [port(host[key]) for key in ("OCTRA_API_PORT", "OCTRA_P2P_PORT", "OCTRA_CONSENSUS_PORT")]
    require(len(set(ports)) == len(ports), "service ports overlap")
    require(advertised.rsplit(":", 1)[1] == host["OCTRA_CONSENSUS_PORT"], "advertised port differs from listener")
    directory(Path(host["OCTRA_DATA_DIR"]))
    if template:
        identity = site_identity(network.pop(SITE))
        require("OCTRA_VALIDATORS" in network, "missing pinned voters")
        writers = dict(exporter_entries(network[EXPORTERS], network["OCTRA_CHAIN_ID"]))
        voting = identity[0] in dict(validator_entries(network["OCTRA_VALIDATORS"], network["OCTRA_CHAIN_ID"]))
        require(host["OCTRA_CONSENSUS_MODE"] == ("bft" if voting else "observer"), "site role differs from pinned roster")
        require((keep == "all") == (not voting), "history retention differs from pinned role")
        require(voting or identity[0] not in writers, "archive wallet is an opening exporter")
        require(PUBLISH not in host or host[PUBLISH] == "0" or
            voting and writers.get(identity[0]) == identity[1], "site cannot force snapshot publication")
        wallet = json.loads(load_file(Path(host["OCTRA_DATA_DIR"]) / "wallet.json"), object_pairs_hook = fields)
        require(isinstance(wallet, dict) and (wallet.get("address"), wallet.get("pub")) == identity,
            "local wallet differs from pinned site identity")
    programs = {key: str(root / "bin" / name) for key, name in PROGRAMS.items()}
    for key, path in programs.items():
        require(load_file(Path(path), binary = True) == pins[key], "program hash differs: " + key)
    env = {**host, **network, **extra, "PATH": os.defpath, "OCTRA_BINARY_HASH": pins["node_sha256"],
        "OCTRA_PVAC_VERIFY_WORKER": programs["worker_sha256"], "OCTRA_PVAC_VERIFY_WORKER_HASH": pins["worker_sha256"],
        "OCTRA_OPERATOR_RPC_URL": urlunsplit(("http", "127.0.0.1:" + ports[0], "/rpc", "", ""))}
    args = [programs["store_sha256"], "--restart", host["OCTRA_DATA_DIR"]]
    os.chdir(root)
    if member is not None:
        data, entry = member
        require(host["OCTRA_DATA_DIR"] == data, "signer directory differs")
        require(host["OCTRA_CONSENSUS_MODE"] == "bft", "signer requires validator role")
        entries = signer_entries(entry)
        require(len(entries) == 1, "expected one signer")
        os.execve(args[0], [args[0], "--opening-member", data, *entries[0]], env)
    if check:
        os.execve(args[0], args, env)
    if session is not None:
        require(host["OCTRA_CONSENSUS_MODE"] == "bft" and len(set(session)) == 3
            and all(fd >= 3 and os.get_inheritable(fd) for fd in session)
            and all(stat.S_ISFIFO(os.fstat(fd).st_mode) for fd in session[:2])
            and stat.S_ISREG(os.fstat(session[2]).st_mode), "invalid opening signer channels")
    preflight(args, env)
    node = programs["node_sha256"]
    os.execve(node, [node] if session is None else [node, "--opening-session", *map(str, session)], env)

if __name__ == "__main__":
    parser = argparse.ArgumentParser(allow_abbrev = False)
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--check", action = "store_true")
    mode.add_argument("--opening-member", nargs = 2, metavar = ("DATA", "ENTRY"))
    mode.add_argument("--opening-session", type = int, nargs = 3, metavar = ("INPUT", "OUTPUT", "OWNER"))
    parser.add_argument("directory", type = Path)
    args = parser.parse_args()
    try:
        start(args.directory, args.check, args.opening_member, args.opening_session)
    except (OSError, ValidatorError, ValueError) as error:
        if isinstance(error, OSError) and error.errno in (errno.EAGAIN, errno.ENOMEM):
            print("event = mainnet_start status = retry errno =", error.errno, file = sys.stderr)
            sys.exit(75)
        print("event = mainnet_start status = refused reason =", error, file = sys.stderr)
        sys.exit(78)