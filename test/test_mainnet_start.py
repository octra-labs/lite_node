# SPDX-License-Identifier: BSD-3-Clause
# Copyright (c) 2023-2026 Octra Labs <dev@octra.org>

import hashlib
import json
import os
from pathlib import Path
import selectors
import shutil
import signal
import subprocess
import sys
import uuid
from urllib.parse import urlsplit
from test_rule_start import release_inputs
from archive_pin.check import inventory as store_files, roster, stores
from snapshot_observer import observer_env, ports

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "controls" / "lib"))
from validator_common import FORBIDDEN_KEYS, JOIN_EPOCH

def digest(path):
    with path.open("rb") as stream:
        result = hashlib.sha256()
        for block in iter(lambda: stream.read(1024 * 1024), b""):
            result.update(block)
        return result.hexdigest()

def put(path, data):
    path.write_text(data)
    path.chmod(0o600)

def check_direct(root, node, store, network, host):
    data = root / "unopened"
    env = {**network, **host, "PATH": os.defpath, "OCTRA_DATA_DIR": str(data)}
    profiles = {"OCTRA_BFT_RELEASE_PROFILE": "devnet_full_v1",
        "OCTRA_BFT_CRYPTO_PROFILE": "private_v1", "OCTRA_BFT_ADMIT_OPS": "encrypt,decrypt"}
    def refused(values, reason):
        result = subprocess.run([node], cwd = root, env = {**env, **values}, stdin = subprocess.DEVNULL,
            capture_output = True, text = True, timeout = 30)
        output = result.stdout + result.stderr
        assert result.returncode == 1 and reason in output, (result.returncode, reason, output)
        assert "event = storage_ready" not in output and not data.exists(), output
    prefix = 'event = startup_inputs status = refused reason = "'
    refused({}, prefix + 'mainnet requires a committed HEAD"')
    limits = {"OCTRA_BFT_PROPOSAL_MAX_BYTES": "5000000", "OCTRA_BFT_PROPOSAL_MAX_TXS": "1000",
        "OCTRA_BFT_PROPOSAL_MAX_OU": "10000000000", JOIN_EPOCH: "100"}
    limits.update({
        "OCTRA_BFT_TIMEOUT_BASE_MS": "3000", "OCTRA_BFT_TIMEOUT_ROUND_MS": "1000",
        "OCTRA_BFT_PROPOSE_TIMEOUT_MS": "3000", "OCTRA_BFT_PROPOSAL_BUILD_GRACE_MS": "180000",
        "OCTRA_BFT_PROPOSAL_VERIFY_GRACE_MS": "180000", "OCTRA_BFT_LIVENESS_STALL_SEC": "150",
        "OCTRA_VALIDATOR_READY_MAX_LAG_EPOCHS": "64", "OCTRA_QUARANTINE_MISMATCH_THRESHOLD": "3",
        "OCTRA_QUARANTINE_POLL_SEC": "15", "OCTRA_QUARANTINE_AHEAD_STREAK_THRESHOLD": "5",
        "OCTRA_QUARANTINE_AHEAD_GRACE_EPOCHS": "32", "OCTRA_QUARANTINE_AHEAD_DRIFT_TOLERANCE": "2",
        "OCTRA_CATCHUP_SOFT_MAX_LAG": "4"})
    def restart(values, reason):
        result = subprocess.run([store, "--restart", data], cwd = root, env = {**env, **values},
            capture_output = True, text = True, timeout = 30)
        assert result.returncode == 2 and reason in result.stderr, (result.returncode, result.stderr)
        assert not data.exists(), "restart check created storage"
    restart({}, "mainnet requires a committed HEAD")
    local_inputs = ("REPLAY_HEADER_JSON", "REPLAY_BUNDLE_JSON", "EXIT_AFTER_REPLAY", "REPLAY_TRACE",
        "CHAOS_FAIL_AT", "CHAOS_FAIL_KIND", "CHAOS_KILL_AT", "CHAOS_PAUSE_AT", "CHAOS_PAUSE_MS",
        "ALLOW_UNSAFE_QUORUM", "CONSENSUS_ALLOW_DYNAMIC_PEERS",
        "EMISSION_GUARD", "LEGACY_TOTAL_SUPPLY_RAW", "VALIDATORS_NEXT", "VALIDATORS_ACTIVATE_EPOCH",
        "VALIDATORS_NEXT_EPOCH", "P2P_UPGRADE_ACTIVATE_EPOCH", "P2P_UPGRADE_BINARY_HASH",
        "P2P_UPGRADE_CONFIG_HASH", "P2P_ROLLBACK_ACTIVATE_EPOCH", "P2P_ROLLBACK_BINARY_HASH",
        "P2P_ROLLBACK_CONFIG_HASH", "P2P_REQUIRE_BINARY_HASH",
        "STEALTH_MIN_OU", "STEALTH_FEE_JITTER_MIN", "STEALTH_FEE_JITTER_MAX", "STEALTH_MAX_PER_EPOCH",
        "STEALTH_MAX_DEFER", "STEALTH_INLINE_VERIFY", "FHE_MAX_PER_EPOCH", "MULTI_EXEC_MAX_CALLS",
        "FEE_RECIPIENT", "PREVERIFY_RECEIPT_ACTIVATION_EPOCH", "PROPOSAL_PROTOCOL_ACTIVATION_EPOCH",
        "PVAC_MIGRATION_ROOT", "VALIDATOR_FUTURE_ACTIVATION_EPOCH")
    settings = ["OCTRA_" + name for name in local_inputs]
    settings.extend(sorted(key for key in FORBIDDEN_KEYS if key.startswith("OCTRA_SKIP_")))
    settings.extend("OCTRA_" + name + "_FUTURE" for name in ("SKIP", "REPLAY", "CHAOS", "P2P_UPGRADE", "P2P_ROLLBACK"))
    for key in settings:
        reason = "mainnet rejects " + key
        for raw in ("", "0"):
            refused({key: raw}, prefix + reason + '"')
            restart({key: raw}, reason)
    for key, value in limits.items():
        reason = "mainnet rejects " + key
        for raw in (value, "", "2048"):
            refused({key: raw}, prefix + reason + '"')
            restart({key: raw}, reason)
    refused({"OCTRA_EMISSION_ACTIVATION_EPOCH": "1"}, prefix + 'mainnet rejects epoch-based emission"')
    refused({"OCTRA_BFT_RELEASE_PROFILE": "devnet_private_v1"}, prefix + 'mainnet rejects OCTRA_BFT_RELEASE_PROFILE"')
    for key, value in profiles.items():
        for raw in (value, ""):
            refused({key: raw}, prefix + "mainnet rejects " + key + '"')
    refused({**profiles, "OCTRA_CHAIN_ID": "octra-devnet-9871-cluster", "OCTRA_GRPC_ENABLE": "invalid"},
        "event = rule_plan status = rejected reason = opening release network differs")

def check_grpc(root, node, package, archive):
    work = root / "archive"
    work.mkdir()
    stores(archive, work)
    data = work / "opening-start-first"
    plan = json.loads(package.read_bytes())
    roster(plan, work / "old", data)
    assert json.loads((data / "HEAD.json").read_bytes())["epoch_id"] == json.loads(plan["head"])["epoch_id"] + 1
    before = store_files(data)
    values = {"OCTRA_CHAIN_ID": plan["chain"], "OCTRA_GRPC_ENABLE": "invalid",
        "OCTRA_CONSENSUS_CONFIG_HASH": plan["config"], "OCTRA_VALIDATORS": json.loads((work / "voters").read_bytes())["entries"]}
    run = subprocess.run([node, "--observer"], cwd = work, env = observer_env(data, values, *ports()),
        stdin = subprocess.DEVNULL, capture_output = True, text = True, timeout = 30)
    output = run.stdout + run.stderr
    assert run.returncode == 1 and "event = config status = rejected reason = OCTRA_GRPC_ENABLE is invalid" in output, output
    assert "event = storage_ready" not in output and "event = pvac_worker" not in output, output
    after = store_files(data)
    assert after == before, sorted(str(path) for path in before.keys() | after.keys() if before.get(path) != after.get(path))

def check(root, start, node, store, worker, prepare, child_program, package, seal, archive):
    has_plan, pinned = release_inputs(package, seal)
    assert has_plan and pinned
    check_grpc(root, node, package, archive)
    release = root / "release"
    bins = release / "bin"
    bins.mkdir(parents = True)
    data = root / ".keys"
    data.mkdir(mode = 0o700)
    empty = root / "uncommitted"
    empty.mkdir(mode = 0o700)
    setup = subprocess.run([prepare, "--rule-store", data, "before", "0"],
        capture_output = True, text = True, check = True, timeout = 60)
    members = json.loads(setup.stdout.splitlines()[-1])["validators"]
    network = release / "network.env"
    host = release / "host.env"
    pins = release / "pins.json"
    def write_env(path, values):
        put(path, "".join(k + "=" + "'" + v + "'\n" for k, v in values.items()))
    net = {"OCTRA_CHAIN_ID": "octra-mainnet", "OCTRA_VALIDATORS": members,
        "OCTRA_PEERS": "127.0.0.1:9001", "OCTRA_CONSENSUS_CONFIG_HASH": "a" * 64, "OCTRA_GC_KEEP_EPOCHS": "8192"}
    if pinned:
        del net["OCTRA_VALIDATORS"]
    local = {"OCTRA_DATA_DIR": str(empty if has_plan else data), "OCTRA_CONSENSUS_MODE": "bft",
        "OCTRA_API_PORT": "8080", "OCTRA_CONSENSUS_PORT": "9001", "OCTRA_P2P_PORT": "9000",
        "OCTRA_ADVERTISE_ENDPOINT": "127.0.0.1:9001"}
    write_env(network, net)
    write_env(host, local)
    files = {"node_sha256": node, "worker_sha256": worker, "store_sha256": store}
    installed = {"node_sha256": bins / "octra_node.exe", "worker_sha256": bins / "octra_pvac_worker.exe",
        "store_sha256": bins / "check_store.exe"}
    hashes = {"network_sha256": digest(network)}
    for key, path in files.items():
        shutil.copy(path, installed[key])
        hashes[key] = digest(path)
    put(pins, json.dumps(hashes))
    serve = "OCTRA_STATE_SYNC_ENABLE"
    program_keys = "OCTRA_PROGRAM_RELEASE_KEYS"
    env = {"PATH": os.defpath, "OCTRA_FEE_RECIPIENT": "not from host", "OCTRA_CHAIN_ID": "other",
        program_keys: "not from host", serve: "1"}
    cmd = ["sh", str(start)]
    def run(flags, code, reason, directory = release):
        got = subprocess.run([*cmd, *flags, directory], cwd = root, env = env,
            stdin = subprocess.DEVNULL, capture_output = True, text = True, timeout = 30)
        text = got.stdout + got.stderr
        assert got.returncode == code and reason in text, (flags, reason, code, got.returncode, text)
        return got
    def inventory():
        return {p.relative_to(root): digest(p) if p.is_file() else "directory"
            for folder in (empty, data) for p in folder.rglob("*")}
    before = inventory()
    in_build = root / "_build" / "release"
    in_build.mkdir(parents = True, mode = 0o700)
    run(["--check"], 78, "release must not run from a build tree", in_build)
    check_direct(root, installed["node_sha256"], installed["store_sha256"], net, local)
    boot_reason = "mainnet requires a committed HEAD" if has_plan else "mainnet rule plan missing"
    run(["--check"], 2, boot_reason)
    denied = run([], 2, boot_reason)
    assert "event = storage_ready" not in denied.stdout + denied.stderr
    assert inventory() == before, "refused start changed the copy"
    alternate = {**net, "OCTRA_VALIDATORS": members} if pinned else {k: v for k, v in net.items() if k != "OCTRA_VALIDATORS"}
    write_env(network, alternate)
    put(pins, json.dumps({**hashes, "network_sha256": digest(network)}))
    run(["--check"], 2, "snapshot signer list differs from release" if pinned else "mainnet requires an explicit validator set")
    assert inventory() == before, "refused signer authority changed the copy"
    write_env(network, {k: v for k, v in net.items() if k != "OCTRA_PEERS"})
    put(pins, json.dumps({**hashes, "network_sha256": digest(network)}))
    run([], 78, "operator settings are incomplete")
    write_env(network, {**net, "OCTRA_PEERS": ""})
    put(pins, json.dumps({**hashes, "network_sha256": digest(network)}))
    run([], 78, "peer endpoint list is empty")
    assert inventory() == before, "missing peers changed the copy"
    write_env(network, net)
    put(pins, json.dumps(hashes))
    for value in ("", "release=+kg0FH9uaQw2k+/2EzYEZAPNiuKhTzGzxAc1hWkjlWU="):
        write_env(host, {**local, program_keys: value})
        run(["--check"], 78, "unsupported env key")
        write_env(host, local)
        write_env(network, {**net, program_keys: value})
        put(pins, json.dumps({**hashes, "network_sha256": digest(network)}))
        run(["--check"], 78, "unsupported env key")
        write_env(network, net)
        put(pins, json.dumps(hashes))
    for key in ("OCTRA_EMISSION_ACTIVATION_EPOCH", "OCTRA_EMISSION_GUARD", "OCTRA_EMISSION_PROFILE",
        "OCTRA_VALIDATOR_ENTRY_ACTIVATION_EPOCH", "OCTRA_SKIP_INDEX_MATCH"):
        write_env(host, {**local, key: "1"})
        run([], 78, "unsupported env key")
        write_env(host, local)
        write_env(network, {**net, key: "1"})
        put(pins, json.dumps({**hashes, "network_sha256": digest(network)}))
        run(["--check"], 78, "unsupported env key")
        write_env(network, net)
        put(pins, json.dumps(hashes))
    assert inventory() == before, "rejected settings changed the copy"
    for key, value, reason in [("OCTRA_CONSENSUS_MODE", "single", "invalid mainnet role"),
        ("OCTRA_P2P_PORT", "8080", "ports overlap"),
        ("OCTRA_ADVERTISE_ENDPOINT", "127.0.0.1:9000", "advertised port differs from listener")]:
        write_env(host, {**local, key: value})
        run(["--check"], 78, reason)
    write_env(host, {**local, "OCTRA_DATA_DIR": str(data), "OCTRA_ADVERTISE_ENDPOINT": "192.0.2.123:9001"})
    run(["--check"], 2, "not on a local IPv4 interface")
    write_env(host, local)
    host.chmod(0o644)
    run([], 78, "file is not protected")
    host.chmod(0o600)
    write_env(network, {**net, "OCTRA_CHAIN_ID": "octra-devnet-9871-cluster"})
    run([], 78, "network hash differs")
    put(pins, json.dumps({**hashes, "network_sha256": digest(network)}))
    run([], 78, "mainnet chain is required")
    for extra, reason in [({"OCTRA_STATE_SYNC_EXPORTERS": members}, "settings are incomplete"),
        ({"OCTRA_STATE_SYNC_EXPORTERS": members, "OCTRA_STATE_SYNC_SOURCES": "unused"}, "two exporter identities")]:
        write_env(network, {**net, **extra})
        put(pins, json.dumps({**hashes, "network_sha256": digest(network)}))
        run(["--check"], 78, reason)
    write_env(network, {**net, "OCTRA_GC_KEEP_EPOCHS": "1"})
    put(pins, json.dumps({**hashes, "network_sha256": digest(network)}))
    run(["--check"], 2, "OCTRA_GC_KEEP_EPOCHS")
    write_env(network, net)
    for key in files:
        put(pins, json.dumps({**hashes, key: "0" * 64}))
        run([], 78, "program hash differs: " + key)
    put(pins, json.dumps(hashes)[:-1] + ', "node_sha256": "' + hashes["node_sha256"] + '"}')
    run([], 78, "duplicate release field")
    checker = installed["store_sha256"]
    checker.unlink()
    shutil.copy(child_program, checker)
    put(pins, json.dumps({**hashes, "store_sha256": digest(checker)}))
    denied = run([], 1, "event = startup_inputs status = refused" if has_plan else "event = rule_plan status = rejected")
    assert boot_reason in denied.stdout + denied.stderr, denied
    assert "checked = " in denied.stdout and "event = storage_ready" not in denied.stdout + denied.stderr, denied
    assert inventory() == before, "node plan refusal changed the copy"
    checker.unlink()
    shutil.copy(store, checker)
    program = installed["node_sha256"]
    program.unlink()
    shutil.copy(child_program, program)
    put(pins, json.dumps({**hashes, "node_sha256": digest(program)}))
    run([], 2, boot_reason)
    checker.unlink()
    shutil.copy(child_program, checker)
    put(pins, json.dumps({**hashes, "node_sha256": digest(program), "store_sha256": digest(checker)}))
    output = run([], 0, "OCTRA_CONSENSUS_MODE").stdout
    assert all("=" in line for line in output.splitlines()), output
    child = dict(line.split("=", 1) for line in output.splitlines())
    assert "checked " in child and child["checked "] != child["pid "], "preflight did not finish before start"
    assert "OCTRA_FEE_RECIPIENT" not in child and child["OCTRA_CHAIN_ID"] == net["OCTRA_CHAIN_ID"], child
    assert program_keys not in child, "program release keys inherited from parent"
    assert child["OCTRA_BINARY_HASH"] == digest(program), child
    assert serve not in child, "snapshot serving inherited from parent"
    publish = "OCTRA_STATE_SYNC_FORCE_PUBLISH"
    write_env(host, {**local, publish: "0"})
    stopped = run([], 0, publish + "=0").stdout.splitlines()
    assert stopped.count(publish + "=0") == 1
    write_env(host, {**local, publish: "2"})
    run([], 78, "snapshot publishing requires serving")
    write_env(host, {**local, serve: "1"})
    served = run([], 0, serve + "=1").stdout.splitlines()
    assert served.count(serve + "=1") == 1 and not any(row.startswith("OCTRA_STATE_SYNC_EXPORTERS=") for row in served)
    write_env(host, {**local, serve: "yes"})
    run([], 78, "invalid snapshot serving option")
    write_env(host, {**local, "OCTRA_STATE_SYNC_EXPORTERS": members})
    run([], 78, "unsupported env key")
    write_env(host, local)
    uri = urlsplit(child["OCTRA_OPERATOR_RPC_URL"])
    assert (uri.scheme, uri.hostname, uri.port, uri.path) == ("http", "127.0.0.1", 8080, "/rpc"), uri
    with subprocess.Popen([*cmd, release], cwd = root, env = env,
        stdin = subprocess.PIPE, stdout = subprocess.PIPE) as process:
        try:
            with selectors.DefaultSelector() as poll:
                poll.register(process.stdout, selectors.EVENT_READ)
                assert poll.select(15), "foreground start timed out"
            assert process.stdout.readline().startswith(b"checked = "), "preflight did not run"
            assert process.stdout.readline() == f"pid = {process.pid}\n".encode(), "node is not foreground process"
            process.terminate()
            assert process.wait(timeout = 5) == -signal.SIGTERM, "foreground signal did not reach process"
        finally:
            if process.poll() is None:
                process.kill()
    assert inventory() == before, "launcher changed store or wallet"
    put(release / "wait.check", "")
    for requested, expected in [(True, 0), (False, 128 + signal.SIGTERM)]:
        with subprocess.Popen([*cmd, release], cwd = root, env = env,
            stdin = subprocess.DEVNULL, stdout = subprocess.PIPE) as process:
            try:
                with selectors.DefaultSelector() as poll:
                    poll.register(process.stdout, selectors.EVENT_READ)
                    assert poll.select(15), "preflight start timed out"
                name, pid = process.stdout.readline().decode().split(" = ")
                assert name == "checking", "expected running preflight"
                os.kill(process.pid if requested else int(pid), signal.SIGTERM)
                assert process.wait(timeout = 4) == expected, "preflight exit status differs"
                assert process.stdout.read() == b"", "cancelled preflight started node"
                try:
                    os.kill(int(pid), 0)
                except ProcessLookupError:
                    pass
                else:
                    raise AssertionError("cancelled preflight retained child")
            finally:
                if process.poll() is None:
                    process.kill()

if __name__ == "__main__":
    start, node, store, worker, prepare, child_program, package, seal, archive = [Path(v).resolve() for v in sys.argv[1:]]
    source = Path(os.environ.get("DUNE_SOURCEROOT", os.getcwd())).resolve(strict = True)
    if "_build" in source.parts or ("DUNE_SOURCEROOT" in os.environ and not (source / "dune-project").is_file()):
        raise ValueError("expected installation outside the build tree")
    root = source / "runtime_data" / "tests" / ("operator-" + uuid.uuid4().hex)
    root.mkdir(parents = True, mode = 0o700)
    try:
        check(root, start, node, store, worker, prepare, child_program, package, seal, archive)
    finally:
        shutil.rmtree(root)
    print("status = pass test = mainnet_start")