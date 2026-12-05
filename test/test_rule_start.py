# SPDX-License-Identifier: BSD-3-Clause
# Copyright (c) 2023-2026 Octra Labs <dev@octra.org>

import os
import hashlib
import json
import selectors
import shutil
import signal
import subprocess
import sys
import time
import uuid
from pathlib import Path
from urllib.parse import urlunsplit

def release_inputs(package, seal):
    raw = package.read_bytes()
    opening = json.loads(raw)
    pins = json.loads(seal.read_bytes())
    if opening is None:
        assert pins is None
        return False, False
    assert isinstance(opening, dict) and opening["chain"] == "octra-mainnet"
    if pins is None:
        assert "funding" not in opening
        return True, False
    assert "funding" in opening and pins["package_sha256"] == hashlib.sha256(raw).hexdigest()
    return True, True

def check(binary, chain, mode, flags, root, pinned, program_keys = None):
    assert not root.exists()
    env = {key: value for key, value in os.environ.items()
           if not key.startswith("OCTRA_")}
    env.update({
        "OCTRA_DATA_DIR": str(root / "data"),
        "OCTRA_PVAC_VERIFY_WORKER": str(root / "worker"),
        "OCTRA_CONSENSUS_PORT": "0",
    })
    if program_keys is not None:
        env["OCTRA_PROGRAM_RELEASE_KEYS"] = program_keys
    if chain is not None:
        env["OCTRA_CHAIN_ID"] = chain
    if mode is not None:
        env["OCTRA_CONSENSUS_MODE"] = mode
    result = subprocess.run(
        [binary, *flags], env = env, capture_output = True,
        text = True, timeout = 15,
    )
    output = result.stdout + result.stderr
    denied = "event = rule_plan status = rejected reason = unsupported_chain"
    assert result.returncode == 1, output
    assert not root.exists(), "startup wrote before validation"
    if program_keys is not None:
        assert "invalid program release key entry" in output and "event = pvac_worker" not in output, output
    elif chain == "octra-devnet-9871-cluster":
        assert denied not in output, output
        assert "event = pvac_worker status = rejected" in output, output
    elif not chain:
        assert "chain id is required" in output and denied not in output, output
    elif chain == "octra-mainnet":
        if "--init" in flags:
            reason = "mainnet cannot initialize a new chain"
        elif flags or mode in {"bft", "observer"}:
            reason = "mainnet requires a committed HEAD" if pinned else "mainnet requires an explicit validator set"
        else:
            reason = "mainnet requires a BFT role"
        assert reason in output and denied not in output, output
        assert "event = pvac_worker" not in output, output
    else:
        assert denied in output, (chain, mode, flags, output)
        assert "event = pvac_worker" not in output, output

def node_stop(binary, cwd, env, root, signum, fault):
    process = subprocess.Popen([binary, "--observer"], cwd = cwd, env = env,
        stdout = subprocess.PIPE, stderr = subprocess.STDOUT, start_new_session = True)
    output = bytearray()
    try:
        with selectors.DefaultSelector() as poll:
            poll.register(process.stdout, selectors.EVENT_READ)
            end = time.monotonic() + 30
            while b"event = observer_mode" not in output:
                assert time.monotonic() < end, output
                for key, _ in poll.select(0.5):
                    data = os.read(key.fd, 65536)
                    assert data, output
                    output.extend(data)
        if fault == "wal":
            wal = root / "wal"
            wal.mkdir(exist_ok = True)
            evidence = wal / "0000000001.wal"
        elif fault == "marker":
            evidence = root / "epoch_commit_in_progress.json"
        if fault:
            with evidence.open("xb") as file:
                file.write(b"{")
        process.send_signal(signum)
        rest, _ = process.communicate(timeout = 10)
        output.extend(rest)
        if fault:
            assert process.returncode == 78 and b"event = node_stop status = refused" in output, output
            assert evidence.read_bytes() == b"{" and b"event = node_stop status = closed" not in output, output
            evidence.rename(cwd / (fault + ".refused"))
        else:
            assert process.returncode == 0 and b"event = node_stop status = closed" in output, output
            assert not list((root / "wal").glob("*.wal"))
    finally:
        if process.poll() is None:
            os.killpg(process.pid, signal.SIGKILL)
            process.wait(timeout = 5)

def anchor_case(binary, worker, prepare, mode, offset, work, stop = False):
    root = work / ".keys" / f"{mode}_{offset}"
    root.mkdir(parents = True, mode = 0o700)
    setup = subprocess.run([prepare, "--rule-store", str(root), mode, str(offset)],
        capture_output = True, text = True, timeout = 60)
    assert setup.returncode == 0, setup.stdout + setup.stderr
    sample = json.loads(setup.stdout.splitlines()[-1])
    assert sample["activation"] == 1_299_000 and sample["anchor_epoch"] == 1_293_376
    assert sample["epoch"] == 1_298_999 if mode == "before" else sample["epoch"] == 1_299_000 + offset
    paths = [root / "HEAD.json", root / "commit_journal.log", root / "chaindata/epochlog/epochs.dat"]
    before = {path: path.read_bytes() if path.exists() else None for path in paths}
    cwd = work / "process" / f"{mode}_{offset}"
    cwd.mkdir(parents = True)
    env = {key: value for key, value in os.environ.items() if not key.startswith("OCTRA_")}
    env.update({"OCTRA_CHAIN_ID": "octra-devnet-9871-cluster", "OCTRA_DATA_DIR": str(root),
        "OCTRA_PVAC_VERIFY_WORKER": worker,
        "OCTRA_PVAC_VERIFY_WORKER_HASH": hashlib.sha256(Path(worker).read_bytes()).hexdigest(),
        "OCTRA_PVAC_VERIFY_MAX_RSS_MB": "512", "OCTRA_CONSENSUS_MODE": "observer",
        "OCTRA_CONSENSUS_PORT": "0", "OCTRA_API_PORT": "0", "OCTRA_P2P_PORT": "0",
        "OCTRA_PEERS": "", "OCTRA_CONSENSUS_ALLOW_DYNAMIC_PEERS": "0",
        "OCTRA_VALIDATORS": sample["validators"], "OCTRA_CONSENSUS_CONFIG_HASH": sample["config_hash"]})
    if stop:
        for signum, fault in [(signal.SIGTERM, None), (signal.SIGINT, None),
            (signal.SIGTERM, "wal"), (signal.SIGTERM, "marker")]:
            node_stop(binary, cwd, env, root, signum, fault)
            assert before == {path: path.read_bytes() if path.exists() else None for path in paths}
        print("status = pass test = node_stop boots = 4")
        return
    process = subprocess.Popen([binary, "--observer"], cwd = cwd, env = env, stdout = subprocess.PIPE,
        stderr = subprocess.STDOUT, start_new_session = True)
    output = bytearray()
    completed = False
    try:
        with selectors.DefaultSelector() as selector:
            selector.register(process.stdout, selectors.EVENT_READ)
            deadline = time.monotonic() + 30
            while time.monotonic() < deadline:
                for key, _ in selector.select(0.1):
                    chunk = os.read(key.fd, 65536)
                    if chunk:
                        output.extend(chunk)
                if b"event = rule_graph rule = seatless status = awaiting_anchor" in output:
                    completed = True
                    break
                if b"node version = " in output or b"event = profile_switch" in output:
                    break
                if process.poll() is not None:
                    break
    finally:
        try:
            os.killpg(process.pid, signal.SIGTERM)
        except ProcessLookupError:
            pass
        try:
            rest, _ = process.communicate(timeout = 5)
        except subprocess.TimeoutExpired:
            os.killpg(process.pid, signal.SIGKILL)
            rest, _ = process.communicate(timeout = 5)
        output.extend(rest)
    text = output.decode(errors = "replace")
    assert "event = pvac_worker status = ready" in text, text
    assert "event = circle_worker status = ready" in text, text
    assert f"starting epoch = {sample['epoch']}" in text, text
    if mode == "before":
        assert completed, text
        assert "event = rule_graph rule = circle status = bound" in text, text
        assert "event = rule_graph rule = circle status = rejected" not in text, text
    else:
        reason = f"rule anchor missing epoch = {sample['anchor_epoch']}" if mode == "missing" else (
            f"rule anchor mismatch epoch = {sample['anchor_epoch']} expected = {sample['expected']} actual = {sample['actual']}")
        assert f"event = rule_graph rule = circle status = rejected reason = {reason}" in text, (
            mode, sample["epoch"], "expected anchor refusal missing", text)
        assert process.returncode == 1, text
        assert "event = profile_switch" not in text, text
        assert "event = epoch_processing" not in text, text
    assert before == {path: path.read_bytes() if path.exists() else None for path in paths}, text
    print(f"status = pass test = rule_anchor mode = {mode} epoch = {sample['epoch']}")

def mainnet_inputs(binary, prepare, work, has_plan, pinned):
    data = work / "copy"
    data.mkdir(parents = True)
    setup = subprocess.run([prepare, "--rule-store", str(data), "before", "0"],
        capture_output = True, text = True, check = True, timeout = 60)
    members = json.loads(setup.stdout.splitlines()[-1])["validators"]
    first = members.split(",")[0]
    address, pub = first.split(":")
    wrong = address[:-1] + ("1" if address[-1] != "1" else "2") + ":" + pub
    empty = work / "empty"
    empty.mkdir()
    broken = work / "broken"
    broken.mkdir()
    (broken / "HEAD.json").write_bytes(b"{}")
    def inventory():
        return {path.relative_to(work): hashlib.sha256(path.read_bytes()).hexdigest()
            if path.is_file() else "directory" for path in work.rglob("*")}
    before = inventory()
    configured = None if pinned else members
    next_check = "invalid program release key entry" if has_plan else "reason = mainnet rule plan missing"
    cases = [
        (data, "  ", "requires an explicit validator set"),
        (data, members + ",", "validator set is invalid"),
        (data, first + "," + first, "validator set is invalid"),
        (data, wrong, "validator set is invalid"),
        (empty, configured, "requires a committed HEAD"),
        (broken, configured, "mainnet HEAD is invalid"),
        (data, configured, next_check),
    ]
    if pinned:
        cases.append((empty, members, "snapshot signer list differs from release"))
    local = urlunsplit(("http", "127.0.0.1:19731", "/rpc", "", ""))
    remote = urlunsplit(("https", "remote.example", "/rpc", "", ""))
    routes = [
        ({"OCTRA_API_PORT": "19731", "OCTRA_OPERATOR_RPC_URL": local}, next_check),
        ({"OCTRA_API_PORT": "19730", "OCTRA_OPERATOR_RPC_URL": local}, "must use the local API port"),
        ({"OCTRA_OPERATOR_RPC_URL": remote}, "must use the local API port"),
        ({"OCTRA_API_PORT": "bad"}, "invalid mainnet RPC port"),
        ({"OCTRA_API_PORT": "65536"}, "invalid mainnet RPC port"),
        ({"OCTRA_ADVERTISE_HOST": None}, "explicit advertised host"),
        ({"OCTRA_ADVERTISE_ENDPOINT": "127.0.0.1:19101"}, "explicit advertised host"),
        ({"OCTRA_ADVERTISE_PORT": "19100"}, "explicit advertised host"),
        ({"OCTRA_ADVERTISE_HOST": "192.0.2.123"}, "not on a local IPv4 interface"),
        ({"OCTRA_ADVERTISE_HOST": "127.1"}, "invalid advertised IPv4"),
        ({"OCTRA_PEERS": ""}, "not on a local IPv4 interface"),
        ({"OCTRA_BOOTSTRAP_PEERS_EXTRA": "192.0.2.123:19101"}, "not on a local IPv4 interface")]
    checks = [(path, entries, reason, {}) for path, entries, reason in cases]
    checks.extend((data, configured, reason, route) for route, reason in routes)
    for path, entries, reason, route in checks:
        env = {key: value for key, value in os.environ.items() if not key.startswith("OCTRA_")}
        env.update({"OCTRA_CONSENSUS_MODE": "bft", "OCTRA_CHAIN_ID": "octra-mainnet",
            "OCTRA_DATA_DIR": str(path), "OCTRA_VALIDATORS": entries, "OCTRA_CONSENSUS_PORT": "19101",
            "OCTRA_ADVERTISE_HOST": "127.0.0.1", "OCTRA_PEERS": "127.0.0.1:19102",
            "OCTRA_PROGRAM_RELEASE_KEYS": "unreadable", **route})
        env = {key: value for key, value in env.items() if value is not None}
        run = subprocess.run([binary], env = env, cwd = work, capture_output = True,
            text = True, timeout = 15)
        output = run.stdout + run.stderr
        assert run.returncode == 1 and reason in output, (reason, output)
        assert not any(event in output for event in ("event = pvac_worker", "event = circle_worker", "wallet loaded")), output
        assert inventory() == before, "mainnet refusal changed the copy"
    print(f"status = pass test = mainnet_inputs cases = {len(checks)}")

def main():
    stop = sys.argv[4:] == ["--stop"]
    assert len(sys.argv) == 6 or stop, "node, worker, preparer, opening and pins required"
    binary = str(Path(sys.argv[1]).resolve())
    worker = str(Path(sys.argv[2]).resolve())
    prepare = str(Path(sys.argv[3]).resolve())
    assert all(Path(path).is_file() and os.access(path, os.X_OK) for path in [binary, worker, prepare])
    chains = [
        None, "", "octra-mainnet", "octra-test", "octra-test-4node",
        "octra-devnet", "OCTRA-DEVNET-9871-CLUSTER",
        "octra-devnet-9871-cluster ", "octra-devnet-9871-cluster\n",
        "octra-devnet-9871-cluster",
    ]
    roles = [
        (None, []), ("bft", []), ("observer", []),
        ("legacy", []), ("follower", []), (None, ["--observer"]),
        (None, ["--state-sync-publisher"]), (None, ["--init"]),
    ]
    work = Path.cwd() / "runtime_data" / "rule_start" / uuid.uuid4().hex
    try:
        if stop:
            anchor_case(binary, worker, prepare, "before", 0, work, stop = True)
            return
        has_plan, pinned = release_inputs(Path(sys.argv[4]), Path(sys.argv[5]))
        for chain in chains:
            for mode, flags in roles:
                check(binary, chain, mode, flags, work, pinned)
        check(binary, "octra-devnet-9871-cluster", "observer", [], work, pinned, program_keys = "unreadable")
        mainnet_inputs(binary, prepare, work, has_plan, pinned)
        for mode, offset in [("missing", 0), ("wrong", 0), ("missing", 1), ("wrong", 1), ("before", 0)]:
            anchor_case(binary, worker, prepare, mode, offset, work)
    finally:
        if work.exists():
            shutil.rmtree(work)
    print(f"status = pass gate = rule_start cases = {len(chains) * len(roles) + 6}")

if __name__ == "__main__":
    main()