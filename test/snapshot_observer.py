# SPDX-License-Identifier: BSD-3-Clause
# Copyright (c) 2023-2026 Octra Labs <dev@octra.org>

from contextlib import ExitStack, contextmanager
import hashlib
import http.client
import json
import os
from pathlib import Path
import signal
import socket
import subprocess
import sys
import time
from urllib.parse import urlencode

def reserve_ports(held, count):
    sockets = []
    for _ in range(count):
        sock = held.enter_context(socket.socket())
        sock.bind(("127.0.0.1", 0))
        sockets.append(sock)
    return sockets

def ports(count = 4):
    with ExitStack() as held:
        return [sock.getsockname()[1] for sock in reserve_ports(held, count)]

def read_head(api, *, wait_commit = False):
    conn = http.client.HTTPConnection("127.0.0.1", api, timeout = 2)
    try:
        conn.request("GET", "/state-sync/head")
        reply = conn.getresponse()
        if reply.status != 200:
            reason = reply.read()
            if wait_commit and reply.status == 503 and reason == b"committed state changed during read; retry":
                return None
            raise ValueError(("head status", reply.status, reason))
        body = json.loads(reply.read())
        return body["head_epoch"], body["state_root"], body["txid_hi"]
    except ConnectionRefusedError:
        return None
    finally:
        conn.close()

class ReadPending(ValueError):
    pass

READ_METHODS = {
    "node_status", "octra_runtimeVersion", "octra_epochPage", "octra_transaction", "octra_transactionsByAddress",
    "octra_balance", "octra_validatorEnrollment", "octra_validatorSetProof", "octra_consensusPeerStates",
}

def rpc(api, method, params, *, wait_tx = False, timeout = 2):
    conn = http.client.HTTPConnection("127.0.0.1", api, timeout = timeout)
    try:
        body = json.dumps({"jsonrpc": "2.0", "id": 1, "method": method, "params": params})
        conn.request("POST", "/rpc", body, {"Content-Type": "application/json"})
        response = conn.getresponse()
        result = json.loads(response.read())
        if wait_tx:
            if (method != "octra_transaction" or response.status != 200 or result.get("jsonrpc") != "2.0"
                    or type(result.get("id")) is not int or result["id"] != 1):
                raise ValueError(("transaction lookup reply differs", result))
            if set(result) == {"jsonrpc", "id", "error"} and result["error"] == {
                    "code": 112, "message": "not found", "data": "transaction not found"} and type(result["error"]["code"]) is int:
                raise ReadPending(method, "lookup_pending")
        if (method in READ_METHODS and response.status == 200 and set(result) == {"id", "jsonrpc", "error"}
                and type(result["id"]) is int and result["id"] == 1 and result["jsonrpc"] == "2.0"):
            error = result.get("error")
            if isinstance(error, dict) and type(error.get("code")) is int:
                if error == {"code": -32012, "message": "committed state changed during read; retry"}:
                    raise ReadPending(method, "snapshot_changed")
                if method == "octra_epochPage" and error == {"code": 107, "message": "epoch page reader is busy; retry"}:
                    raise ReadPending(method, "reader_busy")
        if response.status != 200 or "error" in result:
            raise ValueError(("history RPC refused", method, result))
        return result["result"]
    except TimeoutError as error:
        if method not in READ_METHODS:
            raise
        raise ReadPending(method, "timeout") from error
    finally:
        conn.close()

def read_range(api):
    conn = http.client.HTTPConnection("127.0.0.1", api, timeout = 5)
    try:
        query = urlencode({"from_epoch": 10, "max_epochs": 3})
        conn.request("GET", "/state-sync/range?" + query)
        response = conn.getresponse()
        if response.status != 200:
            raise ValueError(("range HTTP status differs", response.status))
        return json.loads(response.read())
    finally:
        conn.close()

def read_rows(api, expected, chain, sample):
    epoch, root, _ = expected
    anchor = {"chain_id": chain, "epoch": epoch, "state_root": root}
    page = rpc(api, "octra_epochPage", {"start": 0, "limit": epoch + 1, "anchor": anchor})
    if page["anchor"] != anchor:
        raise ValueError("page anchor differs")
    history = read_range(api)
    if sample == ["compact"]:
        if (history["status"], history["records"]) != ("not_found", []):
            raise ValueError("compact range included an earlier certificate")
        if (page["epochs"], page["stop"], page["next_epoch"]) != ([], "gap", 0):
            raise ValueError("compact page includes old records")
        return
    roots, tx_hash, sender, receiver, prior, active, table, signed = sample
    records = history["records"]
    if history["status"] != "ok" or [r["epoch_id"] for r in records] != ["10", "11", "12"]:
        raise ValueError(("signed range incomplete", history["status"], [r["epoch_id"] for r in records]))
    for height, (row, known) in enumerate(zip(records, json.loads(signed), strict = True), 10):
        if row["state_root"] != roots.split(",")[height]:
            raise ValueError(("historical range root differs", height))
        if row["reward_source"] != known["source"]:
            raise ValueError(("historical reward source differs", height))
        if row["finality"] != {"finalize": known["finalize"], "validator_set": known["voters"]}:
            raise ValueError(("historical certificate differs", height))
    version = rpc(api, "octra_runtimeVersion", [])
    if version["profile_epoch"] != epoch + 1 or version["runtime_profile_hash"] != active:
        raise ValueError(("reported profile differs", version["profile_epoch"], version["runtime_profile_hash"], active))
    rows = [{"from_epoch": 0, "hash": prior}, {"from_epoch": 11, "hash": active}]
    if version["runtime_profiles"] != rows or prior == active:
        raise ValueError("reported switch differs")
    fields = [b"octra_consensus", chain.encode(), table.encode()]
    frame = b"".join(len(word).to_bytes(4, "big") + word for word in fields)
    graph = hashlib.sha256(b"octra:consensus_activations\x00" + frame).hexdigest()
    if (version["activation_graph_hash"], version["consensus_standard_hash"]) != (graph, active):
        raise ValueError("reported rule digest differs")
    rows = page["epochs"]
    if (page["stop"], page["next_epoch"]) != ("complete", epoch + 1):
        raise ValueError("retained page incomplete")
    if [r["id"] for r in rows] != list(range(epoch + 1)) or [r["state_root"] for r in rows] != roots.split(","):
        raise ValueError("retained signed roots differ")
    if [r["tx_count"] for r in rows] != [1] + [0] * (epoch - 1) + [6]:
        raise ValueError("retained transaction counts differ")
    tx = rpc(api, "octra_transaction", [tx_hash])
    if (tx["status"], tx["epoch"], tx["tx_hash"], tx["from"], tx["to"], tx["amount_raw"], tx["ou"]) != (
        "confirmed", 0, tx_hash, sender, receiver, "1", "1000"):
        raise ValueError("retained transfer differs")

def read_supply(api, epoch, *, paid = False, circle = False):
    after = 9000000 + 75000 - 1200
    total = {11: 9000000, 12: after, 13: after - (1200 if paid else 0)}[epoch]
    if circle:
        total += 40000000 - (4000000 if epoch == 13 else 0)
    hidden = 600000 + (10 - 5 if paid else 0)
    reserve = 10 ** 15 - total
    units, fraction = divmod(reserve, 1000000)
    capacity = f"{units}.{fraction:06d}" if fraction else str(units)
    for method in ("octra_supply", "node_stats"):
        row = rpc(api, method, [])
        if (int(row["total_supply_raw"]), int(row["circulating_supply_raw"]), int(row["encrypted_supply_raw"]),
            int(row["max_supply_raw"])) != (total, total, hidden, 10 ** 15):
            raise ValueError(("reported supply differs", method))
        if row["supply_remaining"] != capacity:
            raise ValueError(("reported capacity differs", method))
        if method == "octra_supply" and (int(row["emission_remaining_raw"]), int(row["supply_remaining_raw"]),
            int(row["retired_supply_raw"])) != (reserve, reserve, 0):
            raise ValueError("reported reserve differs")
    conn = http.client.HTTPConnection("127.0.0.1", api, timeout = 2)
    try:
        conn.request("GET", "/status")
        response = conn.getresponse()
        row = json.loads(response.read())
        if response.status != 200 or row["encrypted_supply"] != f"0.{hidden:06d}":
            raise ValueError("status hidden supply differs")
        units, fraction = divmod(total, 1000000)
        if row["total_supply"] != (f"{units}.{fraction:06d}" if fraction else str(units)):
            raise ValueError("status supply differs")
    finally:
        conn.close()

def observer_env(data, values, api, p2p, consensus, peer):
    return {**values, "PATH": os.defpath, "OCTRA_DATA_DIR": data.name, "OCTRA_STATE_SYNC_ENABLE": "1",
        "OCTRA_API_PORT": str(api), "OCTRA_P2P_PORT": str(p2p), "OCTRA_CONSENSUS_PORT": str(consensus),
        "OCTRA_ADVERTISE_ENDPOINT": f"127.0.0.1:{consensus}", "OCTRA_PEERS": f"127.0.0.1:{peer}"}

def reject_setting(node, data, values, key, value):
    head = data / "HEAD.json"
    before = head.read_bytes()
    env = observer_env(data, {**values, key: value}, *ports())
    result = subprocess.run([node, "--observer"], env = env, cwd = data.parent, stdin = subprocess.DEVNULL,
        capture_output = True, text = True, timeout = 30)
    if result.returncode != 1 or "mainnet rejects " + key not in result.stdout + result.stderr or head.read_bytes() != before:
        raise ValueError(("observer setting refusal differs", key, result.returncode, result.stdout, result.stderr))

@contextmanager
def running(node, data, values, label, *, observer = True, archive = False):
    with ExitStack() as held:
        sockets = reserve_ports(held, 4)
        api, p2p, consensus, peer = [sock.getsockname()[1] for sock in sockets]
        env = observer_env(data, values, api, p2p, consensus, peer)
        args = [node] + (["--observer"] if observer else []) + (["--open-archive"] if archive else [])
        for sock in sockets[:3]:
            sock.close()
        with node_process(args, env, data, api, label) as instance:
            yield instance

@contextmanager
def node_process(args, env, data, api, label, *, shared_group = False):
    log = data.parent / (label + ".log")
    with log.open("w") as out:
        proc = subprocess.Popen(args, cwd = data.parent, env = env, stdin = subprocess.DEVNULL,
            stdout = out, stderr = subprocess.STDOUT, start_new_session = not shared_group)
        try:
            yield api, proc, log
            proc.terminate()
            if proc.wait(timeout = 12) != 0 or "event = node_stop status = closed" not in log.read_text():
                raise ValueError("observer did not close")
        except BaseException:
            print(log.read_text()[-5000:], file = sys.stderr)
            raise
        finally:
            if proc.poll() is None:
                proc.terminate()
                try:
                    proc.wait(timeout = 12)
                except subprocess.TimeoutExpired:
                    if shared_group:
                        proc.kill()
                    else:
                        os.killpg(proc.pid, signal.SIGKILL)
                    proc.wait(timeout = 5)

def observe(node, data, values, expected, state, sample):
    epoch, root, _ = expected
    items = ["event = pvac_worker status = ready", "event = circle_worker status = ready", "event = storage_ready",
        f"startup_state_attested head = {epoch} root = {root}", "event = observer_mode epoch_production = false"]
    if state != "full":
        items.append(f"sync_finality status = {state} head = {epoch}")
    with running(node, data, values, "observer-" + state) as (api, proc, log):
        end = time.monotonic() + 40
        while proc.poll() is None and time.monotonic() < end:
            output = log.read_text()
            if "startup_state_attestation status = held" in output:
                raise ValueError("observer did not attest the stored head")
            if all(item in output for item in items):
                head = read_head(api)
                if head is not None:
                    if head != expected:
                        raise ValueError(("observer head differs", head, expected))
                    read_supply(api, epoch)
                    if sample:
                        read_rows(api, expected, values["OCTRA_CHAIN_ID"], sample)
                    break
            time.sleep(0.05)
        else:
            raise ValueError(("observer not ready", proc.poll(), [item for item in items if item not in log.read_text()]))
    print("event = observer_restart epoch =", epoch, "root =", root, "journal =", state, flush = True)

def main(args):
    reopen = args[0] in {"reopen", "history"}
    sample = []
    if reopen:
        _, lib, node, path, chain, config, voters, epoch, root, txid, *sample = args
        data = Path(path).resolve()
    else:
        lib, binary, node, target, source, chain, config, voters, exporters, epoch, root, txid = args
        data = Path(target).resolve() / "data"
    if ".keys" not in [parent.name for parent in data.parents]:
        raise ValueError("private test directory required")
    sys.path.insert(0, lib)
    values = {"OCTRA_CHAIN_ID": chain, "OCTRA_CONSENSUS_CONFIG_HASH": config, "OCTRA_VALIDATORS": voters}
    expected = int(epoch), root, txid
    if args[0] == "history":
        from validator_common import ensure_wallet
        ensure_wallet(data / "wallet.json")
        reject_setting(node, data, values, "OCTRA_LEGACY_TOTAL_SUPPLY_RAW", "9990000")
        for _ in range(2):
            observe(node, data, values, expected, "full", sample)
        return
    if not reopen:
        from validator_common import ensure_wallet
        from validator_config import sync_snapshot
        values.update({"OCTRA_STATE_SYNC_EXPORTERS": exporters, "OCTRA_CHECKPOINT_EPOCH": epoch,
            "OCTRA_CHECKPOINT_STATE_ROOT": root, "OCTRA_CHECKPOINT_TXID_HI": txid})
        sync_snapshot(Path(binary).resolve(), data.parent / "stage", data, values, [source], 2, 2)
        ensure_wallet(data / "wallet.json")
        reject_setting(node, data, values, "OCTRA_LEGACY_TOTAL_SUPPLY_RAW", "9990000")
        observe(node, data, values, expected, "seeded", [])
    observe(node, data, values, expected, "advanced" if reopen else "current", sample)

if __name__ == "__main__":
    main(sys.argv[1:])