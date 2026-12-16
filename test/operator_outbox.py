# SPDX-License-Identifier: BSD-3-Clause
# Copyright (c) 2023-2026 Octra Labs <dev@octra.org>

import hashlib
import json
import os
import subprocess
import sys
import tempfile
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path

sys.path.insert(0, str(Path(sys.argv[1]).resolve()))
import join_client
from validator_common import ValidatorError, write_private_json
from validator_exit import outbox_path, submit

def check(ok, reason):
    if not ok:
        raise ValueError(reason)

def check_inputs():
    values = {"OCTRA_CHAIN_ID": "octra-mainnet"}
    for read, settings, reason in [
        (join_client.from_operator, values, "missing operator network bundle"),
        (join_client.environment, dict(values, OCTRA_OPERATOR_SYNC_BINARY = "sync"), "missing operator network bundle"),
        (join_client.environment, dict(values, OCTRA_OPERATOR_NETWORK_BUNDLE = "network.env"), "incomplete operator network"),
    ]:
        try:
            read(settings)
        except ValidatorError as error:
            check(str(error) == reason, str(error))
        else:
            raise AssertionError(reason)

def retry(root, binary, url, chain, address, pub, action):
    def prepare(*args):
        if action == "replace" and len(args) == 1:
            return json.loads((Path(root) / "prepared.json").read_bytes())
        raise AssertionError("saved payment asked for a wallet")
    values = {"OCTRA_DATA_DIR": root, "OCTRA_CHAIN_ID": chain, "OCTRA_OPERATOR_RPC_URL": url,
              "OCTRA_OPERATOR_CONTROL_BINARY": binary,
              "OCTRA_OPERATOR_CONTROL_BINARY_HASH": hashlib.sha256(Path(binary).read_bytes()).hexdigest()}
    try:
        print(submit(values, {"address": address, "pub": pub}, "validator_bond", 4, url,
            prepare, amount = 1000000, renew = action != "retry"))
    except ValidatorError as error:
        sys.exit(str(error))

class Rpc(BaseHTTPRequestHandler):
    def log_message(self, *_):
        pass

    def do_POST(self):
        data = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
        method = data["method"]
        reply = {"jsonrpc": "2.0", "id": data["id"]}
        if method == "octra_runtimeVersion":
            reply["result"] = self.server.profile
        elif method == "octra_balance":
            reply["result"] = {"nonce": 1}
        elif method == "octra_transaction":
            reply["error"] = {"code": 112, "message": "not found"}
        elif method == "octra_submit":
            self.server.sent.append(data["params"])
            reply["result"] = {"status": "accepted", "tx_hash": self.server.expected}
        else:
            reply["error"] = {"code": -32601, "message": "unknown method"}
        body = json.dumps(reply).encode()
        self.send_response(200)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

def exercise(root, rpc, binary, prior, verifier, opening, pins):
    chain = "octra-mainnet"
    row = json.loads(opening.read_bytes())
    domain, first = "", 100
    if row is not None:
        check(hashlib.sha256(opening.read_bytes()).hexdigest() == pins["package_sha256"], "wrong opening")
        source = json.loads(row["funding"]["amounts"])
        chain, first = row["chain"], json.loads(row["head"])["epoch_id"] + 1
        domain = source.get("domain", chain) if isinstance(source, dict) else chain
    def profile(name):
        rpc.profile = {"chain_id": chain, "profile_epoch": first, "tx_signing": {
            "mode": "opening", "domain": name or chain}}
    url = f"http://127.0.0.1:{rpc.server_port}/rpc"
    wallet = root / "wallet.json"
    subprocess.run([verifier, "wallet", wallet], check = True, timeout = 10)
    owner = json.loads(wallet.read_bytes())
    def prepare(signer, name, extra):
        profile(name)
        args = [signer, "--chain-id", chain, "--rpc", url, "--wallet", wallet, "--nonce", "2",
            "--amount", "1000000", "--op", "validator_bond", "--prepare", *extra]
        record = json.loads(subprocess.check_output(args, timeout = 10))
        checked = subprocess.check_output([verifier, "verify", name or chain, "network",
            "validator_bond", chain], input = json.dumps(record["tx"]), text = True, timeout = 10)
        check(checked.strip() == record["tx_hash"], "prepared payment differs")
        return record
    good = prepare(binary, domain, [])
    other = "outbox.other"
    different = prepare(prior, other, ["--tx-domain", other])
    wallet.unlink()
    def attempt(label, record, reason = None, action = "retry"):
        work = root / label
        work.mkdir(mode = 0o700)
        path = outbox_path({"OCTRA_DATA_DIR": str(work)}, "validator_bond", 4)
        write_private_json(path, {**record, "chain_id": chain, "head_epoch": 4})
        if action == "replace":
            write_private_json(work / "prepared.json", different)
        before = path.read_bytes()
        rpc.sent, rpc.expected = [], record["tx_hash"]
        args = [sys.executable, "-B", __file__, sys.argv[1], "--retry", work, binary, url,
            chain, owner["address"], owner["pub"], action]
        run = subprocess.run(args, text = True, capture_output = True, timeout = 20,
            env = dict(os.environ, OCTRA_JOIN_IDENTITY = "unexpected"))
        check(path.read_bytes() == before, label + ": saved bytes changed")
        if reason:
            check(not rpc.sent, label + ": saved payment reached submit")
            check(run.returncode != 0 and reason in run.stderr and not run.stdout, label + ": " + run.stderr)
        else:
            check(run.returncode == 0 and run.stdout.strip() == record["tx_hash"] and
                rpc.sent == [[record["tx"]]], label + ": " + run.stderr)
    profile(domain)
    attempt("other-domain", different, "payment verification refused")
    attempt("renew-other-domain", different, "payment verification refused", action = "renew")
    attempt("renew-replacement", good, "payment verification refused", action = "replace")
    attempt("other-hash", {**good, "tx_hash": "0" * 64}, "payment hash differs")
    attempt("matching", good)
    profile(other)
    attempt("other-destination", good, "payment verification refused")
    print("event = operator_outbox matched = 1 refused = 5")

if sys.argv[2] == "--retry":
    retry(*sys.argv[3:])
else:
    check_inputs()
    binary, prior, verifier, opening, pins = [Path(x).resolve() for x in sys.argv[2:]]
    keys = Path(".keys")
    keys.mkdir(mode = 0o700, exist_ok = True)
    with tempfile.TemporaryDirectory(dir = keys) as root, HTTPServer(("127.0.0.1", 0), Rpc) as rpc:
        listener = threading.Thread(target = rpc.serve_forever)
        listener.start()
        try:
            exercise(Path(root), rpc, binary, prior, verifier, opening, json.loads(pins.read_bytes()))
        finally:
            rpc.shutdown()
            listener.join()