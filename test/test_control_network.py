# SPDX-License-Identifier: BSD-3-Clause
# Copyright (c) 2023-2026 Octra Labs <dev@octra.org>

import hashlib
import json
import subprocess
import sys
import tempfile
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from urllib.parse import urlunsplit

shipped, scheduled, verifier = [str(Path(arg).resolve()) for arg in sys.argv[1:4]]
opening = Path(sys.argv[4]).read_bytes()
pins = json.loads(Path(sys.argv[5]).read_bytes())
release = shipped if pins is None else str(Path(sys.argv[6]).resolve())
main = "octra-mainnet"
dev = "octra-devnet-9871-cluster"
version = "octra_runtimeVersion"
account = "octra_account"
submit = "octra_submit"
fee = "octra_recommendedFee"

def check(ok, reason):
    if not ok:
        raise ValueError(reason)

class Rpc(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def do_POST(self):
        request = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
        method = request["method"]
        self.server.calls.append((method, request["params"]))
        result = {version: self.server.profile, account: {"nonce": 3}, submit: "received", fee: self.server.fee}[method]
        body = json.dumps({"jsonrpc": "2.0", "id": request["id"], "result": result}).encode()
        if method == version and self.server.raw_profile is not None:
            body = ('{"jsonrpc":"2.0","id":' + json.dumps(request["id"]) + ',"result":' +
                    self.server.raw_profile + '}').encode()
        self.send_response(self.server.code)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

def run(server, wallet):
    url = urlunsplit(("http", "127.0.0.1:" + str(server.server_port), "/rpc", "", ""))
    def call(binary, args, op = "validator_exit", error = None):
        server.calls = []
        prefix = {"opening case": [scheduled, "--opening-case"], "full case": [scheduled, "--full-case"],
            "successor case": [scheduled, "--successor-case"], "local case": [scheduled, "--local-case"]}.get(binary, [binary])
        cmd = prefix + ["--wallet", str(wallet), "--rpc", url, "--op", op] + args
        result = subprocess.run(cmd, capture_output = True, text = True, timeout = 8)
        if error is None:
            check(result.returncode == 0, str(cmd[0]) + ": " + result.stderr)
            return json.loads(result.stdout)
        check(result.returncode != 0 and not result.stdout and error in result.stderr, "expected refusal: " + error)

    def methods(expected):
        actual = [method for method, _ in server.calls]
        check(actual == expected, "RPC order differs: " + repr(actual) + " expected " + repr(expected))

    def verify(tx, chain, mode, op, *ledger):
        result = subprocess.run([verifier, "verify", chain, mode, op, *ledger], input = json.dumps(tx),
            capture_output = True, text = True, timeout = 6)
        check(result.returncode == 0, chain + " " + mode + " " + op + ": " + result.stderr)
        return result.stdout.strip()

    server.code = 200
    server.raw_profile = None
    server.fee = None
    def sealed(binary, chain, domain, first):
        server.profile = {"chain_id": chain, "profile_epoch": first,
            "tx_signing": {"mode": "opening", "domain": domain}}
        args = ["--chain-id", chain, "--nonce", "2", "--amount", "1000000", "--prepare"]
        for flags in ([], ["--tx-domain", domain]):
            packet = call(binary, args + flags, "validator_bond")
            methods([version])
            check(verify(packet["tx"], domain, "network", "validator_bond", chain) == packet["tx_hash"],
                "opening bond hash differs")
        row = call(binary, ["--chain-id", chain, "--print-only"], "validator_withdraw")
        methods([version, account])
        check(row["nonce"] == 4, "opening nonce differs")
        verify(row, domain, "network", "validator_withdraw", chain)
        call(binary, args + ["--tx-domain", "other"], error = "operator domain differs from opening")
        methods([])
        call(binary, ["--chain-id", dev, "--nonce", "2", "--prepare"], error = "operator chain differs from opening")
        methods([])
        server.profile["profile_epoch"] = first - 1
        call(binary, args, error = "operator opening is not active")
        methods([version])
        server.profile["profile_epoch"] = first
        server.profile["tx_signing"] = {"mode": "historical", "domain": ""}
        call(binary, args, error = "transaction signing profile differs")
        methods([version])
    if pins is not None:
        check(hashlib.sha256(opening).hexdigest() == pins["package_sha256"], "operator package digest differs")
        row = json.loads(opening)
        source = json.loads(row["funding"]["amounts"])
        first = json.loads(row["head"])["epoch_id"] + 1
        sealed(shipped, row["chain"], source.get("domain", row["chain"]) if isinstance(source, dict) else row["chain"], first)
    sealed("opening case", main, "rehearsal.operator", 100)
    for binary, chain in [(release, main), (release, dev), (scheduled, dev)]:
        server.profile = {"chain_id": chain, "profile_epoch": 101}
        packet = call(binary, ["--chain-id", chain, "--nonce", "2", "--prepare"])
        methods([])
        check(verify(packet["tx"], chain, "network", "validator_exit") == packet["tx_hash"], "offline hash differs")
    for epoch, mode in [(99, "network"), (100, "network"), (101, "network")]:
        server.profile = {"chain_id": main, "profile_epoch": epoch, "head_epoch": 99}
        server.profile["tx_signing"] = {"mode": "opening", "domain": main}
        for op in ["validator_bond", "validator_exit", "validator_withdraw"]:
            args = ["--chain-id", main, "--amount", "1000000"] if op == "validator_bond" else ["--chain-id", main]
            packet = call(scheduled, args + ["--nonce", "2", "--prepare"], op)
            methods([version])
            check(verify(packet["tx"], main, mode, op) == packet["tx_hash"], "prepared hash differs")
        printed = call(scheduled, ["--chain-id", main, "--print-only"])
        methods([version, account])
        check(printed["nonce"] == 4, "wrong account nonce")
        verify(printed, main, mode, "validator_exit")
        receipt = call(scheduled, ["--chain-id", main])
        methods([version, account, submit])
        check(receipt == "received", "missing submit receipt")
        verify(server.calls[-1][1][0], main, mode, "validator_exit")
    domain = "octra-copy-test"
    pin = ["--chain-id", main, "--tx-domain", domain]
    server.profile = {"chain_id": main, "profile_epoch": 99, "tx_signing": {"mode": "opening", "domain": domain}}
    for binary in (release, scheduled):
        for op in ("standard", "validator_bond"):
            packet = call(binary, pin + ["--nonce", "2", "--amount", "1000000", "--prepare"], op)
            methods([version])
            check(verify(packet["tx"], domain, "network", op, main) == packet["tx_hash"], "pinned hash differs")
        receipt = call(binary, pin)
        methods([version, account, submit])
        check(receipt == "received", "pinned receipt differs")
        verify(server.calls[-1][1][0], domain, "network", "validator_exit", main)
        call(binary, ["--chain-id", main], error = "transaction signing profile differs")
        methods([version])
    for report in (None, {"mode": "historical", "domain": ""}, {"mode": "scoped", "domain": main},
                   {"mode": "network", "domain": domain}, {"mode": "opening", "domain": main},
                   {"mode": "network", "domain": True}, {"mode": "network"}):
        server.profile = {"chain_id": main, "tx_signing": report}
        for flags in ([], ["--prepare", "--nonce", "2"]):
            call(release, pin + flags, error = "transaction signing profile differs")
            methods([version])
    server.profile = {"chain_id": main, "profile_epoch": 100}
    call(release, pin, error = "transaction signing profile unavailable")
    methods([version])
    call(scheduled, ["--chain-id", main], error = "transaction signing profile unavailable")
    methods([version])
    server.profile = {"chain_id": dev, "tx_signing": {"mode": "network", "domain": domain}}
    call(release, pin, error = "transaction network mismatch")
    methods([version])
    server.raw_profile = '{"chain_id":"' + main + '","tx_signing":{"mode":"scoped","domain":"' + domain + '","domain":"other"}}'
    call(release, pin, error = "transaction signing profile differs")
    methods([version])
    server.raw_profile = None
    for flags in (["--tx-domain", ""], ["--tx-domain", "one:two"], ["--tx-domain", domain, "--tx-domain", main]):
        call(release, ["--chain-id", main] + flags, error = "invalid --tx-domain")
        methods([])
    call(release, ["--chain-id", main, "--tx-domai", domain, "--prepare", "--nonce", "1"], error = "unknown option")
    methods([])
    call(release, pin + ["--exit-intent", "request"], error = "--tx-domain requires a transaction")
    methods([])
    for binary in [release, scheduled]:
        server.profile = {"chain_id": dev, "profile_epoch": 100}
        call(binary, ["--chain-id", main], error = "transaction network mismatch")
        methods([version])
        for flags, reason in [([], "missing --chain-id"), (["--chain-id", "other"], "unsupported transaction network"),
            (["--chain-id", main, "--chain-id", dev], "duplicate --chain-id")]:
            call(binary, flags + ["--prepare", "--nonce", "2"], error = reason)
            methods([])
    for profile, reason in [({}, "missing chain_id"), ({"chain_id": main}, "missing profile_epoch"),
        ({"chain_id": main, "profile_epoch": "100"}, "missing profile_epoch"),
        ({"chain_id": main, "profile_epoch": -1}, "transaction epoch is invalid")]:
        server.profile = profile
        call(scheduled, ["--chain-id", main], error = reason)
        methods([version])
    server.profile = {"chain_id": main, "tx_signing": {"mode": "opening", "domain": main}}
    packet = call(release, ["--chain-id", main, "--prepare"])
    methods([version, account])
    verify(packet["tx"], main, "network", "validator_exit")
    for value in ["--prepare", "--print-only", "--chain-id"]:
        receipt = call(release, ["--message", value, "--chain-id", main, "--nonce", "3"])
        methods([version, submit])
        check(receipt == "received" and server.calls[-1][1][0]["message"] == value, "message parsed as an option")
    server.profile = {"chain_id": main, "profile_epoch": 100, "tx_signing": {"mode": "opening", "domain": "rehearsal.operator"}}
    server.fee = {"minimum": "962", "limit": "99900", "charge": "required"}
    packet = call("full case", ["--chain-id", main, "--nonce", "2", "--prepare"])
    methods([version, fee])
    check(packet["tx"]["ou"] == "99900" and server.calls[-1][1] == ["validator_exit"], "prepared operator limit differs")
    call("local case", ["--chain-id", main, "--nonce", "2", "--prepare"], error = "--ou required without RPC")
    methods([])
    row = call("full case", ["--chain-id", main, "--print-only"])
    methods([version, account, fee])
    check(row["ou"] == "99900" and server.calls[-1][1] == ["validator_exit"], "operator limit differs")
    packet = call("full case", ["--chain-id", main, "--nonce", "2", "--prepare", "--ou", "1234"])
    methods([version])
    check(packet["tx"]["ou"] == "1234", "operator fee differs")
    server.fee = {"minimum": "962", "charge": "required"}
    call("full case", ["--chain-id", main, "--print-only"], error = "missing limit")
    methods([version, account, fee])
    server.fee = {"minimum": "962", "limit": "99900"}
    call("full case", ["--chain-id", main, "--print-only"], error = "missing charge")
    methods([version, account, fee])
    server.fee = {"minimum": "4000", "limit": "103000", "charge": "signed"}
    call("full case", ["--chain-id", main, "--print-only"], "deploy_circle", error = "--ou required for an operation charged the signed amount")
    methods([version, account, fee])
    check(server.calls[-1][1] == ["deploy_circle"], "signed charge quote differs")
    row = call("full case", ["--chain-id", main, "--print-only", "--ou", "4000"], "deploy_circle")
    methods([version, account])
    check(row["ou"] == "4000", "explicit fee for a signed charge differs")
    server.fee = {"minimum": "962", "limit": "99900", "charge": "listed"}
    call("full case", ["--chain-id", main, "--print-only"], error = "fee charge rule differs")
    methods([version, account, fee])
    plain = call("opening case", ["--chain-id", main, "--print-only"])
    methods([version, account])
    server.fee = {"minimum": "1000", "recommended": "1000", "fast": "1000"}
    row = call("successor case", ["--chain-id", main, "--print-only"])
    methods([version, account])
    check(row["ou"] == plain["ou"], "fee before the successor differs")
    packet = call("successor case", ["--chain-id", main, "--nonce", "2", "--prepare"])
    methods([version])
    check(packet["tx"]["ou"] == plain["ou"], "offline fee before the successor differs")
    server.profile = {"chain_id": main, "profile_epoch": 105, "tx_signing": {"mode": "opening", "domain": "rehearsal.operator"}}
    server.fee = {"minimum": "962", "limit": "99900", "charge": "required"}
    row = call("successor case", ["--chain-id", main, "--print-only"])
    methods([version, account, fee])
    check(row["ou"] == "99900", "fee from the successor differs")
    packet = call("successor case", ["--chain-id", main, "--nonce", "2", "--prepare"])
    methods([version, fee])
    check(packet["tx"]["ou"] == "99900", "prepared fee from the successor differs")
    server.code = 503
    server.profile = {"chain_id": main, "profile_epoch": 101}
    call(scheduled, ["--chain-id", main], error = "rpc request failed")
    methods([version])

def test_operator():
    secrets = Path.cwd() / ".keys"
    secrets.mkdir(mode = 0o700, exist_ok = True)
    with tempfile.TemporaryDirectory(dir = secrets) as folder, HTTPServer(("127.0.0.1", 0), Rpc) as server:
        wallet = Path(folder) / "wallet.json"
        subprocess.run([verifier, "wallet", str(wallet)], check = True, timeout = 6)
        listener = threading.Thread(target = server.serve_forever)
        listener.start()
        try:
            run(server, wallet)
        finally:
            server.shutdown()
            listener.join()
    for binary in (shipped, scheduled):
        features = json.loads(subprocess.check_output([binary, "--capabilities"], timeout = 6))
        for key in ("prepare_transaction", "tx_domain", "check_payment", "exit_intent"):
            check(features.get(key) is True, "control capability missing: " + key)

test_operator()
print("status = pass test = control_network")