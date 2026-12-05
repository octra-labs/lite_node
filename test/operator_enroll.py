# SPDX-License-Identifier: BSD-3-Clause
# Copyright (c) 2023-2026 Octra Labs <dev@octra.org>

import argparse
import base64
import hashlib
import json
import os
import re
import subprocess
import sys
import tempfile
import threading
import time
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path

def wait_file(path, proc, seconds):
    deadline = time.monotonic() + seconds
    while not path.is_file():
        if proc.poll() is not None or time.monotonic() >= deadline:
            raise RuntimeError(f"producer did not publish {path.name}")
        time.sleep(0.01)
    return json.loads(path.read_bytes())

class Transport(BaseHTTPRequestHandler):
    def log_message(self, *_):
        pass

    def do_POST(self):
        s = self.server
        body = {}
        try:
            size = int(self.headers["Content-Length"])
            if self.path != "/rpc" or not 0 < size < 65536:
                raise ValueError("unexpected RPC request")
            body = json.loads(self.rfile.read(size))
            if s.proc.poll() is not None:
                raise RuntimeError("operator producer stopped")
            s.index += 1
            if s.negative and body["method"] == "octra_submit":
                body["params"][0]["ou"] = "1001"
            target = s.run / f"request-{s.index:04d}.json"
            staged = target.with_suffix(".staged")
            with os.fdopen(os.open(staged, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600), "w") as stream:
                json.dump(body, stream)
            staged.rename(target)
            reply = wait_file(s.run / f"reply-{s.index:04d}.json", s.proc, 20)
            if reply["id"] != body["id"] or reply.get("jsonrpc") != "2.0":
                raise ValueError("producer reply scope differs")
        except (ValueError, KeyError, RuntimeError, OSError) as error:
            reply = {
                "jsonrpc": "2.0",
                "id": body.get("id"),
                "error": {"code": -32603, "message": str(error)},
            }
        raw = json.dumps(reply).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

def producer_failure(path, code):
    with path.open("rb") as stream:
        stream.seek(max(0, path.stat().st_size - 4096))
        lines = stream.read().decode("utf-8", errors = "replace").splitlines()
    for line in reversed(lines):
        if line.startswith("Fatal error: exception "):
            reason = re.fullmatch(r'Fatal error: exception (?:Failure|Invalid_argument)\("([a-z ]{1,100})"\)', line)
            if reason and all(len(word) <= 16 for word in reason[1].split()):
                return line
            break
    return f"event = operator_producer exit = {code} reason = see_private_log"

def rehearse(args, run, data):
    wrapper, signer, producer = (p.resolve(strict = True) for p in (args.wrapper, args.signer, args.producer))
    sys.path.insert(0, str(wrapper.parent / "lib"))
    from validator_common import JOIN_EPOCH, write_env, write_private_json
    write_private_json(data / "wallet.json", {
        "address": "oct4jerq2nJHRrjg4oNoQQNN8ed6pVShRD3pZFoSrUQBTmH",
        "pub": "Y1VpHBeKj/kQB6dHivuVXvc1LGPnslcDmEz3iybiGlY=",
        "priv": base64.b64encode(b"E" * 32).decode(),
    })
    cfg = data / "node.env"
    env = {
        "HOME": str(run),
        "no_proxy": "*",
        "NO_PROXY": "*",
        "PATH": f"{Path(sys.executable).parent}:/usr/bin:/bin",
        "PYTHONDONTWRITEBYTECODE": "1",
        "OCTRA_OPERATOR_CONFIG": str(cfg),
        "OCTRA_CONSENSUS_MODE": "bft",
    }
    with HTTPServer(("127.0.0.1", 0), Transport) as s, (run / "native.log").open("w") as log:
        s.proc = subprocess.Popen(
            [producer, "--operator-mailbox", run], cwd = run, env = env,
            stdout = log, stderr = subprocess.STDOUT,
        )
        s.run, s.index, s.negative = run, 0, args.negative
        threading.Thread(target = s.serve_forever, daemon = True).start()
        try:
            try:
                parent = wait_file(run / "parent.json", s.proc, 20)
            except RuntimeError:
                if s.proc.poll() is not None:
                    raise SystemExit(producer_failure(run / "native.log", s.proc.returncode))
                raise
            if parent["head_epoch"] != 23 or parent["irmin_commit"] is None:
                raise ValueError("missing committed pre-signing parent")
            write_env(cfg, {
                "OCTRA_CHAIN_ID": "octra-mainnet",
                "OCTRA_API_PORT": str(s.server_port),
                "OCTRA_DATA_DIR": str(data),
                "OCTRA_OPERATOR_RPC_URL": f"http://127.0.0.1:{s.server_port}/rpc",
                "OCTRA_OPERATOR_CONTROL_BINARY": str(signer),
                "OCTRA_OPERATOR_CONTROL_BINARY_HASH": hashlib.sha256(signer.read_bytes()).hexdigest(),
                JOIN_EPOCH: "11",
                "OCTRA_OPERATOR_ROLE": "observer",
            })
            cmd = [
                "sh", str(wrapper), "--config", str(cfg), "bond", "--amount", "1000000",
                "--no-restart", "--wait-seconds", "25", "--poll-seconds", "0.1",
            ]
            result = subprocess.run(
                cmd, cwd = run, env = env, text = True, stdout = subprocess.PIPE,
                stderr = subprocess.STDOUT, timeout = 45,
            )
            (run / "operator.log").write_text(result.stdout)
            native = s.proc.wait(timeout = 30)
        finally:
            s.shutdown()
            if s.proc.poll() is None:
                s.proc.kill()
            s.proc.wait()
    if not args.negative and native != 0:
        raise SystemExit(producer_failure(run / "native.log", native))
    replies = [json.loads(p.read_bytes()) for p in sorted(run.glob("reply-*.json"))]
    saved = json.loads((data / "validator-control/validator_bond-23.json").read_bytes())
    requests = [json.loads(p.read_bytes()) for p in sorted(run.glob("request-*.json"))]
    submits = [r["params"] for r in requests if r["method"] == "octra_submit"]
    if args.negative:
        if not (
            native != 0 and result.returncode != 0 and len(submits) == 1
            and not (run / "receipt.json").exists() and replies[-1]["error"]["code"] == 101
            and not any(r.get("result", {}).get("status") for r in replies)
        ):
            raise RuntimeError("changed signed OU reached the pool or returned the wrong error")
        print("event = operator_bond signed_ou = changed pool = refused")
        return
    if result.returncode != 0:
        raise RuntimeError(f"operator lifecycle not confirmed; see {run}")
    confirmed = replies[-1].get("result", {})
    receipt = json.loads((run / "receipt.json").read_bytes())
    phases = [
        (req["method"], resp["result"]["status"])
        for req, resp in zip(requests, replies, strict = True) if "status" in resp.get("result", {})
    ]
    expected = [("octra_submit", "accepted"), ("octra_transaction", "pending"), ("octra_transaction", "confirmed")]
    if not (
        submits == [[saved["tx"]]] and phases == expected and receipt == {k: saved[k] for k in ("tx_hash", "tx")}
        and all((run / f"certificate-{h}.json").is_file() for h in (23, 24, 97, 106))
        and confirmed.get("tx_hash") == saved["tx_hash"] and confirmed.get("status") == "confirmed"
        and confirmed.get("epoch") == 24 and "status = confirmed" in result.stdout
    ):
        raise RuntimeError(f"operator lifecycle not confirmed; see {run}")
    print(f"event = operator_bond tx = {saved['tx_hash']} epoch = 24 first_vote = 97 payout_epoch = 106")

if __name__ == "__main__":
    os.umask(0o077)
    parser = argparse.ArgumentParser()
    for name in ("wrapper", "signer", "producer"):
        parser.add_argument(name, type = Path)
    parser.add_argument("--evidence", type = Path)
    parser.add_argument("--negative", action = "store_true")
    args = parser.parse_args()
    root = next(p for p in args.producer.resolve().parents if (p / "dune-project").is_file())
    secrets = root / ".keys" / "operator-enroll"
    secrets.mkdir(mode = 0o700, parents = True, exist_ok = True)
    with tempfile.TemporaryDirectory(dir = secrets, prefix = "wallet-") as wallet:
        if args.evidence:
            path = args.evidence.resolve()
            path.mkdir(mode = 0o700)
            rehearse(args, path, Path(wallet))
        else:
            runs = root / "runtime_data" / "tests"
            runs.mkdir(mode = 0o700, parents = True, exist_ok = True)
            with tempfile.TemporaryDirectory(dir = runs, prefix = "operator-enroll-") as path:
                rehearse(args, Path(path), Path(wallet))