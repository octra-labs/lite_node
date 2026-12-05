# SPDX-License-Identifier: BSD-3-Clause
# Copyright (c) 2023-2026 Octra Labs <dev@octra.org>

import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
from tempfile import TemporaryDirectory

binary, worker, parent = (Path(value).resolve() for value in sys.argv[1:4])
voters, inspect, mode = sys.argv[4:7]
authors = sys.argv[7:11]
raw = sys.argv[11:]
if len(raw) != 16:
    raise ValueError("four signed window pages required")
pages = [Path(item).resolve() for item in raw[::4]]
env = {k: v for k, v in os.environ.items() if not k.startswith("OCTRA_")}
env.update({"OCTRA_CHAIN_ID": "octra-mainnet", "OCTRA_PVAC_VERIFY_WORKER": str(worker), "OCTRA_VALIDATORS": voters})
with TemporaryDirectory(dir = parent.parent, prefix = "window-money-") as name:
    copy = Path(name) / "data"
    shutil.copytree(parent, copy)
    cert = copy / "state_sync" / "anchor.json"
    (copy / "replay_copy").write_text(json.loads(cert.read_bytes())["manifest_hash"])
    output = Path(name) / "trace.jsonl"
    subprocess.run([binary, copy, cert, pages[0], output, *pages[1:]], check = True, timeout = 100, env = env)
    trace = [json.loads(line) for line in output.read_text().splitlines()]
    if [row["event"] for row in trace] != ["start", "epoch", "epoch", "epoch", "epoch", "complete"]:
        raise ValueError("window replay incomplete")
    marks = {"true": 3, "false": 1}[mode]
    for i, (page, row, count) in enumerate(zip(pages, trace[1:5], [6, marks, 0, 3])):
        record = json.loads(page.read_bytes())["records"][0]
        if row["epoch"] != str(12 + i) or row["rejections"] or row["confirmed"] != record["tx_hashes"]:
            raise ValueError("window replay confirmations differ")
        if len(row["confirmed"]) != count or row["fees"] != str(count * 1000):
            raise ValueError("window fees differ")
        if [row["state_root"], row["index_root"], row["ledger_root"]] != raw[4 * i + 1:4 * i + 4]:
            raise ValueError("window replay roots differ")
    if trace[-1] != {"event": "complete", "epochs": 4, "next_epoch": "16", "state_root": raw[-3]}:
        raise ValueError("window replay cursor differs")
    subprocess.run([inspect, "--first-balances", copy, raw[-1], mode, *authors], check = True, timeout = 40, env = env)
    for tx in trace[2]["confirmed"]:
        print("event = window_receipt tx =", tx, "root =", trace[4]["state_root"], flush = True)
print("status = pass test = window_money")