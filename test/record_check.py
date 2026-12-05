# SPDX-License-Identifier: BSD-3-Clause
# Copyright (c) 2023-2026 Octra Labs <dev@octra.org>

import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
from tempfile import TemporaryDirectory

binary, worker, parent = map(Path, sys.argv[1:4])
voters, mode, inspect, prior, author, first, root, index, ledger, second, end, next_index, next_ledger = sys.argv[4:17]
extra = sys.argv[17:]
scheduled = mode == "scheduled"
if scheduled:
    mode = "paid"
third = []
shared = mode == "shared"
if shared:
    mode = "factory"
if mode == "factory":
    if len(extra) != 5:
        raise ValueError("expected factory image and third page")
    extra, third = extra[:1], extra[1:]
if extra and (mode not in ("program", "circle_code", "factory") or len(extra) != 1) or mode in ("circle_code", "factory") and not extra:
    raise ValueError("unexpected page arguments")
sample = json.loads(Path(extra[0]).read_bytes()) if extra and mode == "program" else None
reasons = {
    "refused": "join transaction envelope: private transfers not active",
    "prior": "join finality validator set mismatch at epoch = 13",
    "short": "join finality qc is invalid at epoch = 13 reason = quorum",
}
if mode not in ("paid", "empty", "roster", "program", "window", "circle_code", "factory", *reasons):
    raise ValueError("unknown page check")
payment = mode in ("paid", "refused")
pages = [Path(first).resolve(), Path(second).resolve()]
if third:
    pages.append(Path(third[0]).resolve())
rows = [json.loads(page.read_bytes())["records"][0] for page in pages]
fee = str(sample["fee"]) if sample is not None else "1500001"
count, last_fee = {"window": (1, "1000"), "program": (1, fee), "paid": (2, "6000"),
    "refused": (2, "6000")}.get(mode, (0, "0"))
if mode == "circle_code":
    length = Path(extra[0]).stat().st_size
    count, last_fee = 2, str(sum(64 * ((n + 2) // 3) for n in (length, length + 4)))
if mode == "factory":
    count = 3 if shared else 2
    last_fee = str(64 * ((Path(extra[0]).stat().st_size + 2) // 3) + 700000 * (count - 1))
if [len(row["tx_hashes"]) for row in rows] != [6, count] + ([0 if shared else 1] if third else []):
    raise ValueError("signed record sizes differ")
expected = [(root, index, ledger, "6000"), (end, next_index, next_ledger, last_fee)]
if third:
    expected.append((*third[1:], "0" if shared else "700000"))

def check(home, signers, counts):
    data = home / "data"
    shutil.copytree(parent, data)
    cert = data / "state_sync" / "anchor.json"
    manifest = json.loads(cert.read_bytes())["manifest_hash"]
    (data / "replay_copy").write_text(manifest)
    output = home / "trace.jsonl"
    env = {k: v for k, v in os.environ.items() if not k.startswith("OCTRA_")}
    env.update({"OCTRA_CHAIN_ID": "octra-mainnet", "OCTRA_PVAC_VERIFY_WORKER": str(worker.resolve()),
        "OCTRA_VALIDATORS": signers})
    env.update(counts)
    if payment:
        wide = {**env, "OCTRA_BFT_ADMIT_OPS": "encrypt,decrypt"}
        refused = subprocess.run([binary.resolve(), "--check", cert.resolve()], env = wide,
            capture_output = True, text = True, timeout = 40)
        if refused.returncode != 1 or 'Failure("snapshot ready configuration differs")' not in refused.stderr:
            raise ValueError(("another opening configuration accepted", refused.stderr))
    args = [binary.resolve(), data.resolve(), cert.resolve(), pages[0], output.resolve(), *pages[1:]]
    if mode == "paid" and signers == voters and not counts:
        from payment_profile import refused as refuse_profile
        trace = home.resolve() / "refused.jsonl"
        reason = "private result schedule differs" if scheduled else "snapshot ready configuration differs"
        refuse_profile(data, [*args[:4], trace, args[5]], env, 1, f'Failure("{reason}")', trace)
    result = subprocess.run(args, env = env, capture_output = True, text = True, timeout = 100)
    trace = [json.loads(line) for line in output.read_text().splitlines()]
    if mode in reasons:
        reason = 'Failure("' + reasons[mode] + '")'
        if result.returncode != 1 or reason not in result.stderr or [row["event"] for row in trace] != ["start", "epoch"]:
            raise ValueError(("disabled page refusal differs", result.returncode, result.stderr, trace))
    elif result.returncode != 0:
        raise ValueError(("cold replay refused", [row.get("epoch") for row in trace], result.stderr))
    elif [row["event"] for row in trace] != ["start"] + ["epoch"] * len(pages) + ["complete"]:
        raise ValueError("cold replay trace incomplete")
    for height, (row, signed, values) in enumerate(zip(trace[1:-1] if mode not in reasons else trace[1:], rows, expected), 12):
        if (row["state_root"], row["index_root"], row["ledger_root"], row["fees"]) != values:
            raise ValueError(("cold replay differs from live", height))
        if row["confirmed"] != signed["tx_hashes"] or row["epoch"] != str(height) or row["rejections"]:
            raise ValueError(("cold replay receipts differ", height))
        if mode in ("factory", "paid"):
            calls = (0, 2, 0) if shared else (0, 1, 1)
            circle = calls[height - 12] if mode == "factory" else 0
            pvac = 2 if mode == "paid" and height == 13 else 0
            if row["confirmed_checks"] != {"circle_compute": circle, "pvac": pvac, "fhe": 0}:
                raise ValueError(("confirmed check counts differ", height, row["confirmed_checks"]))
            if row["charged_checks"] != {"circle_compute": 0, "pvac": 0, "fhe": 0}:
                raise ValueError(("unexpected charged checks", height, row["charged_checks"]))
    if mode not in reasons and trace[-1] != {"event": "complete", "epochs": len(pages), "next_epoch": str(12 + len(pages)),
            "state_root": expected[-1][0]}:
        raise ValueError("cold replay cursor differs")
    if mode in ("roster", "short", "prior"):
        height, saved, state = ("13", next_index, next_ledger) if mode == "roster" else ("12", index, ledger)
        subprocess.run([inspect, "--page-roster", data, height, saved, state], env = env, check = True, timeout = 100)
    if payment:
        paid, state = ("true", next_ledger) if mode == "paid" else ("false", ledger)
        subprocess.run([inspect, "--payment-accounts", data, prior, author, paid, state], env = env, check = True, timeout = 100)
    if mode == "program":
        read = [inspect, "--program-accounts", data, prior, author, next_ledger]
        subprocess.run(read + extra, env = env, check = True, timeout = 100)
        if sample is not None:
            changed = home / "other.json"
            changed.write_text(json.dumps({**sample, "value": sample["value"] + "x"}))
            wrong = subprocess.run([*read, changed], env = env, capture_output = True, text = True, timeout = 100)
            if wrong.returncode == 0 or 'Failure("installed Program storage differs")' not in wrong.stderr:
                raise ValueError(("changed constructor value accepted", wrong.returncode, wrong.stderr))
        print("event = program_deploy epoch =", trace[2]["epoch"], "root =", end, "fees =", last_fee, flush = True)
    if mode == "window":
        subprocess.run([inspect, "--window-account", data, prior, author, next_ledger], env = env, check = True, timeout = 100)
    if mode == "factory":
        flag = "--shared-accounts" if shared else "--factory-accounts"
        subprocess.run([inspect, flag, data, prior, author, third[3], *extra, *pages[1:]],
            env = env, check = True, timeout = 100)
        print("event = factory_pages epoch =", trace[-2]["epoch"], "root =", third[1],
            "fees =", int(last_fee) + int(expected[-1][3]), flush = True)
    if mode == "circle_code":
        subprocess.run([inspect, "--circle-code-accounts", data, prior, author, next_ledger, *extra],
            env = env, check = True, timeout = 100)
        print("event = circle_code epoch =", trace[2]["epoch"], "root =", end, "fees =", last_fee, flush = True)

cases = [(signers, {}) for signers in ([voters, voters.split(",")[0], "other"] if payment else [voters])]
if mode == "paid":
    from payment_profile import setting
    cases.append((voters, {setting: "7" if scheduled else "0"}))
    cases.extend((voters, {key: value}) for key in ("OCTRA_FHE_MAX_PER_EPOCH", "OCTRA_STEALTH_MAX_PER_EPOCH")
        for value in ("0", "128"))
for signers, counts in cases:
    with TemporaryDirectory(dir = parent.parent, prefix = "cold-record-") as directory:
        check(Path(directory), signers, counts)
print("status = pass test = cold_records mode =", mode)