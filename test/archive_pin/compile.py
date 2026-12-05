# SPDX-License-Identifier: BSD-3-Clause
# Copyright (c) 2023-2026 Octra Labs <dev@octra.org>

import base64
import hashlib
import json
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile

def check(embed, interface, compiler, directory):
    raw = b'{"funding":{}}\n'
    digest = "7ac1f3202bd3366ec9d6c8af883f74fcdce0f702f2a84847b745ae86aa46d153"
    signers = "46" * 32
    pins = {"package_sha256": digest, "historical_set_hash": signers}
    packet = directory / "opening.json"
    seal = directory / "pins.json"
    def result(data, identity, error):
        packet.write_bytes(data)
        seal.write_bytes(identity)
        run = subprocess.run([sys.executable, "-B", embed, packet, seal], capture_output = True, timeout = 5)
        if error is None:
            if run.returncode:
                raise ValueError(("opening build failed", run.stderr.decode().strip()))
            return run.stdout
        if (run.returncode, run.stdout, run.stderr.decode().strip()) != (1, b"", error):
            raise ValueError(("opening build verdict differs", error, run.returncode, run.stdout, run.stderr))
    saved = json.dumps(pins).encode()
    generated = result(raw, saved, None)
    result(raw.rstrip(), saved, "opening file digest differs")
    result(raw, b"null", "opening funding has no release pins")
    result(raw, b'{"historical_set_hash":"x"}', "opening pin fields differ")
    result(raw, json.dumps({**pins, "historical_set_hash": "AB" * 32}).encode(), "invalid opening hash")
    result(raw, saved.replace(b"{", b'{"package_sha256":"another",'), "duplicate opening field")
    result(raw, b" " * 1025, "opening input exceeds size limit")
    source = b"original table build input"
    opening = {"predecessor": "stopped_ledger", "funding": {}, "table": base64.b64encode(source).decode("ascii")}
    stopped = json.dumps(opening).encode()
    pin = hashlib.sha256(stopped).hexdigest()
    stopped_pins = {"package_sha256": pin, "opening_set_hash": signers}
    marks = {"epoch": 120, "prior": hashlib.sha256(b"octra:continuation_rules\0" + source).hexdigest(), "next": "75" * 32}
    def planned(row):
        return json.dumps({**stopped_pins, "paid_marks": row}).encode()
    wire = b"table build input"
    target = hashlib.sha256(b"octra:continuation_rules\0" + wire).hexdigest()
    change = {**marks, "next": target, "table": base64.b64encode(wire).decode("ascii")}
    def changed(row):
        return json.dumps({**stopped_pins, "table_change": row}).encode()
    def series(rows):
        return json.dumps({**stopped_pins, "table_changes": rows}).encode()
    last_wire = b"repriced table build input"
    last = {"epoch": marks["epoch"] + 2, "prior": target,
        "next": hashlib.sha256(b"octra:continuation_rules\0" + last_wire).hexdigest(),
        "table": base64.b64encode(last_wire).decode("ascii")}
    result(stopped, series([change, last]), None)
    result(stopped, series([change, {**last, "prior": marks["prior"]}]), "prior table hash differs")
    for at in [marks["epoch"], marks["epoch"] - 1]:
        result(stopped, series([change, {**last, "epoch": at}]), "table heights are not increasing")
    result(stopped, series([change, {**last, "table": change["table"]}]), "table document hash differs")
    for rows in [None, [], change]:
        result(stopped, series(rows), "invalid table series")
    result(stopped, json.dumps({**json.loads(series([change])), "table_change": change}).encode(), "opening pin fields differ")
    result(raw, json.dumps({**pins, "table_changes": [change]}).encode(), "opening pin fields differ")
    result(stopped, changed(change), None)
    for document, row in [(planned, marks), (changed, change)]:
        result(stopped, document({**row, "prior": "ca" * 32}), "prior table hash differs")
        base = {name: value for name, value in opening.items() if name != "table"}
        for field in [{}, {"table": None}, {"table": "!"}, {"table": "AB=="}, {"table": ""}]:
            broken = json.dumps(base | field).encode()
            seal_row = {**json.loads(document(row)), "package_sha256": hashlib.sha256(broken).hexdigest()}
            result(broken, json.dumps(seal_row).encode(), "invalid opening table")
    result(stopped, changed({**change, "next": marks["next"]}), "table document hash differs")
    result(stopped, changed({**change, "table": ""}), "invalid table document")
    for value in ["!", base64.b64encode(bytes(16385)).decode()]:
        result(stopped, changed({**change, "table": value}), "invalid table document")
    result(raw, json.dumps({**pins, "table_change": change}).encode(), "opening pin fields differ")
    result(stopped, json.dumps({**stopped_pins, "paid_marks": marks, "table_change": change}).encode(), "opening pin fields differ")
    result(stopped, planned(marks), None)
    result(stopped + b" ", planned(marks), "opening file digest differs")
    result(raw, json.dumps({**pins, "paid_marks": marks}).encode(), "opening pin fields differ")
    for row in [None, {**marks, "epoch": True}, {**marks, "epoch": 0}, {**marks, "epoch": 2 ** 31},
        {**marks, "other": 1}, {**marks, "next": marks["prior"]}, {**marks, "prior": "x"}]:
        result(stopped, planned(row), "invalid paid marks pins")
    shutil.copyfile(interface, directory / "opening_input.mli")
    reader = directory / "read.ml"
    reader.write_text("let () = print_endline Opening_input.data; match Opening_input.archive with\n"
        "| None -> print_endline \"none\" | Some (p, v) -> print_endline p; match v with\n"
        "| `Certified h -> print_endline (\"certified:\" ^ h) | `Stopped h -> print_endline (\"stopped:\" ^ h)\n"
        "let () = List.iter (fun (at, prior, next, edit) ->\n"
        "  Printf.printf \"%d:%s:%s\\n\" at prior next; match edit with `Paid_marks -> () | `Table text -> print_endline text) Opening_input.changes\n")
    def compiled(code, expected):
        (directory / "opening_input.ml").write_bytes(code)
        subprocess.run([compiler, "-o", "reader", "opening_input.mli", "opening_input.ml", reader],
            cwd = directory, check = True, timeout = 20)
        packet.unlink()
        seal.unlink()
        out = subprocess.check_output([directory / "reader"], cwd = directory, text = True, timeout = 5)
        if out.splitlines() != expected:
            raise ValueError(("compiled opening differs", expected, out))
    compiled(generated, [base64.b64encode(raw).decode(), digest, "certified:" + signers])
    current = json.dumps(stopped_pins).encode()
    result(stopped, saved, "opening pin fields differ")
    result(raw, current, "opening pin fields differ")
    compiled(result(stopped, current, None), [base64.b64encode(stopped).decode(), pin, "stopped:" + signers])
    compiled(result(b"null\n", b"null", None), ["bnVsbAo=", "none"])
    compiled(result(stopped, planned(marks), None), [base64.b64encode(stopped).decode(), pin, "stopped:" + signers,
        f'{marks["epoch"]}:{marks["prior"]}:{marks["next"]}'])
    compiled(result(stopped, changed(change), None), [base64.b64encode(stopped).decode(), pin, "stopped:" + signers,
        f'{marks["epoch"]}:{marks["prior"]}:{target}', change["table"]])
    compiled(result(stopped, series([change, last]), None), [base64.b64encode(stopped).decode(), pin, "stopped:" + signers,
        f'{marks["epoch"]}:{marks["prior"]}:{target}', change["table"],
        f'{last["epoch"]}:{target}:{last["next"]}', last["table"]])
    print("event = opening_build package = checked historical_set = checked inputs_removed = true")

if __name__ == "__main__":
    with tempfile.TemporaryDirectory(dir = Path.cwd()) as folder:
        check(*(Path(arg).resolve(strict = True) for arg in sys.argv[1:]), Path(folder))