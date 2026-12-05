# SPDX-License-Identifier: BSD-3-Clause
# Copyright (c) 2023-2026 Octra Labs <dev@octra.org>

import base64
import hashlib
import json
from pathlib import Path
import re
import sys

def fields(pairs):
    items = dict(pairs)
    if len(items) != len(pairs):
        raise ValueError("duplicate opening field")
    return items

def read(path, limit):
    with Path(path).open("rb") as stream:
        raw = stream.read(limit + 1)
    if len(raw) > limit:
        raise ValueError("opening input exceeds size limit")
    return raw

def sha(value):
    return isinstance(value, str) and re.fullmatch("[0-9a-f]{64}", value)

def table_hash(text, error):
    limit = 16384
    if not isinstance(text, str) or len(text) > 4 * ((limit + 2) // 3) or not text.isascii():
        raise ValueError(error)
    try:
        raw = base64.b64decode(text, validate = True)
    except ValueError:
        raise ValueError(error) from None
    if not 0 < len(raw) <= limit or text != base64.b64encode(raw).decode("ascii"):
        raise ValueError(error)
    return hashlib.sha256(b"octra:continuation_rules\0" + raw).hexdigest()

def change(row, full, expected):
    names = {"epoch", "prior", "next"}
    error = "invalid table document" if full else "invalid paid marks pins"
    if not isinstance(row, dict) or set(row) != (names | {"table"} if full else names):
        raise ValueError(error)
    at, prior, target = row["epoch"], row["prior"], row["next"]
    if type(at) is not int or not 0 < at < 2 ** 31 or not sha(prior) or not sha(target) or prior == target:
        raise ValueError(error)
    if expected != prior:
        raise ValueError("prior table hash differs")
    edit = "`Paid_marks"
    if full:
        text = row["table"]
        if table_hash(text, error) != target:
            raise ValueError("table document hash differs")
        edit = f'`Table "{text}"'
    return at, target, f'({at}, "{prior}", "{target}", {edit})'

def changes(key, value, original):
    rows = value if key == "table_changes" else [value]
    if not isinstance(rows, list) or not rows:
        raise ValueError("invalid table series")
    prior = table_hash(original, "invalid opening table")
    previous = 0
    result = []
    for row in rows:
        at, prior, encoded = change(row, key != "paid_marks", prior)
        if at <= previous:
            raise ValueError("table heights are not increasing")
        previous = at
        result.append(encoded)
    return "[" + ";\n".join(result) + "]"

def archive(raw, pins):
    value = json.loads(raw, object_pairs_hook = fields)
    funded = isinstance(value, dict) and "funding" in value
    if pins is None and not funded:
        return "None", "[]"
    if pins is None:
        raise ValueError("opening funding has no release pins")
    if isinstance(value, dict) and "predecessor" in value:
        if value["predecessor"] != "stopped_ledger":
            raise ValueError("opening predecessor differs")
        field, kind = "opening_set_hash", "Stopped"
    else:
        field, kind = "historical_set_hash", "Certified"
    names = {"package_sha256", field}
    edits = set(pins) & {"paid_marks", "table_change", "table_changes"} if kind == "Stopped" and isinstance(pins, dict) else set()
    if not isinstance(pins, dict) or len(edits) > 1 or set(pins) != names | edits:
        raise ValueError("opening pin fields differ")
    digest = pins["package_sha256"]
    signers = pins[field]
    if not all(map(sha, (digest, signers))):
        raise ValueError("invalid opening hash")
    if hashlib.sha256(raw).hexdigest() != digest:
        raise ValueError("opening file digest differs")
    if not funded:
        raise ValueError("pinned opening has no funding")
    key = next(iter(edits), None)
    return f'Some ("{digest}", `{kind} "{signers}")', changes(key, pins[key], value.get("table")) if key else "[]"

if len(sys.argv) not in (2, 3):
    raise SystemExit("expected opening and optional release pins")
try:
    limit = 32 * 1024 ** 2
    raw = read(sys.argv[1], limit)
    pins = None
    if len(sys.argv) == 3:
        encoded = read(sys.argv[2], limit)
        try:
            pins = json.loads(encoded, object_pairs_hook = fields)
        except json.JSONDecodeError:
            if len(encoded) > 1024:
                raise ValueError("opening input exceeds size limit") from None
            raise
        multiple = isinstance(pins, dict) and "table_changes" in pins
        single = isinstance(pins, dict) and "table_change" in pins
        if not multiple and len(encoded) > (24 * 1024 if single else 1024):
            raise ValueError("opening input exceeds size limit")
    chosen, edit = archive(raw, pins)
except (ValueError, OSError, RecursionError) as error:
    raise SystemExit(str(error))
print('let data = "' + base64.b64encode(raw).decode("ascii") + '"')
print("let archive = " + chosen)
print("let changes = " + edit)