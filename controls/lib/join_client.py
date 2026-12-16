# SPDX-License-Identifier: BSD-3-Clause
# Copyright (c) 2023-2026 Octra Labs <dev@octra.org>

import hashlib
import json
import os
from pathlib import Path
import subprocess
from dataclasses import dataclass

from join_network import context, network
from mainnet_start import directory, fields, load_file, require
from validator_common import HEX64, ValidatorError

NETWORK_INPUTS = ("OCTRA_OPERATOR_NETWORK_BUNDLE", "OCTRA_OPERATOR_NETWORK_SHA256",
    "OCTRA_OPERATOR_SYNC_BINARY", "OCTRA_OPERATOR_SYNC_BINARY_HASH")

@dataclass(frozen = True)
class Client:
    path: Path
    digest: str
    anchor: dict
    rules: Path
    pin: str

    def environment(self):
        require(load_file(self.path, binary = True) == self.digest, "sync program differs")
        require(hashlib.sha256(load_file(self.rules)).hexdigest() == self.pin, "rules digest differs")
        return dict(context(self.anchor, self.rules, self.pin), PATH = os.defpath)

def from_operator(values):
    require(values.get("OCTRA_OPERATOR_NETWORK_BUNDLE"), "missing operator network bundle")
    require(all(isinstance(values.get(name), str) and values[name] for name in NETWORK_INPUTS),
        "incomplete operator network")
    bundle = Path(values["OCTRA_OPERATOR_NETWORK_BUNDLE"])
    directory(bundle.parent)
    require(bundle.name == "network.env", "operator network path differs")
    pins = json.loads(load_file(bundle.parent / "pins.json"), object_pairs_hook = fields)
    require(isinstance(pins, dict) and pins.get("network_sha256") == values["OCTRA_OPERATOR_NETWORK_SHA256"],
        "operator network pin differs")
    require(isinstance(pins.get("rules_sha256"), str) and HEX64.fullmatch(pins["rules_sha256"]),
        "invalid operator rules pin")
    _, anchor = network(load_file(bundle), pins["network_sha256"])
    require(values.get("OCTRA_CHAIN_ID") == anchor["chain"]
        and values.get("OCTRA_CONSENSUS_CONFIG_HASH") == anchor["config"], "operator network differs")
    binary = Path(values["OCTRA_OPERATOR_SYNC_BINARY"])
    directory(binary.parent)
    return Client(binary, values["OCTRA_OPERATOR_SYNC_BINARY_HASH"], anchor,
        bundle.parent / "verified_rules.json", pins["rules_sha256"])

def policy(client, epoch):
    require(type(epoch) is int and client.anchor["height"] <= epoch < 2**31, "membership height")
    try:
        result = subprocess.run([str(client.path), "--join-policy", str(epoch)], env = client.environment(),
            capture_output = True, stdin = subprocess.DEVNULL, timeout = 30)
    except subprocess.TimeoutExpired as error:
        raise ValidatorError("membership check timed out") from error
    require(result.returncode == 0 and 0 < len(result.stdout) <= 65536, "membership evidence refused")
    row = json.loads(result.stdout, object_pairs_hook = fields)
    require(isinstance(row, dict) and row.get("epoch") == epoch
        and row.get("chain_id") == client.anchor["chain"]
        and row.get("config_hash") == client.anchor["config"], "membership scope")
    return row

def compare(policy, version, enrollment, head, *, entry = True):
    height = head.get("head_epoch")
    require(type(height) is int and height > 0 and height == enrollment.get("head_epoch")
        and height + 1 == policy["epoch"], "membership head")
    root = head.get("state_root")
    require(isinstance(root, str) and len(root) == 64 and enrollment.get("state_root") == root, "membership root")
    require(version.get("chain_id") == policy["chain_id"] == enrollment.get("chain_id"), "chain differs")
    if not entry:
        return None
    require(policy["public"] is True, "initial membership only")
    require(policy["priced"] is True, "fee policy differs")
    require(policy["set_terms"] == enrollment.get("set_terms")
        and dict(policy["set_terms"])["min_bond"] == policy["min_bond"], "terms differ")
    return int(policy["min_bond"])

def position(read):
    head = read("node_status", [])
    require(isinstance(head, dict) and type(head.get("head_epoch")) is int
        and 0 < head["head_epoch"] < 2**31 - 1, "membership height")
    root = head.get("state_root")
    require(isinstance(root, str) and len(root) == 64 and all(ch in "0123456789abcdef" for ch in root),
        "membership root")
    return head

def confirm(values, read, *, entry = True):
    client = from_operator(values)
    head = position(read)
    current = policy(client, head["head_epoch"])
    for attempt in range(2):
        height = head["head_epoch"]
        target = policy(client, height + 1)
        version = read("octra_runtimeVersion", [])
        enrollment = read("octra_validatorEnrollment", [])
        final = position(read)
        require(isinstance(version, dict) and isinstance(enrollment, dict), "missing committed membership")
        require(version.get("chain_id") == enrollment.get("chain_id") == target["chain_id"], "chain differs")
        if final["head_epoch"] == height:
            require(final["state_root"] == head["state_root"], "membership head changed")
            require(current["runtime_profile_hash"] == version.get("runtime_profile_hash"), "profile differs")
            return compare(target, version, enrollment, head, entry = entry)
        require(attempt == 0 and final["head_epoch"] == height + 1, "membership head changed. Retry before enrollment")
        current, head = target, final
    raise ValidatorError("membership head changed")

def environment(values):
    if values.get("OCTRA_CHAIN_ID") != "octra-mainnet":
        return None
    if not any(name in values for name in NETWORK_INPUTS):
        return {"PATH": os.defpath}
    return from_operator(values).environment()