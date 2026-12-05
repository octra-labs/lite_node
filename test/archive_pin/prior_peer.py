# SPDX-License-Identifier: BSD-3-Clause
# Copyright (c) 2023-2026 Octra Labs <dev@octra.org>

from contextlib import contextmanager
from hashlib import sha256
import json
import os
import re
import subprocess

from snapshot_observer import rpc
from sync_need import decode

@contextmanager
def observe(command, data, api):
    log = data.parent / "unchanged.log"
    with log.open("w") as out:
        proc = subprocess.Popen(command, cwd = data.parent, env = {"PATH": os.defpath},
            stdin = subprocess.DEVNULL, stdout = out, stderr = subprocess.STDOUT)
        try:
            yield api, proc, log, data
        finally:
            if proc.poll() is None:
                proc.terminate()
                try:
                    proc.wait(timeout = 12)
                except subprocess.TimeoutExpired:
                    proc.kill()
                    proc.wait()

def version(api):
    return rpc(api, "octra_runtimeVersion", [])

def member_profiles(sites, opening, change, chain, after):
    at = change["epoch"]
    heights = []
    common = set()
    digest = change["next" if after else "prior"]
    fields = [value.encode("ascii") for value in ("octra_consensus", chain, digest)]
    graph = sha256(b"octra:consensus_activations\0" + b"".join(len(value).to_bytes(4, "big") + value for value in fields)).hexdigest()
    for i, (_, api, _) in sorted(sites.items()):
        view = version(api)
        height = view["profile_epoch"]
        if view["chain_id"] != chain or height < opening or (height >= at) != after:
            raise ValueError(("member profile outside the requested interval", i, height))
        rows = view["runtime_profiles"]
        if [row["from_epoch"] for row in rows] != ([0] if opening else []) + [opening, at]:
            raise ValueError(("member profile schedule differs", i, rows))
        prior, next_hash = (row["hash"] for row in rows[-2:])
        active = next_hash if after else prior
        if prior == next_hash or view["activation_graph_hash"] != graph or view["consensus_standard_hash"] != active or view["runtime_profile_hash"] != active:
            raise ValueError(("member active profile differs", i, height, graph, active))
        common.add((prior, next_hash))
        heights.append(height)
    if len(heights) != 7 or len(common) != 1:
        raise ValueError("seven members did not report the same two profiles")
    profiles, = common
    print("event = member_profiles heights =", heights, "switch =", at, "graph =", graph, "profile =", active, flush = True)
    return profiles

def hello(exchange, port, epoch, config, address, expected):
    actual = subprocess.check_output([exchange, "--loopback", str(port), str(epoch), config, address], timeout = 8, text = True)
    if actual.strip() != expected:
        raise ValueError(("peer handshake differs", expected, actual))
    print("event = table_hello epoch =", epoch, "profile =", config, "result =", expected, flush = True)

def before(api, donor, row, epoch, exchange, port):
    prior = version(api)
    reference = version(donor)
    if row(api, epoch) != row(donor, epoch) or prior["chain_id"] != reference["chain_id"] or prior["runtime_profile_hash"] != reference["runtime_profile_hash"]:
        raise ValueError("observer read another opening")
    hello(exchange, port, epoch, prior["runtime_profile_hash"], reference["validator"], "accepted")
    return prior

def stop(peer, donor, nodes, at, prior, row, wait, exchange, port):
    api, proc, log, data = peer
    remote = wait(nodes, lambda: version(donor), "no stable new profile read")
    next_hash, old_hash = remote["runtime_profile_hash"], prior["runtime_profile_hash"]
    root = row(donor, at)["state_root"][:16]
    def refused():
        head = json.loads((data / "HEAD.json").read_bytes())
        height = head["epoch_id"]
        if height >= at:
            raise ValueError("observer without the plan accepted the new table")
        if height != at - 1 and proc.poll() is None:
            return None
        if height != at - 1 or head["state_root"] != row(donor, at - 1)["state_root"]:
            raise ValueError("observer stopped on another committed block")
        if proc.poll() is not None:
            need = decode(json.loads((data / "recovery/sync_need.json").read_bytes()), prior["chain_id"])
            text = log.read_text()
            mismatch = re.search(rf"event = state_root_mismatch epoch = {at} expected = {root} actual = ([0-9a-f]{{16}}) ", text)
            if proc.returncode <= 0 or (need.cause, need.epoch, need.head) != ("root", at, height) or not mismatch or mismatch[1] == root or "event = commit_refused reason = divergent_state" not in text:
                raise ValueError("observer exit was not a refusal of the changed block")
        else:
            if row(api, height)["state_root"] != head["state_root"]:
                raise ValueError("observer RPC and disk differ")
        for release, expected in [(remote, True), (prior, False)]:
            if any(plan["from_epoch"] == at for plan in release["runtime_profiles"]) != expected:
                raise ValueError("observer and quorum do not have the expected plans")
        return height, head["state_root"]
    stopped = wait(nodes, refused, "observer did not refuse the quorum profile at the last common block")
    if next_hash == old_hash:
        raise ValueError("quorum reported the unchanged peer hash")
    for config, expected in [(next_hash, "accepted"), (old_hash, "closed"), (next_hash, "accepted")]:
        hello(exchange, port, at, config, remote["validator"], expected)
    through = rpc(donor, "node_status", [])["head_epoch"] + 2
    wait(nodes, lambda: rpc(donor, "node_status", [])["head_epoch"] >= through, "quorum stopped after the table change")
    if refused() != stopped:
        raise ValueError("observer did not retain the last common block")
    height, digest = stopped
    print("event = prior_table_peer epoch =", height, "root =", digest, "switch =", at, "through =", through,
        "peer_profile =", next_hash, "local_profile =", old_hash, "exit =", proc.poll(), flush = True)