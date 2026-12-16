# SPDX-License-Identifier: BSD-3-Clause
# Copyright (c) 2023-2026 Octra Labs <dev@octra.org>

import json
import subprocess

from prior_peer import version
from snapshot_observer import rpc

def check(at, sites, nodes, member, resume, wait, verify, package, pin, row):
    data, api, _ = sites[0]
    donor, _, _ = sites[1]
    previous = at - 1
    def view(port):
        try:
            return rpc(port, "node_status", [])["head_epoch"]
        except ConnectionRefusedError:
            return -1
    def vote(folder, index, height):
        return subprocess.run([verify, "--member-precommit", folder, package, pin, str(index), str(height)],
            capture_output = True, text = True, timeout = 30)
    def proof(folder, height, root):
        result = vote(folder, 0, height)
        if result.returncode == 3:
            raise ValueError(("cold member precommit missing from certificate", height))
        result.check_returncode()
        block, round_id, proposal, state = result.stdout.split()
        if int(block) != height or state != root:
            raise ValueError(("cold member certificate differs", height, result.stdout))
        return int(round_id), proposal
    journal = data / "vote_log"
    def saved():
        return sorted(journal.glob(f"{at:020d}_*.vote"))
    first = json.loads((data / "HEAD.json").read_bytes())["epoch_id"] + 1
    for height in range(first, at):
        wait(nodes, lambda: (data / f"finality/committed/{height}.json").is_file(), f"signer stalled before {height}")
    wait(nodes, saved, "no local prevote before the cold stop")
    member.close()
    del nodes[0]
    parent = json.loads((data / "HEAD.json").read_bytes())
    root = parent["state_root"]
    if parent["epoch_id"] != previous or int((journal / "floor").read_text()) > previous:
        raise ValueError("signer head or vote floor moved past the previous epoch")
    pending = saved()
    if len(pending) != 1:
        raise ValueError(("cold stop did not leave a single prevote", len(pending)))
    subprocess.run([verify, "--roster-vote", pending[0], "0", str(at), "prevote"], check = True, timeout = 30)
    ports = [sites[i][1] for i in nodes]
    def at_parent():
        heads = [view(port) for port in ports]
        return heads if all(height >= previous for height in heads) else None
    heads = wait(nodes, at_parent, "peers did not reach the cold parent")
    if any(height != previous for height in heads):
        raise ValueError("four updated members passed the switch without a fifth vote")
    if any((folder / f"finality/committed/{at}.json").exists() for folder, _, _ in sites.values()):
        raise ValueError("switch was already certified")
    proof(donor, previous, root)
    signed = sorted(journal.glob(f"{previous:020d}_*.vote"))
    checks = [subprocess.run([verify, "--roster-vote", path, "0", str(previous), "undecided"], capture_output = True, timeout = 30)
        for path in signed]
    refused = [r for r in checks if r.returncode != 0]
    if not refused or any(r.returncode != 2 or b"member already precommitted a block" not in r.stderr for r in refused):
        raise ValueError("certified parent precommit was not distinguished from a prevote")
    print("event = cold_parent member = 0 epoch =", previous, "root =", root, "undecided =", len(pending), "child_certificate = absent", flush = True)
    resume()
    wait(nodes, lambda: all(view(port) >= at for _, port, _ in sites.values()), "restarted signer did not restore a quorum at the switch")
    plans = wait(nodes, lambda: version(api)["runtime_profiles"], "no stable cold profile read")
    if not any(plan["from_epoch"] == at for plan in plans):
        raise ValueError("cold voter did not load the assigned plan")
    for height in (at, at + 1):
        if height > at:
            wait(nodes, lambda: all(view(port) >= height for _, port, _ in sites.values()), "cold quorum did not certify the next block")
        rows = wait(nodes, lambda: [row(port, height, root) for _, port, _ in sites.values()], "no stable certified block read")
        if any(other != rows[0] for other in rows[1:]):
            raise ValueError(("cold quorum applied different blocks", height))
        root = rows[0]["state_root"]
        round_id, proposal = proof(donor, height, root)
        if (round_id, proposal) != proof(data, height, root):
            raise ValueError("local and peer certificates contain different decisions")
        for i in (5, 6):
            if vote(donor, i, height).returncode != 3:
                raise ValueError(("observer supplied a vote at the switch", i))
        print("event = cold_member member = 0 epoch =", height, "round =", round_id, "proposal =", proposal,
            "root =", root, "receivers =", len(rows), "observer_votes = 0", flush = True)