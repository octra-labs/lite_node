# SPDX-License-Identifier: BSD-3-Clause
# Copyright (c) 2023-2026 Octra Labs <dev@octra.org>

import argparse
from http.client import HTTPException
import os
from pathlib import Path
import subprocess
import sys
import time
from urllib.error import HTTPError

sys.path.insert(0, str(Path(__file__).resolve().parent))
import join_install
from join_stage import attempt
from join_network import network, routes
from join_store import acquire, read
from mainnet_start import directory, require
from sync_need import snapshot_lag
from join_probe import Unavailable, sample as sync_epoch
from validator_common import ValidatorError
from validator_config import sync_snapshot

def heights(sources, manifest, deadline, later = 0):
    key = "snapshot" if manifest else "head"
    for index, source in enumerate(sources):
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            return
        budget = min(20.0, remaining / (len(sources) - index + later))
        try:
            epoch = sync_epoch(source, manifest = manifest, budget = budget).get(key)
            if time.monotonic() > deadline:
                return
        except Unavailable as error:
            print("event = skipped source =", index + 1, error, file = sys.stderr)
            continue
        except (OSError, HTTPException, ValueError, ValidatorError, subprocess.TimeoutExpired) as error:
            if isinstance(error, HTTPError):
                error.close()
            print("event = skipped source =", index + 1, "check =", key,
                "reason =", type(error).__name__, file = sys.stderr)
            continue
        if type(epoch) is int and 0 <= epoch < 2**31:
            yield source, epoch

def range_at(values, readers, minimum, deadline, later):
    lower = int(values["OCTRA_CHECKPOINT_EPOCH"])
    require(type(minimum) is int and 0 <= minimum < 2**31, "invalid snapshot minimum")
    heads = heights(readers, False, deadline, later = later)
    latest = max((epoch for _, epoch in heads), default = -1)
    origin = "shared" if values.get("OCTRA_JOIN_RPC") == values.get("OCTRA_STATE_SYNC_SOURCES") else "independent"
    require(latest >= lower, f"{origin} head unavailable or outside network history")
    limit = max(lower, minimum, latest - snapshot_lag(values))
    return limit, latest

def floor(values, mirrors, readers, minimum):
    deadline = time.monotonic() + 60
    limit, latest = range_at(values, readers, minimum, deadline, len(mirrors))
    available = [(name, epoch) for name, epoch in heights(mirrors, True, deadline) if limit <= epoch <= latest]
    require(available, "wait for a recent signed snapshot")
    ranked = sorted(available, key = lambda row: row[1], reverse = True)
    return limit, latest, [name for name, _ in ranked]

def prepare(root, binary, digest, expected, *, local = None, stage = None, minimum = 0, fetch = False, data = None, resume = False):
    directory(root)
    raw = read(root / "network.env")
    values, anchor = network(raw, expected)
    mirrors, readers = routes(values)
    if mirrors == readers:
        print("event = sync_source head = shared", file = sys.stderr)
    require(fetch or local is not None or os.path.lexists(root / "verified_rules.json"),
        "local rules or explicit fetch required")
    require(stage is None or fetch, "fetch required to stage")
    require(not resume or stage is not None, "resume requires stage")
    if stage is not None:
        require(stage.is_absolute() and stage.resolve() == stage and stage != root
            and (stage.is_dir() if resume else not os.path.lexists(stage))
            and root not in stage.parents and stage not in root.parents, "new separate stage required")
        directory(stage.parent)
    if data is not None:
        require(stage is not None, "new stage required for installation")
        join_install.destination(root, stage, data)
    client = acquire(root, binary, digest, raw, expected, local)
    if stage is None:
        return client, None
    limit, _, selected = floor(values, mirrors, readers, minimum)
    def accept(snapshot, head):
        current, latest = range_at(values, readers, limit, time.monotonic() + 60, 0)
        require(current <= head["epoch"] <= latest and head["epoch"] >= anchor["height"],
            "staged snapshot needs review")
        require(read(root / "network.env") == raw, "network changed during sync")
        client.environment()
        require(fresh(snapshot / "snapshot_verified.json"), "stage receipt changed")
        if data is None:
            return snapshot
        return join_install.move(root, stage, data, snapshot, head, client, values)
    with attempt(stage, resume, root = str(root), network = expected, client = digest,
            rules = client.pin, data = str(data) if data else None, minimum = minimum) as fresh:
        if data is not None:
            join_install.destination(root, stage, data)
        result = sync_snapshot(binary, stage, data or root / "data", values, selected, 2, 1,
            min_epoch = limit, stage_only = True, client = client, accept = accept, fresh = fresh)
    return client, result

def main():
    parser = argparse.ArgumentParser(allow_abbrev = False)
    parser.add_argument("--root", type = Path, required = True)
    parser.add_argument("--network-sha", required = True)
    parser.add_argument("--client", type = Path, required = True)
    parser.add_argument("--client-sha", required = True)
    parser.add_argument("--file", type = Path)
    parser.add_argument("--fetch", action = "store_true")
    parser.add_argument("--stage", type = Path)
    parser.add_argument("--resume", action = "store_true")
    parser.add_argument("--data", type = Path)
    parser.add_argument("--min-epoch", type = int, default = 0)
    args = parser.parse_args()
    client, snapshot = prepare(args.root, args.client, args.client_sha, args.network_sha,
        local = args.file, stage = args.stage, minimum = args.min_epoch, fetch = args.fetch, data = args.data, resume = args.resume)
    print("status = verified rules_sha256 =", client.pin)
    if snapshot is not None:
        print("status =", "installed" if args.data else "staged", "path =", snapshot)

if __name__ == "__main__":
    try:
        main()
    except (KeyError, ValueError, OSError, ValidatorError, subprocess.SubprocessError) as error:
        print("status = refused reason =", error, file = sys.stderr)
        raise SystemExit(1)