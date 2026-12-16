# SPDX-License-Identifier: BSD-3-Clause
# Copyright (c) 2023-2026 Octra Labs <dev@octra.org>

import argparse
import sys
from pathlib import Path

from validator_common import ValidatorError
from validator_common import JOIN_EPOCH
from validator_common import load_network
from validator_common import sha256_file

def emit(**fields):
    print(" ".join(f"{key} = {value}" for key, value in fields.items()))

def validate_bundle(network):
    bundle = Path(network).resolve()
    digest = sha256_file(bundle)
    _, _, values = load_network(bundle, digest)
    return values, digest

def check_mainnet(path):
    from hashlib import sha256
    from join_install import read
    from join_network import network, require, routes

    require(path.name == "network.env" and not path.parent.is_symlink(), "network pair path differs")
    raw = read(path, 256 * 1024)
    digest = sha256(raw).hexdigest()
    side = read(path.with_name("network.env.sha256"), 128)
    require(side == (digest + "  network.env\n").encode("ascii"), "network pair differs")
    values, _ = network(raw, digest)
    routes(values)
    return digest

def main():
    parser = argparse.ArgumentParser(prog = "validator_bundle.py", allow_abbrev = False)
    parser.add_argument("--network", required = True)
    parser.add_argument("--mainnet", action = "store_true")
    args = parser.parse_args()
    if args.mainnet:
        digest = check_mainnet(Path(args.network))
        emit(status = "ready", chain = "octra-mainnet", network_sha256 = digest)
        return
    values, digest = validate_bundle(args.network)
    emit(
        status="ready",
        chain=values["OCTRA_CHAIN_ID"],
        network_sha256=digest,
        validator_activation=values[JOIN_EPOCH],
    )

if __name__ == "__main__":
    try:
        main()
    except (KeyError, OSError, ValidatorError, ValueError) as error:
        emit(status="refused", reason=str(error))
        sys.exit(1)