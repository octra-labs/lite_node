# SPDX-License-Identifier: BSD-3-Clause
# Copyright (c) 2023-2026 Octra Labs <dev@octra.org>

import json
import os
import subprocess
import sys
from pathlib import Path
from tempfile import TemporaryDirectory

stock, assigned, record = map(Path, sys.argv[1:])
release = json.loads(record.read_bytes())
chain = "octra-mainnet"
environment = {name: value for name, value in os.environ.items() if not name.startswith("OCTRA_")}

def refused(binary, network, config, reason, args = (), extra = None):
    with TemporaryDirectory(dir = assigned.resolve().parent, prefix = "snapshot-input-") as directory:
        stage = Path(directory) / "stage"
        cmd = [binary.resolve(), "--stage", stage, "--chain-id", network, "--config-hash", config, *args]
        result = subprocess.run(cmd, env = {**environment, **(extra or {})}, capture_output = True, text = True, timeout = 15)
        if result.returncode != 1 or result.stderr.strip() != f"error = {reason}" or stage.exists():
            raise RuntimeError(f"snapshot preflight differs: {result.returncode} {result.stderr.strip()}")

other = "f" * 64 if not release or release["config"] != "f" * 64 else "e" * 64
refused(stock, chain, other, "mainnet rule plan missing" if release is None else "snapshot release differs")
refused(assigned, chain, other, "snapshot release differs")
refused(assigned, chain, "c" * 64, "invalid signer entry", ["--validator", "missing"])
refused(assigned, chain, "c" * 64, "program release keys are not permitted", extra = {"OCTRA_PROGRAM_RELEASE_KEYS": "missing"})
refused(assigned, chain, "c" * 64, "snapshot ready configuration differs", extra = {"OCTRA_FEE_RECIPIENT": "different"})
refused(assigned, chain, "c" * 64, "snapshot ready configuration differs", extra = {"OCTRA_PRIVATE_RESULT_ACTIVATION_EPOCH": "100"})
refused(assigned, chain, "c" * 64, "at least one source is required", extra = {"OCTRA_PRIVATE_RESULT_ACTIVATION_EPOCH": "0"})
refused(assigned, chain, "c" * 64, "at least one source is required")
refused(assigned, chain, "c" * 64, "snapshot migration root differs from release", ["--migration-root", other])
refused(assigned, chain, "c" * 64, "snapshot ready configuration differs",
        ["--migration-root", other], {"OCTRA_PVAC_MIGRATION_ROOT": other})
refused(stock, "octra-devnet", other, "empty signer set")
print("status = pass test = snapshot_flags")