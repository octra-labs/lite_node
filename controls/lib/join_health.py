# SPDX-License-Identifier: BSD-3-Clause
# Copyright (c) 2023-2026 Octra Labs <dev@octra.org>

import os
from pathlib import Path
import sys
import time

sys.path.insert(0, str(Path(__file__).resolve().parent))
from validator_common import ValidatorError, load_head

def sample(directory):
    value = load_head(directory)
    for name in ("sync_conflict.json", "sync_need.json"):
        if os.path.lexists(directory / "recovery" / name):
            raise ValidatorError("recovery requires review")
    return value

def progress(directory, pause):
    before = sample(directory)
    pause(90)
    after = sample(directory)
    if after["epoch"] <= before["epoch"] or after["txid_hi"] < before["txid_hi"]:
        raise ValidatorError("head not advancing")
    return after["epoch"]

if __name__ == "__main__":
    try:
        if len(sys.argv) != 2:
            raise ValidatorError("data path required")
        print("status = advancing height =", progress(Path(sys.argv[1]), time.sleep))
    except (OSError, ValidatorError) as error:
        print("status = review reason =", error, file = sys.stderr)
        sys.exit(1)