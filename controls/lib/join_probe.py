# SPDX-License-Identifier: BSD-3-Clause
# Copyright (c) 2023-2026 Octra Labs <dev@octra.org>

from http.client import HTTPException
import json
from pathlib import Path
import subprocess
import sys
from urllib.error import HTTPError

sys.path.insert(0, str(Path(__file__).resolve().parent))
from join_network import sources
from sync_tip import sync_epoch
from validator_common import ValidatorError

class Unavailable(ValueError):
    pass

def sample(source, manifest, budget):
    operation = "snapshot" if manifest else "head"
    run = subprocess.run([sys.executable, "-IB", str(Path(__file__).resolve()), operation, source],
        capture_output = True, stdin = subprocess.DEVNULL, timeout = budget)
    if run.returncode:
        reason = {2: "input", 3: "response", 4: "transport", 5: "format"}.get(run.returncode, "reader")
        raise Unavailable(f"check = {operation} reason = {reason} code = {run.returncode}")
    if len(run.stdout) > 32:
        raise ValueError("height unavailable")
    height = json.loads(run.stdout)
    if type(height) is not int or not 0 <= height < 2**31:
        raise ValueError("invalid height")
    return {operation: height}

if __name__ == "__main__":
    if len(sys.argv) != 3 or sys.argv[1] not in ("head", "snapshot"):
        raise SystemExit(2)
    label, url = sys.argv[1:]
    if sources(url) != [url]:
        raise SystemExit(2)
    try:
        row = sync_epoch(url, manifest = label == "snapshot")
        print(json.dumps(row[label]))
    except HTTPError as error:
        error.close()
        raise SystemExit(3)
    except (OSError, HTTPException):
        raise SystemExit(4)
    except (KeyError, TypeError, ValueError, ValidatorError):
        raise SystemExit(5)