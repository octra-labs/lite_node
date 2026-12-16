# SPDX-License-Identifier: BSD-3-Clause
# Copyright (c) 2023-2026 Octra Labs <dev@octra.org>

import http.client
from pathlib import Path
import re
import ssl
import subprocess
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent))
from join_network import endpoint_of, require

LIMIT = 6 * 1024 * 1024
ROUTE = "/state-sync/rules"

def fetch(source):
    endpoint = endpoint_of(source)
    client = http.client.HTTPSConnection(endpoint.hostname, endpoint.port or 443,
        timeout = 6, context = ssl.create_default_context())
    try:
        client.request("GET", endpoint.path.removesuffix("/") + ROUTE, headers = {"Accept": "application/json", "Accept-Encoding": "identity"})
        response = client.getresponse()
        require(response.status == 200 and response.getheader("Content-Encoding", "identity") == "identity"
            and not response.getheader("Transfer-Encoding"), "unexpected transfer")
        size = response.getheader("Content-Length", "")
        require(re.fullmatch("[1-9][0-9]{0,6}", size) and int(size) <= LIMIT, "response length")
        raw = response.read(int(size))
        require(len(raw) == int(size), "partial response")
        return raw
    finally:
        client.close()

def download(source):
    result = subprocess.run([sys.executable, "-IB", str(Path(__file__).resolve()), source],
        timeout = 15, capture_output = True, stdin = subprocess.DEVNULL)
    require(result.returncode == 0, "source unavailable")
    return result.stdout

if __name__ == "__main__":
    if len(sys.argv) != 2:
        raise SystemExit(2)
    sys.stdout.buffer.write(fetch(sys.argv[1]))