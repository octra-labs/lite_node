# SPDX-License-Identifier: BSD-3-Clause
# Copyright (c) 2023-2026 Octra Labs <dev@octra.org>

import hashlib
import json
import re
from urllib.parse import urlsplit

import validator_common as common

def require(value, reason):
    if not value:
        raise ValueError(reason)

def endpoint_of(source):
    endpoint = urlsplit(source)
    require(endpoint.scheme == "https" and endpoint.hostname and endpoint.username is None
        and endpoint.password is None and not endpoint.query and not endpoint.fragment
        and all(re.fullmatch(r"[A-Za-z0-9._~-]+", part) and part not in (".", "..")
            for part in endpoint.path.removesuffix("/").split("/")[1:]), "expected HTTPS origin")
    require(endpoint.port != 0, "source port")
    return endpoint

FIELDS = {
    "OCTRA_CHAIN_ID", "OCTRA_CONSENSUS_CONFIG_HASH", "OCTRA_CHECKPOINT_EPOCH",
    "OCTRA_CHECKPOINT_STATE_ROOT", "OCTRA_CHECKPOINT_TXID_HI", "OCTRA_VALIDATORS",
    "OCTRA_STATE_SYNC_EXPORTERS"
}

OPTIONS = {"OCTRA_PEERS", "OCTRA_GC_KEEP_EPOCHS", "OCTRA_STATE_SYNC_SOURCES", "OCTRA_JOIN_RPC"}

def network(raw, expected):
    require(0 < len(raw) <= 256 * 1024 and hashlib.sha256(raw).hexdigest() == expected, "identity differs")
    values = common.env_values(raw.decode("ascii"), FIELDS | OPTIONS)
    require(FIELDS <= values.keys(), "identity fields")
    if "OCTRA_PEERS" in values:
        raw_peers = values["OCTRA_PEERS"]
        require(",".join(common.endpoint_list(raw_peers)) == raw_peers, "invalid peer list")
    if "OCTRA_GC_KEEP_EPOCHS" in values:
        keep = values["OCTRA_GC_KEEP_EPOCHS"]
        require(keep.isascii() and keep.isdecimal() and not keep.startswith("0"), "history length")
    for name in ("OCTRA_JOIN_RPC", "OCTRA_STATE_SYNC_SOURCES"):
        if name in values:
            sources(values[name])
    chain = values["OCTRA_CHAIN_ID"]
    require(chain == "octra-mainnet", "chain")
    config = values["OCTRA_CONSENSUS_CONFIG_HASH"]
    root = values["OCTRA_CHECKPOINT_STATE_ROOT"]
    require(all(re.fullmatch("[0-9a-f]{64}", text) for text in (root, config)), "checkpoint hash")
    height = common.nonnegative_int(values, "OCTRA_CHECKPOINT_EPOCH")
    cursor = common.nonnegative_int(values, "OCTRA_CHECKPOINT_TXID_HI")
    require(0 < height < 2**31 - 1 and cursor < 2**63, "checkpoint position")
    require(str(height) == values["OCTRA_CHECKPOINT_EPOCH"] and str(cursor) == values["OCTRA_CHECKPOINT_TXID_HI"],
        "checkpoint format")
    validators = common.validator_entries(values["OCTRA_VALIDATORS"], chain)
    exporters = common.exporter_entries(values["OCTRA_STATE_SYNC_EXPORTERS"], chain)
    require(len(validators) >= 4 and sorted(validators) == sorted(exporters), "opening members")
    names = [address + ":" + key for address, key in validators]
    authorized = [address + ":" + key for address, key in exporters]
    return values, dict(chain = chain, config = config, root = root, height = height, cursor = str(cursor),
        keys = names, exporters = authorized)

def sources(raw):
    result = []
    for value in common.state_sync_sources(raw):
        item = endpoint_of(value)
        host = item.hostname.lower().rstrip(".")
        require(re.fullmatch("[a-z0-9.-]+", host) and ".." not in host, "source host")
        url = "https://" + host
        if item.port not in (443, None):
            url += ":" + str(item.port)
        url += item.path.removesuffix("/")
        require(url not in result, "duplicate source")
        result.append(url)
    require(0 < len(result) <= 8, "source count")
    return result

def routes(values):
    require(OPTIONS <= values.keys(), "missing operator settings")
    mirrors = sources(values["OCTRA_STATE_SYNC_SOURCES"])
    heads = sources(values["OCTRA_JOIN_RPC"])
    if (values.get("OCTRA_CHAIN_ID") == "octra-mainnet" and len(mirrors) == 1
            and mirrors == heads and not endpoint_of(heads[0]).path):
        return mirrors, heads
    locations = {endpoint_of(source).hostname for source in mirrors}
    for source in heads:
        url = endpoint_of(source)
        require(url.hostname not in locations and url.path not in {"/rpc", "/state-sync/head"},
            "separate head origin required")
    return mirrors, heads

def context(anchor, path, digest):
    identity = json.dumps(anchor, ensure_ascii = True, sort_keys = True, separators = (",", ":"))
    require(len(identity) <= 65536, "network identity size")
    require(path.is_absolute() and re.fullmatch("[0-9a-f]{64}", digest), "local rules reference")
    return dict(OCTRA_JOIN_IDENTITY = identity, OCTRA_JOIN_RULES = str(path), OCTRA_JOIN_DIGEST = digest)