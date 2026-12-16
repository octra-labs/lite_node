# SPDX-License-Identifier: BSD-3-Clause
# Copyright (c) 2023-2026 Octra Labs <dev@octra.org>

import hashlib
import struct

def word(value, size=4):
    return value.to_bytes(size, "big")

def field(value):
    return word(len(value)) + value

def counted(*items):
    return word(len(items)) + b"".join(items)

def decimal(value):
    return str(len(value)).encode() + b":" + value

def samples():
    rows = {}
    def frame(name, data, encoding="tag"):
        label = ("octra:" + name).encode()
        raw = { "tag": label + b"\0", "field": field(label), "decimal": decimal(label), "text": label }[encoding] + data
        if name in rows:
            raise ValueError("repeated sample: " + name)
        result = hashlib.sha256(raw).digest()
        rows[name] = raw, result
        return result
    chain, who = b"wire", b"member"
    c, a = field(chain), field(who)
    h, k = bytes([17])*32, bytes([34])*32
    epoch, rnd, end = word(7, 8), word(1), word(11, 8)
    yes, no = b"\1", b"\0"
    sign = bytes([51])*64
    empty = counted()
    members = word(1) + word(0) + word(1)
    seat = a + k
    plain = frame("validator_set:members", members + counted(seat))
    weights = frame("validator_set:weights", members + field(b"9") + field(b"7") + counted(seat + field(b"9")))
    config = c + word(4, 2)
    frame("consensus_config:members", config + plain + no)
    frame("consensus_config:program_trust", config + h + plain + no)
    frame("consensus_config:runtime_profile", config + no + k + plain + no)
    frame("consensus_config:weighted", config + yes + h + yes + k + weights + no)
    def header(proto):
        return word(proto, 2) + c + epoch + h+k+h+k + (h if proto == 4 else b"") + a + end + struct.pack(">d", 12.5)
    for proto, name in ((3,"header"),(4,"parent_header")):
        pid = frame("proposal_id:" + name, header(proto))
        frame("proposal:" + name, c + epoch + rnd + no + pid)
    vote = c + epoch + rnd + b"\2"
    frame("consensus:vote", vote + h)
    frame("round_sync", c + epoch + rnd + b"\3" + yes + a)
    def ballot(proposal):
        return vote + proposal + a + field(sign)
    clash = frame("vote_conflict", field(ballot(h)) + field(ballot(k)))
    frame("vote_conflict_root", counted(clash))
    frame("vote_slot", vote + a)
    set_bytes = yes + counted(a + field(k) + field(b"9"))
    cert = c + epoch + rnd + header(4) + h + counted(ballot(h))
    frame("parent_commit", field(cert) + field(set_bytes))
    frame("proof_task", h + b"\3" + k)
    frame("proof_cert", c + h + yes)
    frame("proof_qc_hash", h + yes + counted(a))
    frame("tx_list_hash", counted(h))
    frame("tx_list", h.hex().encode())
    frame("preverify_receipt_root", counted(field(b"row")))
    frame("epoch_root_response", c + epoch + yes + h + a + end)
    frame("bundle_response", c + epoch + h + a + counted(k) + counted(field(b"tx")) + counted(field(b"row")))
    frame("catchup_range_response", c + field(k) + a + epoch + h)
    frame("catchup_records:certified", empty)
    frame("catchup_records:basic", empty)
    frame("catchup_range_request_id", b"member:7:16:12.500000:offer")
    frame("seen:consensus", b"7:1" + h)
    frame("light_root", c + a + epoch + h + no + yes + k + end + h)
    frame("light_account", c + a + epoch + h + field(b"8") + rnd + no + no + field(b"0"))
    peer = frame("peer_identity", k).hex().encode()
    peerid = field(peer)
    hello = frame("p2p_hello", c + word(3, 2) + peerid + a + k + h + word(4040, 2) + epoch + k + h)
    frame("p2p_hello_ack", hello + k)
    frame("p2p_hello_finish", c + h + peerid + field(b"other") + h+k)
    frame("p2p_profile", c + peerid + epoch + h)
    frame("p2p_transport_config", h + k)
    frame("p2p_peer_record", word(1, 2) + c + peerid + a + k + h + k + field(b"localhost") + word(4040, 2) + counted(field(b"sync")) + end)
    frame("p2p_upgrade_schedule", h + epoch + k + h + no)
    frame("opening:signer_session", k + epoch + h+k)
    frame("observer:readiness", b"|wire|member|7|" + h.hex().encode() + b"|11", "text")
    frame("validator_bond", b"".join(map(decimal,(chain,who,b"9",b"1",b"key"))), "decimal")
    frame("validator_leader", b"".join(map(decimal,(b"seed",b"7",b"1"))), "decimal")
    frame("weighted_leader", epoch + rnd + counted(a + k + field(b"9")), "field")
    if len(rows) != 44:
        raise ValueError("consensus sample count differs")
    return rows

if __name__ == "__main__":
    for name, (raw, digest) in sorted(samples().items()):
        print(name, raw.hex(), digest.hex(), sep="\t")