# SPDX-License-Identifier: BSD-3-Clause
# Copyright (c) 2023-2026 Octra Labs <dev@octra.org>

from enum import IntEnum
from hashlib import sha256
import os
import struct

class Step(IntEnum):
    PREVOTE = 1
    PRECOMMIT = 2

CHOICE = struct.Struct(">IB32s")
SIZE = CHOICE.size + 32
MAX_ROUND = 1_000_000
CHAIN = b"octra-mainnet"

def choice(round_id, step, proposal):
    if (type(round_id) is not int or not 0 <= round_id <= MAX_ROUND or not isinstance(step, Step)
        or type(proposal) is not bytes or len(proposal) != 32):
        raise ValueError("invalid opening vote")
    return CHOICE.pack(round_id, step, proposal)

def initial(pub, pin):
    return sha256(b"octra:signer:decisions\x00" + pub + pin).digest()

def check_votes(node, saved, last):
    if node != saved and (last is None or sha256(node + last).digest() != saved):
        raise ValueError("opening vote histories differ")

def history(fd, offset, pub, pin):
    digest = initial(pub, pin)
    length = os.fstat(fd).st_size - offset
    if length < 0 or length % SIZE or length // SIZE > 2 * (MAX_ROUND + 1):
        raise ValueError("incomplete signer decisions")
    last = None
    while length:
        amount = min(length, SIZE * 256)
        block = os.pread(fd, amount, offset)
        if len(block) != amount:
            raise ValueError("signer decisions changed")
        for pos in range(0, amount, SIZE):
            row = block[pos:pos + CHOICE.size]
            round_id, step, proposal = CHOICE.unpack(row)
            choice(round_id, Step(step), proposal)
            digest = sha256(digest + row).digest()
            if (digest != block[pos + CHOICE.size:pos + SIZE]
                or last is not None and row[:5] <= last[:5]):
                raise ValueError("signer decision history differs")
            last = row
        offset += amount
        length -= amount
    return last, digest

def message(epoch, row):
    return sha256(b"octra:consensus:vote\x00" + struct.pack(">I", len(CHAIN)) + CHAIN
        + struct.pack(">Q", epoch) + row).digest()