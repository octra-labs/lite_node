# SPDX-License-Identifier: BSD-3-Clause
# Copyright (c) 2023-2026 Octra Labs <dev@octra.org>

import base64
import json
import re
import sys
from pathlib import Path

LIMIT = 1_000_000

def need(value, reason):
    if not value:
        raise ValueError(reason)

class Packet:
    def __init__(self, body):
        self.data = memoryview(body)

    def take(self, size):
        need(size <= len(self.data), "short Program packet")
        value, self.data = self.data[:size], self.data[size:]
        return value

    def number(self, width):
        return int.from_bytes(self.take(width), "little")

    def field(self, width, limit):
        size = self.number(width)
        need(size <= limit, "Program field exceeds limit")
        return self.take(size)

def cells(size):
    return (size + 31) // 32

def parsed(size):
    count = cells(size)
    return count * (1 + count)

def integer(raw):
    if len(raw) <= 20 and -(1 << 62) <= int(raw) < 1 << 62:
        return 1
    need(len(raw) <= 65_536, "constructor integer exceeds text limit")
    return parsed(len(raw))

def params_cost(raw):
    def invalid(_):
        raise ValueError("invalid JSON number")
    args = json.loads(raw, parse_int = integer, parse_float = lambda _: 1, parse_constant = invalid)
    need(isinstance(args, list), "expected constructor argument array")
    def cost(value):
        if isinstance(value, str):
            return cells(len(value.encode("utf-8")))
        if value is None or isinstance(value, bool):
            return 1
        need(isinstance(value, int), "constructor argument is not scalar")
        return value
    return sum(map(cost, args))

def constant_cost(code):
    packet = Packet(code)
    need(packet.take(4) == b"OCTB" and packet.number(2) == 1, "expected OCTB")
    count = packet.number(2)
    packet.number(4)
    need(count <= 32_768, "too many constants")
    total = 0
    for _ in range(count):
        tag = packet.number(1)
        value = packet.field(4, 16_777_216)
        need(tag <= 4, "unknown constant tag")
        if tag == 0:
            need(len(value) <= 65_536, "integer constant exceeds text limit")
            total += parsed(len(value))
    return total

def estimate(encoded, args):
    payload = base64.b64decode(encoded, validate = True)
    need(base64.b64encode(payload) == encoded, "base64 package encoding differs")
    packet = Packet(payload)
    need(packet.take(4) == b"OCPS" and packet.number(2) == 1 and packet.number(2) == 1, "expected source package")
    main = bytes(packet.field(2, 256))
    count = packet.number(2)
    need(0 < count <= 32, "source file count differs")
    sources = []
    sizes = 0
    for _ in range(count):
        name = bytes(packet.field(2, 256))
        need(re.fullmatch(rb"[A-Za-z0-9._/-]+", name) and
            all(part not in (b"", b".", b"..") for part in name.split(b"/")), "invalid source path")
        size = len(packet.field(4, 65_536))
        sizes += len(name) + size
        sources.append((name, size))
    names = [name for name, _ in sources]
    need(main in names and names == sorted(set(names)) and sizes <= 262_144, "invalid source inventory")
    envelope = packet.field(4, 2_097_152)
    need(not packet.data, "trailing source package bytes")
    image = Packet(envelope)
    need(image.take(4) == b"OCPG" and image.number(2) == 2 and image.number(2) == 0, "expected Program envelope")
    code_size, cert_size = image.number(4), image.number(4)
    code = image.take(code_size)
    need(cert_size <= 1_048_576 and cert_size == len(image.data), "invalid envelope length")
    encoded_work = 16 * len(encoded)
    source_work = 4 * sum(parsed(size) for _, size in sources)
    preparation = encoded_work + source_work
    loading = 16 * len(envelope)
    constants = constant_cost(code)
    params = params_cost(args)
    required = preparation + loading + constants + params
    stage = "compile" if preparation > LIMIT else "create" if required > LIMIT else "constructor"
    return dict(model = "scalar_deploy", limit = LIMIT, encoded_bytes = len(encoded),
        envelope_bytes = len(envelope), package_load = encoded_work, source_parse = source_work,
        envelope_load = loading, integer_constants = constants, constructor_inputs = params,
        before_constructor = required, remaining = max(0, LIMIT - required), stage = stage)

def read(path, limit):
    with Path(path).open("rb") as stream:
        data = stream.read(limit + 1)
    need(len(data) <= limit, "input file exceeds limit")
    return data

def main(argv):
    need(len(argv) in (1, 2), "usage: deploy_work.py PACKAGE_BASE64 [CONSTRUCTOR_JSON]")
    encoded = read(argv[0], 4 * 1024 * 1024).rstrip(b"\r\n")
    params = read(argv[1], 2 * 1024 * 1024).decode("utf-8") if len(argv) == 2 else "[]"
    print(json.dumps(estimate(encoded, params), sort_keys = True))

if __name__ == "__main__":
    try:
        main(sys.argv[1:])
    except (OSError, ValueError, RecursionError) as error:
        sys.exit(str(error))