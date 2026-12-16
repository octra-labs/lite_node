# SPDX-License-Identifier: BSD-3-Clause
# Copyright (c) 2023-2026 Octra Labs <dev@octra.org>

import base64
import fcntl
import os
import re
import stat
import struct
import subprocess
import sys
import threading
from contextlib import ExitStack, contextmanager
from hashlib import sha256
from pathlib import Path

from nacl.signing import SigningKey
from signer_decision import CHOICE, SIZE, Step, check_votes, choice, history, initial, message
from validator_common import address_from_pubkey

HEADER = b"octra:signer:unassigned\x00"
SEAL = b"octra:signer:opening\x00"
DEVICE = b"octra:signer:device\x00"
POSITION = b"octra:signer:position\x00"

def decision_position(fd, source, start, offset, count):
    size = os.fstat(fd).st_size - start
    marks, partial = divmod(size, 32)
    rows = count // SIZE
    if rows == 0 and marks > 0:
        raise ValueError("opening first decision differs")
    if partial or marks < 0 or not 0 <= rows - marks <= 1:
        raise ValueError("opening decision position differs")
    def digest(index):
        raw = os.pread(source, 32, offset + index * SIZE + CHOICE.size)
        if len(raw) != 32:
            raise ValueError("incomplete opening decision digest")
        return raw
    if marks and os.pread(fd, 32, start + (marks - 1) * 32) != digest(marks - 1):
        raise ValueError("opening decision digest differs")
    return digest(marks) if rows != marks else b""

@contextmanager
def first_record(directory, name, create, stamp, pub, source, *, resume = False):
    flags = os.O_RDWR | os.O_APPEND | os.O_NOFOLLOW | os.O_NONBLOCK
    fd = os.open(name, flags | os.O_EXCL | os.O_CREAT if create else flags, 0o600, dir_fd = directory)
    try:
        info = os.fstat(fd)
        if (not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid()
            or stat.S_IMODE(info.st_mode) != 0o600 or info.st_nlink != 1):
            raise ValueError("invalid opening first record")
        tag = sha256(b"octra:signer:first\x00" + stamp + struct.pack(">QQ", info.st_dev, info.st_ino) + pub).digest()
        device = None
        header = tag
        prefix = POSITION if create else os.pread(fd, len(POSITION), 0)
        kind = next((k for k in (POSITION, DEVICE) if prefix.startswith(k)), None)
        if resume and kind != POSITION:
            raise ValueError("resume requires a position record")
        if create:
            device = SigningKey(os.urandom(32))
            header = POSITION + bytes(device) + sha256(POSITION + tag + bytes(device.verify_key)).digest()
            if os.write(fd, header) != len(header):
                raise ValueError("incomplete opening first record")
        elif kind is not None:
            seed = os.pread(fd, 32, len(kind))
            if len(seed) != 32:
                raise ValueError("incomplete opening first record")
            device = SigningKey(seed)
            material = (POSITION if kind == POSITION else b"") + tag + bytes(device.verify_key)
            header = kind + seed + sha256(material).digest()
        offset = len(HEADER) + 64 + len(SEAL) + 32
        synced = False
        def check(commit):
            nonlocal synced
            named = os.stat(name, dir_fd = directory, follow_symlinks = False)
            raw = os.pread(fd, len(header) + (0 if kind == POSITION else 33), 0)
            if (not os.path.samestat(info, named) or named.st_nlink != 1 or not raw.startswith(header)
                or len(raw) not in (len(header), len(header) + 32)):
                raise ValueError("opening first record differs")
            count = max(0, os.fstat(source).st_size - offset)
            if count % SIZE:
                raise ValueError("incomplete opening first decision")
            if kind == POSITION:
                append = decision_position(fd, source, len(header), offset, count)
            else:
                first = os.pread(source, 32, offset + CHOICE.size) if count else b""
                stored = raw[len(header):]
                if len(first) != (32 if count else 0):
                    raise ValueError("incomplete opening first decision")
                if stored != first and (stored or count != SIZE):
                    raise ValueError("opening first decision differs")
                append = first if stored != first else b""
            if commit and (not synced or append):
                if append and os.write(fd, append) != len(append):
                    raise ValueError("incomplete opening first decision")
                if hasattr(fcntl, "F_FULLFSYNC"):
                    fcntl.fcntl(fd, fcntl.F_FULLFSYNC)
                os.fsync(fd)
                synced = True
        check(False)
        yield check, device
    finally:
        os.close(fd)

def public_key(record):
    if len(record) != len(HEADER) + 64 or not record.startswith(HEADER):
        raise ValueError("incomplete signer record")
    pub = bytes(SigningKey(record[-64:-32]).verify_key)
    if pub != record[-32:]:
        raise ValueError("signer public key differs")
    return pub

def opening(release, data, entry, expected):
    if not re.fullmatch("[0-9a-f]{64}", expected):
        raise ValueError("invalid reviewed opening digest")
    launcher = Path(__file__).resolve().parents[1] / "start.sh"
    run = subprocess.run(["/bin/sh", str(launcher), "--opening-member", str(data), entry, str(release)],
        stdin = subprocess.DEVNULL, stdout = subprocess.PIPE, env = {"PATH": os.defpath})
    result = re.fullmatch(rb"([0-9a-f]{64}) ([1-9][0-9]{0,18}) ([0-9a-f]{64})\n", run.stdout)
    if run.returncode != 0 or result is None:
        raise ValueError("installed opening did not verify the member")
    if result[1] != expected.encode("ascii"):
        raise ValueError("installed and reviewed openings differ")
    return bytes.fromhex(expected), int(result[2]), bytes.fromhex(result[3].decode("ascii"))

@contextmanager
def record(action, path, data, *, resume = False):
    parent = path.parent
    if (not path.is_absolute() or not data.is_absolute() or path.name in ("", ".", "..")
        or parent.resolve(strict = True) != parent or data.resolve(strict = True) != data
        or not data.is_dir() or ".keys" not in parent.parts or path.is_relative_to(data)
        or data.is_relative_to(path)):
        raise ValueError("signer storage must be outside chain data")
    with ExitStack() as stack:
        directory = os.open(parent, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
        stack.callback(os.close, directory)
        info = os.fstat(directory)
        if info.st_uid != os.geteuid() or stat.S_IMODE(info.st_mode) != 0o700:
            raise ValueError("signer directory must be private")
        if action == "create":
            flags = os.O_RDWR | os.O_CREAT | os.O_EXCL
        elif action in ("bind", "votes"):
            flags = os.O_RDWR | os.O_APPEND
        elif action == "public":
            flags = os.O_RDONLY
        else:
            raise ValueError("expected create or public")
        fd = os.open(path.name, flags | os.O_NOFOLLOW | os.O_NONBLOCK, 0o600, dir_fd = directory)
        stack.callback(os.close, fd)
        info = os.fstat(fd)
        if (not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid()
            or stat.S_IMODE(info.st_mode) != 0o600 or info.st_nlink != 1):
            raise ValueError("signer record must be private")
        lock = fcntl.LOCK_SH if action == "public" else fcntl.LOCK_EX
        fcntl.flock(fd, lock if action == "create" else lock | fcntl.LOCK_NB)
        if action == "create":
            key = SigningKey.generate()
            raw = HEADER + bytes(key) + bytes(key.verify_key)
            if os.write(fd, raw) != len(raw):
                raise ValueError("incomplete signer write")
        size = len(HEADER) + 64
        raw = os.pread(fd, size + len(SEAL) + 32, 0)
        pub = public_key(raw[:size])
        saved = raw[size:]
        if saved and (len(saved) != len(SEAL) + 32 or not saved.startswith(SEAL)):
            raise ValueError("incomplete signer binding")
        lease = None
        witness = None
        device = None
        if action in ("create", "bind", "votes"):
            name = path.name + ".owner"
            flags = os.O_EXCL | os.O_CREAT | os.O_RDWR if action == "create" else os.O_RDONLY
            lease = os.open(name, os.O_NOFOLLOW | os.O_NONBLOCK | flags, 0o400, dir_fd = directory)
            stack.callback(os.close, lease)
            owner = os.fstat(lease)
            if (not stat.S_ISREG(owner.st_mode) or owner.st_uid != info.st_uid
                or stat.S_IMODE(owner.st_mode) != 0o400 or owner.st_nlink != 1):
                raise ValueError("invalid signer owner file")
            fcntl.flock(lease, fcntl.LOCK_EX | fcntl.LOCK_NB)
            stamp = struct.pack(">QQQQ", info.st_dev, info.st_ino, owner.st_dev, owner.st_ino)
            if action == "create":
                if os.write(lease, stamp) != len(stamp):
                    raise ValueError("incomplete signer owner file")
                os.fsync(lease)
            if os.pread(lease, len(stamp) + 1, 0) != stamp:
                raise ValueError("signer owner file differs")
            witness, device = stack.enter_context(first_record(directory, path.name + ".first", action == "create", stamp, pub, fd, resume = resume))
        entry = address_from_pubkey(pub) + ":" + base64.b64encode(pub).decode("ascii")
        last, digest = (None, None) if not saved else history(fd, len(raw), pub, saved[len(SEAL):])
        def sync():
            if hasattr(fcntl, "F_FULLFSYNC"):
                fcntl.fcntl(fd, fcntl.F_FULLFSYNC)
            os.fsync(fd)
            if witness is not None:
                witness(True)
            os.fsync(directory)
            named = os.stat(path.name, dir_fd = directory, follow_symlinks = False)
            if not os.path.samestat(info, named) or named.st_nlink != 1:
                raise ValueError("signer record changed")
            if lease is not None:
                current = os.stat(name, dir_fd = directory, follow_symlinks = False)
                if not os.path.samestat(owner, current) or current.st_nlink != 1:
                    raise ValueError("signer owner file changed")
        yield fd, raw[len(HEADER):len(HEADER) + 32], entry, saved, last, digest, sync, device, lease

def identity(action, path, data, release = None, expected = None):
    if action not in ("create", "public", "bind", "device"):
        raise ValueError("invalid signer operation")
    with record("votes" if action == "device" else action, path, data) as (fd, _, entry, saved, last, digest, sync, device, _):
        if action == "device":
            if device is None:
                raise ValueError("opening device not assigned")
            sync()
            return base64.b64encode(bytes(device.verify_key)).decode("ascii")
        if action == "bind":
            pin, _, node = opening(release, data, entry, expected)
            seal = SEAL + pin
            if saved and saved != seal:
                raise ValueError("signer is assigned to another opening")
            origin = initial(base64.b64decode(entry.split(":")[1], validate = True), pin)
            check_votes(node, digest if saved else origin, last)
            if not saved and os.write(fd, seal) != len(seal):
                raise ValueError("incomplete signer binding")
        sync()
        return entry

@contextmanager
def opening_session(path, data, release, expected, *, first = False, resume = False):
    if first and resume:
        raise ValueError("opening session actions differ")
    with record("votes", path, data, resume = resume) as (fd, seed, entry, saved, last, digest, sync, device, lease):
        pin, epoch, node = opening(release, data, entry, expected)
        if saved != SEAL + pin:
            raise ValueError("signer requires its assigned opening")
        check_votes(node, digest, last)
        sync()
        replay = last is not None
        active = True
        owner = os.getpid(), threading.get_ident()
        key = SigningKey(seed)
        confirmed = False
        follow = None
        end = os.fstat(fd).st_size
        if resume and (not replay or device is None or device.verify_key == key.verify_key):
            raise ValueError("resume requires matching recorded votes")
        if first and (device is None or device.verify_key == key.verify_key or replay
            or node != initial(bytes(key.verify_key), pin)):
            raise ValueError("first vote requires an unused signing device")
        binding = sha256(b"octra:opening:signer_session\x00" + pin + epoch.to_bytes(8, "big")
            + bytes(key.verify_key) + node).digest()
        def confirm(request):
            nonlocal confirmed, follow
            if not active or owner != (os.getpid(), threading.get_ident()) or len(request) != 64:
                raise ValueError("opening session inputs differ")
            if follow is not None:
                if request[:32] != follow:
                    raise ValueError("resume history request differs")
                reply = key.sign(message(epoch, last)).signature
                confirmed, follow = True, None
                return reply
            if request[:32] != binding:
                raise ValueError("opening session inputs differ")
            if first:
                if last is not None or digest != node:
                    raise ValueError("signing device already used")
                proof = sha256(b"octra:opening:first-use\x00" + request + digest).digest()
                decision = bytes(CHOICE.size) + device.sign(proof).signature
            elif resume:
                if confirmed:
                    raise ValueError("resume position already confirmed")
                if digest == node:
                    slot = b"resume".ljust(CHOICE.size, bytes(1))
                    seal = sha256(b"octra:opening:resume\x00" + request + digest).digest()
                else:
                    slot = last[:4] + bytes([last[4] | 128]) + last[5:]
                    seal = sha256(b"octra:opening:repair\x00" + request + digest + slot).digest()
                decision = slot + device.sign(seal).signature
            elif digest == node:
                decision = bytes(CHOICE.size + 64)
            else:
                check_votes(node, digest, last)
                _, step, proposal = CHOICE.unpack(last)
                if step == Step.PRECOMMIT and proposal != bytes(32):
                    raise ValueError("opening precommit requires its saved proposal")
                decision = last + key.sign(message(epoch, last)).signature
            body = digest + decision
            reply = body + key.sign(sha256(b"octra:opening:history\x00" + request + body).digest()).signature
            if resume and digest != node:
                follow = sha256(b"octra:opening:recorded-vote\x00" + request + body).digest()
            else:
                confirmed = True
            return reply
        def issue(round_id, step, proposal, *, receipt = None):
            nonlocal active, last, digest, end
            if not active or owner != (os.getpid(), threading.get_ident()):
                raise ValueError("signer session closed")
            if (first or resume) and not confirmed:
                raise ValueError("first challenge not confirmed" if first else "resume challenge not confirmed")
            row = choice(round_id, step, proposal)
            if receipt is not None:
                info = os.fstat(fd)
                if (type(receipt) is not bytes or len(receipt) != 32 or row != last or info.st_size != end
                    or not os.path.samestat(info, os.stat(path, follow_symlinks = False))
                    or os.pread(fd, SIZE, end - SIZE) != row + digest):
                    raise ValueError("opening decision receipt differs")
                msg = sha256(b"octra:opening:decision-receipt\x00" + message(epoch, row) + receipt).digest()
                return key.sign(msg).signature
            if row != last:
                if last is not None and row[:5] <= last[:5]:
                    raise ValueError("opening vote conflicts with saved position")
                if replay and not resume:
                    raise ValueError("new vote requires restored consensus state")
                next_digest = sha256(digest + row).digest()
                record_bytes = row + next_digest
                active = False
                if os.write(fd, record_bytes) != len(record_bytes):
                    raise ValueError("incomplete signer decision")
                sync()
                end += len(record_bytes)
                last, digest = row, next_digest
                active = True
            return key.sign(message(epoch, row)).signature
        try:
            yield confirm, issue, lease
        finally:
            active = False

@contextmanager
def opening_votes(path, data, release, expected):
    with opening_session(path, data, release, expected) as (_, issue, _):
        yield issue

if __name__ == "__main__":
    if not (len(sys.argv) == 4 and sys.argv[1] in ("create", "public", "device")
        or len(sys.argv) == 6 and sys.argv[1] == "bind"):
        sys.exit("usage: signer_birth.py create|public|device FILE DATA | bind FILE DATA RELEASE PACKAGE_SHA256")
    try:
        print(identity(sys.argv[1], Path(sys.argv[2]), Path(sys.argv[3]), *sys.argv[4:]))
    except (OSError, ValueError) as error:
        print("signer refused:", error.strerror if isinstance(error, OSError) else str(error), file = sys.stderr)
        sys.exit(2)