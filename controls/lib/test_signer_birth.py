# SPDX-License-Identifier: BSD-3-Clause
# Copyright (c) 2023-2026 Octra Labs <dev@octra.org>

import base64
from hashlib import sha256
from io import BytesIO
import os
import re
import selectors
import shutil
import subprocess
import struct
import sys
import unittest
import uuid
from pathlib import Path
from unittest.mock import patch

from nacl.exceptions import BadSignatureError
from nacl.signing import SigningKey, VerifyKey
from opening_channel import decisions
from validator_common import validator_entries
from signer_birth import DEVICE, HEADER, SEAL, first_record, identity, opening_session, opening_votes, record
from signer_decision import Step, choice, initial, message

class BirthTest(unittest.TestCase):
    def setUp(self):
        self.tool = Path(__file__).resolve().with_name("signer_birth.py")
        self.root = self.tool.parents[2] / ".keys" / ("birth-" + uuid.uuid4().hex)
        self.root.parent.mkdir(mode = 0o700, exist_ok = True)
        self.root.mkdir(mode = 0o700)
        self.addCleanup(shutil.rmtree, self.root)
        self.data = self.root / "ledger"
        self.data.mkdir(mode = 0o700)

    def start(self, action, path, args = ()):
        return subprocess.Popen([sys.executable, "-B", *args, str(self.tool), action, str(path), str(self.data)],
            stdin = subprocess.DEVNULL, stdout = subprocess.PIPE, stderr = subprocess.PIPE, text = True)

    def result(self, job):
        output, error = job.communicate(timeout = 20)
        if job.returncode == 0:
            self.assertTrue(error == "")
            self.assertTrue(re.fullmatch(r"oct[1-9A-HJ-NP-Za-km-z]{44}:[A-Za-z0-9+/]{43}=\n", output))
        else:
            self.assertTrue(output == "")
            self.assertEqual(job.returncode, 2)
        return output.strip(), error

    def test_roster(self):
        paths = [self.root / str(i) for i in range(7)]
        jobs = [self.start("create", path) for path in paths]
        entries = [self.result(job)[0] for job in jobs]
        self.assertEqual(len(validator_entries(",".join(entries), "octra-mainnet")), 7)
        self.data.rename(self.root / "old")
        self.data.mkdir(mode = 0o700)
        self.assertEqual([self.result(self.start("public", path))[0] for path in paths], entries)
        self.assertEqual(list(self.data.iterdir()), [])
        self.assertTrue(all(path.stat().st_mode & 0o777 == 0o600 for path in paths))

    def test_one_creator(self):
        path = self.root / "member"
        jobs = [self.start("create", path) for _ in range(7)]
        people = [entry for entry, _ in map(self.result, jobs) if entry]
        self.assertEqual(len(people), 1)
        self.assertEqual(people[0], self.result(self.start("public", path))[0])

    def test_reused_slot(self):
        path = self.root / "member"
        path.touch(mode = 0o600)
        self.assertIn("File exists", self.result(self.start("create", path))[1])
        self.assertIn("incomplete signer record", self.result(self.start("public", path))[1])
        self.assertEqual(path.stat().st_size, 0)

    def test_node_owns_record(self):
        path = self.root / "member"
        self.assertTrue(self.result(self.start("create", path))[0])
        before = path.read_bytes()
        child = """import fcntl, os, sys
fd = int(sys.argv[1])
if os.read(fd, 33).hex() != sys.argv[2] or fcntl.fcntl(fd, fcntl.F_GETFL) & os.O_ACCMODE != os.O_RDONLY:
    sys.exit(2)
print("held", flush = True)
sys.stdin.buffer.read(1)
"""
        with record("votes", path, self.data) as state:
            owner = state[-1]
            a, b = path.stat(), path.with_name("member.owner").stat()
            stamp = struct.pack(">QQQQ", a.st_dev, a.st_ino, b.st_dev, b.st_ino).hex()
            proc = subprocess.Popen([sys.executable, "-B", "-c", child, str(owner), stamp], pass_fds = (owner,),
                stdin = subprocess.PIPE, stdout = subprocess.PIPE)
        with proc:
            try:
                with selectors.DefaultSelector() as poll:
                    poll.register(proc.stdout, selectors.EVENT_READ)
                    self.assertTrue(poll.select(5))
                self.assertEqual(proc.stdout.readline(), b"held\n")
                with self.assertRaises(BlockingIOError), record("votes", path, self.data):
                    self.fail("second session opened during node lifetime")
            finally:
                proc.stdin.close()
                proc.wait(timeout = 5)
        self.assertEqual(proc.returncode, 0)
        with record("votes", path, self.data):
            self.assertEqual(path.read_bytes(), before)

    def test_owner_copy(self):
        path = self.root / "member"
        self.assertTrue(self.result(self.start("create", path))[0])
        named = self.root / "member.owner"
        kept = self.root / "original.owner"
        named.rename(kept)
        with self.assertRaises(FileNotFoundError), record("votes", path, self.data):
            self.fail("missing signer owner accepted")
        shutil.copy(kept, named)
        with self.assertRaisesRegex(ValueError, "signer owner file differs"), record("votes", path, self.data):
            self.fail("replacement signer owner accepted")
        kept.replace(named)
        with record("votes", path, self.data):
            self.assertEqual(named.stat().st_size, 32)

    def test_ledger(self):
        path = self.data / "member"
        self.assertIn("outside chain data", self.result(self.start("create", path))[1])
        self.assertFalse(path.exists())

    def first_session(self):
        path = self.root / "member"
        pub = base64.b64decode(identity("create", path, self.data).split(":")[1])
        pin = sha256(b"test opening").digest()
        origin = initial(pub, pin)
        opened = patch("signer_birth.opening", return_value = (pin, 11, origin))
        opened.start()
        self.addCleanup(opened.stop)
        identity("bind", path, self.data, self.root, pin.hex())
        return path, pub, origin, lambda: opening_votes(path, self.data, self.root, pin.hex())

    def test_first_choice(self):
        path, pub, _, session = self.first_session()
        assigned = path.read_bytes()
        proposal = bytes(range(32))
        with session() as issue:
            signed = issue(0, Step.PREVOTE, proposal)
        VerifyKey(pub).verify(message(11, choice(0, Step.PREVOTE, proposal)), signed)
        path.write_bytes(assigned)
        with self.assertRaisesRegex(ValueError, "opening first decision differs"), session():
            self.fail("used key accepted as fresh")
        self.assertEqual(path.read_bytes(), assigned)

    def test_saved_decision(self):
        path, pub, _, session = self.first_session()
        row = choice(0, Step.PREVOTE, bytes(range(32)))
        nonce = bytes(range(32, 64))
        query = row[:4] + bytes([65]) + row[5:] + nonce
        files = path, path.with_suffix(".first")
        def contents():
            return tuple(part.read_bytes() for part in files)
        with session() as issue:
            def send(raw):
                output = BytesIO()
                decisions(BytesIO(raw), output, issue)
                return output.getvalue()
            empty = contents()
            with self.assertRaises(ValueError):
                send(query)
            self.assertEqual(contents(), empty)
            VerifyKey(pub).verify(message(11, row), send(row))
            saved = contents()
            proof = send(query)
            receipt = b"octra:opening:decision-receipt\x00" + message(11, row)
            VerifyKey(pub).verify(sha256(receipt + nonce).digest(), proof)
            with self.assertRaises(BadSignatureError):
                VerifyKey(pub).verify(sha256(receipt + bytes(32)).digest(), proof)
            with self.assertRaises(ValueError):
                send(query[:4] + bytes([66]) + query[5:])
            with self.assertRaises(ValueError):
                send(query[:-1])
            self.assertEqual(contents(), saved)
            with path.open("r+b") as stream:
                stream.seek(-1, os.SEEK_END)
                stream.write(bytes([saved[0][-1] ^ 1]))
            with self.assertRaises(ValueError):
                send(query)

    def test_device_receipt(self):
        path, pub, origin, _ = self.first_session()
        device = base64.b64decode(identity("device", path, self.data), validate = True)
        self.assertNotEqual(pub, device)
        pin = sha256(b"test opening").digest()
        binding = sha256(b"octra:opening:signer_session\x00" + pin + (11).to_bytes(8, "big") + pub + origin).digest()
        request = binding + os.urandom(32)
        msg = lambda challenge: sha256(b"octra:opening:first-use\x00" + challenge + origin).digest()
        def session(first):
            return opening_session(path, self.data, self.root, pin.hex(), first = first)
        with session(False) as (confirm, _, _):
            self.assertEqual(confirm(request)[32:133], bytes(101))
        files = path, path.with_suffix(".first")
        saved = [file.read_bytes() for file in files]
        with session(True) as (confirm, issue, _):
            with self.assertRaisesRegex(ValueError, "first challenge not confirmed"):
                issue(0, Step.PREVOTE, bytes(32))
            with self.assertRaisesRegex(ValueError, "opening session inputs differ"):
                confirm(bytes(64))
            with self.assertRaisesRegex(ValueError, "first challenge not confirmed"):
                issue(0, Step.PREVOTE, bytes(32))
            confirm(binding + os.urandom(32))
        self.assertEqual([file.read_bytes() for file in files], saved)
        with self.assertRaisesRegex(ValueError, "resume requires matching recorded votes"), opening_session(
            path, self.data, self.root, pin.hex(), resume = True):
            self.fail("confirmation without a decision was treated as a recorded vote")
        with session(True) as (confirm, issue, _):
            raw = confirm(request)
            self.assertEqual(raw[:69], origin + bytes(37))
            VerifyKey(pub).verify(sha256(b"octra:opening:history\x00" + request + raw[:133]).digest(), raw[133:])
            with self.assertRaises(BadSignatureError):
                VerifyKey(pub).verify(msg(request), raw[69:133])
            VerifyKey(device).verify(msg(request), raw[69:133])
            with self.assertRaises(BadSignatureError):
                VerifyKey(device).verify(msg(request[:-1] + bytes([request[-1] ^ 1])), raw[69:133])
            issue(0, Step.PREVOTE, bytes(32))
            with self.assertRaisesRegex(ValueError, "signing device already used"):
                confirm(request)
        with self.assertRaisesRegex(ValueError, "first vote requires an unused signing device"), session(True):
            self.fail("used device returned a first receipt")

    def test_first_cut(self):
        path, pub, origin, session = self.first_session()
        proposal = bytes(range(32))
        row = choice(0, Step.PREVOTE, proposal)
        first = sha256(origin + row).digest()
        write = os.write
        def stop(fd, data):
            if data == first:
                raise OSError("first choice not stored")
            return write(fd, data)
        with session() as issue, patch.object(os, "write", side_effect = stop), patch.object(
            SigningKey, "sign", side_effect = AssertionError("signature returned before storage")):
            with self.assertRaisesRegex(OSError, "first choice not stored"):
                issue(0, Step.PREVOTE, proposal)
        saved = path.read_bytes()
        with session() as issue:
            with self.assertRaisesRegex(ValueError, "conflicts with saved position"):
                issue(0, Step.PREVOTE, bytes(32))
            VerifyKey(pub).verify(message(11, row), issue(0, Step.PREVOTE, proposal))
        self.assertEqual(path.read_bytes(), saved)

    def test_saved_position(self):
        path, pub, origin, session = self.first_session()
        pin = sha256(b"test opening").digest()
        digest = origin
        copies = []
        with session() as issue:
            for round_id in range(3):
                value = bytes([round_id]) * 32
                row = choice(round_id, Step.PREVOTE, value)
                VerifyKey(pub).verify(message(11, row), issue(round_id, Step.PREVOTE, value))
                digest = sha256(digest + row).digest()
                copies.append((path.read_bytes(), digest))
        first = path.with_suffix(".first")
        saved = first.read_bytes()
        for prior, digest in copies[:-1]:
            path.write_bytes(prior)
            with patch("signer_birth.opening", return_value = (pin, 11, digest)):
                with self.assertRaisesRegex(ValueError, "opening decision position differs"), session():
                    self.fail("signer accepted an older decision position")
            self.assertEqual(first.read_bytes(), saved)
            self.assertEqual(path.read_bytes(), prior)
        current, digest = copies[-1]
        path.write_bytes(current)
        with patch("signer_birth.opening", return_value = (pin, 11, digest)), session() as issue:
            with self.assertRaisesRegex(ValueError, "new vote requires restored consensus state"):
                issue(3, Step.PREVOTE, bytes(32))

    def test_position_cut(self):
        path, pub, origin, session = self.first_session()
        pin = sha256(b"test opening").digest()
        prior = choice(0, Step.PREVOTE, bytes(32))
        digest = sha256(origin + prior).digest()
        row = choice(0, Step.PRECOMMIT, bytes(32))
        latest = sha256(digest + row).digest()
        write = os.write
        def stop(fd, data):
            if data == latest:
                raise OSError("position not stored")
            return write(fd, data)
        with session() as issue:
            issue(0, Step.PREVOTE, bytes(32))
            with patch.object(os, "write", side_effect = stop), patch.object(
                SigningKey, "sign", side_effect = AssertionError("vote returned before position was stored")):
                with self.assertRaisesRegex(OSError, "position not stored"):
                    issue(0, Step.PRECOMMIT, bytes(32))
        first = path.with_suffix(".first")
        saved = first.read_bytes()
        with patch("signer_birth.opening", return_value = (pin, 11, digest)), session() as issue:
            self.assertEqual(first.read_bytes(), saved + latest)
            VerifyKey(pub).verify(message(11, row), issue(0, Step.PRECOMMIT, bytes(32)))
            with self.assertRaisesRegex(ValueError, "conflicts with saved position"):
                issue(0, Step.PRECOMMIT, bytes([1]) * 32)
        self.assertEqual(first.read_bytes(), saved + latest)

    def test_resume_gap(self):
        path, _, _, session = self.first_session()
        pin = sha256(b"test opening").hexdigest()
        with session() as issue:
            issue(0, Step.PREVOTE, bytes(32))
            issue(0, Step.PRECOMMIT, bytes(32))
        files = (path, path.with_suffix(".first"))
        before = [file.read_bytes() for file in files]
        with self.assertRaisesRegex(ValueError, "opening vote histories differ"), opening_session(
            path, self.data, self.root, pin, resume = True):
            self.fail("resumed across two missing decisions")
        self.assertEqual([file.read_bytes() for file in files], before)

    def test_resume_receipt(self):
        path, pub, origin, session = self.first_session()
        pin = sha256(b"test opening").digest()
        device = base64.b64decode(identity("device", path, self.data), validate = True)
        def reopen():
            return opening_session(path, self.data, self.root, pin.hex(), resume = True)
        with self.assertRaisesRegex(ValueError, "resume requires matching recorded votes"), reopen():
            self.fail("empty signer resumed")
        row = choice(0, Step.PREVOTE, bytes(32))
        before = sha256(b"octra:opening:signer_session\x00" + pin + (11).to_bytes(8, "big") + pub + origin).digest()
        with opening_session(path, self.data, self.root, pin.hex(), first = True) as (confirm, issue, _):
            confirm(before + os.urandom(32))
            original = issue(0, Step.PREVOTE, bytes(32))
        saved = path.read_bytes()
        position = path.with_suffix(".first").read_bytes()
        first_request = before + os.urandom(32)
        with reopen() as (confirm, issue, _):
            reply = confirm(first_request)
            marked = row[:4] + bytes([129]) + row[5:]
            self.assertEqual(reply[32:69], marked)
            digest = sha256(origin + row).digest()
            seal = sha256(b"octra:opening:repair\x00" + first_request + digest + marked).digest()
            try:
                VerifyKey(device).verify(seal, reply[69:133])
            except BadSignatureError:
                self.fail("recorded vote was not confirmed by the assigned device")
            with self.assertRaisesRegex(ValueError, "resume challenge not confirmed"):
                issue(0, Step.PRECOMMIT, bytes(32))
            with self.assertRaisesRegex(ValueError, "resume history request differs"):
                confirm(first_request)
            follow = sha256(b"octra:opening:recorded-vote\x00" + first_request + reply[:133]).digest() + os.urandom(32)
            restored = confirm(follow)
            VerifyKey(pub).verify(message(11, row), restored)
            self.assertEqual(restored, original)
            self.assertEqual(position, path.with_suffix(".first").read_bytes())
            self.assertEqual(saved, path.read_bytes())
        digest = sha256(origin + row).digest()
        slot = b"resume".ljust(37, bytes(1))
        binding = sha256(b"octra:opening:signer_session\x00" + pin + (11).to_bytes(8, "big") + pub + digest).digest()
        request = binding + os.urandom(32)
        with patch("signer_birth.opening", return_value = (pin, 11, digest)), reopen() as (confirm, issue, _):
            with self.assertRaisesRegex(ValueError, "resume challenge not confirmed"):
                issue(0, Step.PRECOMMIT, bytes(32))
            self.assertEqual(path.read_bytes(), saved)
            reply = confirm(request)
            self.assertEqual(reply[:69], digest + slot)
            msg = sha256(b"octra:opening:resume\x00" + request + digest).digest()
            try:
                VerifyKey(device).verify(msg, reply[69:133])
            except BadSignatureError:
                self.fail("resume was not confirmed by the assigned device")
            with self.assertRaises(BadSignatureError):
                VerifyKey(pub).verify(msg, reply[69:133])
            with self.assertRaises(BadSignatureError):
                VerifyKey(device).verify(sha256(b"octra:opening:first-use\x00" + request + digest).digest(), reply[69:133])
            with self.assertRaisesRegex(ValueError, "conflicts with saved position"):
                issue(0, Step.PREVOTE, bytes([1]) * 32)
            current = choice(0, Step.PRECOMMIT, bytes(32))
            VerifyKey(pub).verify(message(11, current), issue(0, Step.PRECOMMIT, bytes(32)))
            with self.assertRaisesRegex(ValueError, "resume position already confirmed"):
                confirm(request)

    def test_position_digest(self):
        path, _, _, session = self.first_session()
        with session() as issue:
            for i in range(2):
                issue(i, Step.PREVOTE, bytes(32))
        first = path.with_suffix(".first")
        prior = first.read_bytes()
        first.write_bytes(prior[:-1] + bytes([prior[-1] ^ 1]))
        with self.assertRaisesRegex(ValueError, "opening decision digest differs"), session():
            self.fail("changed position digest accepted")
        first.write_bytes(prior[:-1])
        with self.assertRaisesRegex(ValueError, "opening decision position differs"), session():
            self.fail("incomplete position accepted")

    def test_prior_device(self):
        device = SigningKey.generate()
        pub = bytes(SigningKey.generate().verify_key)
        stamp = os.urandom(32)
        named = self.root / "prior.first"
        named.touch(mode = 0o600)
        info = named.stat()
        tag = sha256(b"octra:signer:first\x00" + stamp + struct.pack(">QQ", info.st_dev, info.st_ino) + pub).digest()
        head = DEVICE + bytes(device) + sha256(tag + bytes(device.verify_key)).digest()
        origin = initial(pub, bytes(32))
        row = choice(0, Step.PREVOTE, bytes(32))
        first = sha256(origin + row).digest()
        named.write_bytes(head + first)
        owner = os.open(self.root, os.O_DIRECTORY | os.O_RDONLY)
        self.addCleanup(os.close, owner)
        offset = len(HEADER) + len(SEAL) + 96
        with (self.root / "prior").open("w+b", buffering = 0) as source:
            source.write(bytes(offset) + row + first)
            digest = first
            for i in (1, 2):
                row = choice(i, Step.PREVOTE, bytes(32))
                digest = sha256(digest + row).digest()
                source.write(row + digest)
            with first_record(owner, named.name, False, stamp, pub, source.fileno()) as (check, key):
                check(True)
                self.assertEqual(bytes(key.verify_key), bytes(device.verify_key))
            with self.assertRaisesRegex(ValueError, "resume requires a position record"), first_record(
                owner, named.name, False, stamp, pub, source.fileno(), resume = True):
                self.fail("first-only device permitted resume")
            self.assertEqual(named.read_bytes(), head + first)
            source.truncate(offset)
            with self.assertRaisesRegex(ValueError, "opening first decision differs"), first_record(
                owner, named.name, False, stamp, pub, source.fileno()):
                self.fail("prior device accepted a lost first decision")

    def test_first_file(self):
        path, _, _, session = self.first_session()
        first = path.with_suffix(".first")
        prior = path.with_suffix(".prior")
        first.rename(prior)
        with self.assertRaises(FileNotFoundError), session():
            self.fail("missing first choice accepted")
        shutil.copy(prior, first)
        with self.assertRaisesRegex(ValueError, "opening first record differs"), session():
            self.fail("replacement first choice accepted")
        prior.replace(first)
        with session():
            self.assertEqual(path.stat().st_nlink, 1)

    def test_sync_error(self):
        script = """import errno, os, runpy, stat, sys
from pathlib import Path
kind = sys.argv.pop(1)
sync = os.fsync
def check(fd):
    info = os.fstat(fd)
    if (kind == "dir" and stat.S_ISDIR(info.st_mode)
        or kind == "file" and os.path.samestat(info, os.stat(sys.argv[2]))):
        raise OSError(errno.EIO, "sync refused")
    return sync(fd)
os.fsync = check
sys.argv.pop(0)
sys.path.insert(0, str(Path(sys.argv[0]).parent))
runpy.run_path(sys.argv[0], run_name = "__main__")
"""
        for kind in ("file", "dir"):
            path = self.root / kind
            args = ("-c", script, kind)
            self.assertIn("sync refused", self.result(self.start("create", path, args))[1])
            self.assertIn("File exists", self.result(self.start("create", path))[1])
            self.assertIn("sync refused", self.result(self.start("public", path, args))[1])
            self.assertTrue(self.result(self.start("public", path))[0])

    def test_private_record(self):
        path = self.root / "member"
        public = self.result(self.start("create", path))[0]
        self.assertTrue(public)
        alias = self.root / "alias"
        os.link(path, alias)
        self.assertIn("must be private", self.result(self.start("public", path))[1])
        alias.unlink()
        alias.symlink_to(path)
        self.assertTrue(self.result(self.start("public", alias))[1])
        path.chmod(0o644)
        self.assertIn("must be private", self.result(self.start("public", path))[1])
        path.chmod(0o600)
        with path.open("r+b") as saved:
            saved.seek(-1, os.SEEK_END)
            last = saved.read(1)[0]
            saved.seek(-1, os.SEEK_END)
            saved.write(bytes([last ^ 1]))
        self.assertIn("signer public key differs", self.result(self.start("public", path))[1])

if __name__ == "__main__":
    unittest.main()