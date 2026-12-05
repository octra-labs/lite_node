# SPDX-License-Identifier: BSD-3-Clause
# Copyright (c) 2023-2026 Octra Labs <dev@octra.org>

import json
import os
import socket
import unittest
from concurrent.futures import ThreadPoolExecutor
from contextlib import ExitStack
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest import mock

import sync_tip
import upgrade
import validator_rejoin as join
from validator_common import write_env

ROOT = "a" * 64
TARGET = {"chainId": "test", "status": "agreed", "localEpoch": "41",
    "headRoot": ROOT, "setStamp": "set", "targetEpoch": "41"}

class RejoinHeadTest(unittest.TestCase):
    def setUp(self):
        base = Path("runtime_data/rejoin_head")
        base.mkdir(parents = True, exist_ok = True)
        directory = TemporaryDirectory(dir = base)
        self.addCleanup(directory.cleanup)
        self.data = Path(directory.name).resolve()
        self.values = {"OCTRA_CHAIN_ID": "test", "OCTRA_API_PORT": "1",
            "OCTRA_OPERATOR_ROLE": "validator", "OCTRA_OPERATOR_PM2_NAME": "node",
            "OCTRA_DATA_DIR": str(self.data)}

    def run_join(self, *, claim = 41, voting = True, active = True, head = 41):
        config = self.data / "node.env"
        write_env(config, self.values)
        peers = {"voting": voting, "round_agreed": True, "round_peers": [],
            "round_state": {"epoch_id": "42", "round": 3},
            "peers": [{"head_epoch": str(claim), "age_sec": 1}]}
        entry = {"name": "node", "pid": 17, "pm2_env": {"status": "online",
            "env": {"OCTRA_DATA_DIR": str(self.data)}}}
        with ExitStack() as stack:
            for name, result in {"require_root": None, "state_ready": True,
                "validate_checkpoint": {"epoch": 41}, "load_wallet": {"address": "one"},
                "running_binary": "node", "pm2_entries": [entry], "stop": None,
                "rpc_method": peers,
                "place_floor": None, "membership": {"active": active, "scheduled": False,
                    "activate_epoch": None}}.items():
                stack.enter_context(mock.patch.object(join, name, return_value = result))
            stack.enter_context(mock.patch.object(join, "data_pids", side_effect = [[17], [17], [], [17]]))
            status = {"head_epoch": 41, "state_root": ROOT}
            stack.enter_context(mock.patch.object(join, "rpc_status", side_effect = [status, status | {"head_epoch": head}]))
            launch = stack.enter_context(mock.patch.object(join, "launch"))
            emit = stack.enter_context(mock.patch.object(join, "emit"))
            code = join.rejoin(self.data, config, self.data, 0)
            launch.assert_called_once_with(self.data, config)
        rows = [call.kwargs for call in emit.call_args_list]
        wait, = [row for row in rows if row.get("event") == "rejoin_wait"]
        return code, rows[-1]["status"], wait

    def test_join(self):
        cases = [
            ("peer height", TARGET, 99, True, True, "synced", 41, 0, "validator_active"),
            ("target ahead", TARGET | {"targetEpoch": "45"}, 41, True, True, "catching_up", 45, 2, "not_synced"),
            ("one behind", TARGET | {"targetEpoch": "42"}, 99, True, True, "synced", 42, 0, "validator_active"),
            ("no target", None, 41, True, True, "waiting_peers", None, 2, "not_synced"),
            ("no agreement", TARGET | {"status": "unavailable"}, 41, True, True, "waiting_peers", None, 2, "not_synced"),
            ("other chain", TARGET | {"chainId": "other"}, 41, True, True, "waiting_peers", None, 2, "not_synced"),
            ("other epoch", TARGET | {"localEpoch": "40"}, 41, True, True, "waiting_peers", None, 2, "not_synced"),
            ("other root", TARGET | {"headRoot": "b" * 64}, 41, True, True, "waiting_peers", None, 2, "not_synced"),
            ("no vote", TARGET, 41, False, True, "synced", 41, 2, "not_ready_to_vote"),
            ("no seat", TARGET, 41, True, False, "synced", 41, 2, "online_not_active"),
        ]
        for case, reply, claim, voting, active, state, target, code, status in cases:
            with self.subTest(case = case), mock.patch.object(sync_tip, "control_target", return_value = reply):
                result, outcome, row = self.run_join(claim = claim, voting = voting, active = active)
                self.assertEqual((row["state"], row.get("remote_head"), result, outcome),
                    (state, target, code, status))
                self.assertEqual(row.get("lag"), None if target is None else target - 41)

    def test_bad_head(self):
        with mock.patch.object(sync_tip, "control_target", return_value = TARGET):
            for head in (True, "9" * 5000):
                code, status, row = self.run_join(head = head)
                self.assertEqual((code, status, row["state"]), (2, "not_synced", "waiting_process"))
                self.assertIn("epoch is invalid", row["detail"])

    def test_socket(self):
        control = self.data / "control"
        control.mkdir(mode = 0o700)
        path = control / "sync.sock"
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as server:
            server.bind(os.path.relpath(path))
            path.chmod(0o600)
            server.listen(2)
            server.settimeout(3)
            def answer():
                for _ in range(2):
                    conn, _ = server.accept()
                    with conn:
                        conn.settimeout(3)
                        with conn.makefile("rb") as stream:
                            request = json.loads(stream.readline(4096))
                        self.assertEqual(request, {"jsonrpc": "2.0", "id": 1,
                            "method": "octra_syncTarget", "params": []})
                        raw = json.dumps({"jsonrpc": "2.0", "id": 1, "result": TARGET})
                        conn.sendall(raw.encode("ascii") + b"\n")
            with ThreadPoolExecutor(1) as pool:
                sent = pool.submit(answer)
                code, status, row = self.run_join(claim = 99)
                sent.result(timeout = 8)
        self.assertEqual((code, status, row["remote_head"]), (0, "validator_active", 41))

    def test_upgrade(self):
        state = {"process": "online", "rpc": "ready", "head_epoch": 41, "head_root": ROOT, "sync_target": 43}
        target = sync_tip.decode_target(TARGET, "test")
        self.assertEqual(upgrade.sync_target(state, None), 43)
        self.assertEqual(upgrade.sync_target(state, {"native": target}), 41)
        for change in ({"local": 40}, {"root": "b" * 64}):
            with self.subTest(change = change):
                self.assertIsNone(upgrade.sync_target(state, {"native": target | change}))

    def test_view(self):
        with ExitStack() as stack:
            for name, result in {"rpc_method": None, "proc_hash": None, "process_alive": True,
                "load_wallet": {}, "membership": {"active": True, "scheduled": False, "activate_epoch": None},
                "rpc_status": {"head_epoch": 41, "state_root": ROOT}}.items():
                stack.enter_context(mock.patch.object(upgrade, name, return_value = result))
            for reply, target in ((TARGET, 41), (TARGET | {"headRoot": "b" * 64}, None)):
                with self.subTest(target = target), mock.patch.object(sync_tip, "control_target", return_value = reply):
                    row = upgrade.view(self.values, 17, {})
                    self.assertEqual((row["head_root"], row["sync_target"]), (ROOT, target))