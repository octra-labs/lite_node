# SPDX-License-Identifier: BSD-3-Clause
# Copyright (c) 2023-2026 Octra Labs <dev@octra.org>

import json
from contextlib import redirect_stdout
from io import StringIO
from pathlib import Path
from unittest import TestCase, main
from unittest.mock import Mock, patch
from roster_quorum import opening_row, rpc, wait_for
from cold_vote import check as cold_vote
from stopped import install_area
from paid_vote import pending
from prior_peer import member_profiles

class ReadWait(TestCase):
    def test_stop_before_peer_reads(self):
        with install_area() as area:
            data = Path(area)
            journal = data / "vote_log"
            journal.mkdir()
            (data / "HEAD.json").write_text(json.dumps({"epoch_id": 57, "state_root": "parent"}))
            (journal / "floor").write_text("58")
            (journal / f"{58:020d}_00000000_prevote.vote").touch()
            member = Mock()
            sites = {i: (data, i, None) for i in range(2)}
            nodes = {i: (i, Mock(poll = lambda: None), None) for i in sites}
            reads = []
            def head(port, method, args):
                reads.append(member.close.call_count)
                return {"head_epoch": 57}
            def profile(port):
                return {"runtime_profiles": [{"from_epoch": 58}] if port == 1 else []}
            with patch("cold_vote.rpc", side_effect = head), patch("cold_vote.version", side_effect = profile):
                with self.assertRaisesRegex(ValueError, "^signer head or vote floor moved past the previous epoch$"):
                    cold_vote(58, sites, nodes, member, None, wait_for, None, None, None, None)
            member.close.assert_called_once_with()
            self.assertNotIn(0, reads)

    def test_retry_replies(self):
        changed = {"code": -32012, "message": "committed state changed during read; retry"}
        busy = {"code": 107, "message": "epoch page reader is busy; retry"}
        for method, error, again in [
                ("octra_epochPage", busy, True), ("octra_balance", changed, True),
                ("octra_runtimeVersion", changed, True), ("octra_runtimeVersion", busy, False),
                ("octra_runtimeVersion", {"code": 403, "message": "not permitted"}, False),
                ("octra_submit", changed, False), ("octra_submit", busy, False),
                ("octra_balance", busy, False), ("unknown", changed, False)]:
            replies = []
            for fields in [{"error": error}, {"result": "read"}]:
                reply = Mock(status = 200)
                reply.read.return_value = json.dumps({"jsonrpc": "2.0", "id": 1, **fields}).encode()
                replies.append(reply)
            with self.subTest(method = method, error = error), patch("http.client.HTTPConnection") as connect:
                connect.return_value.getresponse.side_effect = replies
                output = StringIO()
                with redirect_stdout(output):
                    if again:
                        self.assertEqual(wait_for({}, lambda: rpc(1, method, []), "no read"), "read")
                    else:
                        with self.assertRaises(ValueError):
                            wait_for({}, lambda: rpc(1, method, []), "unexpected retry")
                self.assertEqual(connect.return_value.request.call_count, 2 if again else 1)
                self.assertEqual(output.getvalue().count("event = roster_read_retry method = " + method), int(again))

    def test_read_after_timeout(self):
        for method in ("node_status", "octra_epochPage"):
            reply = Mock(status = 200)
            reply.read.return_value = json.dumps({"jsonrpc": "2.0", "id": 1, "result": {"height": 17}}).encode()
            with self.subTest(method = method), patch("http.client.HTTPConnection") as connect:
                connect.return_value.getresponse.side_effect = [TimeoutError(), reply]
                self.assertEqual(wait_for({}, lambda: rpc(1, method, []), "no read"), {"height": 17})
                self.assertEqual(connect.return_value.close.call_count, 2)

    def test_submit_timeout(self):
        with patch("http.client.HTTPConnection") as connect:
            connect.return_value.getresponse.side_effect = TimeoutError
            with self.assertRaises(TimeoutError):
                wait_for({}, lambda: rpc(1, "octra_submit", []), "no submit")
            self.assertEqual(connect.return_value.request.call_count, 1)

    def test_wrong_profile(self):
        view = {"chain_id": "local", "profile_epoch": 12, "runtime_profiles": [
            {"from_epoch": 0}, {"from_epoch": 10, "hash": "prior"}, {"from_epoch": 20, "hash": "next"}],
            "activation_graph_hash": "wrong"}
        with patch("prior_peer.version", return_value = view) as read:
            with self.assertRaisesRegex(ValueError, "member active profile differs"):
                wait_for({}, lambda: member_profiles({0: (None, 1, None)}, 10, {"epoch": 20, "prior": "prior"}, "local", False),
                    "no stable member profile read")
            read.assert_called_once_with(1)

    def test_deadline(self):
        with patch("http.client.HTTPConnection") as connect, patch("time.monotonic", side_effect = [0, 0, 151]):
            connect.return_value.getresponse.side_effect = TimeoutError
            with self.assertRaisesRegex(ValueError, "^no committed head$"):
                wait_for({}, lambda: rpc(1, "node_status", []), "no committed head")
            self.assertEqual(connect.return_value.request.call_count, 1)

    def test_other_parent(self):
        row = {"id": 12, "state_root": "child", "prev_state_root": "other"}
        page = {"epochs": [row], "next_epoch": 13, "stop": "complete",
            "anchor": {"chain_id": "local", "epoch": 12, "state_root": "child"}}
        with patch("roster_quorum.rpc", return_value = page) as read:
            with self.assertRaisesRegex(ValueError, "^first epoch page differs from the stopped chain$"):
                wait_for({}, lambda: opening_row(1, "local", 12, "parent"), "no read")
            read.assert_called_once()

    def test_stopped_reader(self):
        check = Mock()
        with self.assertRaisesRegex(ValueError, "^opening process stopped: no head$"):
            wait_for({0: (None, Mock(poll = lambda: 0), None)}, check, "no head")
        check.assert_not_called()

    def test_wait_for_tx(self):
        error = {"jsonrpc": "2.0", "id": 1, "error": {"code": 112, "message": "not found", "data": "transaction not found"}}
        tx = "a" * 64
        row = {"status": "pending", "tx_hash": tx}
        def reply(code, body):
            value = Mock(status = code)
            value.read.return_value = json.dumps(body).encode()
            return value
        with patch("http.client.HTTPConnection") as connect:
            connect.return_value.getresponse.side_effect = [reply(200, error), reply(200, {"result": row, "jsonrpc": "2.0", "id": 1})]
            self.assertEqual(wait_for({}, lambda: pending(1, tx), "no claim"), row)
            calls = [json.loads(c.args[2]) for c in connect.return_value.request.call_args_list]
            self.assertEqual([(r["method"], r["params"]) for r in calls], [("octra_transaction", [tx])] * 2)
        for status, body in [(503, error), (200, {**error, "id": 2}), (200, {**error, "id": True}), (200, {**error, "result": row}),
                (200, {**error, "error": {**error["error"], "code": 111}}),
                (200, {**error, "error": {**error["error"], "code": 112.0}}),
                (200, {**error, "error": {**error["error"], "data": "account not found"}}),
                (200, {**error, "error": {"message": "transaction not found"}}),
                (200, {"jsonrpc": "2.0", "id": 1, "result": {**row, "tx_hash": "b" * 64}})]:
            with self.subTest(status = status, body = body), patch("http.client.HTTPConnection") as connect:
                connect.return_value.getresponse.side_effect = [reply(status, body)]
                with self.assertRaises(ValueError):
                    wait_for({}, lambda: pending(1, tx), "no claim")
                self.assertEqual(connect.return_value.request.call_count, 1)

if __name__ == "__main__":
    main()