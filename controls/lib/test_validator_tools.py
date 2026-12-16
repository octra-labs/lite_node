# SPDX-License-Identifier: BSD-3-Clause
# Copyright (c) 2023-2026 Octra Labs <dev@octra.org>

import base64
import sync_tip
import validator_config
from mainnet_start import PROGRAMS as START_PROGRAMS
import datetime
import hashlib
import json
import os
import re
import runpy
import shutil
import signal
import subprocess
import sys
import threading
import time
import unittest
from test_sync_tip import SyncTipTest
from test_sync_start import SyncStartTest
from pathlib import Path
from urllib.parse import urlunsplit
from validator_common import sha256_file
from multiprocessing import get_context
from unittest import mock
from test_validator_exit import ValidatorExitTest
from test_exit_crash import ExitCrashTest
from test_upgrade_profile import UpgradeProfileTest

from nacl.signing import SigningKey

from sync_need import make as make_need

from validator_common import ValidatorError
from validator_common import write_private_json
from validator_common import address_from_pubkey
from validator_common import copy_private
from validator_common import ensure_wallet
from validator_common import load_network
from validator_common import load_wallet
from validator_common import parse_env
from validator_common import rpc_url
from validator_common import validate_checkpoint
from validator_common import validate_network
from validator_common import write_env
from validator_config import operator_pm2_name
from validator_config import operator_wallet
from validator_config import adopt_network
from validator_config import BUILD_WORK
from validator_config import build_node
from validator_config import require_network_binding
from validator_config import CARGO_HOME
from validator_config import check_sync_sources
from validator_config import ensure_build_toolchain
from validator_config import OPAM_SWITCH
from validator_config import ROOT as CONFIG_ROOT
from validator_config import RUSTUP_HOME
from validator_config import TOOLCHAIN_ROOT
from validator_config import rust_environment
from validator_config import tool_version
from validator_config import install_verified_snapshot
from validator_config import install_runtime
from validator_config import load_verified_snapshot
from validator_config import maybe_sync
from validator_config import parser
from validator_config import pm2_service_enabled
from validator_config import resolve_sync_stage
from validator_config import resource_report
from validator_config import require_validator_membership
from validator_config import require_runtime_binding
from validator_config import rebind_runtime
from validator_config import source_commit
from validator_config import main as configure
from validator_config import sync_client_command
from validator_config import sync_lock
from validator_config import sync_snapshot
from validator_config import prune_sync
from validator_config import validate_advertise
from validator_config import validate_sync_layout
from validator_bundle import validate_bundle
from validator_enroll import exact_member
from validator_enroll import committed_enrollment
from validator_enroll import control_result
from validator_enroll import Enrollment
from validator_enroll import EnrollmentState
from validator_enroll import MemberView
from validator_enroll import join_step
from validator_enroll import JoinStep
from validator_enroll import membership
from validator_enroll import next_nonce
from validator_enroll import ready_message
from validator_enroll import require_join
from validator_enroll import resume_join_transaction
from validator_enroll import set_validator_mode
from validator_enroll import submit_bond
from validator_enroll import submit_ready
from validator_enroll import submit_self
from validator_enroll import show_status
from validator_enroll import wait_active_commit
from validator_enroll import wait_scheduled
from validator_guard import require_hashed_file
from validator_guard import validate_gc_keep
from validator_process import process_plan
from validator_process import process_pids
from validator_process import remaining_owners
from validator_process import active_data_owners
from validator_process import data_pids
from validator_process import entry_data
from validator_process import node_owners
from validator_process import pm2_entries
from validator_process import wait_stopped
from validator_recover import recover
from validator_recover import need_of
from validator_recover import read_need
from validator_recover import preserved_state_path
from sync_need import carry_guard
from validator_rejoin import configured_data
from validator_rejoin import confirmed_node
from validator_rejoin import captured_round
from validator_rejoin import checked_floor
from validator_rejoin import floor_binary
from validator_rejoin import floor_source
from validator_rejoin import launch
from validator_rejoin import legacy_handoff
from validator_rejoin import log_round
from validator_rejoin import MEET_CAP
from validator_rejoin import MeetError
from validator_rejoin import meet_stage
from validator_rejoin import meet_start
from validator_rejoin import meet_round
from validator_rejoin import meet_value
from validator_rejoin import active_member
from validator_rejoin import meet_ready
from validator_rejoin import node_binary
from validator_rejoin import place_floor
from validator_rejoin import prepared_floor
from validator_rejoin import rejoin
from validator_rejoin import online_entry
from validator_rejoin import positive_seconds
from validator_rejoin import rpc_call
from validator_rejoin import round_alignment
from validator_rejoin import report_ready
from validator_rejoin import report_meet
from validator_rejoin import signed_round
from validator_rejoin import snapshot
from validator_rejoin import staged_floor
from validator_rejoin import sync_state
from validator_rejoin import vote_state
from validator_status import promotion_readiness
from validator_status import round_view
from validator_status import recent_heads
from validator_status import peer_lags
from validator_status import pm2_process
from validator_store import data_dir
from validator_store import live_state
from validator_store import state_scan
from validator_store import pack_bytes
from validator_store import report
from validator_store import remove_prior
from validator_store import remove_rejected
from validator_store import require_clear
from validator_store import snapshot_stats
from validator_store import suffix_bytes
from validator_store import tree_bytes
import release as release_tool
import upgrade as upgrade_tool
from upgrade import choose
from upgrade import deadline_result
from upgrade import env_paths
from upgrade import inspect_pending
from upgrade import inspect_votes
from upgrade import recovery_installed
from upgrade import ready
from upgrade import restore_need
from upgrade import sync_plan
from upgrade import sync_target

RUNTIME_DATA_ROOT = CONFIG_ROOT / "runtime_data"
WORK = RUNTIME_DATA_ROOT / "validator_tools_test"

def worker_case():
    root = WORK / "proc"
    worker = WORK / "worker"
    worker.write_bytes(b"verify worker")
    for pid in (17, 18):
        process = root / str(pid)
        process.mkdir(parents=True)
        (process / "environ").write_bytes(
            b"OCTRA_DATA_DIR=" + os.fsencode(str(WORK)) + b"\0"
        )
    (root / "18/stat").write_text("18 (verify worker) S 17 " + "0 " * 17 + "10\n")
    (root / "18/exe").symlink_to(worker)
    return root, {
        "OCTRA_DATA_DIR": str(WORK),
        "OCTRA_OPERATOR_PM2_NAME": "octra-test",
        "OCTRA_OPERATOR_ROLE": "validator",
        "OCTRA_API_PORT": "8080",
        "OCTRA_PVAC_VERIFY_WORKER": str(worker),
        "OCTRA_PVAC_VERIFY_WORKER_HASH": hashlib.sha256(worker.read_bytes()).hexdigest(),
    }

def identity():
    key = SigningKey.generate()
    public_key = bytes(key.verify_key)
    encoded = base64.b64encode(public_key).decode("ascii")
    return address_from_pubkey(public_key), encoded

def network_values():
    validators = ",".join(":".join(identity()) for _ in range(5))
    exporter = ":".join(identity())
    return {
        "OCTRA_BFT_PROPOSAL_BUILD_GRACE_MS": "180000",
        "OCTRA_BFT_PROPOSAL_VERIFY_GRACE_MS": "180000",
        "OCTRA_BFT_PROPOSE_TIMEOUT_MS": "180000",
        "OCTRA_BFT_RELEASE_PROFILE": "devnet_full_v1",
        "OCTRA_BOOTSTRAP_PEERS": "10.0.0.1:19000,10.0.0.2:19000",
        "OCTRA_CHAIN_ID": "octra-devnet-bft-v1",
        "OCTRA_CHECKPOINT_EPOCH": "99",
        "OCTRA_CHECKPOINT_STATE_ROOT": "3" * 64,
        "OCTRA_CHECKPOINT_TXID_HI": "500",
        "OCTRA_CONSENSUS_CONFIG_HASH": "4" * 64,
        "OCTRA_EMISSION_ACTIVATION_EPOCH": "100",
        "OCTRA_FHE_MAX_PER_EPOCH": "1",
        "OCTRA_P2P_REQUIRE_BINARY_HASH": "0",
        "OCTRA_PREVERIFY_RECEIPT_ACTIVATION_EPOCH": "100",
        "OCTRA_PRIVATE_RESULT_ACTIVATION_EPOCH": "200",
        "OCTRA_PROPOSAL_PROTOCOL_ACTIVATION_EPOCH": "150",
        "OCTRA_PVAC_MIGRATION_ACTIVATION_EPOCH": "100",
        "OCTRA_PVAC_MIGRATION_ROOT": "2" * 64,
        "OCTRA_STEALTH_MAX_PER_EPOCH": "1",
        "OCTRA_STATE_SYNC_EXPORTERS": exporter,
        "OCTRA_STATE_SYNC_SOURCES": "https://seed-a.example,https://seed-b.example",
        "OCTRA_VALIDATOR_ENTRY_ACTIVATION_EPOCH": "200",
        "OCTRA_VALIDATORS": validators,
    }

def release_value(public="a" * 40, source="b" * 40, notice="consensus_recovery"):
    return {
        "schema": "octra-devnet-release-v2",
        "chain_id": "octra-devnet-9871-cluster",
        "key_id": "devnet-release-f912b4891be62acc",
        "sequence": 2,
        "action": "required",
        "notice_code": notice,
        "public_commit": public,
        "source_commit": source,
        "network_sha256": "c" * 64,
        "runtime_profile_hash": "d" * 64,
        "consensus_profile": 16,
        "consensus_rules_id": "finalized_rejection_commitment",
        "issued_at": "2026-08-16T18:47:00Z",
        "expires_at": "2026-08-19T18:46:00Z",
        "signature": "A" * 86 + "==",
    }

def rust_report(version="1.88.0"):
    return f"rustc {version}\ncommit-hash: 6b00bc3880198600130e1cf62b8f8a93494488cc\n"

def write_need(data, chain, cause="root", epoch=100, head=99, target=None):
    path = data / "recovery/sync_need.json"
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps({
        "schema": "octra_sync_need_v2",
        "chain_id": chain,
        "cause": cause,
        "epoch": epoch,
        "head": head,
        "target": target,
    }) + "\n", encoding="utf-8")
    return path

def signed_release_value():
    return {
        "schema": "octra-devnet-release-v2",
        "chain_id": "octra-devnet-9871-cluster",
        "key_id": "devnet-release-f912b4891be62acc",
        "sequence": 1,
        "action": "current",
        "notice_code": "release_current",
        "public_commit": "dd0698132d46af57e59e90c52886827483e33fac",
        "source_commit": "c544ebd5b4f1feedf54ee9d86faf589ba44a78e1",
        "network_sha256": "26e5ca5a46753eb6f41962312991254fcbc2bdf55fb3ce73679dbf2511627a78",
        "runtime_profile_hash": "14bac4b24aa67795bcaecf618b6c10a6ef0f3b2a113ded7f5f9117362375cee6",
        "consensus_profile": 16,
        "consensus_rules_id": "finalized_rejection_commitment",
        "issued_at": "2026-08-16T18:47:00Z",
        "expires_at": "2026-08-19T18:46:00Z",
        "signature": "xpCmekCmFyhuEqF9CbT6T239rNbjGqzyu+6zjmFtrK+quNUg+Z4J6Ij55Ek6K3ZsfoF1YrShFYfKYbUZhn/aBg==",
    }

class ValidatorToolsTest(unittest.TestCase):
    def setUp(self):
        self.addCleanup(os.umask, os.umask(0o077))
        if WORK.exists():
            shutil.rmtree(WORK)
        WORK.mkdir(parents=True)
        identity = mock.patch("validator_config.IDENTITY_WALLET", WORK / "wallet.json")
        identity.start()
        self.addCleanup(identity.stop)
        tip = mock.patch("validator_recover.sync_head", return_value = {"head": 100, "snapshot": 100})
        tip.start()
        self.addCleanup(tip.stop)

    def test_store_external_wallet(self):
        data, config, wallet, _ = self.recovery_identity("store-external")
        values = parse_env(config) | {"OCTRA_API_PORT": "8080"}
        with (
            mock.patch("validator_config.IDENTITY_WALLET", WORK / "absent.json"),
            mock.patch("validator_store.rpc_status", return_value={"head_epoch": 99}),
        ):
            self.assertEqual(live_state(values, config), (data, wallet))
            other = config.parent / "other.json"
            ensure_wallet(other)
            copy_private(other, data / "wallet.json")
            with self.assertRaisesRegex(ValidatorError, "identity.*mismatch"):
                live_state(values, config)

    def test_wallet_conflict(self):
        config = WORK / "keys" / "node.env"
        write_env(config, {"OCTRA_DATA_DIR": str(WORK / "data")})
        ensure_wallet(config.parent / "wallet.json")
        root = WORK / "wallet.json"
        wallet = ensure_wallet(root)
        with self.assertRaisesRegex(ValidatorError, "identity wallets differ"):
            operator_wallet(config)
        copy_private(root, config.parent / "wallet.json")
        self.assertEqual(operator_wallet(config), (config.parent / "wallet.json", wallet))

    def test_store_recovery_hold(self):
        data = WORK / "active"
        recovery = data / "recovery"
        recovery.mkdir(parents=True)
        require_clear(data)
        for name in ("sync_need.json", "sync_conflict.json"):
            for kind in ("file", "directory", "link"):
                path = recovery / name
                if kind == "file":
                    path.write_text("invalid")
                elif kind == "directory":
                    path.mkdir()
                else:
                    path.symlink_to(recovery / "absent")
                with self.subTest(name=name, kind=kind), mock.patch(
                    "validator_store.prior_plan"
                ) as plan, self.assertRaises(ValidatorError):
                    remove_prior(data, {})
                plan.assert_not_called()
                path.rmdir() if kind == "directory" else path.unlink()
        with mock.patch.object(Path, "lstat", side_effect=PermissionError), self.assertRaises(
            ValidatorError
        ):
            require_clear(data)

    def test_store_recovery_race(self):
        data = WORK / "active"
        recovery = data / "recovery"
        recovery.mkdir(parents=True)
        prior = WORK / "active.prior-10"
        prior.mkdir()
        def plan(*args):
            (recovery / "sync_conflict.json").write_text("held")
            return [(prior, 0)], []
        with mock.patch("validator_store.prior_plan", side_effect=plan), self.assertRaises(
            ValidatorError
        ):
            remove_prior(data, {})
        self.assertTrue(prior.is_dir())

    def test_rejected_prune(self):
        data = WORK / "devnet"
        data.mkdir()
        rejected = WORK / "devnet.rejected-10"
        rejected.mkdir()
        (rejected / "ledger.dat").write_bytes(b"abcd")
        for name in ("HEAD.json", "state_root", "ready_roots"):
            (rejected / name).write_bytes(b"")
        for name in ("pvac/blobs", "irmin_store", "chaindata", ".state_sync", "recovery"):
            (rejected / name).mkdir(parents = True)
        prior = WORK / "devnet.prior-10"
        prior.mkdir()
        (prior / "ledger.dat").write_bytes(b"prior")
        with mock.patch("validator_store.pm2_entries", return_value = []), mock.patch(
            "validator_store.data_pids", return_value = []
        ):
            self.assertEqual(remove_rejected(data), (1, 4, 0))
            self.assertEqual(remove_rejected(data), (0, 0, 0))
        self.assertTrue(data.is_dir())
        self.assertTrue(prior.is_dir())
        self.assertFalse(rejected.exists())

    def test_group_write_refused(self):
        data = WORK / "devnet"
        data.mkdir()
        saved = WORK / "devnet.rejected-10"
        prior = os.umask(0o002)
        try:
            saved.mkdir()
        finally:
            os.umask(prior)
        (saved / "ledger.dat").write_bytes(b"preserve")
        self.assertTrue(saved.stat().st_mode & 0o020)
        with mock.patch("validator_store.pm2_entries", return_value = []), mock.patch(
            "validator_store.data_pids", return_value = []
        ):
            self.assertEqual(remove_rejected(data), (0, 0, 1))
        self.assertEqual((saved / "ledger.dat").read_bytes(), b"preserve")

    def test_rejected_refusals(self):
        from validator_exit import command_lock

        data = WORK / "devnet"
        data.mkdir()
        for index, kind in enumerate(("wallet", "control", "unknown", "link", "active", "mount", "lock", "writable")):
            saved = WORK / f"devnet.rejected-{index}"
            saved.mkdir()
            (saved / "ledger.dat").write_bytes(b"data")
            if kind in {"wallet", "control", "unknown"}:
                name = {"wallet": "wallet.json", "control": "validator-control", "unknown": "other"}[kind]
                (saved / name).write_bytes(b"preserve")
            if kind == "link":
                (saved / "chaindata").symlink_to(data, target_is_directory = True)
            if kind == "writable":
                saved.chmod(0o777)
            with mock.patch("validator_store.pm2_entries", return_value = []), mock.patch(
                "validator_store.data_pids", return_value = [123] if kind == "active" else []
            ), mock.patch("validator_store.os.path.ismount", side_effect = lambda path: kind == "mount" and path == saved):
                if kind == "lock":
                    with command_lock({"OCTRA_DATA_DIR": str(saved)}):
                        result = remove_rejected(data)
                else:
                    result = remove_rejected(data)
            self.assertEqual(result[0], 0, kind)
            self.assertEqual((saved / "ledger.dat").read_bytes(), b"data", kind)
            shutil.rmtree(saved)

    def test_rejected_retry(self):
        data = WORK / "devnet"
        data.mkdir()
        saved = WORK / "devnet.rejected-1"
        saved.mkdir()
        payload = saved / "ledger.dat"
        payload.write_bytes(b"data")
        def interrupt(path):
            payload.unlink()
            raise OSError("interrupted")
        with mock.patch("validator_store.pm2_entries", return_value = []), mock.patch(
            "validator_store.data_pids", return_value = []
        ):
            with mock.patch("validator_store.shutil.rmtree", side_effect = interrupt):
                self.assertEqual(remove_rejected(data), (0, 0, 1))
            self.assertTrue(saved.is_dir())
            self.assertEqual(remove_rejected(data), (1, 0, 0))

    def test_store_prior_paths(self):
        data = WORK / "devnet"
        data.mkdir()
        prior_a = WORK / "devnet.prior-10"
        prior_b = WORK / "devnet.prior-20-1"
        prior_a.mkdir()
        prior_b.mkdir()
        (prior_a / "a").write_bytes(b"abc")
        (prior_b / "b").write_bytes(b"defg")
        (WORK / "devnet.prior-x").mkdir()
        self.assertEqual(state_scan(data, "prior"), [(prior_a, None), (prior_b, None)])
        self.assertEqual(tree_bytes(prior_a), 3)
        self.assertEqual(tree_bytes(prior_b), 4)

    def test_store_prior_link(self):
        data = WORK / "devnet"
        data.mkdir()
        target = WORK / "target"
        target.mkdir()
        link = WORK / "devnet.prior-10"
        link.symlink_to(target, target_is_directory=True)
        self.assertEqual(state_scan(data, "prior"), [(link, "link")])

    def test_store_rejected(self):
        data = WORK / "devnet"
        data.mkdir()
        rejected = WORK / "devnet.rejected-10"
        rejected.mkdir()
        (rejected / "ledger.dat").write_bytes(b"abcd")
        (WORK / "devnet.rejected-10.lock").write_bytes(b"ignored")
        link = WORK / "devnet.rejected-11"
        link.symlink_to(rejected, target_is_directory = True)
        values = {"OCTRA_DATA_DIR": str(data), "OCTRA_API_PORT": "18080"}
        with mock.patch("validator_store.rpc_method", return_value = None), mock.patch(
            "validator_store.emit",
        ) as output:
            report(values)
        events = [call.kwargs for call in output.call_args_list]
        self.assertEqual(events[0]["prior_count"], 0)
        self.assertEqual(events[0]["rejected_count"], 1)
        self.assertEqual(events[0]["rejected_bytes"], 4)
        self.assertEqual(events[0]["rejected_skipped"], 1)
        self.assertIn({"event": "rejected_state", "path": rejected, "bytes": 4}, events)
        self.assertIn({"event": "rejected_skipped", "path": link, "reason": "link"}, events)
        self.assertEqual(state_scan(data, "prior"), [])
        with self.assertRaises(ValidatorError):
            state_scan(data, ".*")

    def test_store_missing_live(self):
        data = WORK / "devnet"
        prior = WORK / "devnet.prior-10"
        prior.mkdir()
        (prior / "ledger.dat").write_bytes(b"prior")
        rejected = WORK / "devnet.rejected-11"
        rejected.mkdir()
        (rejected / "ledger.dat").write_bytes(b"rejected")
        values = {"OCTRA_DATA_DIR": str(data), "OCTRA_API_PORT": "18080"}
        with mock.patch("validator_store.rpc_method", return_value = None), mock.patch(
            "validator_store.emit",
        ) as output:
            report(values)
        storage = output.call_args_list[0].kwargs
        self.assertEqual(storage["prior_bytes"], 5)
        self.assertEqual(storage["rejected_bytes"], 8)
        self.assertEqual(storage["data_bytes"], 0)

    def test_store_sync_stage(self):
        data = WORK / "devnet"
        data.mkdir()
        stage = WORK / "devnet.state_sync"
        stage.mkdir()
        part = stage / "partial"
        with part.open("wb") as output:
            output.write(b"local")
            output.truncate(1024 * 1024)
        values = {"OCTRA_DATA_DIR": str(data), "OCTRA_API_PORT": "18080"}
        with mock.patch("validator_store.rpc_method", return_value=None), mock.patch(
            "validator_store.emit"
        ) as output:
            report(values)
        sync = next(call.kwargs for call in output.call_args_list if call.kwargs["event"] == "sync_store")
        self.assertEqual(sync["stage_path"], stage.resolve())
        self.assertEqual(sync["stage_bytes"], 1024 * 1024)
        self.assertEqual(sync["stage_allocated_bytes"], part.stat().st_blocks * 512)

    def test_store_data_link(self):
        target = WORK / "volume/devnet"
        store = target / "irmin_store"
        store.mkdir(parents = True)
        link = WORK / "devnet"
        link.symlink_to(target, target_is_directory = True)
        values = {"OCTRA_DATA_DIR": str(link), "OCTRA_API_PORT": "18080"}
        self.assertEqual(data_dir(values), target.resolve())
        with mock.patch(
            "validator_store.shutil.disk_usage",
            return_value = mock.Mock(free = 123),
        ) as disk, mock.patch(
            "validator_store.rpc_method",
            return_value = None,
        ), mock.patch("validator_store.emit"):
            report(values)
        disk.assert_called_once_with(store)

    def test_store_gc_estimate(self):
        data = WORK / "devnet"
        store = data / "irmin_store"
        store.mkdir(parents = True)
        values = {"OCTRA_DATA_DIR": str(data), "OCTRA_API_PORT": "18080"}
        gc = {
            "pack_gc_need_bytes": "100",
            "pack_gc_enabled": True,
            "pack_gc_running": False,
        }
        with mock.patch(
            "validator_store.shutil.disk_usage",
            return_value = mock.Mock(free = 123),
        ), mock.patch(
            "validator_store.rpc_method",
            return_value = gc,
        ), mock.patch("validator_store.emit") as output:
            report(values)
        storage = output.call_args_list[0].kwargs
        self.assertEqual(storage["gc_need_bytes"], 100)
        self.assertEqual(storage["gc_ready"], "true")

    def test_store_gc_unknown(self):
        data = WORK / "devnet"
        store = data / "irmin_store"
        store.mkdir(parents = True)
        values = {"OCTRA_DATA_DIR": str(data), "OCTRA_API_PORT": "18080"}
        with mock.patch(
            "validator_store.shutil.disk_usage",
            return_value = mock.Mock(free = 123),
        ), mock.patch(
            "validator_store.rpc_method",
            return_value = None,
        ), mock.patch("validator_store.emit") as output:
            report(values)
        storage = output.call_args_list[0].kwargs
        self.assertEqual(storage["gc_need_bytes"], "unknown")
        self.assertEqual(storage["gc_ready"], "unknown")

    def test_store_removed_file(self):
        data = WORK / "devnet"
        store = data / "irmin_store"
        store.mkdir(parents=True)
        transient = data / "epoch_commit_in_progress.json"
        transient.write_bytes(b"pending")
        values = {"OCTRA_DATA_DIR": str(data), "OCTRA_API_PORT": "18080"}
        original = Path.lstat

        def vanish(path):
            if path == transient and path.exists():
                path.unlink()
                raise FileNotFoundError(path)
            return original(path)

        with mock.patch.object(Path, "lstat", vanish), mock.patch(
            "validator_store.shutil.disk_usage",
            return_value=mock.Mock(free=123),
        ), mock.patch(
            "validator_store.rpc_method",
            return_value = None,
        ), mock.patch("validator_store.emit"):
            report(values)

    def test_store_removed_dir(self):
        data = WORK / "devnet"
        store = data / "irmin_store"
        store.mkdir(parents=True)
        transient = data / "pending"
        transient.mkdir()
        values = {"OCTRA_DATA_DIR": str(data), "OCTRA_API_PORT": "18080"}
        original = Path.iterdir

        def vanish(path):
            if path == transient and path.exists():
                path.rmdir()
                raise FileNotFoundError(path)
            return original(path)

        with mock.patch.object(Path, "iterdir", vanish), mock.patch(
            "validator_store.shutil.disk_usage",
            return_value=mock.Mock(free=123),
        ), mock.patch(
            "validator_store.rpc_method",
            return_value=None,
        ), mock.patch("validator_store.emit"):
            report(values)

    def test_store_prior_invalid(self):
        data = WORK / "devnet"
        store = data / "irmin_store"
        store.mkdir(parents=True)
        prior = WORK / "devnet.prior-10"
        prior.mkdir()
        (prior / "link").symlink_to(store, target_is_directory=True)
        values = {"OCTRA_DATA_DIR": str(data), "OCTRA_API_PORT": "18080"}
        with mock.patch(
            "validator_store.shutil.disk_usage",
            return_value=mock.Mock(free=123),
        ), mock.patch(
            "validator_store.rpc_method",
            return_value=None,
        ), mock.patch("validator_store.emit") as output:
            report(values)
        events = [call.kwargs for call in output.call_args_list]
        self.assertIn(
            {"event": "prior_skipped", "path": prior, "reason": "tree"},
            events,
        )

    def test_store_mount(self):
        data = WORK / "devnet"
        data.mkdir()
        prior = WORK / "devnet.prior-10"
        nested = prior / "volume"
        nested.mkdir(parents=True)
        values = {"OCTRA_DATA_DIR": str(data), "OCTRA_API_PORT": "18080"}
        real_mount = os.path.ismount
        with mock.patch(
            "validator_store.os.path.ismount",
            side_effect=lambda path: Path(path) == nested or real_mount(path),
        ), mock.patch(
            "validator_store.shutil.disk_usage",
            return_value=mock.Mock(free=123),
        ), mock.patch(
            "validator_store.rpc_method",
            return_value=None,
        ), mock.patch("validator_store.emit") as output:
            report(values)
        events = [call.kwargs for call in output.call_args_list]
        self.assertIn(
            {"event": "prior_skipped", "path": prior, "reason": "tree"},
            events,
        )

    def test_store_suffix(self):
        data = WORK / "devnet"
        store = data / "irmin_store"
        store.mkdir(parents=True)
        (store / "store.0.suffix").write_bytes(b"abc")
        (store / "store.1.suffix").write_bytes(b"defg")
        (store / "store.1.prefix").write_bytes(b"ignored")
        self.assertEqual(suffix_bytes(data), 7)
        self.assertEqual(pack_bytes(data), 14)

    def test_store_snapshot(self):
        data = WORK / "devnet"
        data.mkdir()
        root = WORK / "snapshots"
        first = root / ("a" * 64)
        second = root / ("b" * 64)
        invalid = root / ("c" * 64)
        first.mkdir(parents=True)
        second.mkdir()
        invalid.mkdir()
        (first / ".certificate.json").write_text(
            json.dumps({"manifest": {"total_size": "11"}}),
            encoding="utf-8",
        )
        (second / ".certificate.json").write_text(
            json.dumps({"manifest": {"total_size": 13}}),
            encoding="utf-8",
        )
        (first / "download.lease").write_bytes(b"")
        (invalid / ".certificate.json").write_text("{}", encoding="utf-8")
        values = {"OCTRA_STATE_SYNC_SNAPSHOT_DIR": str(root)}
        self.assertEqual(
            snapshot_stats(values, data),
            {"count": 2, "payload": 24, "leased": 1, "skipped": 1},
        )

    def test_prune_checks(self):
        data = WORK / "devnet"
        data.mkdir()
        identity_path = WORK / "wallet.json"
        identity = ensure_wallet(identity_path)
        first = WORK / "devnet.prior-10"
        second = WORK / "devnet.prior-20"
        first.mkdir()
        second.mkdir()
        (first / "wallet.json").write_bytes(identity_path.read_bytes())
        os.chmod(first / "wallet.json", 0o600)
        ensure_wallet(second / "wallet.json")
        with mock.patch("validator_store.pm2_entries", return_value=[]), \
             mock.patch("validator_store.active_data_owners", return_value=[]), \
             mock.patch("validator_store.data_pids", return_value=[]):
            removed, total, skipped = remove_prior(data, identity)
        self.assertEqual(removed, 1)
        self.assertGreater(total, 0)
        self.assertEqual(skipped, 1)
        self.assertFalse(first.exists())
        self.assertTrue(second.is_dir())

    def test_prune_checked(self):
        data = WORK / "devnet"
        data.mkdir()
        identity_path = WORK / "wallet.json"
        identity = ensure_wallet(identity_path)
        prior = WORK / "devnet.prior-10"
        prior.mkdir()
        (prior / "wallet.json").write_bytes(identity_path.read_bytes())
        os.chmod(prior / "wallet.json", 0o600)
        with mock.patch("validator_store.pm2_entries", return_value=[]), \
             mock.patch("validator_store.active_data_owners", return_value=[]), \
             mock.patch("validator_store.data_pids", return_value=[]):
            removed, total, skipped = remove_prior(data, identity)
        self.assertEqual(removed, 1)
        self.assertGreater(total, 0)
        self.assertEqual(skipped, 0)
        self.assertFalse(prior.exists())

    def test_prune_active(self):
        data = WORK / "devnet"
        data.mkdir()
        identity_path = WORK / "wallet.json"
        identity = ensure_wallet(identity_path)
        prior = WORK / "devnet.prior-10"
        prior.mkdir()
        (prior / "wallet.json").write_bytes(identity_path.read_bytes())
        os.chmod(prior / "wallet.json", 0o600)
        with mock.patch("validator_store.pm2_entries", return_value=[]), \
             mock.patch("validator_store.active_data_owners", return_value=["pm2:node"]), \
             mock.patch("validator_store.data_pids", return_value=[]):
            removed, total, skipped = remove_prior(data, identity)
        self.assertEqual(removed, 0)
        self.assertEqual(total, 0)
        self.assertEqual(skipped, 1)
        self.assertTrue(prior.is_dir())

    def test_prune_resume(self):
        from validator_recover import restore_prior

        data = WORK / "devnet"
        data.mkdir()
        for suffix in ("", ".removing-123"):
            for cut in ("rename", "payload", "wallet", "directory"):
                if suffix and cut == "rename":
                    continue
                with self.subTest(suffix = suffix, cut = cut):
                    prior = WORK / ("devnet.prior-10" + suffix)
                    staged = prior if suffix else prior.with_name(prior.name + f".removing-{os.getpid()}")
                    prior.mkdir()
                    wallet = prior / "wallet.json"
                    identity = ensure_wallet(wallet)
                    payload = prior / "irmin_store"
                    payload.mkdir()
                    (payload / "pack").write_bytes(b"data")
                    remove = shutil.rmtree
                    unlink = Path.unlink
                    rmdir = Path.rmdir
                    rename = Path.rename
                    def cut_rename(path, target):
                        rename(path, target)
                        if cut == "rename":
                            raise SystemExit("interrupted")
                    def cut_tree(path, *args, **kwargs):
                        remove(path, *args, **kwargs)
                        if cut == "payload":
                            raise SystemExit("interrupted")
                    def cut_file(path, *args, **kwargs):
                        unlink(path, *args, **kwargs)
                        if cut == "wallet" and path == staged / "wallet.json":
                            raise SystemExit("interrupted")
                    def cut_dir(path, *args, **kwargs):
                        if cut == "directory" and path == staged:
                            raise SystemExit("interrupted")
                        rmdir(path, *args, **kwargs)
                    with mock.patch("validator_store.pm2_entries", return_value = []), mock.patch(
                        "validator_store.data_pids", return_value = []
                    ):
                        with mock.patch("validator_store.shutil.rmtree", side_effect = cut_tree), mock.patch.object(
                            Path, "unlink", cut_file
                        ), mock.patch.object(Path, "rmdir", cut_dir), mock.patch.object(
                            Path, "rename", cut_rename
                        ), self.assertRaises(SystemExit):
                            remove_prior(data, identity)
                        self.assertEqual(state_scan(data, "prior"), [(staged, None)])
                        self.assertEqual((staged / "wallet.json").exists(), cut in {"rename", "payload"})
                        with self.assertRaisesRegex(ValidatorError, "invalid preserved state path"):
                            restore_prior(WORK / "node.env", {"OCTRA_DATA_DIR": str(data)}, staged)
                        self.assertEqual(remove_prior(data, identity)[::2], (1, 0))
                    self.assertFalse(staged.exists())

    def test_prune_resume_refusals(self):
        from validator_exit import command_lock

        data = WORK / "devnet"
        data.mkdir()
        for kind in ("wallet", "link", "mode", "active", "lock"):
            with self.subTest(kind = kind):
                prior = WORK / "devnet.prior-10.removing-123"
                prior.mkdir()
                identity = ensure_wallet(prior / "wallet.json")
                payload = prior / "ledger.dat"
                payload.write_bytes(b"data")
                if kind == "wallet":
                    (prior / "wallet.json").unlink()
                if kind == "link":
                    (prior / "link").symlink_to(data, target_is_directory = True)
                if kind == "mode":
                    prior.chmod(0o777)
                with mock.patch("validator_store.pm2_entries", return_value = []), mock.patch(
                    "validator_store.data_pids", return_value = [123] if kind == "active" else []
                ):
                    if kind == "lock":
                        with command_lock({"OCTRA_DATA_DIR": str(prior)}):
                            result = remove_prior(data, identity)
                    else:
                        result = remove_prior(data, identity)
                self.assertEqual(result, (0, 0, 1))
                self.assertEqual(payload.read_bytes(), b"data")
                shutil.rmtree(prior)

    def test_prune_name_collision(self):
        data = WORK / "devnet"
        data.mkdir()
        prior = WORK / "devnet.prior-10"
        prior.mkdir()
        identity = ensure_wallet(prior / "wallet.json")
        staged = prior.with_name(prior.name + f".removing-{os.getpid()}")
        staged.mkdir()
        (staged / "ledger.dat").write_bytes(b"preserve")
        with mock.patch("validator_store.pm2_entries", return_value = []), mock.patch(
            "validator_store.data_pids", return_value = []
        ):
            self.assertEqual(remove_prior(data, identity), (0, 0, 2))
        self.assertEqual(load_wallet(prior / "wallet.json"), identity)
        self.assertEqual((staged / "ledger.dat").read_bytes(), b"preserve")

    def test_prune_error_path(self):
        data = WORK / "devnet"
        data.mkdir()
        prior = WORK / "devnet.prior-10"
        prior.mkdir()
        identity = ensure_wallet(prior / "wallet.json")
        (prior / "irmin_store").mkdir()
        staged = prior.with_name(prior.name + f".removing-{os.getpid()}")
        with mock.patch("validator_store.pm2_entries", return_value = []), mock.patch(
            "validator_store.data_pids", return_value = [],
        ), mock.patch("validator_store.shutil.rmtree", side_effect = OSError("interrupted")), mock.patch(
            "validator_store.emit",
        ) as emit:
            self.assertEqual(remove_prior(data, identity), (0, 0, 1))
        emit.assert_called_once_with(event = "prior_skipped", path = staged, reason = "interrupted")
        self.assertTrue(staged.is_dir())
        self.assertFalse(prior.exists())

    def tearDown(self):
        if WORK.exists():
            shutil.rmtree(WORK)
        if RUNTIME_DATA_ROOT.exists():
            try:
                RUNTIME_DATA_ROOT.rmdir()
            except OSError:
                pass

    def test_wallet_is_valid_and_private(self):
        wallet_path = WORK / "data/wallet.json"
        wallet = ensure_wallet(wallet_path)
        self.assertEqual(len(wallet["address"]), 47)
        self.assertEqual(os.stat(wallet_path).st_mode & 0o777, 0o600)
        self.assertEqual(ensure_wallet(wallet_path), wallet)

    def test_upgrade_choice(self):
        self.assertEqual(choose("config", ["a", "a"]), "a")
        with self.assertRaisesRegex(ValidatorError, "was not found"):
            choose("config", [])
        with self.assertRaisesRegex(ValidatorError, "is ambiguous"):
            choose("config", ["a", "b"])

    def test_upgrade_systemd_env(self):
        self.assertEqual(
            env_paths("/etc/octra/node.env (ignore_errors=no) -/etc/octra/extra.env"),
            [
                Path("/etc/octra/node.env").resolve(),
                Path("/etc/octra/extra.env").resolve(),
            ],
        )

    def test_restart_policy(self):
        from upgrade import restart_notice, restart_ready, RESTART_CODE
        self.assertEqual(RESTART_CODE, 75)
        cases = [
            ({"Restart": "on-failure"}, True),
            ({"Restart": "always"}, True),
            ({"Restart": "on-success"}, False),
            ({"Restart": "on-abnormal"}, False),
            ({"Restart": "no"}, False),
            ({}, False),
            ({"Restart": "always", "RestartPreventExitStatus": "75"}, False),
            ({"Restart": "on-failure", "SuccessExitStatus": "75"}, False),
            ({"Restart": "on-success", "SuccessExitStatus": "75"}, True),
            ({"Restart": "no", "RestartForceExitStatus": "75"}, True),
            ({"Restart": "no", "RestartForceExitStatus": "75",
              "RestartPreventExitStatus": "75"}, False),
        ]
        for policy, expected in cases:
            with self.subTest(policy=policy):
                self.assertEqual(restart_ready(policy), expected)
        with mock.patch("upgrade.emit") as emitted:
            restart_notice({"kind": "systemd", "name": "octra.service",
                            "restart": {"Restart": "no"}})
        self.assertEqual(emitted.call_args.kwargs["status"], "warning")
        self.assertEqual(emitted.call_args.kwargs["exit_code"], 75)

    def test_upgrade_signature(self):
        marker = signed_release_value()
        raw = json.dumps(marker).encode("utf-8")
        now = datetime.datetime(2026, 8, 16, 20, tzinfo=datetime.timezone.utc)
        self.assertEqual(release_tool.decode(raw, now=now), marker)
        marker["public_commit"] = "a" * 40
        with self.assertRaisesRegex(ValidatorError, "signature verification failed"):
            release_tool.decode(json.dumps(marker).encode("utf-8"), now=now)

    def test_upgrade_sequence(self):
        prior = release_value()
        rollback = {**prior, "sequence": 1}
        reused = {**prior, "action": "recommended"}
        for update, message in (
            (rollback, "expired"),
            (reused, "was reused"),
        ):
            with mock.patch.object(release_tool, "cache_path", return_value=WORK / "release"), mock.patch.object(
                release_tool, "read", return_value=prior
            ), mock.patch.object(
                release_tool, "fetch", return_value = update
            ), self.assertRaisesRegex(ValidatorError, message):
                release_tool.trusted(WORK)

    def test_upgrade_cache_origin(self):
        cached = release_value()
        with mock.patch.object(release_tool, "cache_path", return_value=WORK / "release"), mock.patch.object(
            release_tool, "read", side_effect=[cached, cached]
        ), mock.patch.object(
            release_tool,
            "fetch",
            side_effect=release_tool.OriginError("offline"),
        ), mock.patch.object(release_tool, "write") as write:
            self.assertEqual(release_tool.trusted(WORK), (cached, "cache"))
        write.assert_not_called()

        with mock.patch.object(release_tool, "cache_path", return_value=WORK / "release"), mock.patch.object(
            release_tool, "read", return_value=cached
        ), mock.patch.object(
            release_tool,
            "fetch",
            side_effect=ValidatorError("signature verification failed"),
        ), self.assertRaisesRegex(ValidatorError, "signature verification failed"):
            release_tool.trusted(WORK)

    def test_upgrade_cache_is_atomic(self):
        path = WORK / "release.json"
        marker = signed_release_value()
        now = datetime.datetime(2026, 8, 16, 20, tzinfo=datetime.timezone.utc)
        release_tool.write(path, marker)
        self.assertEqual(release_tool.read(path, fresh=True, now=now), marker)
        self.assertEqual(os.stat(path).st_mode & 0o777, 0o600)
        self.assertEqual(list(WORK.glob("*.staged")), [])

    def test_marker_origin_behind(self):
        now = datetime.datetime.now(datetime.timezone.utc)
        cached = {**release_value(), "issued_at": (now - datetime.timedelta(hours=1)).isoformat(),
                  "expires_at": (now + datetime.timedelta(hours=1)).isoformat()}
        with mock.patch.object(release_tool, "cache_path", return_value=WORK / "release"), \
                mock.patch.object(release_tool, "read", return_value=cached), \
                mock.patch.object(release_tool, "fetch", return_value={**cached, "sequence": 1}), \
                mock.patch.object(release_tool, "write") as write:
            self.assertEqual(release_tool.trusted(WORK), (cached, "cache"))
        write.assert_not_called()

    def test_marker_non_git(self):
        with mock.patch.object(release_tool.subprocess, "run", side_effect=FileNotFoundError), \
                mock.patch.object(Path, "exists", return_value = False):
            self.assertEqual(release_tool.cache_path(WORK), WORK / "runtime_data/release/latest.json")

    def test_marker_git_failure(self):
        root = WORK / "marker_git"
        root.mkdir()
        (root / ".git").mkdir()
        for error in (FileNotFoundError(), subprocess.CalledProcessError(128, ["git"])):
            with mock.patch.object(release_tool.subprocess, "run", side_effect = error):
                with self.assertRaisesRegex(ValidatorError, "cannot locate signed release cache"):
                    release_tool.cache_path(root)

    def test_faults_saved_head(self):
        old = ("vote_record_unreadable", WORK / ("00000000000000000040_00000000_" + "a" * 64 + ".vote"))
        current = ("vote_record_unreadable", WORK / ("00000000000000000041_00000000_" + "b" * 64 + ".vote"))
        with mock.patch.object(upgrade_tool, "load_head", return_value = {"epoch": 41}), \
                mock.patch.object(upgrade_tool, "inspect_pending", return_value = []), \
                mock.patch.object(upgrade_tool, "inspect_votes", return_value = [old, current]):
            self.assertEqual(upgrade_tool.durable_faults(WORK), [current])
        with mock.patch.object(upgrade_tool, "load_head", side_effect = ValidatorError("invalid head")), \
                mock.patch.object(upgrade_tool, "inspect_pending", return_value = []), \
                mock.patch.object(upgrade_tool, "inspect_votes", return_value = [old, current]):
            self.assertEqual(upgrade_tool.durable_faults(WORK), [old, current])

    def test_marker_repair(self):
        path = WORK / "broken-marker.json"
        path.write_text("broken", encoding="utf-8")
        with mock.patch.object(release_tool, "cache_path", return_value=path), \
                mock.patch.object(release_tool, "fetch", return_value=release_value()) as fetch:
            with self.assertRaisesRegex(ValidatorError, "--repair-cache"):
                release_tool.trusted(WORK)
            fetch.assert_not_called()
            value, source = release_tool.trusted(WORK, repair=True)
        self.assertEqual(value, release_value())
        self.assertEqual(source, "origin_recovered")
        saved = list(WORK.glob(".broken-marker.json.invalid.*.staged"))
        self.assertEqual(len(saved), 1)
        self.assertEqual(saved[0].read_text(encoding="utf-8"), "broken")

    def test_marker_reason(self):
        with mock.patch.object(release_tool, "cache_path", return_value = WORK / "release"), \
                mock.patch.object(release_tool, "read", side_effect = ValidatorError("signature differs")), \
                mock.patch.object(release_tool, "fetch") as fetch:
            with self.assertRaisesRegex(ValidatorError, "signature differs"):
                release_tool.trusted(WORK)
            fetch.assert_not_called()

    def test_marker_repair_signature(self):
        path = WORK / "broken-marker.json"
        path.write_text("broken", encoding="utf-8")
        with mock.patch.object(release_tool, "cache_path", return_value=path), \
                mock.patch.object(release_tool, "fetch", side_effect=ValidatorError("signature rejected")):
            with self.assertRaisesRegex(ValidatorError, "signature rejected"):
                release_tool.trusted(WORK, repair=True)
        self.assertEqual(path.read_text(encoding="utf-8"), "broken")

    def test_marker_field_types(self):
        now = datetime.datetime(2026, 8, 16, 20, tzinfo = datetime.timezone.utc)
        marker = signed_release_value()
        for field in ("action", "notice_code"):
            for invalid in ([], {}, None, 1):
                with self.subTest(field = field, invalid = invalid):
                    value = {**marker, field: invalid}
                    with self.assertRaisesRegex(ValidatorError, "is invalid"):
                        release_tool.decode(json.dumps(value).encode(), now = now)

    def test_marker_type_repair(self):
        path = WORK / "broken-marker.json"
        for field in ("action", "notice_code"):
            raw = json.dumps({**signed_release_value(), field: []})
            path.write_text(raw, encoding = "utf-8")
            with self.subTest(field = field), \
                    mock.patch.object(release_tool, "cache_path", return_value = path), \
                    mock.patch.object(release_tool, "fetch", return_value = release_value()) as fetch:
                with self.assertRaisesRegex(ValidatorError, "--repair-cache"):
                    release_tool.trusted(WORK)
                fetch.assert_not_called()
                value, source = release_tool.trusted(WORK, repair = True)
            self.assertEqual(value, release_value())
            self.assertEqual(source, "origin_recovered")
            self.assertTrue(any(saved.read_text(encoding = "utf-8") == raw
                for saved in WORK.glob(".broken-marker.json.invalid.*.staged")))

    def test_durable_scope(self):
        old = ("vote_record_unreadable", Path("00000000000000000040_00000000_" + "a" * 64 + ".vote"))
        current = ("vote_record_unreadable", Path("00000000000000000041_00000000_" + "a" * 64 + ".vote"))
        wal = ("wal_store_unreadable", Path("wal"), "invalid")
        with mock.patch.object(upgrade_tool, "inspect_pending", return_value=[wal]), \
                mock.patch.object(upgrade_tool, "inspect_votes", return_value=[old, current]):
            self.assertEqual(upgrade_tool.durable_faults(WORK, 41), [wal, current])
            self.assertEqual(upgrade_tool.durable_faults(WORK), [wal, old, current])

    def test_built_identity(self):
        folder = WORK / "_build/default/bin"
        folder.mkdir(parents=True)
        values = {}
        for name, path_key, hash_key in (
            ("octra_node.exe", "OCTRA_OPERATOR_BINARY", "OCTRA_BINARY_HASH"),
            ("octra_pvac_worker.exe", "OCTRA_PVAC_VERIFY_WORKER", "OCTRA_PVAC_VERIFY_WORKER_HASH"),
            ("octra_state_sync_client.exe", "OCTRA_OPERATOR_SYNC_BINARY", "OCTRA_OPERATOR_SYNC_BINARY_HASH"),
        ):
            path = folder / name
            path.write_bytes(name.encode())
            values[path_key] = str(path)
            values[hash_key] = hashlib.sha256(name.encode()).hexdigest()
        upgrade_tool.check_built(WORK, values)
        wrong = WORK / "different.exe"
        wrong.write_bytes(b"different")
        with self.assertRaisesRegex(ValidatorError, "differs from selected runtime"):
            upgrade_tool.check_built(WORK, {**values, "OCTRA_OPERATOR_BINARY": str(wrong)})

    def test_upgrade_cache_link(self):
        target = WORK / "target.json"
        target.write_text("{}\n", encoding="utf-8")
        path = WORK / "release.json"
        path.symlink_to(target)
        with self.assertRaisesRegex(ValidatorError, "unreadable"):
            release_tool.read(path, fresh=False)

    def test_upgrade_remote_check(self):
        (WORK / ".git").mkdir()
        head = "a" * 40

        def output(command, **_):
            if command[1:3] == ["rev-parse", "HEAD"]:
                return head
            if command[1] == "symbolic-ref":
                return "main"
            if command[-1] == "branch.main.remote":
                return "origin"
            if command[-1] == "branch.main.merge":
                return "refs/heads/main"
            if command[1] == "ls-remote":
                return head + "\trefs/heads/main"
            self.fail(f"unexpected command: {command}")

        with mock.patch.object(upgrade_tool, "capture", side_effect=output) as capture_git:
            state = upgrade_tool.git_release(WORK)

        self.assertEqual(state["repo_head"], head)
        self.assertEqual(state["upstream_head"], head)
        self.assertEqual(state["upstream"], "origin:refs/heads/main")
        self.assertFalse(any(call.args[0][1] == "fetch" for call in capture_git.call_args_list))

    def test_upgrade_detached_check(self):
        (WORK / ".git").mkdir()
        head = "a" * 40
        latest = "b" * 40

        def output(command, **_):
            if command[1:3] == ["rev-parse", "HEAD"]:
                return head
            if command[1] == "symbolic-ref":
                raise subprocess.CalledProcessError(1, command)
            if command[1] == "remote":
                return "backup\norigin"
            if command[1] == "ls-remote":
                return latest + "\trefs/heads/main"
            self.fail(f"unexpected command: {command}")

        with mock.patch.object(upgrade_tool, "capture", side_effect=output) as capture_git:
            state = upgrade_tool.git_release(WORK)

        self.assertEqual(state["repo_head"], head)
        self.assertEqual(state["upstream_head"], latest)
        self.assertEqual(state["upstream"], "origin:refs/heads/main")
        self.assertFalse(any(call.args[0][1] == "fetch" for call in capture_git.call_args_list))

    def test_upgrade_target(self):
        public = "a" * 40
        source = "b" * 40
        (WORK / "SOURCE_COMMIT").write_text(source + "\n", encoding="utf-8")

        def output(command, **_):
            if command[1:3] == ["status", "--porcelain"]:
                return ""
            if command[1] == "symbolic-ref":
                return "main"
            if command[-1] == "branch.main.remote":
                return "origin"
            if command[-1] == "branch.main.merge":
                return "refs/heads/main"
            if command[1:3] == ["rev-parse", "FETCH_HEAD"]:
                return public
            if command[1:3] == ["rev-parse", "HEAD"]:
                return public
            self.fail(f"unexpected command: {command}")

        with mock.patch.object(upgrade_tool, "capture", side_effect=output), mock.patch.object(
            upgrade_tool, "call"
        ) as run:
            self.assertEqual(
                upgrade_tool.git_update(WORK, public, source),
                (public, source, False),
            )

        self.assertEqual(
            run.call_args_list,
            [
                mock.call(
                    ["git", "fetch", "--no-tags", "origin", "refs/heads/main"],
                    cwd=WORK,
                    timeout=120,
                ),
                mock.call(["git", "merge", "--ff-only", public], cwd=WORK),
            ],
        )

    def test_upgrade_detached_head(self):
        public = "a" * 40
        source = "b" * 40
        heads = iter(["c" * 40, public])
        (WORK / "SOURCE_COMMIT").write_text(source + "\n", encoding="utf-8")

        def output(command, **_):
            if command[1:3] == ["status", "--porcelain"]:
                return ""
            if command[1] == "symbolic-ref":
                raise subprocess.CalledProcessError(1, command)
            if command[1] == "remote":
                return "backup\norigin"
            if command[1:3] == ["rev-parse", "FETCH_HEAD"]:
                return public
            if command[1:3] == ["rev-parse", "HEAD"]:
                return next(heads)
            self.fail(f"unexpected command: {command}")

        with mock.patch.object(upgrade_tool, "capture", side_effect=output), mock.patch.object(
            upgrade_tool, "call"
        ) as run:
            self.assertEqual(
                upgrade_tool.git_update(WORK, public, source),
                (public, source, True),
            )

        self.assertEqual(
            run.call_args_list,
            [
                mock.call(
                    ["git", "fetch", "--no-tags", "origin", "refs/heads/main"],
                    cwd=WORK,
                    timeout=120,
                ),
                mock.call(["git", "merge", "--ff-only", public], cwd=WORK),
            ],
        )

    def test_upgrade_records(self):
        wal = WORK / "wal"
        votes = WORK / "vote_log"
        wal.mkdir()
        votes.mkdir()
        pending = wal / "0000000041_0003.pending"
        pending.write_bytes(b"")
        vote = votes / ("00000000000000000041_00000003_" + "a" * 64 + ".vote")
        vote.write_bytes(b"")
        self.assertEqual(inspect_pending(WORK)[0][0], "pending_store_unreadable")
        self.assertEqual(inspect_votes(WORK)[0][0], "vote_record_unreadable")
        self.assertTrue(pending.is_file())
        self.assertTrue(vote.is_file())

    def test_vote_rotation(self):
        votes = WORK / "vote_log"
        votes.mkdir()
        vote = votes / ("00000000000000000041_00000003_" + "a" * 64 + ".vote")
        vote.write_bytes(b"vote")
        original = Path.lstat

        def rotated(path):
            if path == vote:
                raise FileNotFoundError(str(path))
            return original(path)

        with mock.patch.object(Path, "lstat", rotated):
            self.assertEqual(inspect_votes(WORK), [])

    def test_wal_rotation(self):
        wal = WORK / "wal"
        wal.mkdir()
        record = wal / "0000000041.wal"
        record.write_text("record", encoding = "utf-8")
        original = Path.read_text

        def rotated(path, *args, **kwargs):
            if path == record:
                raise FileNotFoundError(str(path))
            return original(path, *args, **kwargs)

        with mock.patch.object(Path, "read_text", rotated):
            self.assertEqual(inspect_pending(WORK), [])
        self.assertEqual(inspect_pending(WORK)[0][0], "wal_store_unreadable")

    def test_upgrade_role(self):
        common = {
            "process": "online",
            "rpc": "ready",
            "binary_match": True,
            "source_match": True,
            "runtime_match": True,
            "head_epoch": 41,
            "peer_epoch": 41,
            "lag": 0,
            "validator_member": True,
            "voting": True,
            "voting_reason": None,
        }
        self.assertTrue(ready("validator", common))
        self.assertFalse(ready("observer", common))
        observer = {
            **common,
            "validator_member": False,
            "voting": False,
            "voting_reason": "role",
        }
        self.assertTrue(ready("observer", observer))
        self.assertFalse(ready("validator", observer))
        self.assertFalse(ready("observer", {**observer, "binary_match": False}))

    def test_upgrade_join(self):
        state = {
            "process": "online", "rpc": "ready", "binary_match": True,
            "source_match": True, "runtime_match": True, "head_epoch": 41,
            "peer_epoch": 41, "lag": 0, "validator_member": False,
            "voting": True, "voting_reason": None,
        }
        self.assertTrue(upgrade_tool.join_pending("validator", state))
        self.assertFalse(ready("validator", state))
        for field, value in (
            ("process", "offline"), ("rpc", "unavailable"),
            ("binary_match", False), ("source_match", False),
            ("runtime_match", False), ("lag", 2), ("lag", None),
            ("validator_member", True), ("validator_member", None),
        ):
            self.assertFalse(upgrade_tool.join_pending("validator", {**state, field: value}))
        self.assertFalse(upgrade_tool.join_pending("observer", state))
        for reason in ("role", "vote_log_bootstrap", "vote_log_corrupt", None):
            self.assertFalse(upgrade_tool.join_pending("validator", {
                **state, "voting": False, "voting_reason": reason,
            }))
        self.assertTrue(upgrade_tool.join_pending("validator", {
            **state, "voting": False, "voting_reason": "not_ready",
        }))
        pending = {**state, "voting": False, "voting_reason": "not_member"}
        self.assertTrue(upgrade_tool.join_pending("validator", pending))
        self.assertFalse(ready("validator", pending))
        self.assertFalse(upgrade_tool.join_pending("observer", pending))

    def test_upgrade_resume(self):
        worker = WORK / "worker"
        worker.write_bytes(b"worker")
        values = {
            "OCTRA_DATA_DIR": str(WORK / "data"),
            "OCTRA_OPERATOR_BINARY": str(WORK / "node"),
            "OCTRA_OPERATOR_ROLE": "validator",
            "OCTRA_CHAIN_ID": "octra-devnet-9871-cluster",
            "OCTRA_PVAC_VERIFY_WORKER": str(worker),
            "OCTRA_PVAC_VERIFY_WORKER_HASH": hashlib.sha256(b"worker").hexdigest(),
        }
        supervisor = {"kind": "pm2", "pid": 41, "config": WORK / "node.env"}
        args = mock.Mock(sudo=False, public_commit="a" * 40, source_commit="b" * 40)
        state = {
            "process": "online", "rpc": "ready", "binary_match": True,
            "source_match": True, "runtime_match": True, "head_epoch": 41,
            "peer_epoch": 41, "lag": 0, "validator_member": False,
            "voting": True, "voting_reason": None,
        }
        with mock.patch.object(upgrade_tool, "preflight"), mock.patch.object(
            upgrade_tool, "view", return_value=state
        ), mock.patch.object(upgrade_tool, "verify_unit"), mock.patch.object(
            upgrade_tool, "git_update", return_value=("a" * 40, "b" * 40, False)
        ), mock.patch.object(upgrade_tool, "verify_release_tree"), mock.patch.object(
            upgrade_tool, "release_sync_values", return_value=values
        ), mock.patch.object(upgrade_tool, "sync_head", return_value=None), mock.patch.object(
            upgrade_tool, "read_need", return_value=None
        ), mock.patch.object(upgrade_tool, "inspect_pending", return_value=[]), mock.patch.object(
            upgrade_tool, "inspect_votes", return_value=[]
        ), mock.patch.object(upgrade_tool, "wait_node", return_value=0) as wait, mock.patch.object(
            upgrade_tool, "call"
        ) as command, mock.patch.object(upgrade_tool, "stop") as stop:
            self.assertEqual(upgrade_tool.apply(WORK, supervisor, values, args, release_value()), 0)
            wait.assert_called_once()
            command.assert_not_called()
            stop.assert_not_called()
            with mock.patch.object(upgrade_tool, "inspect_pending", return_value=[("pending_bad", "path")]):
                with self.assertRaisesRegex(ValidatorError, "durable record"):
                    upgrade_tool.apply(WORK, supervisor, values, args, release_value())
            self.assertEqual(wait.call_count, 1)

    def test_upgrade_sync_plan(self):
        values = {
            "OCTRA_CHAIN_ID": "octra-devnet-9871-cluster",
            "OCTRA_CATCHUP_MAX_LAG": "5000",
        }
        state = {
            "process": "online",
            "rpc": "ready",
            "head_epoch": 100,
        }
        self.assertIsNone(sync_plan(values, state, 4196))
        self.assertEqual(
            sync_plan(values, state, 4197),
            make_need("octra-devnet-9871-cluster", "range", 101, 100, 4197),
        )
        self.assertIsNone(sync_plan(values, {**state, "rpc": "unavailable"}, 5101))

    def test_upgrade_head_limit(self):
        payload = json.dumps({
            "version": "octra-state-sync",
            "mode": "live_head",
            "current_epoch": 42,
            "head_epoch": 41,
            "snapshot_epoch": 40,
        }).encode("utf-8")
        certificate = json.dumps({
            "version": "octra-state-sync",
            "checkpoint": {"epoch": "40"},
            "manifest": {"files": [{"path": "ready_roots", "size": "1"}]},
        }).encode("utf-8")
        first = mock.MagicMock()
        first.__enter__.return_value.read.return_value = payload
        second = mock.MagicMock()
        second.__enter__.return_value.read.return_value = certificate
        with mock.patch.object(
            sync_tip.http,
            "open",
            side_effect=[first, second],
        ) as opened:
            self.assertEqual(
                sync_tip.sync_epoch("https://seed.example"),
                {"head": 41, "snapshot": 40, "latest": 40, "status": "ready",
                    "advertised_status": "unknown", "source": "https://seed.example", "reason": None},
            )
        self.assertEqual(len(opened.call_args_list), 2)
        for item in opened.call_args_list:
            request = item.args[0]
            self.assertEqual(request.get_header("Accept"), "application/json")
            self.assertEqual(request.get_header("User-agent"), "octra-upgrade/1")
        first.__enter__.return_value.read.return_value = b"x" * 65_537
        with mock.patch.object(sync_tip.http, "open", return_value = first):
            with self.assertRaisesRegex(ValidatorError, "byte limit"):
                sync_tip.sync_epoch("https://seed.example")

    def test_upgrade_snapshot_epoch(self):
        head = json.dumps({
            "version": "octra-state-sync",
            "mode": "live_head",
            "current_epoch": 42,
            "head_epoch": 41,
        }).encode("utf-8")
        certificate = json.dumps({
            "version": "octra-state-sync",
            "checkpoint": {"epoch": "39"},
            "manifest": {"files": [{"path": "ready_roots", "size": "1"}]},
        }).encode("utf-8")
        first = mock.MagicMock()
        first.__enter__.return_value.read.return_value = head
        second = mock.MagicMock()
        second.__enter__.return_value.read.return_value = certificate
        with mock.patch.object(
            sync_tip.http,
            "open",
            side_effect=[first, second],
        ):
            self.assertEqual(
                sync_tip.sync_epoch("https://seed.example"),
                {"head": 41, "snapshot": 39, "latest": None, "status": "ready",
                    "advertised_status": "unknown", "source": "https://seed.example", "reason": None},
            )

    def test_upgrade_root_window(self):
        head = json.dumps({
            "version": "octra-state-sync",
            "mode": "live_head",
            "current_epoch": 42,
            "head_epoch": 41,
            "snapshot_epoch": 40,
        }).encode("utf-8")
        certificate = json.dumps({
            "version": "octra-state-sync",
            "checkpoint": {"epoch": "40"},
            "manifest": {"files": []},
        }).encode("utf-8")
        first = mock.MagicMock()
        first.__enter__.return_value.read.return_value = head
        second = mock.MagicMock()
        second.__enter__.return_value.read.return_value = certificate
        with mock.patch.object(
            sync_tip.http,
            "open",
            side_effect=[first, second],
        ):
            self.assertEqual(sync_tip.sync_epoch("https://seed.example"),
                {"head": 41, "snapshot": None, "latest": 40, "status": "unavailable",
                    "advertised_status": "unknown", "source": "https://seed.example",
                    "reason": "state sync root window is unavailable"})

    def test_upgrade_epoch_unsigned(self):
        head = json.dumps({
            "version": "octra-state-sync",
            "mode": "live_head",
            "current_epoch": 42,
            "head_epoch": 41,
            "snapshot_epoch": 40,
        }).encode("utf-8")
        certificate = json.dumps({
            "version": "octra-state-sync",
            "checkpoint": {"epoch": "39"},
            "manifest": {"files": [{"path": "ready_roots", "size": "1"}]},
        }).encode("utf-8")
        first = mock.MagicMock()
        first.__enter__.return_value.read.return_value = head
        second = mock.MagicMock()
        second.__enter__.return_value.read.return_value = certificate
        with mock.patch.object(
            sync_tip.http,
            "open",
            side_effect=[first, second],
        ):
            self.assertEqual(sync_tip.sync_epoch("https://seed.example"),
                {"head": 41, "snapshot": None, "latest": 40, "status": "unavailable",
                    "advertised_status": "unknown", "source": "https://seed.example",
                    "reason": "state sync certificate epoch differs"})

    def test_upgrade_snapshot_wait(self):
        values = {"OCTRA_STATE_SYNC_SOURCES": "https://a.example,https://b.example"}
        need = make_need("octra-test", "root", 101, 100, None)
        with mock.patch.object(
            upgrade_tool,
            "sync_head",
            side_effect=[
                {"head": 200, "snapshot": 100},
                {"head": 201, "snapshot": 150},
            ],
        ), mock.patch.object(upgrade_tool.time, "sleep"):
            self.assertEqual(
                upgrade_tool.sync_wait(values, need, 10.0, 0.1),
                {"head": 201, "snapshot": 150, "required": 101},
            )

    def test_upgrade_snapshot_missing(self):
        values = {"OCTRA_STATE_SYNC_SOURCES": "https://seed.example"}
        need = make_need("octra-test", "root", 101, 100, None)
        with mock.patch.object(
            upgrade_tool, "sync_head", return_value=None
        ), mock.patch.object(
            upgrade_tool.time, "monotonic", side_effect=[0.0, 0.0]
        ):
            with self.assertRaisesRegex(ValidatorError, "head = unknown.*snapshot_status = unavailable"):
                upgrade_tool.sync_wait(values, need, 0.0, 0.1)

    def test_wait_independent(self):
        need = make_need("octra-test", "root", 101, 100, None)
        for epoch in [need.epoch, need.epoch + 1]:
            with self.subTest(epoch = epoch), mock.patch.object(upgrade_tool, "sync_head",
                    return_value = {"head": None, "snapshot": epoch}), \
                    mock.patch.object(upgrade_tool.time, "sleep") as sleep:
                self.assertEqual(upgrade_tool.sync_wait({}, need, 0.0, 0.1),
                    {"head": None, "snapshot": epoch, "required": need.epoch})
                sleep.assert_not_called()

    def test_wait_route_config(self):
        need = make_need("octra-test", "root", 101, 100, None)
        values = {"OCTRA_STATE_SYNC_SOURCES": "https://a.example", "OCTRA_JOIN_RPC": "https://a.example"}
        row = {"head": 1000000, "snapshot": None, "latest": None,
            "status": "unavailable", "advertised_status": "unknown",
            "source": "https://a.example", "reason": None}
        with mock.patch.object(sync_tip, "native_tip", return_value = None), \
                mock.patch.object(sync_tip, "sync_epoch", return_value = row) as read, \
                mock.patch.object(upgrade_tool.time, "sleep") as sleep:
            with self.assertRaisesRegex(ValidatorError, "required = 101.*snapshot_status = unavailable"):
                upgrade_tool.sync_wait(values, need, 0.0, 1.0)
            read.assert_called_once_with("https://a.example", manifest=True)
            sleep.assert_not_called()

    def test_upgrade_saved_floor(self):
        values = {"OCTRA_STATE_SYNC_SOURCES": "https://seed.example"}
        for cause in ("root", "conflict"):
            need = make_need("octra-test", cause, 101, 100, None)
            with mock.patch.object(upgrade_tool, "sync_head", side_effect = [
                {"head": 5000, "snapshot": 1000},
                {"head": 5000, "snapshot": 4904},
            ]), mock.patch.object(upgrade_tool.time, "sleep") as wait:
                self.assertEqual(upgrade_tool.sync_wait(values, need, 10.0, 0.1, min_epoch = 4904),
                    {"head": 5000, "snapshot": 4904, "required": 4904})
                wait.assert_called_once()

    def test_upgrade_snapshot_old(self):
        values = {"OCTRA_STATE_SYNC_SOURCES": "https://seed.example"}
        need = make_need("octra-test", "root", 101, 100, None)
        with mock.patch.object(
            upgrade_tool,
            "sync_head",
            return_value={"head": 110, "snapshot": 100},
        ), mock.patch.object(
            upgrade_tool.time, "monotonic", side_effect=[0.0, 0.0]
        ):
            with self.assertRaisesRegex(ValidatorError, "snapshot_status = below_minimum"):
                upgrade_tool.sync_wait(values, need, 0.0, 0.1)

    def test_upgrade_snapshot_future(self):
        values = {
            "OCTRA_CATCHUP_MAX_LAG": "5000",
            "OCTRA_STATE_SYNC_SOURCES": "https://a.example,https://b.example",
        }
        need = make_need("octra-test", "range", 1337042, 1337041, 1344077)
        with mock.patch.object(
            upgrade_tool,
            "sync_head",
            side_effect=[
                {"head": 1344077, "snapshot": 1337040},
                {"head": 1344077, "snapshot": 1342801},
            ],
        ), mock.patch.object(upgrade_tool.time, "sleep"):
            self.assertEqual(
                upgrade_tool.sync_wait(values, need, 10.0, 0.1),
                {
                    "head": 1344077,
                    "snapshot": 1342801,
                    "required": 1341077,
                },
            )

    def test_upgrade_peer_head(self):
        self.assertIsNone(
            sync_target(
                {"peer_epoch": 1344077},
                {"head": 1342979, "snapshot": 1342801},
            )
        )

    def test_upgrade_recovery_status(self):
        state = {
            "process": "online",
            "rpc": "ready",
            "binary_match": True,
            "source_match": True,
            "runtime_match": True,
            "head_epoch": 41,
            "peer_epoch": None,
            "lag": None,
            "validator_member": True,
            "voting": True,
            "voting_reason": None,
        }
        self.assertTrue(recovery_installed("validator", state, release_value()))
        self.assertEqual(
            deadline_result("validator", state, release_value()),
            ("installed", "peer_head_unavailable", "leave_running", 0),
        )
        self.assertFalse(
            recovery_installed(
                "validator",
                state,
                release_value(notice="routine_update"),
            )
        )
        self.assertFalse(recovery_installed("validator", {**state, "voting": False}, release_value()))
        self.assertEqual(
            deadline_result(
                "validator",
                {**state, "voting": False},
                release_value(),
            ),
            ("pending", "health_deadline", "do_not_restart", 2),
        )

    def test_upgrade_floor_round(self):
        state = {
            "process": "online",
            "rpc": "ready",
            "head_epoch": 41,
            "peer_epoch": 41,
            "lag": 0,
            "voting": False,
            "voting_reason": "vote_log_bootstrap",
            "round_epoch": 42,
            "round": 7,
        }
        self.assertEqual(upgrade_tool.floor_target(state), (41, 7))
        self.assertIsNone(upgrade_tool.floor_target({**state, "lag": 1}))
        self.assertIsNone(
            upgrade_tool.floor_target({**state, "round_epoch": 43})
        )
        self.assertIsNone(
            upgrade_tool.floor_target({**state, "voting_reason": "vote_log_corrupt"})
        )

    def test_upgrade_floor_stop(self):
        events = []
        config = WORK / "node.env"
        data = WORK / "data"
        values = {
            "OCTRA_DATA_DIR": str(data),
            "OCTRA_CHAIN_ID": "octra-devnet-test",
        }
        supervisor = {
            "kind": "systemd",
            "scope": "system",
            "name": "octra-node.service",
            "pid": 42,
            "config": config,
        }
        args = mock.Mock(sudo=True, wait_seconds=10.0, interval=0.1)
        address, public_key = identity()
        wallet = {"address": address, "pub": public_key}

        def floor(*_, **kwargs):
            events.append("check" if kwargs.get("check") else "write")

        with mock.patch.object(
            upgrade_tool, "load_wallet", return_value=wallet
        ), mock.patch.object(
            upgrade_tool, "place_floor", side_effect=floor
        ), mock.patch.object(
            upgrade_tool, "stop", side_effect=lambda *_: events.append("stop")
        ), mock.patch.object(
            upgrade_tool, "data_pids", return_value=[]
        ), mock.patch.object(
            upgrade_tool, "start", side_effect=lambda *_: events.append("start")
        ):
            upgrade_tool.install_floor(
                WORK,
                supervisor,
                values,
                args,
                supervisor,
                (41, 8),
            )

        self.assertEqual(events, ["check", "stop", "write", "start"])

    def test_upgrade_floor_check(self):
        config = WORK / "node.env"
        values = {
            "OCTRA_DATA_DIR": str(WORK / "data"),
            "OCTRA_CHAIN_ID": "octra-devnet-test",
        }
        supervisor = {
            "kind": "pm2",
            "scope": "user",
            "name": "octra-test",
            "pid": 42,
            "config": config,
        }
        args = mock.Mock(sudo=False, wait_seconds=10.0, interval=0.1)
        with mock.patch.object(
            upgrade_tool,
            "load_wallet",
            return_value={"address": identity()[0], "pub": identity()[1]},
        ), mock.patch.object(
            upgrade_tool, "place_floor", side_effect=ValidatorError("unsafe")
        ), mock.patch.object(upgrade_tool, "stop") as stop_node:
            with self.assertRaisesRegex(ValidatorError, "unsafe"):
                upgrade_tool.install_floor(
                    WORK,
                    supervisor,
                    values,
                    args,
                    supervisor,
                    (41, 8),
                )
        stop_node.assert_not_called()

    def test_upgrade_floor_write(self):
        config = WORK / "node.env"
        values = {
            "OCTRA_DATA_DIR": str(WORK / "data"),
            "OCTRA_CHAIN_ID": "octra-devnet-test",
        }
        supervisor = {
            "kind": "pm2",
            "scope": "user",
            "name": "octra-test",
            "pid": 42,
            "config": config,
        }
        args = mock.Mock(sudo=False, wait_seconds=10.0, interval=0.1)
        address, public_key = identity()
        calls = []

        def floor(*_, **kwargs):
            if kwargs.get("check"):
                return
            raise ValidatorError("write failed")

        with mock.patch.object(
            upgrade_tool,
            "load_wallet",
            return_value={"address": address, "pub": public_key},
        ), mock.patch.object(
            upgrade_tool, "place_floor", side_effect=floor
        ), mock.patch.object(
            upgrade_tool, "stop"
        ), mock.patch.object(
            upgrade_tool, "data_pids", return_value=[]
        ), mock.patch.object(
            upgrade_tool, "start", side_effect=lambda *_: calls.append("start")
        ):
            with self.assertRaisesRegex(ValidatorError, "write failed"):
                upgrade_tool.install_floor(
                    WORK,
                    supervisor,
                    values,
                    args,
                    supervisor,
                    (41, 8),
                )
        self.assertEqual(calls, ["start"])

    def test_upgrade_floor_owner(self):
        config = WORK / "node.env"
        values = {
            "OCTRA_DATA_DIR": str(WORK / "data"),
            "OCTRA_CHAIN_ID": "octra-devnet-test",
        }
        supervisor = {
            "kind": "systemd",
            "scope": "system",
            "name": "octra-node.service",
            "pid": 42,
            "config": config,
        }
        args = mock.Mock(sudo=True)
        address, public_key = identity()
        calls = []
        with mock.patch.object(
            upgrade_tool,
            "load_wallet",
            return_value={"address": address, "pub": public_key},
        ), mock.patch.object(
            upgrade_tool, "place_floor"
        ), mock.patch.object(
            upgrade_tool, "stop"
        ), mock.patch.object(
            upgrade_tool, "data_pids", return_value=[71]
        ), mock.patch.object(
            upgrade_tool, "start", side_effect=lambda *_: calls.append("start")
        ):
            with self.assertRaisesRegex(ValidatorError, "active after stop: 71"):
                upgrade_tool.install_floor(
                    WORK,
                    supervisor,
                    values,
                    args,
                    supervisor,
                    (41, 8),
                )
        self.assertEqual(calls, [])

    def test_upgrade_stop_owners(self):
        values = {
            "OCTRA_DATA_DIR": str(WORK),
            "OCTRA_OPERATOR_BINARY": str(WORK / "octra_node.exe"),
            "OCTRA_CHAIN_ID": "octra-devnet-test",
        }
        supervisor = {"kind": "pm2", "pid": 0, "config": WORK / "node.env"}
        read_state = mock.Mock()
        restore = mock.Mock()
        start = mock.Mock()
        stop = mock.Mock()
        with mock.patch.multiple(
            upgrade_tool,
            release_target=mock.Mock(return_value=("a" * 40, "b" * 40)),
            preflight=mock.Mock(),
            check_built=mock.Mock(),
            verify_unit=mock.Mock(return_value=None),
            git_update=mock.Mock(return_value=("a" * 40, "b" * 40, False)),
            verify_release_tree=mock.Mock(),
            release_sync_values=mock.Mock(return_value=values),
            sync_head=mock.Mock(return_value=None),
            sync_plan=mock.Mock(return_value=None),
            read_need=mock.Mock(return_value=None),
            call=mock.Mock(),
            parse_env=mock.Mock(return_value=values),
            inspect_pending=mock.Mock(return_value=[]),
            inspect_votes=mock.Mock(return_value=[]),
            stop=stop,
            data_pids=mock.Mock(return_value=[18]),
            disk_state=read_state,
            restore_cycle=restore,
            start=start,
        ):
            with self.assertRaisesRegex(ValidatorError, "active after stop: 18"):
                upgrade_tool.apply(WORK, supervisor, values, mock.Mock(sudo=False), release_value())
        stop.assert_called_once()
        read_state.assert_not_called()
        restore.assert_not_called()
        start.assert_not_called()

    def test_upgrade_hash_pins(self):
        release = release_value()
        values = {"OCTRA_CHAIN_ID": release["chain_id"]}
        args = mock.Mock(public_commit=None, source_commit=None)
        self.assertEqual(
            upgrade_tool.release_target(release, args, values),
            (release["public_commit"], release["source_commit"]),
        )
        args.public_commit = "f" * 40
        with self.assertRaisesRegex(ValidatorError, "does not match the signed release"):
            upgrade_tool.release_target(release, args, values)

    def test_upgrade_tree(self):
        network = WORK / "config/network.env"
        network.parent.mkdir()
        network.write_text("OCTRA_CHAIN_ID=octra-devnet-9871-cluster\n", encoding="utf-8")
        source = "b" * 40
        (WORK / "SOURCE_COMMIT").write_text(source + "\n", encoding="utf-8")
        release = {
            **release_value(source=source),
            "network_sha256": hashlib.sha256(network.read_bytes()).hexdigest(),
        }
        upgrade_tool.verify_release_tree(WORK, release)
        network.write_text("OCTRA_CHAIN_ID=wrong\n", encoding="utf-8")
        with self.assertRaisesRegex(ValidatorError, "network configuration"):
            upgrade_tool.verify_release_tree(WORK, release)

    def test_upgrade_sources(self):
        network = network_values()
        network["OCTRA_STATE_SYNC_SOURCES"] = "https://fresh.example"
        network["OCTRA_JOIN_RPC"] = "https://join-a.example,https://join-b.example"
        network["OCTRA_CATCHUP_MAX_LAG"] = "7000"
        bundle = WORK / "config/network.env"
        bundle.parent.mkdir()
        write_env(bundle, network)
        release = {
            **release_value(),
            "network_sha256": hashlib.sha256(bundle.read_bytes()).hexdigest(),
        }
        local = {
            **network_values(),
            "OCTRA_DATA_DIR": str(WORK / "data"),
            "OCTRA_STATE_SYNC_SOURCES": "https://old.example",
            "OCTRA_JOIN_RPC": "https://join-old.example",
            "OCTRA_CATCHUP_MAX_LAG": "5000",
        }

        selected = upgrade_tool.release_sync_values(WORK, local, release)

        self.assertEqual(
            selected["OCTRA_STATE_SYNC_SOURCES"],
            "https://fresh.example",
        )
        self.assertEqual(
            selected["OCTRA_JOIN_RPC"],
            "https://join-a.example,https://join-b.example",
        )
        self.assertEqual(selected["OCTRA_CATCHUP_MAX_LAG"], "7000")
        self.assertEqual(selected["OCTRA_DATA_DIR"], str(WORK / "data"))

    def test_upgrade_wait_order(self):
        events = []
        values = {
            "OCTRA_DATA_DIR": str(WORK / "data"),
            "OCTRA_OPERATOR_BINARY": str(WORK / "build/octra_node.exe"),
            "OCTRA_OPERATOR_ROLE": "validator",
            "OCTRA_CHAIN_ID": "octra-devnet-9871-cluster",
        }
        supervisor = {
            "kind": "pm2",
            "scope": "user",
            "name": "octra-test",
            "pid": 41,
            "active": True,
            "state": "online",
            "config": WORK / "node.env",
        }
        args = mock.Mock(
            sudo=False,
            public_commit="a" * 40,
            source_commit="b" * 40,
            wait_seconds=1.0,
            interval=0.01,
        )
        need = make_need("octra-devnet-9871-cluster", "root", 100, 99, None)

        def update(*_):
            events.append("git")
            return "a" * 40, "b" * 40, False

        def verify(*_):
            events.append("tree")

        def select(*_):
            events.append("network")
            return values

        def wait(*_, **options):
            events.append("wait")
            self.assertEqual(options["min_epoch"], expected)
            raise SystemExit(0)

        with mock.patch.object(upgrade_tool, "preflight"), mock.patch.object(
            upgrade_tool, "view", return_value={}
        ), mock.patch.object(
            upgrade_tool, "verify_unit", return_value=None
        ), mock.patch.object(
            upgrade_tool, "git_update", side_effect=update
        ), mock.patch.object(
            upgrade_tool, "verify_release_tree", side_effect=verify
        ), mock.patch.object(
            upgrade_tool, "release_sync_values", side_effect=select
        ), mock.patch.object(
            upgrade_tool, "sync_head", return_value=None
        ), mock.patch.object(
            upgrade_tool, "sync_plan", return_value=None
        ), mock.patch.object(
            upgrade_tool, "read_need", return_value=need
        ), mock.patch.object(
            upgrade_tool, "sync_wait", side_effect=wait
        ), mock.patch.object(
            upgrade_tool, "call"
        ) as run, mock.patch.object(
            upgrade_tool, "stop"
        ) as stop_node:
            for saved, expected in ((None, 0),
                    (make_need(values["OCTRA_CHAIN_ID"], "range", 100, 99, 9000), 6000)):
                with mock.patch.object(upgrade_tool, "remember_plan", return_value = saved):
                    with self.assertRaises(SystemExit):
                        upgrade_tool.apply(WORK, supervisor, values, args, release_value())

        self.assertEqual(events, ["git", "tree", "network", "wait"] * 2)
        run.assert_not_called()
        stop_node.assert_not_called()

    def test_upgrade_build_order(self):
        events = []
        config = WORK / "node.env"
        binary = WORK / "build/octra_node.exe"
        values = {
            "OCTRA_DATA_DIR": str(WORK / "data"),
            "OCTRA_OPERATOR_BINARY": str(binary),
            "OCTRA_OPERATOR_ROLE": "validator",
            "OCTRA_CHAIN_ID": "octra-devnet-9871-cluster",
        }
        supervisor = {
            "kind": "pm2",
            "scope": "user",
            "name": "octra-test",
            "pid": 41,
            "active": True,
            "state": "online",
            "config": config,
        }
        args = mock.Mock(
            sudo=False,
            public_commit="a" * 40,
            source_commit="b" * 40,
            wait_seconds=1.0,
            interval=0.01,
        )
        healthy = {
            "process": "online",
            "rpc": "ready",
            "binary_match": True,
            "source_match": True,
            "runtime_match": True,
            "head_epoch": 41,
            "peer_epoch": 41,
            "lag": 0,
            "validator_member": True,
            "voting": True,
            "voting_reason": None,
        }

        def command(command, **_):
            name = Path(command[1]).name
            if name == "validator_config.py":
                name = "network" if "--adopt-network" in command else "runtime"
            events.append(name)
            return mock.Mock()

        def update(*_):
            events.append("git")
            return "a" * 40, "b" * 40, False

        with mock.patch.object(
            upgrade_tool, "preflight", side_effect=lambda *_, **__: events.append("preflight")
        ), mock.patch.object(
            upgrade_tool, "check_built", side_effect = lambda *_: events.append("built")
        ), mock.patch.object(
            upgrade_tool, "verify_unit", side_effect=lambda *_: events.append("verify")
        ), mock.patch.object(
            upgrade_tool, "git_update", side_effect=update
        ), mock.patch.object(
            upgrade_tool, "verify_release_tree"
        ), mock.patch.object(
            upgrade_tool, "release_sync_values", return_value=values
        ), mock.patch.object(
            upgrade_tool, "call", side_effect=command
        ), mock.patch.object(
            upgrade_tool, "parse_env", return_value=values
        ), mock.patch.object(
            upgrade_tool, "inspect_pending", return_value=[]
        ), mock.patch.object(
            upgrade_tool, "inspect_votes", return_value=[]
        ), mock.patch.object(
            upgrade_tool, "durable_faults", side_effect = lambda *_: events.append("durable") or []
        ), mock.patch.object(
            upgrade_tool, "stop", side_effect=lambda *_: events.append("stop")
        ) as stop_node, mock.patch.object(
            upgrade_tool,
            "disk_state",
            return_value=upgrade_tool.DiskState(
                100, "root", 5, "address", "pubkey", None
            ),
        ), mock.patch.object(
            upgrade_tool,
            "restore_plan",
            side_effect=lambda *_, **__: events.append("recover"),
        ), mock.patch.object(
            upgrade_tool, "start", side_effect=lambda *_: events.append("start")
        ) as start_node, mock.patch.object(
            upgrade_tool, "pm2_entries", return_value=[]
        ), mock.patch.object(
            upgrade_tool, "current", return_value={**supervisor, "pid": 42}
        ), mock.patch.object(
            upgrade_tool, "view", return_value=healthy
        ), mock.patch.object(
            upgrade_tool, "sync_head", return_value=None
        ):
            self.assertEqual(
                upgrade_tool.apply(WORK, supervisor, values, args, release_value()),
                0,
            )

        self.assertEqual(
            events,
            [
                "preflight",
                "verify",
                "git",
                "check.sh",
                "build.sh",
                "network",
                "runtime",
                "validator_guard.py",
                "built",
                "durable",
                "stop",
                "recover",
                "start",
            ],
        )
        stop_node.assert_called_once()
        start_node.assert_called_once()

    def test_upgrade_build_failure(self):
        values = {
            "OCTRA_DATA_DIR": str(WORK / "data"),
            "OCTRA_OPERATOR_BINARY": str(WORK / "build/octra_node.exe"),
            "OCTRA_OPERATOR_ROLE": "validator",
            "OCTRA_CHAIN_ID": "octra-devnet-9871-cluster",
        }
        supervisor = {
            "kind": "pm2",
            "scope": "user",
            "name": "octra-test",
            "pid": 41,
            "active": True,
            "state": "online",
            "config": WORK / "node.env",
        }
        args = mock.Mock(
            sudo=False,
            public_commit="a" * 40,
            source_commit="b" * 40,
        )

        def command(command, **_):
            if Path(command[1]).name == "build.sh":
                raise subprocess.CalledProcessError(1, command)
            return mock.Mock()

        with mock.patch.object(upgrade_tool, "preflight"), mock.patch.object(
            upgrade_tool, "verify_unit", return_value=None
        ), mock.patch.object(
            upgrade_tool,
            "git_update",
            return_value=("a" * 40, "b" * 40, False),
        ), mock.patch.object(
            upgrade_tool, "verify_release_tree"
        ), mock.patch.object(
            upgrade_tool, "release_sync_values", return_value=values
        ), mock.patch.object(
            upgrade_tool, "call", side_effect=command
        ), mock.patch.object(
            upgrade_tool, "view", return_value={}
        ), mock.patch.object(
            upgrade_tool, "sync_head", return_value=None
        ), mock.patch.object(upgrade_tool, "stop") as stop_node, mock.patch.object(
            upgrade_tool, "start"
        ) as start_node:
            with self.assertRaises(subprocess.CalledProcessError):
                upgrade_tool.apply(WORK, supervisor, values, args, release_value())

        stop_node.assert_not_called()
        start_node.assert_not_called()

    def test_upgrade_reexec(self):
        values = {
            "OCTRA_DATA_DIR": str(WORK / "data"),
            "OCTRA_OPERATOR_BINARY": str(WORK / "build/octra_node.exe"),
            "OCTRA_OPERATOR_ROLE": "validator",
            "OCTRA_CHAIN_ID": "octra-devnet-9871-cluster",
        }
        supervisor = {
            "kind": "pm2",
            "scope": "user",
            "name": "octra-test",
            "pid": 41,
            "active": True,
            "state": "online",
            "config": WORK / "node.env",
        }
        args = mock.Mock(
            sudo=False,
            public_commit="a" * 40,
            source_commit="b" * 40,
        )
        with mock.patch.object(upgrade_tool, "preflight"), mock.patch.object(
            upgrade_tool, "view", return_value={}
        ), mock.patch.object(
            upgrade_tool, "sync_head", return_value=None
        ), mock.patch.object(
            upgrade_tool, "read_need", return_value=None
        ), mock.patch.object(
            upgrade_tool, "verify_unit", return_value=None
        ), mock.patch.object(
            upgrade_tool,
            "git_update",
            return_value=("a" * 40, "b" * 40, True),
        ), mock.patch.object(
            upgrade_tool, "verify_release_tree"
        ), mock.patch.object(
            upgrade_tool, "reexec", side_effect=SystemExit(0)
        ) as restart, mock.patch.object(
            upgrade_tool, "call"
        ) as run, mock.patch.object(
            upgrade_tool, "stop"
        ) as stop_node, mock.patch.object(
            upgrade_tool, "start"
        ) as start_node:
            with self.assertRaises(SystemExit):
                upgrade_tool.apply(WORK, supervisor, values, args, release_value())

        restart.assert_called_once_with(WORK)
        run.assert_not_called()
        stop_node.assert_not_called()
        start_node.assert_not_called()

    def test_upgrade_recovery_once(self):
        config = WORK / "node.env"
        values = {
            "OCTRA_DATA_DIR": str(WORK / "data"),
            "OCTRA_CHAIN_ID": "octra-devnet-9871-cluster",
        }
        need = make_need("octra-devnet-9871-cluster", "root", 100, 99, None)
        with mock.patch.object(upgrade_tool, "read_need", return_value=need), mock.patch.object(
            upgrade_tool, "recover"
        ) as run:
            self.assertEqual(restore_need(values, config), need)
        run.assert_called_once_with(config, replace_state=True, plan=need)

    def test_upgrade_no_marker(self):
        config = WORK / "node.env"
        values = {
            "OCTRA_DATA_DIR": str(WORK / "data"),
            "OCTRA_CHAIN_ID": "octra-devnet-9871-cluster",
        }
        with mock.patch.object(upgrade_tool, "read_need", return_value=None), mock.patch.object(
            upgrade_tool, "recover"
        ) as run:
            self.assertIsNone(restore_need(values, config))
        run.assert_not_called()

    def test_restore_plan_type(self):
        config = WORK / "node.env"
        values = {
            "OCTRA_DATA_DIR": str(WORK / "data"),
            "OCTRA_CHAIN_ID": "octra-devnet-9871-cluster",
        }
        plan = {"cause": "root", "epoch": 100, "head": 99, "target": None}
        with mock.patch.object(
            upgrade_tool, "read_need", return_value=None
        ), mock.patch.object(upgrade_tool, "recover") as run:
            with self.assertRaisesRegex(ValidatorError, "recovery plan type is invalid"):
                upgrade_tool.restore_plan(values, config, plan)
        run.assert_not_called()

    def test_restore_start_once(self):
        values = {
            "OCTRA_DATA_DIR": str(WORK / "data"),
            "OCTRA_CHAIN_ID": "octra-devnet-9871-cluster",
        }
        supervisor = {"config": WORK / "node.env"}
        args = mock.Mock(sudo=False)
        before = upgrade_tool.DiskState(100, "3" * 64, 500, "address", "pubkey", None)
        failure = ValidatorError("restore refused")
        with mock.patch.object(
            upgrade_tool, "restore_plan", side_effect=failure
        ), mock.patch.object(
            upgrade_tool, "disk_state", return_value=before
        ), mock.patch.object(upgrade_tool, "start") as start_node:
            with self.assertRaises(ValidatorError) as caught:
                upgrade_tool.restore_cycle(
                    WORK, supervisor, values, args, before, None, None
                )
        self.assertIs(caught.exception, failure)
        start_node.assert_called_once()

    def test_restore_state_diff(self):
        values = {
            "OCTRA_DATA_DIR": str(WORK / "data"),
            "OCTRA_CHAIN_ID": "octra-devnet-9871-cluster",
        }
        supervisor = {"config": WORK / "node.env"}
        args = mock.Mock(sudo=False)
        marker = make_need("octra-devnet-9871-cluster", "root", 100, 99, None)
        before = upgrade_tool.DiskState(100, "3" * 64, 500, "address", "pubkey", None)
        drifted = [
            upgrade_tool.DiskState(101, "3" * 64, 500, "address", "pubkey", None),
            upgrade_tool.DiskState(100, "4" * 64, 500, "address", "pubkey", None),
            upgrade_tool.DiskState(100, "3" * 64, 501, "address", "pubkey", None),
            upgrade_tool.DiskState(100, "3" * 64, 500, "other", "pubkey", None),
            upgrade_tool.DiskState(100, "3" * 64, 500, "address", "other", None),
            upgrade_tool.DiskState(100, "3" * 64, 500, "address", "pubkey", marker),
        ]
        for after in drifted:
            failure = ValidatorError("restore refused")
            with mock.patch.object(
                upgrade_tool, "restore_plan", side_effect=failure
            ), mock.patch.object(
                upgrade_tool, "disk_state", return_value=after
            ), mock.patch.object(upgrade_tool, "start") as start_node:
                with self.assertRaises(ValidatorError) as caught:
                    upgrade_tool.restore_cycle(
                        WORK, supervisor, values, args, before, None, None
                    )
            self.assertIs(caught.exception, failure)
            start_node.assert_not_called()

    def test_validator_reports_resources(self):
        usage = mock.Mock(
            total=900 * 1000 ** 3,
            free=500 * 1000 ** 3,
        )
        with mock.patch("validator_config.os.cpu_count", return_value=8):
            with mock.patch(
                "validator_config.memory_bytes",
                return_value=31 * 1024 ** 3,
            ):
                with mock.patch(
                    "validator_config.shutil.disk_usage",
                    return_value=usage,
                ):
                    resource_report(WORK, "validator")

    def test_validator_resources(self):
        usage = mock.Mock(
            total=80 * 1000 ** 3,
            free=60 * 1000 ** 3,
        )
        with mock.patch("validator_config.os.cpu_count", return_value=2):
            with mock.patch(
                "validator_config.memory_bytes",
                return_value=4 * 1024 ** 3,
            ):
                with mock.patch(
                    "validator_config.shutil.disk_usage",
                    return_value=usage,
                ):
                    resource_report(WORK, "validator")

    def test_observer_resources(self):
        usage = mock.Mock(
            total=80 * 1000 ** 3,
            free=60 * 1000 ** 3,
        )
        with mock.patch("validator_config.os.cpu_count", return_value=2):
            with mock.patch(
                "validator_config.memory_bytes",
                return_value=4 * 1024 ** 3,
            ):
                with mock.patch(
                    "validator_config.shutil.disk_usage",
                    return_value=usage,
                ):
                    resource_report(WORK, "observer")

    def test_rejoin_data_missing(self):
        values = {"OCTRA_DATA_DIR": str(WORK)}
        self.assertEqual(configured_data(values, WORK), WORK.resolve())
        with self.assertRaisesRegex(
            ValidatorError,
            "does not match node configuration",
        ):
            configured_data(values, WORK / "other")

    def test_rejoin_data_default(self):
        values = {"OCTRA_DATA_DIR": str(WORK)}
        self.assertEqual(configured_data(values), WORK.resolve())

    def test_config_build_only_mode(self):
        self.assertTrue(parser().parse_args(["--build-only"]).build_only)

    def test_rejoin_floor_tool(self):
        root = WORK / "build"
        tool = root / "artifacts/vote_floor.exe"
        tool.parent.mkdir(parents=True)
        tool.write_bytes(b"floor")
        self.assertEqual(floor_binary(root), tool)

    def test_rejoin_binary(self):
        root = WORK / "source"
        binary = root / "_build/default/bin/octra_node.exe"
        binary.parent.mkdir(parents=True)
        binary.write_bytes(b"node")
        self.assertEqual(node_binary(root), binary)

    def test_rejoin_floor_identity(self):
        root = WORK / "build"
        tool = root / "artifacts/vote_floor.exe"
        tool.parent.mkdir(parents=True)
        tool.write_bytes(b"floor")
        values = {"OCTRA_CHAIN_ID": "octra-devnet-test"}
        address, public_key = identity()
        wallet = {"address": address, "pub": public_key}
        with mock.patch("validator_rejoin.subprocess.run") as run:
            place_floor(root, values, wallet, WORK, 41, 7, check=True)
        self.assertEqual(
            run.call_args.args[0],
            [
                str(tool),
                "--data-dir",
                str(WORK),
                "--chain-id",
                "octra-devnet-test",
                "--validator",
                wallet["address"],
                "--validator-pub",
                wallet["pub"],
                "--head-epoch",
                "41",
                "--round",
                "7",
                "--check",
            ],
        )

    def test_rejoin_round_minimum(self):
        root = WORK / "build"
        tool = root / "artifacts/vote_floor.exe"
        tool.parent.mkdir(parents=True)
        tool.write_bytes(b"floor")
        values = {"OCTRA_CHAIN_ID": "octra-devnet-test"}
        address, public_key = identity()
        wallet = {"address": address, "pub": public_key}
        with mock.patch("validator_rejoin.subprocess.run") as run:
            place_floor(
                root,
                values,
                wallet,
                WORK,
                41,
                7,
                sync="signed",
                check=True,
            )
        self.assertEqual(
            run.call_args.args[0][-5:],
            ["--round-sync", "signed", "--round-min", "7", "--check"],
        )

    def test_rejoin_floor_exact(self):
        root = WORK / "build"
        tool = root / "artifacts/vote_floor.exe"
        tool.parent.mkdir(parents=True)
        tool.write_bytes(b"floor")
        values = {"OCTRA_CHAIN_ID": "octra-devnet-test"}
        address, public_key = identity()
        wallet = {"address": address, "pub": public_key}
        result = mock.Mock(stdout="status = vote_floor_checked head_epoch = 41 round = 10\n")
        with mock.patch("validator_rejoin.subprocess.run", return_value=result) as run:
            checked_floor(root, values, wallet, WORK, 41, 10)
        self.assertEqual(run.call_args.args[0][-3:], ["--round", "10", "--check"])
        self.assertTrue(run.call_args.kwargs["capture_output"])

    def test_rejoin_floor_high(self):
        root = WORK / "build"
        tool = root / "artifacts/vote_floor.exe"
        tool.parent.mkdir(parents=True)
        tool.write_bytes(b"floor")
        values = {"OCTRA_CHAIN_ID": "octra-devnet-test"}
        address, public_key = identity()
        wallet = {"address": address, "pub": public_key}
        result = mock.Mock(stdout="status = vote_floor_checked head_epoch = 41 round = 11\n")
        with mock.patch("validator_rejoin.subprocess.run", return_value=result):
            with self.assertRaisesRegex(ValidatorError, "does not exceed durable vote"):
                checked_floor(root, values, wallet, WORK, 41, 10)

    def test_rejoin_floor_stage(self):
        root = WORK / "build"
        tool = root / "artifacts/vote_floor.exe"
        tool.parent.mkdir(parents=True)
        tool.write_bytes(b"floor")
        values = {"OCTRA_CHAIN_ID": "octra-devnet-test"}
        address, public_key = identity()
        wallet = {"address": address, "pub": public_key}
        result = mock.Mock(stdout="status = vote_floor_checked head_epoch = 41 round = 10\n")
        with mock.patch("validator_rejoin.subprocess.run", return_value=result) as run:
            staged_floor(root, values, wallet, WORK, 41, 10)
        self.assertEqual(
            run.call_args.args[0][-4:],
            ["--round", "10", "--check", "--staged"],
        )

    def test_rejoin_floor_prepared(self):
        root = WORK / "build"
        tool = root / "artifacts/vote_floor.exe"
        tool.parent.mkdir(parents=True)
        tool.write_bytes(b"floor")
        values = {"OCTRA_CHAIN_ID": "octra-devnet-test"}
        address, public_key = identity()
        wallet = {"address": address, "pub": public_key}
        result = mock.Mock(stdout="status = vote_floor_checked head_epoch = 41 round = 10\n")
        with mock.patch("validator_rejoin.subprocess.run", return_value=result) as run:
            prepared_floor(root, values, wallet, WORK, 41, 10)
        self.assertEqual(
            run.call_args.args[0][-4:],
            ["--round", "10", "--check", "--prepared"],
        )

    def test_rejoin_round_window(self):
        snapshot = {"round_epoch": 42, "round": 7, "peer_floor": 7}
        self.assertEqual(meet_round(snapshot, 41, "1030"), 1030)
        with self.assertRaisesRegex(ValidatorError, "outside local window"):
            meet_round(snapshot, 41, "1031")
        with self.assertRaisesRegex(ValidatorError, "outside local window"):
            meet_round(snapshot, 41, "7")

    def test_rejoin_peer_window(self):
        snapshot = {"round_epoch": 42, "round": 50, "peer_floor": 7}
        with self.assertRaisesRegex(ValidatorError, "exceeds peer window"):
            meet_round(snapshot, 41, "1031")
        with self.assertRaisesRegex(ValidatorError, "fresh peer evidence"):
            meet_round({"round_epoch": 42, "round": 50}, 41, "100")

    def test_rejoin_window_cap(self):
        engine = CONFIG_ROOT / "lib/consensus/c_engine.ml"
        text = engine.read_text(encoding="utf-8")
        match = re.search(r"^let max_sync_ahead = ([0-9]+)$", text, re.MULTILINE)
        self.assertIsNotNone(match)
        self.assertEqual(MEET_CAP, int(match.group(1)))

    def test_rejoin_peer_gap(self):
        snapshot = {
            "round_epoch": 42,
            "round": 7,
            "peer_round": 1031,
            "peer_floor": 7,
        }
        self.assertEqual(meet_round(snapshot, 41, "next"), 1030)
        with self.assertRaisesRegex(ValidatorError, "outside local window"):
            meet_round({**snapshot, "peer_round": 1030}, 41, "next")

    def test_rejoin_round_epoch(self):
        snapshot = {"round_epoch": 41, "round": 7}
        with self.assertRaisesRegex(ValidatorError, "does not match finalized head"):
            meet_round(snapshot, 41, "10")

    def test_rejoin_round_explicit(self):
        self.assertEqual(meet_value("19"), 19)
        with self.assertRaisesRegex(ValidatorError, "explicit round"):
            meet_value("next")
        with self.assertRaisesRegex(ValidatorError, "meet round is invalid"):
            meet_value("-1")

    def test_rejoin_member_required(self):
        wallet = {"address": identity()[0]}
        with mock.patch(
            "validator_rejoin.membership",
            return_value={"active": False},
        ):
            with self.assertRaisesRegex(ValidatorError, "active validator"):
                active_member({}, wallet)

    def test_rejoin_member_active(self):
        wallet = {"address": identity()[0]}
        member = {"active": True}
        with mock.patch("validator_rejoin.membership", return_value=member):
            self.assertEqual(active_member({}, wallet), member)

    def test_rejoin_head_voting(self):
        with self.assertRaisesRegex(ValidatorError, "matching finalized head"):
            meet_ready({"local_head": 41, "remote_head": 42, "voting": True})
        with self.assertRaisesRegex(ValidatorError, "voting enabled"):
            meet_ready({"local_head": 41, "remote_head": 41, "voting": False})
        self.assertIsNone(
            meet_ready({
                "state": "round_lagging",
                "local_head": 41,
                "remote_head": 41,
                "voting": True,
            })
        )

    def test_rejoin_member_inactive(self):
        values = {
            "OCTRA_DATA_DIR": str(WORK),
            "OCTRA_OPERATOR_ROLE": "validator",
            "OCTRA_OPERATOR_PM2_NAME": "octra-test",
        }
        address, public_key = identity()
        wallet = {"address": address, "pub": public_key}
        entries = [{
            "name": "octra-test",
            "pid": 17,
            "pm2_env": {
                "env": {"OCTRA_DATA_DIR": str(WORK)},
                "status": "online",
            },
        }]
        before = {
            "state": "synced",
            "voting": True,
            "local_head": 41,
            "remote_head": 41,
            "peer_floor": 7,
            "round_epoch": 42,
            "round": 7,
        }
        with mock.patch("validator_rejoin.require_root"):
            with mock.patch("validator_rejoin.private_mode"):
                with mock.patch("validator_rejoin.parse_env", return_value=values):
                    with mock.patch("validator_rejoin.state_ready", return_value=True):
                        with mock.patch(
                            "validator_rejoin.validate_checkpoint",
                            return_value={"epoch": 41},
                        ):
                            with mock.patch(
                                "validator_rejoin.load_wallet",
                                return_value=wallet,
                            ):
                                with mock.patch(
                                    "validator_rejoin.data_pids",
                                    return_value=[17],
                                ):
                                    with mock.patch(
                                        "validator_rejoin.pm2_entries",
                                        return_value=entries,
                                    ):
                                        with mock.patch(
                                            "validator_rejoin.snapshot",
                                            return_value=before,
                                        ):
                                            with mock.patch(
                                                "validator_rejoin.membership",
                                                return_value={"active": False},
                                            ):
                                                with mock.patch(
                                                    "validator_rejoin.meet_stage",
                                                ) as stage:
                                                    with self.assertRaisesRegex(
                                                        ValidatorError,
                                                        "active validator",
                                                    ):
                                                        rejoin(
                                                            WORK,
                                                            WORK / "node.env",
                                                            WORK,
                                                            30,
                                                            meet="10",
                                                            stage=True,
                                                        )
        stage.assert_not_called()

    def test_rejoin_pause_order(self):
        values = {"OCTRA_CHAIN_ID": "octra-devnet-test"}
        address, public_key = identity()
        wallet = {"address": address, "pub": public_key}
        with mock.patch("validator_rejoin.confirmed_node") as confirmed:
            with mock.patch("validator_rejoin.pause_node") as pause_node:
                with mock.patch("validator_rejoin.checked_floor") as checked:
                    with mock.patch("validator_rejoin.stop") as stop_node:
                        with mock.patch("validator_rejoin.data_pids", return_value=[]):
                            with mock.patch("validator_rejoin.place_floor") as floor:
                                meet_stage(
                                    WORK,
                                    WORK / "node.env",
                                    values,
                                    wallet,
                                    WORK,
                                    41,
                                    17,
                                    10,
                                )
        confirmed.assert_called_once_with(values, WORK, 17)
        pause_node.assert_called_once_with(17)
        checked.assert_called_once_with(WORK, values, wallet, WORK, 41, 10)
        stop_node.assert_called_once_with(WORK, WORK / "node.env")
        floor.assert_called_once_with(WORK, values, wallet, WORK, 41, 10)

    def test_rejoin_start_floor(self):
        values = {"OCTRA_CHAIN_ID": "octra-devnet-test"}
        address, public_key = identity()
        wallet = {"address": address, "pub": public_key}
        with mock.patch("validator_rejoin.data_pids", return_value=[]):
            with mock.patch("validator_rejoin.prepared_floor") as prepared:
                with mock.patch("validator_rejoin.place_floor") as floor:
                    with mock.patch("validator_rejoin.staged_floor") as staged:
                        with mock.patch("validator_rejoin.launch") as launch_node:
                            meet_start(
                                WORK,
                                WORK / "node.env",
                                values,
                                wallet,
                                WORK,
                                41,
                                10,
                            )
        prepared.assert_called_once_with(WORK, values, wallet, WORK, 41, 10)
        floor.assert_called_once_with(WORK, values, wallet, WORK, 41, 10)
        staged.assert_called_once_with(WORK, values, wallet, WORK, 41, 10)
        launch_node.assert_called_once_with(WORK, WORK / "node.env")

    def test_rejoin_start_running(self):
        values = {"OCTRA_CHAIN_ID": "octra-devnet-test"}
        address, public_key = identity()
        wallet = {"address": address, "pub": public_key}
        with mock.patch("validator_rejoin.data_pids", return_value=[17]):
            with self.assertRaisesRegex(ValidatorError, "must be stopped"):
                meet_start(
                    WORK,
                    WORK / "node.env",
                    values,
                    wallet,
                    WORK,
                    41,
                    10,
                )

    def test_rejoin_stage_process(self):
        values = {"OCTRA_OPERATOR_PM2_NAME": "octra-test"}
        entries = [{
            "name": "octra-test",
            "pid": 17,
            "pm2_env": {
                "env": {"OCTRA_DATA_DIR": str(WORK)},
                "status": "online",
            },
        }]
        with mock.patch("validator_rejoin.pm2_entries", return_value=entries):
            with mock.patch("validator_rejoin.data_pids", return_value=[17]):
                with mock.patch("validator_rejoin.running_binary") as binary:
                    confirmed_node(values, WORK, 17)
        binary.assert_called_once_with(17)

    def test_rejoin_stop_owners(self):
        with mock.patch("validator_rejoin.confirmed_node"), mock.patch(
            "validator_rejoin.pause_node",
        ), mock.patch("validator_rejoin.resume_node"), mock.patch(
            "validator_rejoin.checked_floor",
        ), mock.patch("validator_rejoin.stop"), mock.patch(
            "validator_rejoin.data_pids", return_value=[18],
        ), mock.patch("validator_rejoin.place_floor") as floor, mock.patch(
            "validator_rejoin.launch",
        ) as launch_node:
            with self.assertRaises(MeetError) as raised:
                meet_stage(WORK, WORK / "node.env", {}, {}, WORK, 41, 17, 10)
        self.assertEqual(raised.exception.state, "process_present")
        floor.assert_not_called()
        launch_node.assert_not_called()

    def test_rejoin_stage_failure(self):
        values = {"OCTRA_CHAIN_ID": "octra-devnet-test"}
        address, public_key = identity()
        wallet = {"address": address, "pub": public_key}
        with mock.patch("validator_rejoin.confirmed_node"):
            with mock.patch("validator_rejoin.pause_node"):
                with mock.patch("validator_rejoin.checked_floor"):
                    with mock.patch("validator_rejoin.stop"):
                        with mock.patch(
                            "validator_rejoin.data_pids",
                            side_effect=[[], []],
                        ):
                            with mock.patch(
                                "validator_rejoin.place_floor",
                                side_effect=ValidatorError("floor write failed"),
                            ):
                                with mock.patch(
                                    "validator_rejoin.stage_marked",
                                    return_value=False,
                                ):
                                    with mock.patch("validator_rejoin.launch") as launch_node:
                                        with self.assertRaises(MeetError) as raised:
                                            meet_stage(
                                                WORK,
                                                WORK / "node.env",
                                                values,
                                                wallet,
                                                WORK,
                                                41,
                                                17,
                                                10,
                                            )
        self.assertEqual(raised.exception.state, "restored")
        launch_node.assert_called_once_with(WORK, WORK / "node.env")

    def test_rejoin_stage_stopped(self):
        values = {"OCTRA_CHAIN_ID": "octra-devnet-test"}
        address, public_key = identity()
        wallet = {"address": address, "pub": public_key}
        with mock.patch("validator_rejoin.confirmed_node"):
            with mock.patch("validator_rejoin.pause_node"):
                with mock.patch("validator_rejoin.checked_floor"):
                    with mock.patch("validator_rejoin.stop"):
                        with mock.patch("validator_rejoin.data_pids", return_value=[]):
                            with mock.patch(
                                "validator_rejoin.place_floor",
                                side_effect=ValidatorError("floor write failed"),
                            ):
                                with mock.patch(
                                    "validator_rejoin.stage_marked",
                                    return_value=True,
                                ):
                                    with mock.patch("validator_rejoin.launch") as launch_node:
                                        with self.assertRaises(MeetError) as raised:
                                            meet_stage(
                                                WORK,
                                                WORK / "node.env",
                                                values,
                                                wallet,
                                                WORK,
                                                41,
                                                17,
                                                10,
                                            )
        self.assertEqual(raised.exception.state, "stopped")
        self.assertIn("--meet-start --wait-seconds 600", raised.exception.command)
        launch_node.assert_not_called()

    def test_rejoin_validator_live(self):
        values = {
            "OCTRA_DATA_DIR": str(WORK),
            "OCTRA_OPERATOR_ROLE": "validator",
        }
        address, public_key = identity()
        wallet = {"address": address, "pub": public_key}
        with mock.patch("validator_rejoin.require_root"):
            with mock.patch("validator_rejoin.private_mode"):
                with mock.patch("validator_rejoin.parse_env", return_value=values):
                    with mock.patch("validator_rejoin.state_ready", return_value=True):
                        with mock.patch(
                            "validator_rejoin.validate_checkpoint",
                            return_value={"epoch": 41},
                        ):
                            with mock.patch(
                                "validator_rejoin.load_wallet",
                                return_value=wallet,
                            ):
                                with mock.patch(
                                    "validator_rejoin.data_pids",
                                    return_value=[],
                                ):
                                    with self.assertRaisesRegex(
                                        ValidatorError,
                                        "running validator is required",
                                    ):
                                        rejoin(
                                            WORK,
                                            WORK / "node.env",
                                            WORK,
                                            30,
                                        )

    def test_rejoin_capture_order(self):
        values = {
            "OCTRA_DATA_DIR": str(WORK),
            "OCTRA_OPERATOR_ROLE": "validator",
            "OCTRA_OPERATOR_PM2_NAME": "octra-test",
        }
        address, public_key = identity()
        wallet = {"address": address, "pub": public_key}
        entries = [{
            "name": "octra-test",
            "pid": 17,
            "pm2_env": {
                "env": {"OCTRA_DATA_DIR": str(WORK)},
                "status": "online",
            },
        }]
        before = {"round_epoch": 42, "round": 7, "peer_round": 9}
        after = {
            "state": "synced",
            "pid": 18,
            "local_head": 41,
            "remote_head": 41,
            "voting": True,
            "round": 8,
            "peer_round": 8,
            "round_peers": 4,
            "round_agreed": True,
        }
        with mock.patch("validator_rejoin.require_root"):
            with mock.patch("validator_rejoin.private_mode"):
                with mock.patch("validator_rejoin.parse_env", return_value=values):
                    with mock.patch("validator_rejoin.state_ready", return_value=True):
                        with mock.patch(
                            "validator_rejoin.validate_checkpoint",
                            return_value={"epoch": 41},
                        ):
                            with mock.patch(
                                "validator_rejoin.load_wallet",
                                return_value=wallet,
                            ):
                                with mock.patch(
                                    "validator_rejoin.data_pids",
                                    side_effect=[[17], []],
                                ):
                                    with mock.patch(
                                        "validator_rejoin.pm2_entries",
                                        return_value=entries,
                                    ):
                                        with mock.patch(
                                            "validator_rejoin.snapshot",
                                            side_effect=[before, after],
                                        ):
                                            with mock.patch(
                                                "validator_rejoin.place_floor",
                                            ) as floor:
                                                with mock.patch(
                                                    "validator_rejoin.stop",
                                                ) as stop_node:
                                                    with mock.patch(
                                                        "validator_rejoin.launch",
                                                    ) as launch_node:
                                                        with mock.patch(
                                                            "validator_rejoin.report_ready",
                                                            return_value=0,
                                                        ):
                                                            with mock.patch("validator_rejoin.emit"):
                                                                result = rejoin(
                                                                    WORK,
                                                                    WORK / "node.env",
                                                                    WORK,
                                                                    30,
                                                                )
        self.assertEqual(result, 0)
        self.assertEqual(
            floor.call_args_list[0].args,
            (WORK, values, wallet, WORK, 41, 7),
        )
        self.assertTrue(floor.call_args_list[0].kwargs["check"])
        self.assertEqual(
            floor.call_args_list[1].args,
            (WORK, values, wallet, WORK, 41, 7),
        )
        stop_node.assert_called_once_with(WORK, WORK / "node.env")
        launch_node.assert_called_once_with(WORK, WORK / "node.env")

    def test_rejoin_check_running(self):
        root, values = worker_case()
        address, public_key = identity()
        wallet = {"address": address, "pub": public_key}
        entries = [{
            "name": "octra-test",
            "pid": 17,
            "pm2_env": {
                "env": {"OCTRA_DATA_DIR": str(WORK)},
                "status": "online",
            },
        }]
        before = {"round_epoch": 42, "round": 7, "peer_round": 9}
        with mock.patch("validator_rejoin.require_root"), mock.patch(
            "validator_rejoin.node_owners",
            side_effect=lambda pids, pid, config: node_owners(pids, pid, config, root=root),
        ):
            with mock.patch("validator_rejoin.private_mode"):
                with mock.patch("validator_rejoin.parse_env", return_value=values):
                    with mock.patch("validator_rejoin.state_ready", return_value=True):
                        with mock.patch(
                            "validator_rejoin.validate_checkpoint",
                            return_value={"epoch": 41},
                        ):
                            with mock.patch(
                                "validator_rejoin.load_wallet",
                                return_value=wallet,
                            ):
                                with mock.patch(
                                    "validator_rejoin.data_pids",
                                    return_value=[17, 18],
                                ):
                                    with mock.patch(
                                        "validator_rejoin.pm2_entries",
                                        return_value=entries,
                                    ):
                                        with mock.patch(
                                            "validator_rejoin.snapshot",
                                            return_value=before,
                                        ):
                                            with mock.patch(
                                                "validator_rejoin.place_floor",
                                            ) as floor:
                                                with mock.patch(
                                                    "validator_rejoin.stop",
                                                ) as stop_node:
                                                    with mock.patch(
                                                        "validator_rejoin.launch",
                                                    ) as launch_node:
                                                        with mock.patch("validator_rejoin.emit"):
                                                            result = rejoin(
                                                                WORK,
                                                                WORK / "node.env",
                                                                WORK,
                                                                30,
                                                                check=True,
                                                            )
        self.assertEqual(result, 0)
        floor.assert_called_once()
        self.assertTrue(floor.call_args.kwargs["check"])
        stop_node.assert_not_called()
        launch_node.assert_not_called()

    def test_rejoin_legacy_pause(self):
        values = {
            "OCTRA_DATA_DIR": str(WORK),
            "OCTRA_OPERATOR_ROLE": "validator",
            "OCTRA_OPERATOR_PM2_NAME": "octra-test",
        }
        address, public_key = identity()
        wallet = {"address": address, "pub": public_key}
        entries = [{
            "name": "octra-test",
            "pid": 17,
            "pm2_env": {
                "env": {"OCTRA_DATA_DIR": str(WORK)},
                "status": "online",
            },
        }]
        before = {"pid": 17}
        after = {
            "state": "synced",
            "pid": 18,
            "local_head": 41,
            "remote_head": 41,
            "voting": True,
            "round": 13,
            "peer_round": 13,
            "round_peers": 4,
            "round_agreed": True,
        }
        with mock.patch("validator_rejoin.require_root"):
            with mock.patch("validator_rejoin.private_mode"):
                with mock.patch("validator_rejoin.parse_env", return_value=values):
                    with mock.patch("validator_rejoin.state_ready", return_value=True):
                        with mock.patch(
                            "validator_rejoin.validate_checkpoint",
                            return_value={"epoch": 41},
                        ):
                            with mock.patch(
                                "validator_rejoin.load_wallet",
                                return_value=wallet,
                            ):
                                with mock.patch(
                                    "validator_rejoin.data_pids",
                                    side_effect=[[17], [], []],
                                ):
                                    with mock.patch(
                                        "validator_rejoin.pm2_entries",
                                        return_value=entries,
                                    ):
                                        with mock.patch(
                                            "validator_rejoin.snapshot",
                                            side_effect=[before, after],
                                        ):
                                            with mock.patch(
                                                "validator_rejoin.log_round",
                                                return_value=14,
                                            ):
                                                with mock.patch(
                                                    "validator_rejoin.signed_round",
                                                    return_value="signed",
                                                ):
                                                    with mock.patch(
                                                        "validator_rejoin.place_floor",
                                                    ) as floor:
                                                        with mock.patch(
                                                            "validator_rejoin.stop",
                                                        ):
                                                            with mock.patch(
                                                                "validator_rejoin.pause_node",
                                                            ) as pause_node:
                                                                with mock.patch(
                                                                    "validator_rejoin.resume_node",
                                                                ) as resume_node:
                                                                    with mock.patch(
                                                                        "validator_rejoin.launch",
                                                                    ):
                                                                        with mock.patch(
                                                                            "validator_rejoin.report_ready",
                                                                            return_value=0,
                                                                        ):
                                                                            with mock.patch("validator_rejoin.emit"):
                                                                                result = rejoin(
                                                                                    WORK,
                                                                                    WORK / "node.env",
                                                                                    WORK,
                                                                                    30,
                                                                                    legacy=True,
                                                                                )
        self.assertEqual(result, 0)
        pause_node.assert_called_once_with(17)
        resume_node.assert_not_called()
        self.assertEqual(floor.call_args_list[0].args[5], 14)
        self.assertEqual(floor.call_args_list[1].args[5], 14)

    def test_legacy_handoff_log(self):
        values = {"OCTRA_OPERATOR_PM2_NAME": "octra-test"}
        address, public_key = identity()
        wallet = {"address": address, "pub": public_key}
        with mock.patch("validator_rejoin.pause_node") as pause_node:
            with mock.patch(
                "validator_rejoin.log_round",
                side_effect=ValidatorError("validator round is unavailable in local log"),
            ):
                with mock.patch("validator_rejoin.resume_node") as resume_node:
                    with mock.patch("validator_rejoin.stop") as stop_node:
                        with self.assertRaisesRegex(ValidatorError, "round is unavailable"):
                            legacy_handoff(
                                WORK,
                                WORK / "node.env",
                                values,
                                wallet,
                                WORK,
                                41,
                                17,
                                "signed",
                            )
        pause_node.assert_called_once_with(17)
        resume_node.assert_called_once_with(17)
        stop_node.assert_not_called()

    def test_rejoin_capture_epoch(self):
        with self.assertRaisesRegex(ValidatorError, "does not match"):
            captured_round({"round_epoch": 41, "round": 7}, 41)

    def test_rejoin_capture_local(self):
        self.assertEqual(
            captured_round({"round_epoch": 42, "round": 7, "peer_round": 9}, 41),
            7,
        )

    def test_rejoin_handoff_explicit(self):
        snapshot = {}
        values = {"OCTRA_OPERATOR_PM2_NAME": "octra-test"}
        wallet = {"address": identity()[0]}
        with self.assertRaisesRegex(ValidatorError, "legacy handoff"):
            floor_source(snapshot, values, wallet, 41, False)

    def test_rejoin_handoff_signed(self):
        snapshot = {}
        values = {"OCTRA_OPERATOR_PM2_NAME": "octra-test"}
        wallet = {"address": identity()[0]}
        with mock.patch("validator_rejoin.signed_round", return_value="signed"):
            self.assertEqual(
                floor_source(snapshot, values, wallet, 41, True),
                (None, "signed"),
            )

    def test_rejoin_round_log(self):
        output = (
            "event = round_skip height = 42 old_round = 9 new_round = 10\n"
            "event = make_proposal epoch = 42 round = 11\n"
        )
        result = mock.Mock(returncode=0, stdout=output)
        with mock.patch("validator_rejoin.subprocess.run", return_value=result):
            self.assertEqual(log_round("octra-test", 42), 11)

    def test_rejoin_round_missing(self):
        result = mock.Mock(returncode=0, stdout="")
        with mock.patch("validator_rejoin.subprocess.run", return_value=result):
            with self.assertRaisesRegex(ValidatorError, "local log"):
                log_round("octra-test", 42)

    def test_rejoin_reads_signed_round(self):
        values = {"OCTRA_OPERATOR_RPC_URL": "https://devnet.example/rpc"}
        wallet = {"address": identity()[0]}
        with mock.patch(
            "validator_rejoin.rpc_call",
            return_value={"round_sync": "signed"},
        ):
            self.assertEqual(signed_round(values, wallet), "signed")

    def test_rejoin_agent(self):
        response = mock.Mock()
        response.read.return_value = b'{"result":{"round_sync":"signed"}}'
        context = mock.Mock()
        context.__enter__ = mock.Mock(return_value=response)
        context.__exit__ = mock.Mock(return_value=False)
        with mock.patch("urllib.request.urlopen", return_value=context) as open_rpc:
            self.assertEqual(
                rpc_call(
                    "https://devnet.example/rpc",
                    "octra_roundWitness",
                    [identity()[0]],
                ),
                {"round_sync": "signed"},
            )
        request = open_rpc.call_args.args[0]
        self.assertEqual(request.get_header("User-agent"), "octra-validator-rejoin/1")

    def test_rejoin_process_count(self):
        data_dir = WORK.resolve()
        entries = [{
            "name": "octra-test",
            "pid": 17,
            "pm2_env": {
                "OCTRA_DATA_DIR": str(data_dir),
                "status": "online",
            },
        }]
        self.assertEqual(online_entry(entries, "octra-test", data_dir), 17)
        with self.assertRaisesRegex(ValidatorError, "exactly one"):
            online_entry(entries + entries, "octra-test", data_dir)

    def test_pm2_data_reads_both_forms(self):
        data_dir = str(WORK.resolve())
        self.assertEqual(
            entry_data({"pm2_env": {"OCTRA_DATA_DIR": data_dir}}),
            data_dir,
        )
        self.assertEqual(
            entry_data({"pm2_env": {"env": {"OCTRA_DATA_DIR": data_dir}}}),
            data_dir,
        )
        self.assertIsNone(
            entry_data({
                "pm2_env": {
                    "OCTRA_DATA_DIR": data_dir,
                    "env": {"OCTRA_DATA_DIR": data_dir + "/other"},
                },
            }),
        )

    def test_peer_head_values(self):
        payload = {
            "peers": [
                {"head_epoch": "41", "age_sec": 1},
                {"head_epoch": 39, "age_sec": 120},
                {"head_epoch": "bad"},
                {},
            ],
        }
        self.assertEqual(recent_heads(payload), [41, 39])
        self.assertEqual(recent_heads({"peers": []}), [])

    def test_peer_head_age(self):
        rows = [{"head_epoch": 41, "age_sec": age} for age in
                [None, -1, 121, float("nan"), float("inf"), True, "bad"]]
        rows += [{"head_epoch": epoch, "age_sec": 1} for epoch in
                 [None, -1, True, 1.5, "bad"]]
        rows += [None, [], {}, {"head_epoch": 41}]
        payload = {"peers": rows}
        self.assertEqual(recent_heads(payload), [])
        self.assertEqual(peer_lags(payload, 44)["peer_max_lag"], "unavailable")

    def test_peer_head_and_round(self):
        payload = {
            "peers": [
                {"head_epoch": "41", "age_sec": 2},
                {"head_epoch": "20", "age_sec": 900},
                {"head_epoch": "999", "age_sec": 900},
            ],
            "round_peers": [{"epoch_id": "44", "round": 0, "age_sec": 1}],
        }
        self.assertEqual(recent_heads(payload), [41])
        self.assertEqual(peer_lags(payload, 44), {
            "peer_heads_recent": 1,
            "peer_heads_unknown": 2,
            "peer_head_max_age": 120.0,
            "peer_max_lag": 3,
        })
        self.assertEqual(recent_heads({"round_peers": payload["round_peers"]}), [])

    def test_rejoin_reads_vote_state(self):
        self.assertEqual(vote_state({"voting": True}), (True, None))
        self.assertEqual(
            vote_state({"voting": False, "voting_reason": "vote_log_conflict"}),
            (False, "vote_log_conflict"),
        )
        self.assertEqual(vote_state({"voting": "true"}), (None, None))

    def test_status_reports_round_view(self):
        self.assertEqual(
            round_view({
                "round_state": {
                    "epoch_id": "41",
                    "round": 18,
                    "step": "prevote",
                },
                "round_agreed": True,
                "round_peers": [{}, {}],
            }),
            {
                "round_epoch": 41,
                "round": 18,
                "round_step": "prevote",
                "round_agreed": True,
                "round_peers": 2,
            },
        )
        self.assertEqual(round_view({"round_state": {}}), {})

    def test_rejoin_round_alignment(self):
        aligned = round_alignment({
            "round_state": {"epoch_id": "41", "round": 18},
            "round_agreed": True,
            "round_peers": [
                {"epoch_id": "41", "round": 17, "age_sec": 1.0},
                {"epoch_id": "41", "round": 19, "age_sec": 2.0},
            ],
        })
        self.assertEqual(aligned["state"], "round_aligned")
        lagging = round_alignment({
            "round_state": {"epoch_id": "41", "round": 16},
            "round_agreed": False,
            "round_peers": [
                {"epoch_id": "41", "round": 186, "age_sec": 1.0},
            ],
        })
        self.assertEqual(lagging["state"], "round_lagging")
        self.assertEqual(lagging["peer_round"], 186)
        unconfirmed = round_alignment({
            "round_state": {"epoch_id": "41", "round": 186},
            "round_agreed": False,
            "round_peers": [
                {"epoch_id": "41", "round": 186, "age_sec": 1.0},
            ],
        })
        self.assertEqual(unconfirmed["state"], "round_unconfirmed")
        self.assertEqual(
            round_alignment({
                "round_state": {"epoch_id": "41", "round": 18},
                "round_agreed": True,
                "round_peers": [],
            })["state"],
            "round_aligned",
        )
        waiting = round_alignment({
            "round_state": {"epoch_id": "41", "round": 18},
            "round_agreed": False,
            "round_peers": [],
        })
        self.assertEqual(waiting["state"], "waiting_round")

    def test_rejoin_peer_floor(self):
        status = round_alignment({
            "round_state": {"epoch_id": "41", "round": 18},
            "round_agreed": False,
            "round_peers": [
                {"epoch_id": "41", "round": 11, "age_sec": 41.0},
            ],
        })
        self.assertEqual(status["state"], "waiting_round")
        self.assertEqual(status["peer_floor"], 11)

    def test_rejoin_round_local(self):
        self.assertEqual(
            sync_state(41, 41, {"state": "round_unconfirmed"}),
            "synced",
        )
        self.assertEqual(
            sync_state(41, 41, {"state": "round_lagging"}),
            "round_lagging",
        )
        self.assertEqual(
            sync_state(41, 41, {"state": "waiting_round"}),
            "waiting_round",
        )

    def test_snapshot_without_target(self):
        values = {
            "OCTRA_CHAIN_ID": "test",
            "OCTRA_OPERATOR_PM2_NAME": "octra-test",
            "OCTRA_API_PORT": "8080",
        }
        entries = [{
            "name": "octra-test",
            "pid": 17,
            "pm2_env": {
                "env": {"OCTRA_DATA_DIR": str(WORK)},
                "status": "online",
            },
        }]
        peers = {
            "peers": [{"head_epoch": "41", "age_sec": 1.0}],
            "round_state": {"epoch_id": "42", "round": 18},
            "round_agreed": False,
            "round_peers": [{"epoch_id": "42", "round": 18, "age_sec": 1.0}],
            "voting": True,
        }
        with mock.patch("validator_rejoin.pm2_entries", return_value=entries):
            with mock.patch("validator_rejoin.data_pids", return_value=[17]):
                with mock.patch("validator_rejoin.running_binary", return_value=WORK):
                    with mock.patch("validator_rejoin.rpc_status", return_value={"head_epoch": "41", "state_root": "a" * 64}):
                        with mock.patch("validator_rejoin.rpc_method", return_value=peers):
                            self.assertEqual(snapshot(values, WORK)["state"], "waiting_peers")

    def test_rejoin_vote_conflict(self):
        values = {"OCTRA_OPERATOR_ROLE": "validator"}
        wallet = {"address": identity()[0]}
        snapshot = {
            "pid": 17,
            "local_head": 41,
            "remote_head": 41,
            "voting": False,
            "voting_reason": "vote_log_conflict",
        }
        member = {
            "active": True,
            "scheduled": False,
            "activate_epoch": None,
        }
        with mock.patch("validator_rejoin.membership", return_value=member):
            with mock.patch("validator_rejoin.emit") as emit:
                self.assertEqual(report_ready(values, wallet, snapshot), 4)
        self.assertEqual(emit.call_args.kwargs["status"], "voting_disabled")
        self.assertEqual(
            emit.call_args.kwargs["reason"],
            "vote_log_conflict",
        )

    def test_rejoin_finality(self):
        values = {"OCTRA_OPERATOR_ROLE": "validator"}
        wallet = {"address": identity()[0]}
        member = {"active": True}
        current = {
            "pid": 17,
            "local_head": 41,
            "voting": True,
        }
        with mock.patch("validator_rejoin.membership", return_value=member):
            with mock.patch("validator_rejoin.emit") as emit:
                self.assertIsNone(report_meet(values, wallet, current, 41, 10))
                self.assertEqual(
                    report_meet(
                        values,
                        wallet,
                        {**current, "local_head": 42},
                        41,
                        10,
                    ),
                    0,
                )
        self.assertEqual(emit.call_args.kwargs["status"], "meet_finalized")

    def test_rejoin_waits_ready(self):
        values = {"OCTRA_OPERATOR_ROLE": "validator"}
        wallet = {"address": identity()[0]}
        snapshot = {
            "pid": 17,
            "local_head": 41,
            "remote_head": 41,
            "voting": False,
            "voting_reason": "not_ready",
        }
        member = {
            "active": True,
            "scheduled": False,
            "activate_epoch": None,
        }
        with mock.patch("validator_rejoin.membership", return_value=member):
            with mock.patch("validator_rejoin.emit") as emit:
                self.assertIsNone(report_ready(values, wallet, snapshot))
        emit.assert_not_called()

    def test_rejoin_wait_range(self):
        self.assertEqual(positive_seconds("30"), 30)
        with self.assertRaisesRegex(ValidatorError, "outside"):
            positive_seconds("29")

    def test_rejoin_runtime(self):
        root = WORK / "release"
        config = WORK / "node.env"
        root.mkdir()
        config.write_text("OCTRA_DATA_DIR=/data\n", encoding="utf-8")
        with mock.patch("validator_rejoin.subprocess.run") as run:
            launch(root, config)
        command = run.call_args.args[0]
        environment = run.call_args.kwargs["env"]
        self.assertEqual(command[-1], "--rebind-runtime")
        self.assertEqual(environment["OCTRA_OPERATOR_CONFIG"], str(config))

    def test_validator_active(self):
        require_validator_membership(
            "validator",
            {"active": True, "scheduled": False},
        )

    def test_validator_scheduled(self):
        require_validator_membership(
            "validator",
            {"active": False, "scheduled": True},
        )

    def test_validator_unselected(self):
        with self.assertRaisesRegex(
            ValidatorError,
            "not active or scheduled",
        ):
            require_validator_membership(
                "validator",
                {"active": False, "scheduled": False},
            )

    def test_network_bundle_round_trip(self):
        bundle = WORK / "network.env"
        values = network_values()
        write_env(bundle, values)
        digest = hashlib.sha256(bundle.read_bytes()).hexdigest()
        _, loaded_digest, loaded = load_network(bundle, digest)
        self.assertEqual(loaded_digest, digest)
        self.assertEqual(loaded["OCTRA_FHE_MAX_PER_EPOCH"], "1")
        self.assertEqual(loaded["OCTRA_BFT_PROPOSE_TIMEOUT_MS"], "180000")
        self.assertEqual(loaded["OCTRA_PEERS"], values["OCTRA_BOOTSTRAP_PEERS"])

    def test_program_keys_not_permitted(self):
        for value in ("", "lab=+kg0FH9uaQw2k+/2EzYEZAPNiuKhTzGzxAc1hWkjlWU="):
            with self.subTest(value=value), self.assertRaisesRegex(ValidatorError, "OCTRA_PROGRAM_RELEASE_KEYS"):
                validate_network({**network_values(), "OCTRA_PROGRAM_RELEASE_KEYS": value}, WORK)

    def test_network_override(self):
        values = network_values()
        values["OCTRA_ALLOW_UNSAFE_QUORUM"] = "1"
        with self.assertRaises(ValidatorError):
            validate_network(values, WORK)

    def test_network_key_mismatch(self):
        values = network_values()
        entries = values["OCTRA_VALIDATORS"].split(",")
        address, _ = entries[0].split(":", 1)
        _, other_key = identity()
        entries[0] = f"{address}:{other_key}"
        values["OCTRA_VALIDATORS"] = ",".join(entries)
        with self.assertRaises(ValidatorError):
            validate_network(values, WORK)

    def test_network_activation(self):
        values = network_values()
        values["OCTRA_PREVERIFY_RECEIPT_ACTIVATION_EPOCH"] = "101"
        with self.assertRaises(ValidatorError):
            validate_network(values, WORK)

    def test_network_root_missing(self):
        values = network_values()
        del values["OCTRA_PVAC_MIGRATION_ROOT"]
        with self.assertRaises(ValidatorError):
            validate_network(values, WORK)

    def test_network_root_invalid(self):
        values = network_values()
        values["OCTRA_PVAC_MIGRATION_ROOT"] = "invalid"
        with self.assertRaises(ValidatorError):
            validate_network(values, WORK)

    def test_bundle_independent(self):
        bundle = WORK / "network.env"
        values = network_values()
        write_env(bundle, values)
        loaded, digest = validate_bundle(bundle)
        self.assertNotIn("OCTRA_BINARY_HASH", loaded)
        self.assertEqual(digest, hashlib.sha256(bundle.read_bytes()).hexdigest())

    def test_network_validator_epoch(self):
        values = network_values()
        del values["OCTRA_VALIDATOR_ENTRY_ACTIVATION_EPOCH"]
        with self.assertRaises(ValidatorError):
            validate_network(values, WORK)

    def test_network_protocol_epoch(self):
        values = network_values()
        del values["OCTRA_PROPOSAL_PROTOCOL_ACTIVATION_EPOCH"]
        with self.assertRaises(ValidatorError):
            validate_network(values, WORK)

    def test_network_checkpoint(self):
        values = network_values()
        values["OCTRA_CHECKPOINT_EPOCH"] = "250"
        values["OCTRA_CHECKPOINT_STATE_ROOT"] = "5" * 64
        values["OCTRA_CHECKPOINT_TXID_HI"] = "900"
        validated = validate_network(values, WORK)
        self.assertEqual(validated["OCTRA_CHECKPOINT_EPOCH"], "250")

    def test_protocol_epoch_order(self):
        values = network_values()
        values["OCTRA_PROPOSAL_PROTOCOL_ACTIVATION_EPOCH"] = "99"
        with self.assertRaises(ValidatorError):
            validate_network(values, WORK)

    def test_validator_epoch_order(self):
        values = network_values()
        values["OCTRA_VALIDATOR_ENTRY_ACTIVATION_EPOCH"] = "99"
        with self.assertRaises(ValidatorError):
            validate_network(values, WORK)

    def test_network_http(self):
        values = network_values()
        values["OCTRA_STATE_SYNC_SOURCES"] = (
            "http://203.0.113.1:8080,https://seed-b.example"
        )
        with self.assertRaises(ValidatorError):
            validate_network(values, WORK)

    def test_network_single_source(self):
        values = network_values()
        values["OCTRA_STATE_SYNC_SOURCES"] = "https://seed-a.example"
        self.assertEqual(
            validate_network(values, WORK)["OCTRA_STATE_SYNC_SOURCES"],
            "https://seed-a.example",
        )

    def test_network_join_sources(self):
        values = network_values()
        values["OCTRA_JOIN_RPC"] = "https://join-a.example,https://join-b.example"
        self.assertEqual(
            validate_network(values, WORK)["OCTRA_JOIN_RPC"],
            "https://join-a.example,https://join-b.example",
        )
        values["OCTRA_JOIN_RPC"] = "http://203.0.113.1:8080"
        with self.assertRaises(ValidatorError):
            validate_network(values, WORK)

    def test_advertise_port(self):
        self.assertEqual(
            validate_advertise("203.0.113.1:19000", 19000),
            "203.0.113.1:19000",
        )
        with self.assertRaises(ValidatorError):
            validate_advertise("203.0.113.1:9000", 19000)

    def test_rpc_transport(self):
        self.assertEqual(
            rpc_url("https://devnet.example/rpc"),
            "https://devnet.example/rpc",
        )
        self.assertEqual(
            rpc_url("http://127.0.0.1:8080"),
            "http://127.0.0.1:8080/rpc",
        )
        with self.assertRaises(ValidatorError):
            rpc_url("http://203.0.113.1:8080/rpc")

    def test_membership_identity(self):
        address, pubkey = identity()
        wallet = {"address": address, "pub": pubkey}
        self.assertTrue(
            exact_member([{"address": address, "pubkey": pubkey}], wallet)
        )
        self.assertFalse(exact_member([], wallet))
        with self.assertRaises(ValidatorError):
            exact_member([{"address": address, "pubkey": identity()[1]}], wallet)

    def test_membership_epoch(self):
        address, pubkey = identity()
        wallet = {"address": address, "pub": pubkey}
        values = {"OCTRA_API_PORT": "8080", "OCTRA_CHAIN_ID": "octra-test"}
        proof = {
            "chain_id": "octra-test",
            "validators": [],
            "scheduled": {
                "activate_epoch": "1372752",
                "validators": [],
            },
            "validator_set_hash": "a" * 64,
        }
        with mock.patch("validator_enroll.call", return_value=proof):
            state = membership(values, wallet)
        self.assertFalse(state["scheduled"])
        self.assertIsNone(state["activate_epoch"])
        self.assertEqual(state["next_set_epoch"], 1372752)
        proof["scheduled"]["validators"] = [
            {"address": address, "pubkey": pubkey},
        ]
        with mock.patch("validator_enroll.call", return_value=proof):
            state = membership(values, wallet)
        self.assertTrue(state["scheduled"])
        self.assertEqual(state["activate_epoch"], 1372752)

    def test_enrollment_identity(self):
        address, pubkey = identity()
        wallet = {"address": address, "pub": pubkey}
        values = {"OCTRA_API_PORT": "8080"}
        payload = {
            "head_epoch": 1372752,
            "address": address,
            "consensus_pubkey": pubkey,
            "identity": "self_reported",
            "state": "ready",
            "bond": "1000000",
            "bonded_epoch": "1300000",
            "ready_epoch": "1300064",
            "exit_epoch": None,
        }
        node = {"head_epoch": 1372752, "state_root": "a" * 64}
        with mock.patch(
            "validator_enroll.call",
            side_effect=[payload, node],
        ):
            enrollment = committed_enrollment(values, wallet)
        self.assertEqual(enrollment.state, EnrollmentState.READY)
        self.assertEqual(enrollment.bond, 1000000)
        with mock.patch(
            "validator_enroll.call",
            return_value={**payload, "consensus_pubkey": identity()[1]},
        ):
            with self.assertRaises(ValidatorError):
                committed_enrollment(values, wallet)
        with mock.patch(
            "validator_enroll.call",
            side_effect=[payload, {**node, "head_epoch": 1372753}],
        ):
            with self.assertRaises(ValidatorError):
                committed_enrollment(values, wallet)
        with mock.patch(
            "validator_enroll.call",
            return_value={**payload, "ready_epoch": 1300064.5},
        ):
            with self.assertRaises(ValidatorError):
                committed_enrollment(values, wallet)

    def test_exit_preflight(self):
        address, pubkey = identity()
        wallet = {"address": address, "pub": pubkey}
        values = {"OCTRA_API_PORT": "8080", "OCTRA_DATA_DIR": str(WORK),
                  "OCTRA_CHAIN_ID": "octra-test"}
        ready = Enrollment(EnrollmentState.READY, 9, 1000000, 1, 8, None)
        exiting = Enrollment(EnrollmentState.EXITING, 9, 1000000, 1, 8, 9, 20)
        absent = Enrollment(EnrollmentState.ABSENT, 9, None, None, None, None)
        args = mock.Mock(no_wait=True)
        for enrollment, operation, reason in [
            (absent, "validator_exit", "no committed validator bond"),
            (absent, "validator_withdraw", "no committed validator bond"),
            (ready, "validator_withdraw", "confirmed exit"),
            (exiting, "validator_withdraw", "remaining_epochs = 11"),
            (Enrollment(EnrollmentState.EXITING, 19, 1000000, 1, 8, 9, 20),
             "validator_withdraw", "remaining_epochs = 1"),
            (Enrollment(EnrollmentState.EXITING, 20, 1000000, 1, 8, 9),
             "validator_withdraw", "withdrawal epoch unavailable"),
        ]:
            with self.subTest(operation=operation, reason=reason), mock.patch(
                "validator_enroll.committed_enrollment", return_value=enrollment,
            ), mock.patch("validator_enroll.control_result") as control:
                with self.assertRaisesRegex(ValidatorError, reason):
                    submit_self(WORK / "node.env", values, wallet,
                                WORK / "wallet.json", operation, args)
                control.assert_not_called()
        with mock.patch("validator_enroll.committed_enrollment", return_value=exiting), mock.patch(
            "validator_enroll.control_result",
        ) as control, mock.patch("validator_enroll.emit"):
            self.assertIsNone(submit_self(WORK / "node.env", values, wallet,
                                         WORK / "wallet.json", "validator_exit", args))
            control.assert_not_called()

    def test_enrollment_snapshot(self):
        address, pubkey = identity()
        wallet = {"address": address, "pub": pubkey}
        values = {"OCTRA_API_PORT": "8080", "OCTRA_CHAIN_ID": "octra-test"}
        member = {"epoch": "20", "active": False, "scheduled": True,
                  "activate_epoch": "24", "next_set_epoch": "24",
                  "validator_set_hash": "b" * 64}
        payload = {
            "head_epoch": 20, "state_root": "a" * 64, "chain_id": "octra-test",
            "address": address, "consensus_pubkey": pubkey, "identity": "self_reported",
            "state": "ready", "bond": "1000000", "bonded_epoch": "1",
            "ready_epoch": "2", "exit_epoch": None, "membership": member,
        }
        with mock.patch("validator_enroll.node_status", return_value=(20, "a" * 64)):
            enrollment = committed_enrollment(values, wallet, payload)
            self.assertEqual(enrollment.membership, MemberView(False, True, 24, 24, "b" * 64))
            for changed in [
                {**member, "epoch": "19"}, {**member, "active": 0},
                {**member, "activate_epoch": None}, {**member, "next_set_epoch": "20"},
                {**member, "validator_set_hash": "invalid"},
            ]:
                with self.subTest(member=changed), self.assertRaises(ValidatorError):
                    committed_enrollment(values, wallet, {**payload, "membership": changed})
            for change in [{"state_root": "b" * 64}, {"chain_id": "other"}, {"state_root": None}]:
                with self.subTest(change=change), self.assertRaises(ValidatorError):
                    committed_enrollment(values, wallet, {**payload, **change})
        values["OCTRA_OPERATOR_ROLE"] = "validator"
        values["OCTRA_DATA_DIR"] = str(WORK / "status")
        with mock.patch("validator_enroll.call", return_value=payload), mock.patch(
            "validator_enroll.committed_enrollment", return_value=enrollment,
        ), mock.patch(
            "validator_enroll.membership",
        ) as separate, mock.patch("validator_enroll.node_status") as latest, mock.patch(
            "validator_enroll.load_state", return_value={"transactions": {}},
        ), mock.patch("validator_enroll.emit") as emit:
            show_status(WORK / "node.env", values, wallet)
            separate.assert_not_called()
            latest.assert_not_called()
            emit.assert_any_call(event="chain", head_epoch=20,
                                 state_root="a" * 64, validator_set="b" * 64)

    def test_withdraw_snapshot(self):
        address, pubkey = identity()
        wallet = {"address": address, "pub": pubkey}
        values = {"OCTRA_API_PORT": "8080"}
        args = mock.Mock(no_wait=True)
        for member in [None, MemberView(True, False, None, None, "b" * 64),
                       MemberView(False, True, 24, 24, "b" * 64),
                       MemberView(False, False, None, None, "b" * 64)]:
            enrollment = Enrollment(EnrollmentState.EXITING, 20, 1000000, 1, 8, 9, 20,
                                    "a" * 64, member)
            with self.subTest(member=member), mock.patch(
                "validator_enroll.committed_enrollment", return_value=enrollment,
            ), mock.patch("validator_enroll.membership") as separate, mock.patch(
                "validator_enroll.validator_exit.submit", return_value="d" * 64,
            ) as control, mock.patch("validator_enroll.record_transaction"), mock.patch(
                "validator_enroll.wait_confirmed",
            ), mock.patch("validator_enroll.emit"):
                if member is None or member.active or member.scheduled:
                    with self.assertRaises(ValidatorError):
                        submit_self(WORK / "node.env", values, wallet,
                                    WORK / "wallet.json", "validator_withdraw", args)
                    control.assert_not_called()
                else:
                    submit_self(WORK / "node.env", values, wallet,
                                WORK / "wallet.json", "validator_withdraw", args)
                    control.assert_called_once()
                separate.assert_not_called()

    def test_withdraw_maturity(self):
        address, pubkey = identity()
        wallet = {"address": address, "pub": pubkey}
        values = {"OCTRA_API_PORT": "8080"}
        mature = Enrollment(EnrollmentState.EXITING, 20, 1000000, 1, 8, 9, 20)
        args = mock.Mock(no_wait=True)
        for active, scheduled in [(True, False), (False, True), (False, False)]:
            with self.subTest(active=active, scheduled=scheduled), mock.patch(
                "validator_enroll.committed_enrollment", return_value=mature,
            ), mock.patch("validator_enroll.membership", return_value={
                "active": active, "scheduled": scheduled,
            }), mock.patch("validator_enroll.validator_exit.submit", return_value="d" * 64) as control, mock.patch(
                "validator_enroll.record_transaction",
            ), mock.patch("validator_enroll.wait_confirmed") as wait, mock.patch("validator_enroll.emit"):
                if active or scheduled:
                    with self.assertRaisesRegex(ValidatorError, "removal"):
                        submit_self(WORK / "node.env", values, wallet,
                                    WORK / "wallet.json", "validator_withdraw", args)
                    control.assert_not_called()
                    wait.assert_not_called()
                else:
                    self.assertEqual(submit_self(WORK / "node.env", values, wallet,
                                                 WORK / "wallet.json", "validator_withdraw", args), "d" * 64)
                    control.assert_called_once()
                    wait.assert_called_once()

    def test_join_enrollment(self):
        member = {"active": False, "scheduled": False}
        absent = Enrollment(EnrollmentState.ABSENT, 9, None, None, None, None)
        bonded = Enrollment(EnrollmentState.BONDED, 9, 1000000, 1, None, None)
        ready = Enrollment(EnrollmentState.READY, 9, 1000000, 1, 8, None)
        exiting = Enrollment(EnrollmentState.EXITING, 9, 1000000, 1, 8, 9)
        self.assertEqual(join_step(member, absent), JoinStep.SUBMIT_BOND)
        self.assertEqual(join_step(member, bonded), JoinStep.SUBMIT_READY)
        self.assertEqual(join_step(member, ready), JoinStep.WAIT_SELECTION)
        self.assertEqual(join_step(member, exiting), JoinStep.REFUSE)
        self.assertEqual(
            join_step({"active": True, "scheduled": False}, exiting),
            JoinStep.ACTIVATE,
        )

    def test_bond_duplicate(self):
        enrollment = Enrollment(
            EnrollmentState.BONDED,
            9,
            1000000,
            1,
            None,
            None,
        )
        args = mock.Mock()
        with mock.patch(
            "validator_enroll.committed_enrollment",
            return_value=enrollment,
        ), mock.patch("validator_enroll.control_result") as control:
            with self.assertRaises(ValidatorError):
                submit_bond(
                    WORK / "node.env",
                    {"OCTRA_API_PORT": "8080", "OCTRA_DATA_DIR": str(WORK),
                     "OCTRA_CHAIN_ID": "octra-test"},
                    {},
                    WORK / "wallet.json",
                    1000000,
                    args,
                )
        control.assert_not_called()

    def test_enrollment_nonce(self):
        wallet = {"address": identity()[0]}
        values = {"OCTRA_API_PORT": "8080"}
        with mock.patch(
            "validator_enroll.call",
            return_value={"nonce": 41, "pending_nonce": 41},
        ) as invoke:
            self.assertEqual(next_nonce(values, wallet), 42)
        self.assertEqual(
            invoke.call_args.args,
            ("http://127.0.0.1:8080/rpc", "octra_balance", [wallet["address"]]),
        )

    def test_enrollment_pending(self):
        wallet = {"address": identity()[0]}
        values = {"OCTRA_API_PORT": "8080"}
        cases = [
            {"nonce": 41, "pending_nonce": 42},
            {"nonce": 41, "pending_nonce": 40},
            {"nonce": 41},
            {"nonce": True, "pending_nonce": 1},
            {"nonce": 41.5, "pending_nonce": 41},
            {"nonce": -1, "pending_nonce": -1},
        ]
        for case in cases:
            with self.subTest(case=case), mock.patch(
                "validator_enroll.call", return_value=case,
            ):
                with self.assertRaises(ValidatorError):
                    next_nonce(values, wallet)

    def test_enrollment_nonce_guard(self):
        wallet = {"address": identity()[0]}
        values = {"OCTRA_API_PORT": "8080"}
        with mock.patch(
            "validator_enroll.call",
            return_value={"nonce": 214, "pending_nonce": 215},
        ):
            with self.assertRaisesRegex(
                ValidatorError,
                "wait before enrollment; nonce = 214 pending_nonce = 215",
            ):
                next_nonce(values, wallet)

    def test_ready_message(self):
        values = {"OCTRA_CHAIN_ID": "octra-test"}
        wallet = {"pub": identity()[1]}
        ready = {
            "consensus_pubkey": wallet["pub"],
            "head_epoch": "1503093",
            "state_root": "c" * 64,
            "chain_id": "octra-test",
            "config_hash": "a" * 64,
            "catchup_head_epoch": "1503093",
        }
        value = {"head_epoch": 1503093, "ready": ready}
        self.assertEqual(ready_message(value, values, wallet), ready)
        wide = {**ready, "state_root": "b" * 128}
        self.assertEqual(ready_message({**value, "ready": wide}, values, wallet), wide)
        for field in ready:
            missing = {key: item for key, item in ready.items() if key != field}
            with self.subTest(field=field), self.assertRaises(ValidatorError):
                ready_message({**value, "ready": missing}, values, wallet)
        for field, item in (
            ("chain_id", "another-chain"),
            ("consensus_pubkey", identity()[1]),
            ("head_epoch", "1503092"),
            ("catchup_head_epoch", "1503094"),
            ("head_epoch", True),
            ("head_epoch", 1503093.0),
            ("state_root", "c" * 63),
            ("state_root", "g" * 64),
            ("config_hash", "a" * 128),
            ("config_hash", None),
        ):
            with self.subTest(field=field, item=item), self.assertRaises(ValidatorError):
                ready_message({**value, "ready": {**ready, field: item}}, values, wallet)
        with self.assertRaisesRegex(ValidatorError, "upgrade required"):
            ready_message({"head_epoch": 1503093}, values, wallet)

    def test_ready_proposal(self):
        values = {"OCTRA_CHAIN_ID": "octra-test"}
        wallet = {"pub": identity()[1]}
        ready = {
            "consensus_pubkey": wallet["pub"],
            "head_epoch": "1549000",
            "state_root": "c" * 64,
            "chain_id": "octra-test",
            "config_hash": "a" * 64,
            "catchup_head_epoch": "1549000",
            "head_proposal_id": "b" * 64,
        }
        value = {"head_epoch": 1549000, "ready": ready}
        self.assertEqual(ready_message(value, values, wallet), ready)
        prior = {key: item for key, item in ready.items() if key != "head_proposal_id"}
        self.assertEqual(ready_message({**value, "ready": prior}, values, wallet), prior)
        for proposal in (None, True, 10, "", "b" * 63, "b" * 65, "B" * 64, "g" * 64):
            with self.subTest(proposal = proposal), self.assertRaisesRegex(
                ValidatorError, "invalid readiness head_proposal_id"
            ):
                ready_message(
                    {**value, "ready": {**ready, "head_proposal_id": proposal}}, values, wallet
                )

    def test_ready_payload(self):
        path = CONFIG_ROOT / "test/ready_payload.py"
        self.assertTrue(path.is_file(), "readiness producer is missing from the source")
        main = runpy.run_path(str(path))["main"]
        ready = {
            "head_epoch": "100", "state_root": "b" * 128, "head_proposal_id": "c" * 64,
        }
        response = {"head_epoch": 100, "state_root": "b" * 128, "ready": ready}
        rpc = mock.Mock(return_value = response)
        argv = [str(path), "--rpc", "http://unused", "--fingerprint", "a" * 64]
        with mock.patch.dict(main.__globals__, {"rpc": rpc}):
            with mock.patch.object(sys, "argv", argv), mock.patch("builtins.print") as output:
                main()
            rpc.assert_called_once_with("http://unused", "octra_validatorEnrollment")
            payload = json.loads(output.call_args.args[0])
            self.assertEqual(payload["head_proposal_id"], ready["head_proposal_id"])
            self.assertEqual(payload["head_epoch"], "100")
            self.assertEqual(payload["state_root"], "b" * 128)
            for extra in (["--head-epoch", "101"], ["--state-root", "a" * 64],
                          ["--head-proposal-id", "d" * 64]):
                with self.subTest(extra = extra), mock.patch.object(sys, "argv", argv + extra):
                    with self.assertRaises(SystemExit):
                        main()
            for proposal in (None, "C" * 64, "c" * 63, "g" * 64):
                rpc.return_value = {**response, "ready": {**ready, "head_proposal_id": proposal}}
                with self.subTest(proposal = proposal), mock.patch.object(sys, "argv", argv):
                    with self.assertRaises(SystemExit):
                        main()

    def test_ready_submit(self):
        wallet = {"address": identity()[0], "pub": identity()[1]}
        values = {"OCTRA_CHAIN_ID": "octra-test", "OCTRA_API_PORT": "8080"}
        ready = {
            "consensus_pubkey": wallet["pub"],
            "head_epoch": "1503093",
            "state_root": "c" * 64,
            "chain_id": "octra-test",
            "config_hash": "a" * 64,
            "catchup_head_epoch": "1503093",
        }
        value = {"head_epoch": 1503093, "ready": ready}
        bonded = Enrollment(EnrollmentState.BONDED, 1503093, 1000000, 1501965, None, None)
        args = mock.Mock(no_wait=False)
        with mock.patch("validator_enroll.call", return_value=value), mock.patch(
            "validator_enroll.committed_enrollment", return_value=bonded,
        ), mock.patch("validator_enroll.control_result", return_value="d" * 64) as control, mock.patch(
            "validator_enroll.record_transaction",
        ) as record, mock.patch("validator_enroll.wait_confirmed") as wait, mock.patch(
            "validator_enroll.emit",
        ) as emit:
            self.assertEqual(submit_ready(WORK / "node.env", values, wallet, WORK / "wallet.json", args), "d" * 64)
        self.assertEqual(control.call_args.kwargs, {
            "message": ready,
            "rpc": "http://127.0.0.1:8080/rpc",
            "head": (1503093, "c" * 64),
        })
        record.assert_called_once_with(WORK / "node.env", "ready", "d" * 64)
        wait.assert_called_once_with(values, "d" * 64, args)
        self.assertEqual(emit.call_args.kwargs, {"event": "readiness", "state": "bonded", "ready_epoch": None})

    def test_ready_automatic(self):
        wallet = {"address": identity()[0], "pub": identity()[1]}
        values = {"OCTRA_CHAIN_ID": "octra-test", "OCTRA_API_PORT": "8080"}
        bonded = Enrollment(EnrollmentState.BONDED, 100, 1000000, 50, None, None)
        value = {"duty": {"automatic": True, "head_epoch": "100", "last_pulse": "97"}}
        with mock.patch("validator_enroll.call", return_value=value), mock.patch(
            "validator_enroll.committed_enrollment", return_value=bonded,
        ), mock.patch("validator_enroll.control_result") as control, mock.patch(
            "validator_enroll.resume_join_transaction",
        ) as resume, mock.patch("validator_enroll.emit") as emit:
            self.assertIsNone(submit_ready(
                WORK / "node.env", values, wallet, WORK / "wallet.json", mock.Mock(), resume=True,
            ))
            control.assert_not_called()
            resume.assert_not_called()
            self.assertEqual(emit.call_args.kwargs, {
                "event": "ready", "status": "automatic", "state": "bonded",
                "head_epoch": 100, "last_pulse": 97, "action": "leave_running",
            })
            for duty in (
                {"automatic": True, "head_epoch": "99", "last_pulse": "97"},
                {"automatic": True, "head_epoch": "100", "last_pulse": "101"},
            ):
                with mock.patch("validator_enroll.call", return_value={"duty": duty}):
                    with self.assertRaises(ValidatorError):
                        submit_ready(WORK / "node.env", values, wallet, WORK / "wallet.json", mock.Mock())
            control.assert_not_called()

    def test_ready_control(self):
        values = {
            "OCTRA_OPERATOR_CONTROL_BINARY": str(WORK / "control"),
            "OCTRA_OPERATOR_CONTROL_BINARY_HASH": "b" * 64,
            "OCTRA_OPERATOR_RPC_URL": "https://external.example/rpc",
            "OCTRA_CHAIN_ID": "octra-test",
            "OCTRA_API_PORT": "8080",
        }
        wallet = {"address": identity()[0]}
        options = {"rpc": "http://127.0.0.1:8080/rpc", "head": (42, "a" * 64)}
        result = subprocess.CompletedProcess([], 0, json.dumps({"status": "accepted", "tx_hash": "c" * 64}), "")
        with mock.patch("validator_enroll.sha256_file", return_value="b" * 64), mock.patch(
            "validator_enroll.next_nonce", return_value=78,
        ), mock.patch("validator_enroll.node_status", return_value=options["head"]), mock.patch(
            "validator_enroll.subprocess.run", return_value=result,
        ) as run:
            self.assertEqual(control_result(values, wallet, WORK / "wallet.json", "validator_ready", **options), "c" * 64)
        command = run.call_args.args[0]
        self.assertEqual(command[command.index("--rpc") + 1], options["rpc"])
        self.assertEqual(command[command.index("--nonce") + 1], "78")
        self.assertEqual(run.call_args.kwargs["timeout"], 30)
        with mock.patch("validator_enroll.sha256_file", return_value="b" * 64), mock.patch(
            "validator_enroll.next_nonce", return_value=78,
        ), mock.patch("validator_enroll.node_status", return_value=(43, "d" * 64)), mock.patch(
            "validator_enroll.subprocess.run",
        ) as run:
            with self.assertRaisesRegex(ValidatorError, "nothing sent"):
                control_result(values, wallet, WORK / "wallet.json", "validator_ready", **options)
        run.assert_not_called()

    def test_control_errors(self):
        values = {
            "OCTRA_OPERATOR_CONTROL_BINARY": str(WORK / "control"),
            "OCTRA_OPERATOR_CONTROL_BINARY_HASH": "b" * 64,
            "OCTRA_OPERATOR_RPC_URL": "https://external.example/rpc",
            "OCTRA_CHAIN_ID": "octra-test",
        }
        for detail in ('{"code":102,"message":"invalid nonce"}', "error\n" * 1000):
            result = subprocess.CompletedProcess([], 1, "", detail)
            with mock.patch("validator_enroll.sha256_file", return_value="b" * 64), mock.patch(
                "validator_enroll.next_nonce", return_value=78,
            ), mock.patch("validator_enroll.subprocess.run", return_value=result) as run:
                with self.assertRaises(ValidatorError) as error:
                    control_result(values, {}, WORK / "wallet.json", "validator_ready")
            text = str(error.exception)
            self.assertIn("exit = 1", text)
            self.assertNotIn("wallet.json", text)
            self.assertNotIn("\n", text)
            self.assertLess(len(text), 4200)
            if "invalid nonce" in detail:
                self.assertIn("invalid nonce", text)
            run.assert_called_once()
        with mock.patch("validator_enroll.sha256_file", return_value="b" * 64), mock.patch(
            "validator_enroll.next_nonce", return_value=78,
        ), mock.patch("validator_enroll.subprocess.run", side_effect=subprocess.TimeoutExpired([], 30)) as run:
            with self.assertRaisesRegex(ValidatorError, "result unknown"):
                control_result(values, {}, WORK / "wallet.json", "validator_ready")
        run.assert_called_once()

    def test_join_epoch(self):
        values = {
            "OCTRA_API_PORT": "8080",
            "OCTRA_VALIDATOR_ENTRY_ACTIVATION_EPOCH": "100",
        }
        with mock.patch(
            "validator_enroll.call",
            return_value={"head_epoch": 99, "state_root": "a" * 64},
        ):
            with self.assertRaises(ValidatorError):
                require_join(values)
        with mock.patch(
            "validator_enroll.call",
            return_value={"head_epoch": 100, "state_root": "a" * 64},
        ):
            require_join(values)

    def test_validator_control(self):
        config = WORK / "node.env"
        values = {"OCTRA_OPERATOR_ROLE": "observer"}
        state = {
            "active": True,
            "scheduled": False,
            "activate_epoch": 100,
        }
        with mock.patch("validator_enroll.subprocess.run") as invoke:
            set_validator_mode(config, values, state, True)
        invoke.assert_called_once_with(
            ["sh", str(CONFIG_ROOT / "controls/run.sh")],
            cwd=CONFIG_ROOT,
            check=True,
        )
        self.assertEqual(parse_env(config)["OCTRA_OPERATOR_ROLE"], "validator")

    def test_validator_head(self):
        values = {"OCTRA_API_PORT": "8080"}
        wallet = {"address": identity()[0], "pub": identity()[1]}
        state = {
            "active": True,
            "scheduled": False,
            "activate_epoch": 100,
        }
        args = mock.Mock(wait_seconds=1, poll_seconds=0.1)
        with mock.patch(
            "validator_enroll.node_status",
            side_effect=[(100, "a" * 64), (101, "b" * 64)],
        ), mock.patch(
            "validator_enroll.membership",
            return_value=state,
        ), mock.patch(
            "validator_enroll.time.monotonic",
            side_effect=[0.0, 0.0],
        ), mock.patch("validator_enroll.time.sleep") as pause:
            self.assertEqual(
                wait_active_commit(values, wallet, state, args),
                state,
            )
        pause.assert_not_called()

    def test_selection_pending(self):
        values = {"OCTRA_API_PORT": "8080"}
        wallet = {"address": identity()[0], "pub": identity()[1]}
        state = {
            "active": False,
            "scheduled": False,
            "activate_epoch": None,
            "next_set_epoch": 128,
        }
        args = mock.Mock(wait_seconds=1, poll_seconds=0.1)
        with mock.patch(
            "validator_enroll.membership",
            return_value=state,
        ), mock.patch(
            "validator_enroll.time.monotonic",
            side_effect=[0.0, 0.0, 1.0],
        ), mock.patch("validator_enroll.time.sleep") as pause:
            self.assertIsNone(wait_scheduled(values, wallet, args))
        pause.assert_called_once_with(0.1)

    def test_join_cycle(self):
        from validator_enroll import run_command

        absent = Enrollment(EnrollmentState.ABSENT, 200, None, None, None, None)
        bonded = Enrollment(EnrollmentState.BONDED, 201, 1_000_000, 201, None, None)
        current = [absent]
        state = {"transactions": {"bond": {"tx_hash": "a" * 64}}}
        values = {"OCTRA_API_PORT": "8080"}
        args = mock.Mock(command = "join", config = WORK / "node.env", amount = 1_000_000)

        def apply_bond(*_):
            current[0] = bonded

        with mock.patch("validator_enroll.require_join"), mock.patch(
            "validator_enroll.membership", return_value = {"active": False, "scheduled": False},
        ), mock.patch(
            "validator_enroll.committed_enrollment", side_effect = lambda *_: current[0],
        ), mock.patch("validator_enroll.load_state", return_value = state), mock.patch(
            "validator_enroll.transaction", return_value = {"status": "confirmed", "epoch": 10},
        ), mock.patch("validator_enroll.submit_bond", side_effect = apply_bond) as submit, mock.patch(
            "validator_enroll.submit_ready",
        ) as ready, mock.patch("validator_enroll.wait_scheduled", return_value = None):
            self.assertIsNone(run_command(args, values, {}, WORK / "wallet.json"))
        submit.assert_called_once()
        ready.assert_called_once()

    def test_join_confirmed(self):
        config = WORK / "node.env"
        config.write_text("", encoding="utf-8")
        state = {
            "version": "octra-validator-enrollment",
            "transactions": {
                "bond": {
                    "tx_hash": "a" * 64,
                    "submitted_at": 1,
                },
            },
        }
        (WORK / "enrollment.json").write_text(
            json.dumps(state),
            encoding="utf-8",
        )
        values = {"OCTRA_API_PORT": "8080"}
        args = mock.Mock(no_wait=False, wait_seconds=1, poll_seconds=0.1)
        enrollment = Enrollment(EnrollmentState.BONDED, 101, 1_000_000, 101, None, None)
        with mock.patch(
            "validator_enroll.transaction",
            return_value={"status": "confirmed", "epoch": 101},
        ):
            self.assertTrue(
                resume_join_transaction(config, values, "bond", args, enrollment = enrollment)
            )
        self.assertFalse(
            resume_join_transaction(config, values, "ready", args, enrollment = enrollment)
        )

    def test_join_receipt_epoch(self):
        enrollment = Enrollment(EnrollmentState.BONDED, 201, 1_000_000, 200, None, None)
        state = {"transactions": {"ready": {"tx_hash": "a" * 64}}}
        values = {"OCTRA_API_PORT": "8080"}
        args = mock.Mock(no_wait = False, wait_seconds = 1, poll_seconds = 0.1)
        for epoch, expected in ((199, False), (200, True), (201, True)):
            with self.subTest(epoch = epoch), mock.patch(
                "validator_enroll.load_state", return_value = state,
            ), mock.patch(
                "validator_enroll.transaction", return_value = {"status": "confirmed", "epoch": epoch},
            ), mock.patch("validator_enroll.wait_confirmed") as wait:
                self.assertEqual(resume_join_transaction(
                    WORK / "node.env", values, "ready", args, enrollment = enrollment,
                ), expected)
                wait.assert_not_called()
        for epoch in (None, -1, True, 202):
            with self.subTest(epoch = epoch), mock.patch(
                "validator_enroll.load_state", return_value = state,
            ), mock.patch(
                "validator_enroll.transaction", return_value = {"status": "confirmed", "epoch": epoch},
            ), self.assertRaises(ValidatorError):
                resume_join_transaction(
                    WORK / "node.env", values, "ready", args, enrollment = enrollment,
                )

    def test_join_pending_kept(self):
        enrollment = Enrollment(EnrollmentState.ABSENT, 201, None, None, None, None)
        state = {"transactions": {"bond": {"tx_hash": "a" * 64}}}
        values = {"OCTRA_API_PORT": "8080"}
        args = mock.Mock(no_wait = False, wait_seconds = 1, poll_seconds = 0.1)
        with mock.patch("validator_enroll.load_state", return_value = state), mock.patch(
            "validator_enroll.transaction", return_value = {"status": "pending"},
        ), mock.patch("validator_enroll.wait_confirmed") as wait:
            self.assertTrue(resume_join_transaction(
                WORK / "node.env", values, "bond", args, enrollment = enrollment,
            ))
        wait.assert_called_once_with(values, "a" * 64, args)

    def test_ready_resubmit(self):
        config = WORK / "node.env"
        config.write_text("", encoding="utf-8")
        state = {
            "version": "octra-validator-enrollment",
            "transactions": {
                "ready": {
                    "tx_hash": "b" * 64,
                    "submitted_at": 1,
                },
            },
        }
        (WORK / "enrollment.json").write_text(
            json.dumps(state),
            encoding="utf-8",
        )
        values = {"OCTRA_API_PORT": "8080"}
        args = mock.Mock(no_wait=False, wait_seconds=1, poll_seconds=0.1)
        with mock.patch("validator_enroll.transaction", return_value=None):
            self.assertFalse(
                resume_join_transaction(
                    config,
                    values,
                    "ready",
                    args,
                    enrollment = Enrollment(EnrollmentState.BONDED, 201, 1_000_000, 200, None, None),
                    missing_ok = True,
                )
            )

    def test_operator_pm2_name(self):
        self.assertEqual(operator_pm2_name("val01"), "octra-val01")
        self.assertEqual(operator_pm2_name("octra-val01"), "octra-val01")

    def test_promotion_observer(self):
        values = {"OCTRA_OPERATOR_ROLE": "observer"}
        self.assertEqual(promotion_readiness(values, WORK), "pending")
        (WORK / "ready_to_vote.json").write_text("{}\n", encoding="utf-8")
        self.assertEqual(promotion_readiness(values, WORK), "invalid")

    def test_validator_active_marker(self):
        values = {"OCTRA_OPERATOR_ROLE": "validator"}
        self.assertEqual(promotion_readiness(values, WORK), "not_required")

    def test_validator_strict_marker(self):
        values = {
            "OCTRA_OPERATOR_ROLE": "validator",
            "OCTRA_VALIDATOR_READY_STRICT": "1",
        }
        self.assertEqual(promotion_readiness(values, WORK), "pending")
        (WORK / "ready_to_vote.json").write_text("{}\n", encoding="utf-8")
        self.assertEqual(promotion_readiness(values, WORK), "invalid")

    def test_validator_chain_ready(self):
        values = {
            "OCTRA_OPERATOR_ROLE": "validator",
            "OCTRA_VALIDATOR_ENTRY_ACTIVATION_EPOCH": "100",
            "OCTRA_VALIDATOR_READY_STRICT": "1",
        }
        self.assertEqual(promotion_readiness(values, WORK), "unknown")
        for head, expected in [(98, "pending"), (99, "not_required"), (100, "not_required")]:
            (WORK / "HEAD.json").write_text(json.dumps({"epoch_id": head, "state_root": "3" * 64, "txid_hi": 500}))
            self.assertEqual(promotion_readiness(values, WORK), expected)

    def test_guard_join(self):
        data, config, wallet, _ = self.recovery_identity(".keys/join")
        local = parse_env(config)
        bundle = Path(local["OCTRA_OPERATOR_NETWORK_BUNDLE"])
        net = parse_env(bundle)
        net["OCTRA_VALIDATOR_READY_STRICT"] = "1"
        program = data.parent / "program"
        program.write_bytes(b"guard checks file identity")
        program.chmod(0o700)
        for key in ["OCTRA_PVAC_VERIFY_WORKER", "OCTRA_OPERATOR_CONTROL_BINARY"]:
            local[key] = str(program)
            local[key + "_HASH"] = sha256_file(program)
        local["OCTRA_OPERATOR_BINARY"] = str(program)
        local["OCTRA_BINARY_HASH"] = sha256_file(program)
        def guard(head, role, reason):
            (data / "HEAD.json").write_text(json.dumps({"epoch_id": head, "state_root": "3" * 64, "txid_hi": 500}))
            write_env(bundle, net)
            write_env(config, {**local, **net, "OCTRA_OPERATOR_NETWORK_SHA256": sha256_file(bundle),
                "OCTRA_OPERATOR_ROLE": role, "OCTRA_CONSENSUS_MODE": "bft" if role == "validator" else "observer"})
            cmd = [sys.executable, str(CONFIG_ROOT / "controls/lib/validator_guard.py"), "--config", str(config)]
            env = {k: v for k, v in os.environ.items() if not k.startswith("OCTRA_")}
            got = subprocess.run(cmd, env = env, capture_output = True, text = True, timeout = 10)
            self.assertEqual(got.returncode, 0 if reason is None else 1, got.stdout + got.stderr)
            self.assertIn(reason or "status = ready", got.stdout)
        guard(198, "validator", "validator identity is not active")
        guard(198, "observer", None)
        guard(199, "validator", None)
        guard(200, "validator", None)
        guard(200.5, "validator", "invalid checkpoint HEAD.json")
        entries = net["OCTRA_VALIDATORS"].split(",")
        entries[0] = wallet["address"] + ":" + wallet["pub"]
        net["OCTRA_VALIDATORS"] = ",".join(entries)
        guard(198, "validator", "ready-to-vote marker is invalid")
        def signed(epoch, root, records):
            message = "|".join(["octra:observer:readiness", net["OCTRA_CHAIN_ID"], wallet["address"],
                str(epoch), root, str(records)])
            signature = SigningKey(base64.b64decode(wallet["priv"])).sign(message.encode()).signature
            return {"version": "octra-observer-ready", "status": "observer_ready", "chain_id": net["OCTRA_CHAIN_ID"],
                "validator": wallet["address"], "validator_pubkey": wallet["pub"], "state_root": root,
                "ready_epoch": str(epoch), "catchup_records_verified": records, "sign_payload": message,
                "signature": base64.b64encode(signature).decode("ascii")}
        marker = signed(198, "3" * 64, 1)
        path = data / "ready_to_vote.json"
        path.write_text(json.dumps(marker))
        guard(198, "validator", None)
        self.assertEqual(promotion_readiness(parse_env(config), data), "ready")
        guard(197, "validator", "ready-to-vote marker differs from local head")
        path.write_text(json.dumps({**marker, "signature": base64.b64encode(bytes(64)).decode("ascii")}))
        guard(198, "validator", "ready-to-vote marker is invalid")
        path.write_text(json.dumps({**marker, "ready_epoch": 197}))
        guard(198, "validator", "ready-to-vote marker is invalid")
        self.assertEqual(promotion_readiness(parse_env(config), data), "invalid")
        for epoch, root, count, reason in [
            (198, "4" * 64, 1, "differs from local head"), (99, "4" * 64, 1, "differs from checkpoint"),
            (98, "3" * 64, 1, "predates checkpoint"), (198, "3" * 64, 0, "fields are invalid"),
            (198, "3" * 64, "1", "fields are invalid"), (99, "3" * 64, 1, None)]:
            path.write_text(json.dumps(signed(epoch, root, count)))
            guard(198, "validator", reason)
        net["OCTRA_VALIDATOR_READY_STRICT"] = "yes"
        guard(198, "validator", "invalid strict readiness flag")
        guard(200, "observer", "invalid strict readiness flag")
        guard(200, "validator", "invalid strict readiness flag")
        self.assertEqual(promotion_readiness(parse_env(config), data), "unknown")

    def test_config_rpc(self):
        data, config, _, _ = self.recovery_identity(".keys/rpc")
        values = parse_env(config)
        binary = str(data.parent / "state_sync_client")
        base = ["validator_config", "--yes", "--name", "test", "--role", "observer", "--api-port", "19811",
            "--advertise", "127.0.0.1:19000", "--data-dir", str(data), "--network", values["OCTRA_OPERATOR_NETWORK_BUNDLE"],
            "--network-sha", values["OCTRA_OPERATOR_NETWORK_SHA256"], "--binary", binary,
            "--control-binary", binary, "--sync-binary", binary, "--worker", binary]
        own = urlunsplit(("http", "127.0.0.1:19811", "/rpc", "", ""))
        other = urlunsplit(("https", "operator.example", "/rpc", "", ""))
        for args, expected in [([], own), (["--rpc", other], other)]:
            output = data.parent / ("explicit.env" if args else "default.env")
            with mock.patch.object(validator_config, "ROOT", data.parent), mock.patch.object(
                validator_config, "missing_runtime", return_value = []), mock.patch.object(
                sys, "argv", base + ["--config", str(output)] + args):
                validator_config.main()
            self.assertEqual(parse_env(output)["OCTRA_OPERATOR_RPC_URL"], expected)
        bundle = Path(values["OCTRA_OPERATOR_NETWORK_BUNDLE"])
        net = parse_env(bundle)
        net["OCTRA_CHAIN_ID"] = "octra-devnet-9871-cluster"
        write_env(bundle, net)
        base[base.index("--network-sha") + 1] = sha256_file(bundle)
        output = data.parent / "public.env"
        with mock.patch.object(validator_config, "ROOT", data.parent), mock.patch.object(
            validator_config, "missing_runtime", return_value = []), mock.patch.object(
            sys, "argv", base + ["--config", str(output)]):
            validator_config.main()
        self.assertEqual(parse_env(output)["OCTRA_OPERATOR_RPC_URL"],
            urlunsplit(("https", "devnet.octrascan.io", "/rpc", "", "")))

    def test_snapshot_atomic(self):
        values = network_values()
        snapshot = WORK / "stage/snapshots/abc"
        data = snapshot / "data"
        (data / "irmin_store").mkdir(parents=True)
        (data / "chaindata").mkdir()
        (data / "HEAD.json").write_text(
            '{"epoch_id":101,"state_root":"' + "5" * 64 + '","txid_hi":"510"}\n',
            encoding="utf-8",
        )
        marker = {
            "version": "octra-state-sync-verified",
            "status": "snapshot_verified",
            "voting": False,
            "chain_id": values["OCTRA_CHAIN_ID"],
            "config_hash": values["OCTRA_CONSENSUS_CONFIG_HASH"],
            "manifest_hash": "a" * 64,
            "snapshot_epoch": "101",
        }
        (snapshot / "snapshot_verified.json").write_text(
            json.dumps(marker),
            encoding="utf-8",
        )
        (snapshot / "certificate.json").write_text("{}\n", encoding="utf-8")
        selected = load_verified_snapshot(WORK / "stage", values)
        target = WORK / "installed"
        install_verified_snapshot(selected, target)
        self.assertTrue((target / "HEAD.json").is_file())
        self.assertTrue((target / ".state_sync/snapshot_verified.json").is_file())
        self.assertFalse(data.exists())

    def test_sync_stage_identity(self):
        saved = WORK / "snapshot"
        source = saved / "data"
        source.mkdir(parents = True)
        target = WORK / "installed"
        identity = WORK / "identity.json"
        owner = ensure_wallet(identity)
        other = ensure_wallet(source / "wallet.json")
        for name in ("snapshot_verified.json", "certificate.json"):
            (saved / name).write_text("{}", encoding = "ascii")
        with self.assertRaisesRegex(ValidatorError, "stage identity differs: path = .*wallet.json"):
            install_verified_snapshot(saved, target, identity = (identity, owner))
        self.assertFalse(target.exists())
        self.assertEqual(load_wallet(source / "wallet.json"), other)
        copy_private(source / "wallet.json", identity)
        (source / "wallet.json").unlink()
        with self.assertRaisesRegex(ValidatorError, "copied identity differs"):
            install_verified_snapshot(saved, target, identity = (identity, owner))
        self.assertFalse(target.exists())
        self.assertEqual(load_wallet(source / "wallet.json"), other)
        write_private_json(identity, owner)
        copy_private(identity, source / "wallet.json")
        install_verified_snapshot(saved, target, identity = (identity, owner))
        self.assertEqual(load_wallet(target / "wallet.json"), owner)
        self.assertFalse(source.exists())

    def test_sync_prepare_retry(self):
        saved = WORK / "snapshot"
        source = saved / "data"
        source.mkdir(parents = True)
        target = WORK / "installed"
        prior = WORK / "prior"
        (prior / "validator-control").mkdir(parents = True, mode = 0o700)
        write_private_json(prior / "validator-control/exit.json", {"signed": "intent"})
        for name in ("snapshot_verified.json", "certificate.json"):
            (saved / name).write_text("{}", encoding = "ascii")
        guard = make_need("octra-test", "root", 101, 100, None)
        control = prior / "validator-control"
        control.chmod(0o755)
        with self.assertRaisesRegex(ValidatorError, "^preserved validator control directory is not private$"):
            install_verified_snapshot(saved, target, guard = guard, prior = prior)
        self.assertFalse(target.exists())
        control.chmod(0o700)
        intent = control / "exit.json"
        intent.write_text("[", encoding = "ascii")
        with self.assertRaisesRegex(ValidatorError, "^invalid validator exit outbox JSON$"):
            install_verified_snapshot(saved, target, guard = guard, prior = prior)
        self.assertFalse(target.exists())
        write_private_json(intent, {"signed": "intent"})
        with mock.patch("validator_config.write_private_json", side_effect = OSError("disk write failed")):
            with self.assertRaisesRegex(OSError, "disk write failed"):
                install_verified_snapshot(saved, target, guard = guard, prior = prior)
        self.assertFalse(target.exists())
        copied = source / "validator-control/exit.json"
        original = copied.read_bytes()
        write_private_json(copied, {"signed": "changed"})
        with self.assertRaisesRegex(ValidatorError, "stage control records differ: path = .*validator-control"):
            install_verified_snapshot(saved, target, guard = guard, prior = prior)
        copied.write_bytes(original)
        extra = copied.with_name("extra.json")
        write_private_json(extra, {})
        with self.assertRaisesRegex(ValidatorError, "stage control records differ: path = .*validator-control"):
            install_verified_snapshot(saved, target, guard = guard, prior = prior)
        extra.unlink()
        partial = copied.with_name("exit.json.new")
        partial.write_text("partial", encoding = "ascii")
        partial.chmod(0o600)
        replace = os.replace
        def interrupted(source, destination):
            if Path(destination) == target:
                raise OSError("rename failed")
            replace(source, destination)
        with mock.patch("validator_config.os.replace", side_effect = interrupted):
            with self.assertRaisesRegex(OSError, "rename failed"):
                install_verified_snapshot(saved, target, guard = guard, prior = prior)
        self.assertFalse(target.exists())
        self.assertFalse(partial.exists())
        evidence = source / ".state_sync"
        held = saved / "evidence"
        evidence.replace(held)
        evidence.symlink_to(held, target_is_directory = True)
        with self.assertRaisesRegex(ValidatorError, "evidence directory is not private"):
            install_verified_snapshot(saved, target, guard = guard, prior = prior)
        evidence.unlink()
        held.replace(evidence)
        install_verified_snapshot(saved, target, guard = guard, prior = prior)
        self.assertEqual(read_need(target, guard.chain), guard)
        self.assertEqual((target / "validator-control/exit.json").read_bytes(),
            (prior / "validator-control/exit.json").read_bytes())

    def test_sync_cleanup(self):
        stage = WORK / "stage"
        root = stage / "snapshots"
        old = root / ("a" * 64)
        old.mkdir(parents=True)
        (old / "partial").write_bytes(b"download")
        outside = WORK / "outside"
        outside.mkdir()
        (outside / "keep").write_bytes(b"preserve")
        (old / "link").symlink_to(outside.resolve(), target_is_directory=True)
        (root / ("b" * 64)).symlink_to(outside.resolve(), target_is_directory=True)
        (root / "notes").mkdir()
        with sync_lock(stage):
            prune_sync(stage)
        self.assertFalse(old.exists())
        self.assertEqual((outside / "keep").read_bytes(), b"preserve")
        self.assertTrue((root / ("b" * 64)).is_symlink())
        self.assertTrue((root / "notes").is_dir())

    def test_sync_cleanup_retry(self):
        stage = WORK / "stage"
        old = stage / "snapshots" / ("a" * 64)
        old.mkdir(parents=True)
        (old / "certificate.json").write_text("{}", encoding="utf-8")
        (old / "partial").write_bytes(b"download")
        def interrupt(path):
            (path / "certificate.json").unlink()
            raise OSError("interrupted")
        with mock.patch("validator_config.shutil.rmtree", side_effect=interrupt):
            prune_sync(stage)
        self.assertTrue(old.exists())
        prune_sync(stage)
        self.assertFalse(old.exists())

    def test_sync_install_order(self):
        stage = WORK / "stage"
        target = WORK / "data"
        selected = stage / "snapshots" / ("a" * 64)
        selected.mkdir(parents=True)
        for valid in (False, True):
            with mock.patch("validator_config.run"), mock.patch(
                "validator_config.load_verified_snapshot", return_value=selected
            ), mock.patch("validator_config.validate_checkpoint", return_value={"epoch": 101}), mock.patch(
                "validator_config.install_verified_snapshot"
            ) as install, mock.patch("validator_config.state_ready", return_value=valid), mock.patch(
                "validator_config.prune_sync"
            ) as prune:
                if valid:
                    sync_snapshot("sync", stage, target, network_values(), [], 2, 1)
                    prune.assert_called_once_with(stage)
                else:
                    with self.assertRaisesRegex(ValidatorError, "without a valid checkpoint"):
                        sync_snapshot("sync", stage, target, network_values(), [], 2, 1)
                    prune.assert_not_called()
                install.assert_called_once_with(selected, target, guard = None, prior = None, identity = None)

    def test_sync_stage_lock(self):
        stage = WORK / "stage"
        stage.mkdir()
        program = (
            "import fcntl,sys; "
            "f=open(sys.argv[1], 'r+'); "
            "fcntl.lockf(f, fcntl.LOCK_EX | fcntl.LOCK_NB)"
        )
        with sync_lock(stage):
            result = subprocess.run([sys.executable, "-c", program, str(stage / "sync.lock")],
                capture_output=True, check=False)
            self.assertNotEqual(result.returncode, 0)
            self.assertIn(b"BlockingIOError", result.stderr)
        result = subprocess.run([sys.executable, "-c", program, str(stage / "sync.lock")],
            capture_output=True, check=False)
        self.assertEqual(result.returncode, 0, result.stderr)

    def test_sync_prior_link(self):
        data = WORK / "volume/data"
        saved = data.with_name("data.prior-99")
        saved.mkdir(parents = True)
        link = WORK / "home/data"
        link.parent.mkdir()
        link.symlink_to(data, target_is_directory = True)
        binary = WORK / "sync"
        binary.write_bytes(b"checked client")
        args = mock.Mock(yes = True, sync = True, sync_binary = str(binary),
            sync_url = [], sync_stage = str(WORK / "stage"),
            sync_concurrency = 1, sync_source_concurrency = 1)
        for target in (data, link):
            with self.subTest(target = target):
                with mock.patch("validator_config.sync_snapshot") as sync:
                    with self.assertRaisesRegex(ValidatorError, "preserved state.*--prior"):
                        maybe_sync(args, target, network_values())
                    sync.assert_not_called()

    def test_checkpoint_root(self):
        data = WORK / "data"
        (data / "irmin_store").mkdir(parents=True)
        (data / "chaindata").mkdir()
        (data / "HEAD.json").write_text(
            '{"epoch_id":99,"state_root":"' + "4" * 64 + '","txid_hi":"500"}\n',
            encoding="utf-8",
        )
        with self.assertRaises(ValidatorError):
            validate_checkpoint(data, network_values())

    def test_checkpoint_restart(self):
        data = WORK / "data"
        (data / "irmin_store").mkdir(parents=True)
        (data / "chaindata").mkdir()
        (data / "HEAD.json").write_text(
            '{"epoch_id":101,"state_root":"' + "5" * 64 + '","txid_hi":"510"}\n',
            encoding="utf-8",
        )
        values = network_values()
        validate_checkpoint(data, values, allow_progress=True)
        with self.assertRaises(ValidatorError):
            validate_checkpoint(data, values)

    def test_env_literals(self):
        marker = WORK / "executed"
        bundle = WORK / "hostile.env"
        bundle.write_text(f"OCTRA_CHAIN_ID='$(touch {marker})'\n", encoding="utf-8")
        values = parse_env(bundle)
        self.assertFalse(marker.exists())
        self.assertEqual(values["OCTRA_CHAIN_ID"], f"$(touch {marker})")

    def test_source_commit(self):
        root = WORK / "source-tree"
        root.mkdir()
        (root / "SOURCE_COMMIT").write_text("invalid\n", encoding="utf-8")
        with mock.patch("validator_config.ROOT", root):
            with self.assertRaisesRegex(ValidatorError, "SOURCE_COMMIT is invalid"):
                source_commit()

    def test_config_binding(self):
        root = WORK / "config_binding"
        config = root / ".keys/validator/node.env"
        network = root / "config/network.env"
        paths = {
            "ROOT": root,
            "DEFAULT_BINARY": root / "artifacts/octra_node.exe",
            "DEFAULT_WORKER": root / "artifacts/octra_pvac_worker.exe",
            "DEFAULT_SYNC_BINARY": root / "artifacts/octra_state_sync_client.exe",
            "DEFAULT_CONTROL_BINARY": root / "artifacts/bft_control_tx.exe",
        }
        for key, path in paths.items():
            if key != "ROOT":
                path.parent.mkdir(parents = True, exist_ok = True)
                path.write_bytes(key.encode("ascii"))
        write_env(network, network_values())
        digest = hashlib.sha256(network.read_bytes()).hexdigest()
        argv = [
            "config", "--yes", "--role", "observer", "--name", "test",
            "--network", str(network), "--network-sha", digest,
            "--config", str(config), "--data-dir", str(root / "data"),
            "--advertise", "127.0.0.1:18400", "--consensus-port", "18400",
            "--binary", str(paths["DEFAULT_BINARY"]),
            "--worker", str(paths["DEFAULT_WORKER"]),
            "--sync-binary", str(paths["DEFAULT_SYNC_BINARY"]),
            "--control-binary", str(paths["DEFAULT_CONTROL_BINARY"]),
        ]
        with mock.patch.multiple("validator_config", **paths), \
                mock.patch("sys.argv", argv), \
                mock.patch("validator_config.missing_runtime", return_value = []), \
                mock.patch("validator_config.resource_report"), \
                mock.patch("validator_config.maybe_sync"), \
                mock.patch("validator_config.emit"), \
                mock.patch("validator_config.bind_wallet", return_value = {
                    "address": "oct_test", "pub": "test",
                }):
            for source in [None, "a" * 40]:
                with self.subTest(source = source):
                    if source is not None:
                        (root / "SOURCE_COMMIT").write_text(source, encoding = "ascii")
                    configure()
                    require_runtime_binding(config)
                    self.assertEqual(parse_env(config)["OCTRA_SOURCE_COMMIT"], source or "")

    def test_run_order(self):
        source_path = Path(__file__).resolve().parent / "run.sh"
        exported_path = Path(__file__).resolve().parent.parent / "run.sh"
        script_path = source_path if source_path.is_file() else exported_path
        script = script_path.read_text(encoding="utf-8")
        binding = script.index("--check-runtime")
        recovery = script.index("validator_recover.py")
        guard = script.index("validator_guard.py")
        source = script.index('. "$CONFIG"')
        cleanup = script.index("validator_process.py")
        runtime = script.index('mkdir -p "$ROOT/data"')
        start = script.index('pm2 start "$OCTRA_OPERATOR_BINARY"')
        self.assertLess(binding, recovery)
        self.assertLess(recovery, guard)
        self.assertLess(guard, source)
        self.assertLess(source, cleanup)
        self.assertLess(cleanup, start)
        self.assertLess(runtime, start)
        self.assertNotIn("pm2 restart", script)

    def test_recover_options(self):
        source_path = Path(__file__).resolve().parent / "recover.sh"
        exported_path = Path(__file__).resolve().parent.parent / "recover.sh"
        script_path = source_path if source_path.is_file() else exported_path
        script = script_path.read_text(encoding="utf-8")
        self.assertIn('validator_recover.py" --config "$CONFIG" "$@"', script)

    def test_runtime_rebind(self):
        root = WORK / "build"
        config = WORK / "live/.keys/validator/node.env"
        packaged_network = root / "config/network.env"
        installed_network = config.parent / "network.env"
        binary = root / "artifacts/octra_node.exe"
        worker = root / "artifacts/octra_pvac_worker.exe"
        sync_binary = root / "artifacts/octra_state_sync_client.exe"
        control_binary = root / "artifacts/bft_control_tx.exe"
        floor_binary = root / "artifacts/vote_floor.exe"
        for path, body in (
            (root / "SOURCE_COMMIT", b"a" * 40 + b"\n"),
            (packaged_network, b"network\n"),
            (installed_network, b"network\n"),
            (binary, b"node"),
            (worker, b"worker"),
            (sync_binary, b"sync"),
            (control_binary, b"control"),
            (floor_binary, b"floor"),
        ):
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(body)
        network_hash = hashlib.sha256(b"network\n").hexdigest()
        write_env(config, {
            "OCTRA_DATA_DIR": "/srv/octra/data/node",
            "OCTRA_OPERATOR_BINARY": "/old/artifacts/octra_node.exe",
            "OCTRA_OPERATOR_NETWORK_SHA256": network_hash,
            "OCTRA_OPERATOR_ROLE": "validator",
            "OCTRA_STATE_SYNC_ENABLE": "1",
        })
        paths = {
            "ROOT": root,
            "DEFAULT_BINARY": binary,
            "DEFAULT_WORKER": worker,
            "DEFAULT_SYNC_BINARY": sync_binary,
            "DEFAULT_CONTROL_BINARY": control_binary,
            "DEFAULT_FLOOR_BINARY": floor_binary,
        }
        with mock.patch.multiple("validator_config", **paths):
            with self.assertRaisesRegex(ValidatorError, "runtime binding mismatch") as caught:
                require_runtime_binding(config)
            self.assertIn("OCTRA_OPERATOR_BINARY", str(caught.exception))
            self.assertIn("OCTRA_BINARY_HASH", str(caught.exception))
            self.assertIn("controls/run.sh --rebind-runtime", str(caught.exception))
            rebind_runtime(config)
            require_runtime_binding(config)
        values = parse_env(config)
        self.assertEqual(values["OCTRA_DATA_DIR"], "/srv/octra/data/node")
        self.assertEqual(values["OCTRA_OPERATOR_ROLE"], "validator")
        self.assertEqual(values["OCTRA_STATE_SYNC_ENABLE"], "1")
        self.assertEqual(values["OCTRA_OPERATOR_BINARY"], str(binary.resolve()))
        self.assertEqual(values["OCTRA_BINARY_HASH"], hashlib.sha256(b"node").hexdigest())
        self.assertEqual(values["OCTRA_SOURCE_COMMIT"], "a" * 40)
        self.assertEqual(
            values["OCTRA_OPERATOR_NETWORK_BUNDLE"],
            str(installed_network.resolve()),
        )

    def test_bundle_files(self):
        root = WORK / "build"
        config = WORK / "live/node.env"
        packaged = root / "config/network.env"
        installed = config.parent / "network.env"
        body = b"network\n"
        values = {"OCTRA_OPERATOR_NETWORK_SHA256": hashlib.sha256(body).hexdigest()}
        with mock.patch("validator_config.ROOT", root):
            for path in (packaged, installed):
                path.parent.mkdir(parents = True, exist_ok = True)
                path.write_bytes(body)
            require_network_binding(values, config)
            for path in (packaged, installed):
                with self.subTest(path = path):
                    path.unlink()
                    with self.assertRaisesRegex(ValidatorError, "network bundle is missing") as caught:
                        require_network_binding(values, config)
                    self.assertIn(str(path), str(caught.exception))
                    path.write_bytes(b"different\n")
                    with self.assertRaisesRegex(ValidatorError, "network bundle hash mismatch") as caught:
                        require_network_binding(values, config)
                    self.assertIn(str(path), str(caught.exception))
                    path.write_bytes(body)
                    require_network_binding(values, config)

    def test_consensus_input_freeze(self):
        names = (
            "OCTRA_BFT_ADMIT_OPS", "OCTRA_BFT_CRYPTO_PROFILE",
            "OCTRA_BFT_PROPOSAL_MAX_BYTES", "OCTRA_BFT_PROPOSAL_MAX_OU",
            "OCTRA_BFT_PROPOSAL_MAX_TXS", "OCTRA_BFT_RELEASE_PROFILE",
            "OCTRA_EMISSION_ACTIVATION_EPOCH", "OCTRA_EMISSION_GUARD",
            "OCTRA_EMISSION_PROFILE", "OCTRA_FEE_RECIPIENT",
            "OCTRA_FHE_MAX_PER_EPOCH", "OCTRA_MULTI_EXEC_MAX_CALLS",
            "OCTRA_PREVERIFY_RECEIPT_ACTIVATION_EPOCH",
            "OCTRA_PRIVATE_RESULT_ACTIVATION_EPOCH",
            "OCTRA_PROPOSAL_PROTOCOL_ACTIVATION_EPOCH", "OCTRA_PVAC_MIGRATION_ROOT",
            "OCTRA_STEALTH_INLINE_VERIFY", "OCTRA_STEALTH_MAX_DEFER",
            "OCTRA_STEALTH_MAX_PER_EPOCH", "OCTRA_STEALTH_MIN_OU",
            "OCTRA_VALIDATOR_ENTRY_ACTIVATION_EPOCH",
        )
        self.assertEqual(set(names), validator_config.CONSENSUS_INPUTS)
        for name in names:
            for before, after in (({}, {name: "1"}), ({name: "1"}, {}),
                    ({name: "1"}, {name: "2"})):
                with self.subTest(name = name, before = before, after = after):
                    with self.assertRaisesRegex(ValidatorError, "consensus input change refused: " + name):
                        validator_config.require_consensus_inputs(before, after)
            validator_config.require_consensus_inputs({name: "1"}, {name: "1"})

    def test_network_adopt_cli(self):
        config = WORK / "adopt-cli/node.env"
        installed = config.parent / "network.env"
        bundle = WORK / "adopt-cli/next.env"
        current = network_values()
        write_env(installed, current)
        initial = {**current, "OCTRA_DATA_DIR": str(WORK / "unused-state"),
            "OCTRA_OPERATOR_NETWORK_BUNDLE": str(installed),
            "OCTRA_OPERATOR_NETWORK_SHA256": hashlib.sha256(installed.read_bytes()).hexdigest()}
        write_env(config, initial)
        original = {path: path.read_bytes() for path in (config, installed)}
        for key, value in (("OCTRA_BFT_PROPOSAL_MAX_OU", "4000"),
                ("OCTRA_STEALTH_MIN_OU", "6000"),
                ("OCTRA_PRIVATE_RESULT_ACTIVATION_EPOCH", "201")):
            with self.subTest(key = key):
                write_env(bundle, {**current, key: value})
                command = [sys.executable, "-B", validator_config.__file__, "--adopt-network",
                    "--config", str(config), "--network", str(bundle),
                    "--network-sha", hashlib.sha256(bundle.read_bytes()).hexdigest()]
                result = subprocess.run(command, capture_output = True, text = True, timeout = 15)
                self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
                self.assertIn("consensus input change refused: " + key, result.stdout)
                self.assertEqual({path: path.read_bytes() for path in original}, original)
        selected = {**current, "OCTRA_BOOTSTRAP_PEERS": "new-a:19000,new-b:19000",
            "OCTRA_PEERS": "new-a:19000,new-b:19000", "OCTRA_JOIN_RPC": "https://head.example",
            "OCTRA_STATE_SYNC_SOURCES": "https://sync.example"}
        write_env(bundle, selected)
        command = [sys.executable, "-B", validator_config.__file__, "--adopt-network",
            "--config", str(config), "--network", str(bundle),
            "--network-sha", hashlib.sha256(bundle.read_bytes()).hexdigest()]
        result = subprocess.run(command, capture_output = True, text = True, timeout = 15)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        adopted = parse_env(config)
        self.assertEqual(adopted["OCTRA_JOIN_RPC"], selected["OCTRA_JOIN_RPC"])
        self.assertEqual(adopted["OCTRA_STATE_SYNC_SOURCES"], selected["OCTRA_STATE_SYNC_SOURCES"])
        self.assertEqual(adopted["OCTRA_BOOTSTRAP_PEERS"], selected["OCTRA_BOOTSTRAP_PEERS"])
        self.assertEqual({key: adopted.get(key) for key in validator_config.CONSENSUS_INPUTS},
            {key: initial.get(key) for key in validator_config.CONSENSUS_INPUTS})

    def test_network_adoption(self):
        config = WORK / "live/.keys/validator/node.env"
        installed = config.parent / "network.env"
        bundle = WORK / "build/config/network.env"
        current = network_values()
        current["OCTRA_BOOTSTRAP_PEERS"] = "old-a:19000,old-b:19000"
        current["OCTRA_PEERS"] = current["OCTRA_BOOTSTRAP_PEERS"]
        next_values = network_values()
        next_values["OCTRA_BOOTSTRAP_PEERS"] = "new-a:19000,new-b:19000"
        next_values["OCTRA_PEERS"] = next_values["OCTRA_BOOTSTRAP_PEERS"]
        write_env(installed, current)
        write_env(bundle, next_values)
        write_env(config, {
            **current,
            "OCTRA_DATA_DIR": "/srv/octra/data/node",
            "OCTRA_OPERATOR_NETWORK_BUNDLE": str(installed),
            "OCTRA_OPERATOR_NETWORK_SHA256": hashlib.sha256(
                installed.read_bytes()
            ).hexdigest(),
            "OCTRA_OPERATOR_ROLE": "validator",
        })
        bundle_hash = hashlib.sha256(bundle.read_bytes()).hexdigest()
        adopt_network(config, bundle, bundle_hash)
        values = parse_env(config)
        self.assertEqual(values["OCTRA_DATA_DIR"], "/srv/octra/data/node")
        self.assertEqual(values["OCTRA_OPERATOR_ROLE"], "validator")
        self.assertEqual(values["OCTRA_BOOTSTRAP_PEERS"], "new-a:19000,new-b:19000")
        self.assertEqual(values["OCTRA_OPERATOR_NETWORK_SHA256"], bundle_hash)
        self.assertEqual(installed.read_bytes(), bundle.read_bytes())

    def test_install_data(self):
        source_path = Path(__file__).resolve().parent / "install.sh"
        exported_path = Path(__file__).resolve().parent.parent / "install.sh"
        script_path = source_path if source_path.is_file() else exported_path
        script = script_path.read_text(encoding="utf-8")
        self.assertIn("OCTRA_DATA_ROOT", script)
        self.assertIn('run_root install -d -m 700 -o "$OPERATOR_USER"', script)
        self.assertIn('TOOLCHAIN_ROOT="$ROOT/runtime_data/toolchains"', script)
        self.assertIn('CARGO_HOME="$TOOLCHAIN_ROOT/cargo"', script)
        self.assertIn('RUSTUP_HOME="$TOOLCHAIN_ROOT/rustup"', script)
        self.assertIn('OCAML_TOOLCHAIN=4.14.2', script)
        self.assertIn('OCAML_SWITCH="$TOOLCHAIN_ROOT/ocaml"', script)
        self.assertIn(
            'opam init --bare --disable-sandboxing --no-setup --yes',
            script,
        )
        self.assertIn('opam switch create', script)
        self.assertIn(
            'opam switch link "$OCAML_SWITCH" "$ROOT" --yes',
            script,
        )
        self.assertIn('"setenv=CARGO_HOME=\\\"$CARGO_HOME\\\""', script)
        self.assertIn('"setenv+=RUSTUP_HOME=\\\"$RUSTUP_HOME\\\""', script)
        self.assertIn('"setenv+=PATH+=\\\"$CARGO_HOME/bin\\\""', script)
        self.assertIn('env -C "$ROOT"', script)
        self.assertIn('if [ "$SYSTEMD" -eq 0 ]; then\n  PACKAGES="$PACKAGES nodejs npm"\nfi', script)
        self.assertIn('if [ "$SYSTEMD" -eq 0 ] && ! command -v pm2', script)
        self.assertIn('systemctl is-enabled --quiet "$PM2_SERVICE"', script)
        self.assertNotIn("pm2-logrotate", script)
        self.assertNotIn("pm2 install", script)
        self.assertNotIn("pm2 save --force", script)

    def test_pm2_systemd(self):
        probe = subprocess.CompletedProcess([], 0)
        with mock.patch("validator_config.subprocess.run", return_value=probe) as run:
            self.assertTrue(pm2_service_enabled("octra"))
        self.assertEqual(
            run.call_args.args[0],
            ["systemctl", "is-enabled", "--quiet", "pm2-octra.service"],
        )
        self.assertFalse(run.call_args.kwargs["check"])

    def test_install_pm2_existing(self):
        account = mock.Mock(pw_dir="/home/octra")
        with mock.patch("validator_config.ubuntu_host", return_value=True):
            with mock.patch("validator_config.install_rust_toolchain"):
                with mock.patch("validator_config.shutil.which", return_value="/usr/local/bin/pm2"):
                    with mock.patch("validator_config.pm2_service_enabled", return_value=True):
                        with mock.patch("validator_config.pwd.getpwnam", return_value=account):
                            with mock.patch("validator_config.os.geteuid", return_value=0):
                                with mock.patch.dict(
                                    "validator_config.os.environ",
                                    {"USER": "octra"},
                                    clear=True,
                                ):
                                    with mock.patch("validator_config.run") as run:
                                        install_runtime()
        commands = [call.args[0] for call in run.call_args_list]
        self.assertEqual(commands[0], ["apt-get", "update"])
        self.assertEqual(commands[1][:3], ["apt-get", "install", "-y"])
        self.assertFalse(any(command[0] == "npm" for command in commands))
        self.assertFalse(any("startup" in command for command in commands))

    def test_install_pm2_missing(self):
        account = mock.Mock(pw_dir="/home/octra")
        with mock.patch("validator_config.ubuntu_host", return_value=True):
            with mock.patch("validator_config.install_rust_toolchain"):
                with mock.patch("validator_config.shutil.which", return_value=None):
                    with mock.patch("validator_config.pm2_service_enabled", return_value=False):
                        with mock.patch("validator_config.pwd.getpwnam", return_value=account):
                            with mock.patch("validator_config.os.geteuid", return_value=0):
                                with mock.patch.dict(
                                    "validator_config.os.environ",
                                    {"USER": "octra", "PATH": "/usr/bin"},
                                    clear=True,
                                ):
                                    with mock.patch("validator_config.run") as run:
                                        install_runtime()
        commands = [call.args[0] for call in run.call_args_list]
        self.assertIn(["npm", "install", "-g", "pm2"], commands)
        startup = next(command for command in commands if "startup" in command)
        self.assertEqual(startup[-4:], ["-u", "octra", "--hp", "/home/octra"])

    def test_build_rust(self):
        old = {"PATH": "old"}
        fresh = {"PATH": "fresh"}

        def locate(command, path=None):
            return f"/{path}/{command}"

        def probe(command, **_):
            version = "1.80.1" if command[0].startswith("/old/") else "1.88.0"
            return subprocess.CompletedProcess(command, 0, rust_report(version), "")

        with mock.patch(
            "validator_config.rust_environment", side_effect=[old, fresh]
        ), mock.patch.object(Path, "is_file", return_value=False):
            with mock.patch("validator_config.shutil.which", side_effect=locate):
                with mock.patch("validator_config.subprocess.run", side_effect=probe):
                    with mock.patch("validator_config.install_rust_toolchain") as install:
                        self.assertEqual(ensure_build_toolchain(), fresh)
        install.assert_called_once_with()

    def test_build_rust_missing(self):
        replies = [subprocess.CompletedProcess([], 1, "", "missing toolchain"),
                   subprocess.CompletedProcess([], 0, rust_report(), "")]
        with mock.patch("validator_config.rust_environment", return_value={"PATH": "local"}), \
                mock.patch("validator_config.shutil.which", return_value="rustc"), \
                mock.patch("validator_config.subprocess.run", side_effect=replies), \
                mock.patch("validator_config.install_rust_toolchain") as install:
            self.assertEqual(ensure_build_toolchain(), {"PATH": "local"})
        install.assert_called_once_with()

    def test_build_rust_refused(self):
        reply = subprocess.CompletedProcess([], 0, "rustc 1.80.1\n", "")
        with mock.patch("validator_config.rust_environment", return_value={"PATH": "local"}), \
                mock.patch("validator_config.shutil.which", return_value="rustc"), \
                mock.patch("validator_config.subprocess.run", return_value=reply), \
                mock.patch("validator_config.install_rust_toolchain") as install:
            with self.assertRaisesRegex(ValidatorError, "requires rustc 1.88"):
                ensure_build_toolchain()
        install.assert_called_once_with()

    def test_build_rust_current(self):
        reply = subprocess.CompletedProcess([], 0, rust_report(), "")
        with mock.patch("validator_config.rust_environment", return_value={"PATH": "local"}), \
                mock.patch("validator_config.shutil.which", return_value="rustc"), \
                mock.patch("validator_config.subprocess.run", return_value=reply), \
                mock.patch("validator_config.install_rust_toolchain") as install:
            ensure_build_toolchain()
        install.assert_not_called()

    def test_rust_install(self):
        import validator_config
        environment = {"PATH": "local", "RUSTUP_TOOLCHAIN": "1.88.0"}
        with mock.patch("validator_config.rust_environment", return_value=environment), \
                mock.patch("validator_config.rust_version", return_value=None), \
                mock.patch.object(Path, "is_file", return_value=True), \
                mock.patch("validator_config.run") as run:
            validator_config.install_rust_toolchain()
        run.assert_called_once_with(
            [str(CARGO_HOME / "bin/rustup"), "toolchain", "install", "1.88.0", "--profile", "minimal"],
            env=environment, timeout=900)

    def test_rust_commit(self):
        import validator_config
        for commit, accepted in ((validator_config.RUST_COMMIT, True), ("0" * 40, False)):
            reply = subprocess.CompletedProcess([], 0,
                f"rustc 1.88.0\ncommit-hash: {commit}\n", "")
            with mock.patch("validator_config.shutil.which", return_value="rustc"), \
                    mock.patch.object(Path, "is_file", return_value=False), \
                    mock.patch("validator_config.subprocess.run", return_value=reply):
                self.assertEqual(validator_config.rust_version({"PATH": "local"}), (1, 88, 0) if accepted else None)

    def test_rust_installer_hash(self):
        import validator_config
        expected = validator_config.RUSTUP_HASHES[("Linux", "x86_64")][1]
        for digest, accepted in ((expected, True), ("0" * 64, False)):
            with mock.patch.object(validator_config, "ROOT", WORK), \
                    mock.patch.object(validator_config, "rust_version", return_value=None), \
                    mock.patch.object(validator_config, "rust_environment", return_value={}), \
                    mock.patch.object(Path, "is_file", return_value=False), \
                    mock.patch.object(validator_config.os, "uname", return_value=mock.Mock(sysname="Linux", machine="x86_64")), \
                    mock.patch.object(validator_config, "sha256_file", return_value=digest), \
                    mock.patch.object(validator_config, "run") as run:
                if accepted:
                    validator_config.install_rust_toolchain()
                    self.assertEqual(len(run.call_args_list), 2)
                    self.assertNotEqual(run.call_args.args[0][0], "sh")
                else:
                    with self.assertRaisesRegex(ValidatorError, "installer digest differs"):
                        validator_config.install_rust_toolchain()
                    self.assertEqual(len(run.call_args_list), 1)
                self.assertIn("/rustup/archive/1.28.2/", " ".join(run.call_args_list[0].args[0]))
                self.assertEqual(list((WORK / "runtime_data/rustup").glob("*.staged")), [])

    def test_rust_probe_timeout(self):
        import validator_config
        with mock.patch("validator_config.shutil.which", return_value="rustc"), \
                mock.patch("validator_config.subprocess.run",
                    side_effect=subprocess.TimeoutExpired("rustc", 30)):
            with self.assertRaisesRegex(ValidatorError, "compiler check timed out"):
                validator_config.rust_version({"PATH": "local"})

    def test_rust_probe_no_install(self):
        import validator_config
        reply = subprocess.CompletedProcess([], 1, "", "toolchain not installed")
        with mock.patch("validator_config.shutil.which", return_value="rustc"), \
                mock.patch.object(Path, "is_file", return_value=True), \
                mock.patch("validator_config.subprocess.run", return_value=reply) as run:
            self.assertIsNone(validator_config.rust_version({"PATH": "local"}))
        self.assertEqual(run.call_args.args[0], [str(CARGO_HOME / "bin/rustup"),
            "run", "1.88.0", "rustc", "--version", "--verbose"])
        self.assertNotIn("--install", run.call_args.args[0])

    def test_gate_python(self):
        script_path = Path(__file__).resolve().parent.parent / "check.sh"
        script = script_path.read_text(encoding="utf-8")
        self.assertIn("python3_missing", script)
        self.assertIn("python3_nacl_missing", script)
        self.assertLess(script.index("python3 test/python_check.py"), script.index("import nacl"))
        install_path = script_path.parent / "install.sh"
        install = install_path.read_text(encoding = "utf-8")
        self.assertLess(install.index('python3 "$ROOT/test/python_check.py"'),
                        install.index("npm install -g pm2"))

    def test_gate_requires_source_commit(self):
        script_path = Path(__file__).resolve().parent.parent / "check.sh"
        script = script_path.read_text(encoding="utf-8")
        self.assertIn("source_commit_missing", script)
        self.assertIn("source_commit_invalid", script)

    def test_gate_modes(self):
        source = Path(__file__).resolve().parent
        gate = source.parent / "check.sh"
        work = WORK / "release"
        controls = work / "controls"
        modules = controls / "lib"
        modules.mkdir(parents=True)
        scripts = re.findall(r"sh -n controls/([a-z_]+\.sh)", gate.read_text())
        for name in scripts:
            (controls / name).write_text("")
        shutil.copyfile(gate, controls / "check.sh")
        for path in source.glob("*.py"):
            (modules / path.name).write_text("")
        for name in ("fee_gate.sh", "fee_sites.txt", "measure_gate.sh", "measure_sites.txt", "print_style_gate.sh"):
            shutil.copyfile(source.parent / name, controls / name)
        for name in ("fee_scan.py", "measure_scan.py"):
            shutil.copyfile(source / name, modules / name)
        host = Path("circle_runtime/wasm/circle_wasm_host.mjs")
        (work / host).parent.mkdir(parents = True)
        shutil.copyfile(source.parents[1] / host, work / host)
        for area in ("lib", "node_runtime", "bin", "net", "circle_runtime"):
            (work / area).mkdir(exist_ok = True)
            for path in (source.parents[1] / area).rglob("*.ml*"):
                if path.suffix in (".ml", ".mli"):
                    output = work / path.relative_to(source.parents[1])
                    output.parent.mkdir(parents = True, exist_ok = True)
                    shutil.copyfile(path, output)
        for name in ("test_gc_source.py", "test_validator_tools.py"):
            (modules / name).write_text('raise RuntimeError("test suite invoked")\n')
        (work / "test").mkdir()
        cases = work / "test/cases"
        cases.mkdir()
        shutil.copyfile(source.parents[1] / "test/cases/hfhe_range.bin", cases / "hfhe_range.bin")
        (work / "test/python_check.py").write_text("")
        (work / "test/test_join_import.py").write_text(
            'import sys\nif sys.argv[1:] != ["--empty"]:\n    sys.exit("unexpected join arguments")\n')
        (work / "nodes.config").write_text("")
        (work / "octra_node.opam.locked").write_text("")
        (work / "SOURCE_COMMIT").write_text(hashlib.sha1(b"gate").hexdigest())
        paths = sorted(path for path in work.rglob("*") if path.is_file())
        (work / "MANIFEST.sha256").write_text("".join(
            f"{hashlib.sha256(path.read_bytes()).hexdigest()}  {path.relative_to(work)}\n"
            for path in paths
        ))
        command = ["sh", str(controls / "check.sh")]
        result = subprocess.run(command, capture_output = True, text = True)
        self.assertEqual(result.returncode, 0, result.stderr)
        manifest = work / "MANIFEST.sha256"
        content = manifest.read_text()
        sample = work / "test" / ("fixt" + "ure.ml")
        sample.write_text("let value = true\n")
        manifest.write_text(content +
            f"{hashlib.sha256(sample.read_bytes()).hexdigest()}  {sample.relative_to(work)}\n")
        result = subprocess.run(command, capture_output = True, text = True)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("reason = test_layout", result.stderr)
        sample.unlink()
        manifest.write_text(content)
        readme = work / "README.md"
        readme.write_text("documentation is not a node input")
        result = subprocess.run(command, capture_output = True, text = True)
        self.assertEqual(result.returncode, 0, result.stderr)
        manifest = work / "MANIFEST.sha256"
        content = manifest.read_text()
        manifest.write_text(content +
                            f"{hashlib.sha256(readme.read_bytes()).hexdigest()}  README.md\n")
        result = subprocess.run(command, capture_output = True, text = True)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("reason = manifest_document path = README.md", result.stderr)
        manifest.write_text(content)
        result = subprocess.run(command + ["--tests"], capture_output=True, text=True)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("test suite invoked", result.stderr)
        for args in (["--other"], ["--tests", "--tests"]):
            result = subprocess.run(command + args, capture_output=True, text=True)
            self.assertEqual(result.returncode, 2)
        (work / "nodes.config").write_text("changed")
        result = subprocess.run(command, capture_output=True, text=True)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("reason = manifest_mismatch", result.stderr)
        self.assertIn("path = nodes.config", result.stderr)
        self.assertNotIn("test suite invoked", result.stderr)
        (work / "nodes.config").unlink()
        result = subprocess.run(command, capture_output = True, text = True)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("reason = manifest_missing path = nodes.config", result.stderr)
        (work / "nodes.config").write_text("")
        manifest = work / "MANIFEST.sha256"
        content = manifest.read_text()
        for value in ("", "invalid\n", content + "invalid\n"):
            manifest.write_text(value)
            result = subprocess.run(command, capture_output = True, text = True)
            self.assertNotEqual(result.returncode, 0)
            self.assertIn("reason = manifest_invalid path = MANIFEST.sha256", result.stderr)
        manifest.unlink()
        result = subprocess.run(command, capture_output = True, text = True)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("reason = manifest_missing path = MANIFEST.sha256", result.stderr)

    def test_proof_diagnostics(self):
        source = Path(__file__).resolve().parent.parent / "proof_gate.sh"
        controls = WORK / "controls"
        controls.mkdir()
        shutil.copyfile(source, controls / source.name)
        proof = WORK / "sample.v"
        proof.write_text("Goal True. Proof. exact I. Qed.\n")
        opam = WORK / "opam"
        opam.write_text(
            '#!/bin/sh\n'
            'if [ "$3" = "$PROOF_PHASE" ]; then\n'
            '  printf "proof_tool_failed\\n" >&2\n'
            '  exit 42\n'
            'fi\n'
            'if [ "$3" = coqchk ]; then\n'
            '  printf "%s\\n" "* Axioms: <none>" '
            '"* Constants/Inductives relying on type-in-type: <none>" '
            '"* Constants/Inductives relying on unsafe (co)fixpoints: <none>" '
            '"* Inductives whose positivity is assumed: <none>"\n'
            'fi\n'
        )
        opam.chmod(0o700)
        command = ["sh", str(controls / source.name), str(proof)]
        for phase in ("coqc", "coqchk", "none"):
            with self.subTest(phase = phase):
                env = dict(
                    os.environ,
                    PATH = str(WORK) + os.pathsep + os.environ["PATH"],
                    PROOF_PHASE = phase,
                )
                result = subprocess.run(command, env = env, capture_output = True, text = True)
                if phase == "none":
                    self.assertEqual(result.returncode, 0, result.stderr)
                    self.assertIn("status = pass proof = sample axioms = none", result.stdout)
                else:
                    self.assertEqual(result.returncode, 42)
                    self.assertIn(f"status = fail proof = sample reason = {phase} exit = 42", result.stderr)
                    self.assertIn("proof_tool_failed", result.stderr)

    def test_sync_budget(self):
        args = parser().parse_args([])
        self.assertEqual(args.sync_concurrency, 4)
        self.assertEqual(args.sync_source_concurrency, 4)
        self.assertIsNone(args.sync_stage)

    def test_sync_stage_sibling(self):
        data = WORK / "node"
        self.assertEqual(
            resolve_sync_stage(None, data),
            (WORK / "node.state_sync").resolve(),
        )

    def test_sync_stage_nested(self):
        data = WORK / "node"
        with self.assertRaises(ValidatorError):
            validate_sync_layout(data / "state_sync", data)

    def test_sync_budget_reaches_client(self):
        sync_binary = WORK / "state_sync_client"
        sync_binary.write_bytes(b"client")
        args = parser().parse_args([
            "--sync",
            "--sync-binary",
            str(sync_binary),
            "--sync-stage",
            str(WORK / "stage"),
            "--yes",
        ])
        with mock.patch("validator_config.run", side_effect = RuntimeError("captured")) as invoke, \
                mock.patch("validator_config.sync_head", return_value = {"head": 5000, "snapshot": 4900}):
            with self.assertRaisesRegex(RuntimeError, "captured"):
                maybe_sync(args, str(WORK / "data"), network_values())
        command = invoke.call_args.args[0]
        self.assertEqual(command[command.index("--concurrency") + 1], "4")
        self.assertEqual(command[command.index("--source-concurrency") + 1], "4")
        self.assertEqual(command[command.index("--min-epoch") + 1], "2000")
        self.assertEqual(
            command[command.index("--migration-root") + 1],
            "2" * 64,
        )

    def test_sync_signers(self):
        values = network_values()
        members = values["OCTRA_VALIDATORS"].split(",")
        exporters = [values["OCTRA_STATE_SYNC_EXPORTERS"], ":".join(identity())]

        def command(chain, voters, writers):
            config = {**values, "OCTRA_CHAIN_ID": chain, "OCTRA_VALIDATORS": ",".join(voters),
                "OCTRA_STATE_SYNC_EXPORTERS": ",".join(writers)}
            return sync_client_command(WORK / "client", WORK / "stage", config, ["http://127.0.0.1"], 2, 2)

        devnet = values["OCTRA_CHAIN_ID"]
        mainnet = "octra-mainnet"
        for count in [4, 5, 6]:
            voters = (members + [":".join(identity())])[:count]
            args = command(mainnet, voters, exporters)
            self.assertEqual([args[i + 1] for i, value in enumerate(args) if value == "--validator"], voters)
            self.assertEqual([args[i + 1] for i, value in enumerate(args) if value == "--exporter"], exporters)
            if count != 5:
                with self.assertRaisesRegex(ValidatorError, "exactly five identities"):
                    command(devnet, voters, exporters[:1])
        self.assertEqual(command(devnet, members, exporters[:1]).count("--exporter"), 1)
        for voters, writers, reason in [
            (members, exporters[:1], "two exporter identities"),
            (members, exporters[:1] * 2, "duplicate validator identity"),
            ([members[0], members[0]], exporters, "duplicate validator identity"),
            ([members[0].split(":")[0] + ":" + members[1].split(":")[1]], exporters, "mismatch"),
        ]:
            with self.assertRaisesRegex(ValidatorError, reason):
                command(mainnet, voters, writers)

    def test_sync_epoch(self):
        command = sync_client_command(
            WORK / "state_sync_client",
            WORK / "stage",
            network_values(),
            ["https://seed.example"],
            4,
            1,
            min_epoch=1340000,
        )
        self.assertEqual(command[command.index("--min-epoch") + 1], "1340000")

    def test_sync_sources(self):
        sync_binary = WORK / "state_sync_client"
        sync_binary.write_bytes(b"client")
        sources = ["https://seed-a.example", "https://seed-b.example"]
        result = subprocess.CompletedProcess(
            [],
            1,
            "",
            "error = snapshot exceeds configured byte limit\n",
        )
        with mock.patch(
            "validator_config.subprocess.run",
            return_value=result,
        ) as invoke:
            check_sync_sources(
                sync_binary,
                WORK / "state_sync_check",
                {**network_values(), "OCTRA_JOIN_RPC": "https://head.example"},
                sources,
            )
        self.assertEqual(invoke.call_count, 2)
        for call, source in zip(invoke.call_args_list, sources):
            command = call.args[0]
            self.assertEqual(command.count("--source"), 1)
            self.assertEqual(command[command.index("--source") + 1], source)
            self.assertEqual(command[command.index("--max-bytes") + 1], "1")

    def test_sync_route(self):
        sync_binary = WORK / "state_sync_client"
        sync_binary.write_bytes(b"client")
        result = subprocess.CompletedProcess(
            [],
            1,
            "",
            "event = manifest_source_rejected source = https://seed-a.example "
            "error = HTTP 404\n"
            "error = no source returned a valid quorum certificate\n",
        )
        with mock.patch(
            "validator_config.subprocess.run",
            return_value=result,
        ):
            with self.assertRaisesRegex(
                ValidatorError,
                "state sync source check failed",
            ):
                check_sync_sources(
                    sync_binary,
                    WORK / "state_sync_check",
                    {**network_values(), "OCTRA_JOIN_RPC": "https://head.example"},
                    ["https://seed-a.example"],
                )

    def test_sync_mainnet_route(self):
        base = "https://sync.example"
        values = network_values() | dict(OCTRA_CHAIN_ID = "octra-mainnet", OCTRA_STATE_SYNC_SOURCES = base,
            OCTRA_JOIN_RPC = base, OCTRA_PEERS = "peer.example:19000", OCTRA_GC_KEEP_EPOCHS = "8192")
        values["OCTRA_STATE_SYNC_EXPORTERS"] = values["OCTRA_VALIDATORS"]
        probe = subprocess.CompletedProcess([], 1, "", "error = snapshot exceeds configured byte limit")
        with mock.patch("validator_config.subprocess.run", return_value = probe) as invoke:
            check_sync_sources(WORK / "client", WORK / "stage", values, [base])
            invoke.assert_called_once()

    def test_sync_same_route(self):
        values = {**network_values(), "OCTRA_JOIN_RPC": "https://seed-a.example"}
        with mock.patch("validator_config.subprocess.run") as invoke:
            with self.assertRaisesRegex(ValidatorError, "configuration error"):
                check_sync_sources(WORK / "client", WORK / "stage", values,
                    ["https://seed-a.example"])
            invoke.assert_not_called()

    def test_unattended_sync(self):
        sync_binary = WORK / "state_sync_client"
        sync_binary.write_bytes(b"client")
        args = parser().parse_args([
            "--sync-binary",
            str(sync_binary),
            "--sync-stage",
            str(WORK / "stage"),
            "--yes",
        ])
        with mock.patch("validator_config.run", side_effect = RuntimeError("captured")), \
                mock.patch("validator_config.sync_head", return_value = {"head": 100, "snapshot": 100}):
            with self.assertRaisesRegex(RuntimeError, "captured"):
                maybe_sync(args, str(WORK / "data"), network_values())

    def test_recovery_offline(self):
        data = WORK / "data"
        (data / "irmin_store").mkdir(parents=True)
        (data / "chaindata").mkdir()
        ensure_wallet(WORK / "wallet.json")
        copy_private(WORK / "wallet.json", data / "wallet.json")
        (data / "HEAD.json").write_text(
            '{"epoch_id":99,"state_root":"' + "3" * 64 + '","txid_hi":"500"}\n',
            encoding="utf-8",
        )
        config = WORK / "node.env"
        write_env(config, {
            "OCTRA_CHAIN_ID": "octra-devnet-bft-v1",
            "OCTRA_CHECKPOINT_EPOCH": "99",
            "OCTRA_CHECKPOINT_STATE_ROOT": "3" * 64,
            "OCTRA_CHECKPOINT_TXID_HI": "500",
            "OCTRA_DATA_DIR": str(data),
        })
        with mock.patch("validator_recover.pm2_entries") as inspect:
            recover(config)
        inspect.assert_not_called()

    def test_recovery_journal(self):
        data = WORK / "data"
        (data / "irmin_store").mkdir(parents=True)
        (data / "chaindata").mkdir()
        ensure_wallet(WORK / "wallet.json")
        copy_private(WORK / "wallet.json", data / "wallet.json")
        (data / "HEAD.json").write_text(
            '{"epoch_id":99,"state_root":"' + "3" * 64 + '","txid_hi":"500"}\n',
            encoding="utf-8",
        )
        marker = write_need(data, "octra-devnet-bft-v1", cause="journal")
        config = WORK / "node.env"
        write_env(config, {
            "OCTRA_CHAIN_ID": "octra-devnet-bft-v1",
            "OCTRA_CHECKPOINT_EPOCH": "99",
            "OCTRA_CHECKPOINT_STATE_ROOT": "3" * 64,
            "OCTRA_CHECKPOINT_TXID_HI": "500",
            "OCTRA_DATA_DIR": str(data),
        })
        with mock.patch("validator_recover.pm2_entries") as inspect, mock.patch(
            "validator_recover.emit"
        ) as emitted:
            recover(config)
        inspect.assert_not_called()
        self.assertTrue(marker.is_file())
        reported = emitted.call_args.kwargs
        self.assertEqual(reported["status"], "verify")
        self.assertEqual(reported["cause"], "journal")
        self.assertEqual(reported["action"], "start_observer")

    def test_recovery_marker_chain(self):
        data = WORK / "data"
        marker = write_need(data, "octra-devnet-bft-v1")
        self.assertEqual(
            read_need(data, "octra-devnet-bft-v1"),
            make_need("octra-devnet-bft-v1", "root", 100, 99, None),
        )
        with self.assertRaisesRegex(ValidatorError, "binding differs"):
            read_need(data, "other-chain")
        marker.unlink()
        marker.mkdir()
        with self.assertRaisesRegex(ValidatorError, "not a regular file"):
            read_need(data, "octra-devnet-bft-v1")

    def test_recovery_legacy(self):
        data = WORK / "data"
        chain = "octra-devnet-bft-v1"
        marker = write_need(data, chain, cause="journal")
        value = json.loads(marker.read_text())
        value["schema"] = "octra_sync_need_v1"
        marker.write_text(json.dumps(value))
        self.assertEqual(read_need(data, chain).cause, "conflict")
        self.assertTrue(marker.is_file())

    def test_recovery_conflict(self):
        data = WORK / "data"
        chain = "octra-devnet-bft-v1"
        marker = write_need(data, chain, cause="journal")
        value = json.loads(marker.read_text())
        value["cause"] = "conflict"
        conflict = marker.with_name("sync_conflict.json")
        conflict.write_text(json.dumps(value))
        self.assertEqual(read_need(data, chain).cause, "conflict")
        value["cause"] = "journal"
        conflict.write_text(json.dumps(value))
        with self.assertRaisesRegex(ValidatorError, "conflict marker cause"):
            read_need(data, chain)
        self.assertTrue(marker.is_file())
        self.assertTrue(conflict.is_file())

    def test_recovery_guard(self):
        chain = "octra-devnet-bft-v1"
        root = make_need(chain, "root", 2001, 2000, None)
        planned = make_need(chain, "range", 101, 100, 6000)
        joined = make_need(chain, "range", 2001, 2000, 6000)
        self.assertEqual(carry_guard(root, planned, chain), joined)
        self.assertEqual(carry_guard(planned, root, chain), joined)
        self.assertEqual(carry_guard(joined, joined, chain), joined)
        for cause in ["conflict", "journal"]:
            other = make_need(chain, cause, 101, 100, None)
            self.assertEqual(carry_guard(root, other, chain), root)
            self.assertIsNone(carry_guard(other, None, chain))
        with self.assertRaisesRegex(ValidatorError, "binding differs"):
            carry_guard(root, planned, "other-chain")

    def test_saved_range_guard(self):
        chain = "octra-devnet-bft-v1"
        saved = make_need(chain, "range", 101, 100, 9000)
        root = make_need(chain, "root", 201, 200, None)
        conflict = make_need(chain, "conflict", 201, 200, None)
        self.assertEqual(carry_guard(root, conflict, chain, saved = saved),
            make_need(chain, "range", 201, 200, 9000))
        self.assertEqual(carry_guard(None, conflict, chain, saved = saved), saved)
        with self.assertRaisesRegex(ValidatorError, "binding differs"):
            carry_guard(root, None, chain, saved = make_need("other", "range", 1, 0, 9000))

    def test_recovery_marker_fields(self):
        value = {
            "schema": "octra_sync_need_v1",
            "chain_id": "octra-devnet-bft-v1",
            "cause": "root",
            "epoch": 100,
            "head": 99,
            "target": None,
            "extra": True,
        }
        with self.assertRaisesRegex(ValidatorError, "fields are invalid"):
            need_of(value, "octra-devnet-bft-v1")

    def test_recovery_marker_cause(self):
        value = {
            "schema": "octra_sync_need_v1",
            "chain_id": "octra-devnet-bft-v1",
            "cause": [],
            "epoch": 100,
            "head": 99,
            "target": None,
        }
        with self.assertRaisesRegex(ValidatorError, "cause is invalid"):
            need_of(value, "octra-devnet-bft-v1")

    def test_recovery_systemd_owner(self):
        data = WORK / "data"
        data.mkdir()
        config = WORK / "node.env"
        write_env(config, {
            "OCTRA_CHAIN_ID": "octra-devnet-bft-v1",
            "OCTRA_DATA_DIR": str(data),
        })
        with mock.patch("validator_recover.pm2_entries", return_value=[]), mock.patch(
            "validator_recover.data_pids",
            return_value=[41],
        ):
            with self.assertRaisesRegex(ValidatorError, "pid:41"):
                recover(config)

    def test_recovery_link_owner(self):
        target = WORK / "volume/data"
        data = WORK / "home/data"
        (target / "irmin_store").mkdir(parents=True)
        (target / "chaindata").mkdir()
        ensure_wallet(WORK / "wallet.json")
        copy_private(WORK / "wallet.json", target / "wallet.json")
        (target / "HEAD.json").write_text(
            '{"epoch_id":99,"state_root":"' + "3" * 64 + '","txid_hi":"500"}\n',
            encoding="utf-8",
        )
        data.parent.mkdir()
        data.symlink_to(target, target_is_directory=True)
        config = WORK / "node.env"
        write_env(config, {
            "OCTRA_CHAIN_ID": "octra-devnet-bft-v1",
            "OCTRA_CHECKPOINT_EPOCH": "99",
            "OCTRA_CHECKPOINT_STATE_ROOT": "3" * 64,
            "OCTRA_CHECKPOINT_TXID_HI": "500",
            "OCTRA_DATA_DIR": str(data),
        })
        entries = [{
            "name": "octra-validator",
            "pm2_env": {
                "OCTRA_DATA_DIR": str(data),
                "status": "online",
            },
        }]
        with mock.patch("validator_recover.pm2_entries", return_value=entries):
            with self.assertRaisesRegex(ValidatorError, "octra-validator"):
                recover(config, replace_state=True)

    def test_recovery_verified(self):
        data = WORK / "data"
        bundle = WORK / "network.env"
        sync_binary = WORK / "state_sync_client"
        sync_binary.write_bytes(b"client")
        network = network_values()
        write_env(bundle, network)
        config = WORK / "node.env"
        wallet = ensure_wallet(config.parent / "wallet.json")
        write_env(config, {
            **network,
            "OCTRA_DATA_DIR": str(data),
            "OCTRA_OPERATOR_NETWORK_BUNDLE": str(bundle),
            "OCTRA_OPERATOR_NETWORK_SHA256": hashlib.sha256(bundle.read_bytes()).hexdigest(),
            "OCTRA_OPERATOR_SYNC_BINARY": str(sync_binary),
            "OCTRA_OPERATOR_SYNC_BINARY_HASH": hashlib.sha256(b"client").hexdigest(),
            "OCTRA_OPERATOR_SYNC_CONCURRENCY": "4",
            "OCTRA_OPERATOR_SYNC_SOURCE_CONCURRENCY": "1",
            "OCTRA_OPERATOR_SYNC_STAGE": str(WORK / "stage"),
        })

        def install(*_, **options):
            (data / "irmin_store").mkdir(parents=True)
            (data / "chaindata").mkdir()
            (data / "HEAD.json").write_text(
                '{"epoch_id":99,"state_root":"' + "3" * 64 + '","txid_hi":"500"}\n',
                encoding="utf-8",
            )
            copy_private(options["identity"][0], data / "wallet.json")

        with mock.patch("validator_recover.pm2_entries", return_value=[]):
            with mock.patch("validator_recover.sync_snapshot", side_effect=install) as sync:
                recover(config)
        sync.assert_called_once()
        self.assertEqual(
            sync.call_args.kwargs["min_epoch"],
            int(network["OCTRA_CHECKPOINT_EPOCH"]),
        )
        self.assertEqual(load_wallet(data / "wallet.json"), wallet)

    def test_recovery_invalid(self):
        data = WORK / "data"
        data.mkdir()
        evidence = data / "unknown"
        evidence.write_bytes(b"preserve")
        config = WORK / "node.env"
        write_env(config, {
            "OCTRA_CHAIN_ID": "octra-devnet-bft-v1",
            "OCTRA_DATA_DIR": str(data),
        })
        with self.assertRaisesRegex(ValidatorError, "evidence-preserving"):
            recover(config)
        self.assertEqual(evidence.read_bytes(), b"preserve")

    def recovery_wallet(self, path):
        identity = mock.patch("validator_config.IDENTITY_WALLET", path)
        identity.start()
        self.addCleanup(identity.stop)
        return ensure_wallet(path)

    def snapshot_install(self, data, options):
        saved = data.parent / "download"
        source = saved / "data"
        (source / "irmin_store").mkdir(parents = True)
        (source / "chaindata").mkdir()
        (source / "HEAD.json").write_text(
            '{"epoch_id":100,"state_root":"' + "4" * 64 + '","txid_hi":"501"}\n',
            encoding = "utf-8",
        )
        for name in ("snapshot_verified.json", "certificate.json"):
            (saved / name).write_text("{}", encoding = "ascii")
        install_verified_snapshot(saved, data, guard = options["guard"], prior = options["prior"],
            identity = options.get("identity"))

    def recovery_identity(self, name):
        root = WORK / name
        data = root / "data"
        (data / "irmin_store").mkdir(parents=True)
        (data / "chaindata").mkdir()
        (data / "HEAD.json").write_text(
            '{"epoch_id":99,"state_root":"' + "3" * 64 + '","txid_hi":"500"}\n',
            encoding="utf-8",
        )
        config = root / "keys" / "node.env"
        identity_path = config.parent / "wallet.json"
        wallet = self.recovery_wallet(identity_path)
        (data / "wallet.json").write_bytes(identity_path.read_bytes())
        (data / "wallet.json").chmod(0o600)
        control = data / "validator-control"
        control.mkdir(mode=0o700)
        (control / "exit.json").write_text('{"signed": "intent"}')
        (control / "exit.json").chmod(0o600)
        bundle = root / "network.env"
        sync_binary = root / "state_sync_client"
        sync_binary.write_bytes(b"client")
        network = network_values()
        write_env(bundle, network)
        write_env(config, {
            **network,
            "OCTRA_DATA_DIR": str(data),
            "OCTRA_OPERATOR_NETWORK_BUNDLE": str(bundle),
            "OCTRA_OPERATOR_NETWORK_SHA256": hashlib.sha256(bundle.read_bytes()).hexdigest(),
            "OCTRA_OPERATOR_SYNC_BINARY": str(sync_binary),
            "OCTRA_OPERATOR_SYNC_BINARY_HASH": hashlib.sha256(b"client").hexdigest(),
            "OCTRA_OPERATOR_SYNC_CONCURRENCY": "4",
            "OCTRA_OPERATOR_SYNC_SOURCE_CONCURRENCY": "1",
            "OCTRA_OPERATOR_SYNC_STAGE": str(root / "stage"),
        })

        def install(*_, **options):
            self.assertFalse(data.exists())
            self.snapshot_install(data, options)

        return data, config, wallet, install

    def test_recovery_stages_for_signer(self):
        data, config, _, _ = self.recovery_identity("voter-snapshot")
        (data / "vote_log").mkdir()
        floor = data / "vote_log/floor"
        floor.write_bytes(b"99\n")
        head = data / "HEAD.json"
        before = data.stat().st_ino, head.read_bytes(), floor.stat().st_ino
        stage = data.parent / "stage/snapshots" / ("a" * 64)
        received = stage / "data"
        def download(command, **options):
            self.assertTrue(data.exists(), "prior moved before download")
            self.assertEqual((data.stat().st_ino, head.read_bytes(), floor.stat().st_ino), before)
            values = parse_env(config)
            (received / "irmin_store").mkdir(parents=True)
            (received / "chaindata").mkdir()
            (received / "HEAD.json").write_text(json.dumps({
                "epoch_id": 101, "state_root": "4" * 64, "txid_hi": "501"}))
            (stage / "snapshot_verified.json").write_text(json.dumps({
                "version": "octra-state-sync-verified", "status": "snapshot_verified",
                "voting": False, "chain_id": values["OCTRA_CHAIN_ID"],
                "config_hash": values["OCTRA_CONSENSUS_CONFIG_HASH"],
                "snapshot_epoch": "101", "manifest_hash": stage.name}))
            self.assertEqual(command[command.index("--min-epoch") + 1], "100")
        with mock.patch("validator_config.run", side_effect=download) as native, \
                mock.patch("validator_recover.pm2_entries", return_value=[]):
            with self.assertRaisesRegex(ValidatorError, "snapshot staged.*local vote journal"):
                recover(config, replace_state=True)
            native.assert_called_once()
        self.assertEqual((data.stat().st_ino, head.read_bytes(), floor.stat().st_ino), before)
        self.assertEqual(floor.read_bytes(), b"99\n")
        self.assertTrue((stage / "snapshot_verified.json").is_file())
        self.assertFalse((received / "wallet.json").exists())
        self.assertFalse((received / "vote_log").exists())
        with mock.patch("validator_recover.pm2_entries", return_value=[]):
            for name, reason in (("vote_log", "vote journal"), ("wallet.json", "local operator state"),
                    ("validator-control", "local operator state")):
                with self.subTest(name=name), mock.patch("validator_config.run"):
                    stray = received / name
                    stray.touch()
                    with self.assertRaisesRegex(ValidatorError, reason):
                        recover(config, replace_state=True)
                    self.assertTrue(stray.exists())
                    stray.unlink()
            with mock.patch("validator_config.run"), \
                    mock.patch("validator_recover.sync_head", return_value={"head": 102, "snapshot": 102}):
                with self.assertRaisesRegex(ValidatorError, "below required epoch"):
                    recover(config, replace_state=True, min_epoch=102)
            with mock.patch("validator_config.run", side_effect=ValidatorError("snapshot unavailable")):
                with self.assertRaisesRegex(ValidatorError, "snapshot unavailable"):
                    recover(config, replace_state=True)
        self.assertEqual((data.stat().st_ino, head.read_bytes(), floor.stat().st_ino), before)
        self.assertFalse(list(data.parent.glob(data.name + ".prior-*")))

    def test_sync_keeps_staged_votes(self):
        stage = WORK / "stage"
        snapshot = stage / "snapshots" / ("a" * 64)
        journal = snapshot / "data/vote_log"
        journal.mkdir(parents=True)
        (journal / "floor").write_bytes(b"101\n")
        for name in ("snapshot_verified.json", "certificate.json"):
            (snapshot / name).write_text("{}")
        target = WORK / "target"
        target.mkdir()
        inode = target.stat().st_ino
        with self.assertRaisesRegex(ValidatorError, "snapshot contains a vote journal"):
            install_verified_snapshot(snapshot, target)
        self.assertEqual(target.stat().st_ino, inode)
        prune_sync(stage)
        self.assertEqual((journal / "floor").read_bytes(), b"101\n")

    def test_recovery_identity(self):
        data, config, wallet, install = self.recovery_identity("identity")
        with (
            mock.patch("validator_config.IDENTITY_WALLET", WORK / "absent.json"),
            mock.patch("validator_recover.pm2_entries", return_value=[]),
            mock.patch("validator_recover.sync_snapshot", side_effect=install),
        ):
            recover(config, replace_state=True)
        preserved = preserved_state_path(data, 99)
        self.assertTrue((preserved / "HEAD.json").is_file())
        self.assertEqual(load_wallet(data / "wallet.json"), wallet)
        self.assertEqual((data / "validator-control/exit.json").read_text(),
                         (preserved / "validator-control/exit.json").read_text())

    def test_recovery_publish_wallet(self):
        data, config, wallet, install = self.recovery_identity("publish")
        replace = os.replace
        seen = []
        def publish(source, target):
            if Path(target) == data:
                seen.append(load_wallet(Path(source) / "wallet.json"))
                self.assertEqual(seen[-1], wallet)
            replace(source, target)
        with mock.patch("validator_recover.pm2_entries", return_value = []), \
                mock.patch("validator_recover.sync_snapshot", side_effect = install), \
                mock.patch("validator_config.os.replace", side_effect = publish):
            recover(config, replace_state = True)
        self.assertEqual(seen, [wallet])

    def test_recovery_saved_floor(self):
        import validator_recover
        for cause in ("root", "conflict"):
            data, config, _, install = self.recovery_identity("saved-" + cause)
            values = parse_env(config)
            chain = values["OCTRA_CHAIN_ID"]
            marked = make_need(chain, cause, 100, 99, None)
            saved = make_need(chain, "range", 100, 99, 9000)
            with mock.patch.object(validator_recover, "read_need", return_value = marked), \
                    mock.patch.object(validator_recover, "read_plan", return_value = saved), \
                    mock.patch.object(validator_recover, "pm2_entries", return_value = []), \
                    mock.patch.object(validator_recover, "sync_head",
                        return_value = {"head": 5000, "snapshot": 1000}), \
                    mock.patch.object(validator_recover, "sync_snapshot", side_effect = install) as sync:
                with self.assertRaisesRegex(ValidatorError, "required = 6000"):
                    recover(config, replace_state = True, plan = marked)
                sync.assert_not_called()
            self.assertTrue((data / "HEAD.json").is_file())

    def test_recover_independent(self):
        for epoch, floor in [(100, None), (999999, 150)]:
            data, config, _, _ = self.recovery_identity("no-head-" + str(epoch))
            before = (data.stat().st_ino, (data / "HEAD.json").read_bytes())
            with self.subTest(epoch = epoch), \
                    mock.patch("validator_recover.pm2_entries", return_value = []), \
                    mock.patch("validator_recover.sync_head", return_value = {"head": None, "snapshot": epoch}), \
                    mock.patch("validator_recover.sync_snapshot",
                        side_effect = ValidatorError("native certificate rejected")) as sync:
                with self.assertRaisesRegex(ValidatorError, "native certificate rejected"):
                    recover(config, replace_state = True, min_epoch = floor)
                self.assertEqual(sync.call_args.kwargs["min_epoch"], floor or 100)
            self.assertEqual((data.stat().st_ino, (data / "HEAD.json").read_bytes()), before)

    def test_recovery_missing_state(self):
        data, config, wallet, install = self.recovery_identity("missing")
        prior = preserved_state_path(data, 99)
        data.replace(prior)
        expected = (prior / "validator-control/exit.json").read_bytes()
        with (
            mock.patch("validator_recover.pm2_entries", return_value = []),
            mock.patch("validator_recover.sync_snapshot", side_effect = install) as sync,
        ):
            with self.assertRaisesRegex(ValidatorError, "preserved state"):
                recover(config, replace_state = True)
            sync.assert_not_called()
        self.assertFalse(data.exists())
        self.assertEqual(load_wallet(prior / "wallet.json"), wallet)
        self.assertEqual((prior / "validator-control/exit.json").read_bytes(), expected)

    def test_recovery_control_cuts(self):
        from validator_common import copy_private
        from validator_exit import restore_control

        for cut in ("move", "before", "control", "wallet", "publish"):
            with self.subTest(cut = cut):
                data, config, wallet, install = self.recovery_identity(cut)

                def stop():
                    os.kill(os.getpid(), signal.SIGKILL)

                def controls(source, target, **options):
                    if cut == "before":
                        stop()
                    restore_control(source, target, **options)

                def control_copy(source, target):
                    copy_private(source, target)
                    if cut == "control":
                        stop()

                def wallet_copy(source, target):
                    copy_private(source, target)
                    if cut == "wallet" and Path(target).name == "wallet.json":
                        stop()

                replace = os.replace
                def publish(source, target):
                    replace(source, target)
                    if cut == "publish" and Path(target) == data:
                        stop()

                def snapshot(*args, **kwargs):
                    if cut == "move":
                        stop()
                    install(*args, **kwargs)

                def child():
                    with (
                        mock.patch("validator_recover.pm2_entries", return_value = []),
                        mock.patch("validator_recover.sync_snapshot", side_effect = snapshot),
                        mock.patch("validator_config.restore_control", side_effect = controls),
                        mock.patch("validator_exit.copy_private", side_effect = control_copy),
                        mock.patch("validator_config.copy_private", side_effect = wallet_copy),
                        mock.patch("validator_config.os.replace", side_effect = publish),
                    ):
                        recover(config, replace_state = True)

                process = get_context("fork").Process(target = child)
                process.start()
                try:
                    process.join(10)
                    self.assertFalse(process.is_alive(), "recovery child exceeded deadline")
                    self.assertEqual(process.exitcode, -signal.SIGKILL)
                finally:
                    if process.is_alive():
                        process.kill()
                        process.join(10)
                    process.close()
                preserved = preserved_state_path(data, 99)
                expected = (preserved / "validator-control/exit.json").read_bytes()
                self.assertEqual(load_wallet(preserved / "wallet.json"), wallet)
                if cut == "publish":
                    self.assertEqual(load_wallet(data / "wallet.json"), wallet)
                    self.assertEqual((data / "validator-control/exit.json").read_bytes(), expected)
                    with mock.patch("validator_recover.pm2_entries", return_value = []):
                        with self.assertRaisesRegex(ValidatorError, "current state has an identity"):
                            recover(config, prior = preserved)
                else:
                    self.assertFalse((data / "wallet.json").exists())
                    with self.assertRaisesRegex(ValidatorError, "preserved state.*--prior"):
                        maybe_sync(mock.Mock(yes = True, sync = True), data, parse_env(config))
                    if cut != "move":
                        with mock.patch("validator_recover.sync_snapshot") as sync:
                            with self.assertRaisesRegex(ValidatorError, "identity.*--prior|preserved state"):
                                recover(config)
                            sync.assert_not_called()
                    with mock.patch("validator_recover.pm2_entries", return_value = []):
                        recover(config, prior = preserved)
                    self.assertEqual(load_wallet(data / "wallet.json"), wallet)
                    self.assertEqual((data / "validator-control/exit.json").read_bytes(), expected)
                    self.assertFalse(preserved.exists())

    def test_recovery_prior_checks(self):
        for case, reason in (
            ("path", "invalid preserved state path"),
            ("link", "invalid preserved state path"),
            ("mode", "not owned safely"),
            ("head", "epoch differs"),
            ("identity", "preserved wallet mismatch"),
            ("owner", "state directory is active"),
            ("replace", "cannot replace a snapshot"),
        ):
            with self.subTest(case = case):
                data, config, wallet, _ = self.recovery_identity("prior-" + case)
                saved = preserved_state_path(data, 99)
                data.replace(saved)
                selected = saved
                owners = []
                if case == "path":
                    selected = saved.with_name("unrelated")
                elif case == "link":
                    selected = saved.with_name(data.name + ".prior-99-1")
                    selected.symlink_to(saved, target_is_directory = True)
                elif case == "mode":
                    saved.chmod(0o777)
                elif case == "head":
                    selected = preserved_state_path(data, 98)
                    saved.replace(selected)
                    saved = selected
                elif case == "identity":
                    other = config.parent / "other.json"
                    ensure_wallet(other)
                    (saved / "wallet.json").write_bytes(other.read_bytes())
                elif case == "owner":
                    owners = ["other-node"]
                expected = (saved / "validator-control/exit.json").read_bytes()
                with (
                    mock.patch("validator_recover.pm2_entries", return_value = []),
                    mock.patch("validator_recover.active_data_owners", return_value = owners),
                ):
                    with self.assertRaisesRegex(ValidatorError, reason):
                        recover(config, prior = selected, replace_state = case == "replace")
                self.assertFalse(data.exists())
                self.assertEqual((saved / "validator-control/exit.json").read_bytes(), expected)

    def test_recovery_incomplete_signer(self):
        for name in ("journal", "identity"):
            with self.subTest(name=name):
                data, config, _, _ = self.recovery_identity("incomplete-" + name)
                saved = preserved_state_path(data, 99)
                data.replace(saved)
                data.mkdir()
                if name == "journal":
                    (data / "vote_log").mkdir()
                    marker = data / "vote_log/floor"
                    marker.write_bytes(b"101\n")
                    reason = "vote journal"
                else:
                    marker = data / "wallet.json"
                    marker.write_bytes((saved / "wallet.json").read_bytes())
                    reason = "current state has an identity"
                before = marker.read_bytes()
                with mock.patch("validator_recover.pm2_entries", return_value=[]):
                    with self.assertRaisesRegex(ValidatorError, reason):
                        recover(config, prior=saved)
                self.assertEqual(marker.read_bytes(), before)
                self.assertTrue((saved / "HEAD.json").is_file())
                self.assertFalse(list(data.parent.glob(data.name + ".rejected-*")))

    def test_store_keeps_signer_journal(self):
        for suffix in ("", ".removing-42"):
            with self.subTest(suffix=suffix):
                data, _, identity, _ = self.recovery_identity("retain" + suffix)
                saved = data.with_name(data.name + ".prior-99" + suffix)
                data.replace(saved)
                (saved / "vote_log").mkdir()
                floor = saved / "vote_log/floor"
                floor.write_bytes(b"99\n")
                with mock.patch("validator_store.pm2_entries", return_value=[]):
                    self.assertEqual(remove_prior(data, identity), (0, 0, 1))
                self.assertEqual(floor.read_bytes(), b"99\n")
                self.assertTrue((saved / "wallet.json").is_file())

    def test_recovery_journal_at_rollback(self):
        data, config, _, _ = self.recovery_identity("rollback")
        def interrupted(*_, **options):
            (data / "vote_log").mkdir(parents=True)
            (data / "vote_log/floor").write_bytes(b"101\n")
            raise ValidatorError("installation interrupted")
        with (
            mock.patch("validator_recover.pm2_entries", return_value=[]),
            mock.patch("validator_recover.sync_snapshot", side_effect=interrupted),
        ):
            with self.assertRaisesRegex(ValidatorError, "vote journal"):
                recover(config, replace_state=True)
        self.assertEqual((data / "vote_log/floor").read_bytes(), b"101\n")
        self.assertTrue((preserved_state_path(data, 99) / "wallet.json").is_file())
        self.assertFalse(list(data.parent.glob(data.name + ".rejected-*")))

    def test_recovery_prior_lock(self):
        from validator_exit import command_lock

        data, config, _, _ = self.recovery_identity("prior-lock")
        saved = preserved_state_path(data, 99)
        data.replace(saved)
        with command_lock({"OCTRA_DATA_DIR": str(saved)}):
            with self.assertRaisesRegex(ValidatorError, "another enrollment command"):
                recover(config, prior = saved)
        self.assertFalse(data.exists())
        self.assertTrue(saved.exists())

    def test_recovery_prior_cli(self):
        from validator_recover import main

        data, config, wallet, _ = self.recovery_identity("prior-cli")
        saved = preserved_state_path(data, 99)
        data.replace(saved)
        expected = (saved / "validator-control/exit.json").read_bytes()
        with (
            mock.patch("validator_recover.pm2_entries", return_value = []),
            mock.patch.object(sys, "argv", [
                "recover.sh", "--config", str(config), "--prior", str(saved),
            ]),
        ):
            main()
        self.assertEqual(load_wallet(data / "wallet.json"), wallet)
        self.assertEqual((data / "validator-control/exit.json").read_bytes(), expected)
        self.assertFalse(saved.exists())

    def test_recovery_prior_names(self):
        from validator_recover import prior_epoch

        data = Path("data")
        self.assertEqual(prior_epoch(data, "data.prior-99"), 99)
        self.assertEqual(prior_epoch(data, "data.prior-99-1"), 99)
        for name in ("data.prior-99.enrollment.lock", "data.prior-99.new",
                     "other.prior-99", "data.prior--1", "data.prior-99-1-2"):
            self.assertIsNone(prior_epoch(data, name))

    def test_recovery_lock_names(self):
        data, config, wallet, install = self.recovery_identity("lock-names")
        shutil.rmtree(data)
        for suffix in (".enrollment.lock", ".new"):
            data.with_name(data.name + ".prior-99" + suffix).write_bytes(b"")
        with (
            mock.patch("validator_recover.pm2_entries", return_value = []),
            mock.patch("validator_recover.sync_snapshot", side_effect = install) as sync,
        ):
            recover(config)
        sync.assert_called_once()
        self.assertEqual(load_wallet(data / "wallet.json"), wallet)

    def test_recovery_wallet_check(self):
        data, config, _, _ = self.recovery_identity("wallet-check")
        other = config.parent / "other.json"
        ensure_wallet(other)
        (data / "wallet.json").write_bytes(other.read_bytes())
        with self.assertRaisesRegex(ValidatorError, "identity.*mismatch"):
            recover(config)

    def test_recover_missing_cli(self):
        data, config, _, _ = self.recovery_identity("missing-cli")
        (data / "wallet.json").unlink()
        expected = (data / "validator-control/exit.json").read_bytes()
        script = Path(__file__).resolve().with_name("validator_recover.py")
        result = subprocess.run(
            [sys.executable, "-B", str(script), "--config", str(config)],
            capture_output = True, text = True, timeout = 10,
        )
        self.assertEqual(result.returncode, 1)
        self.assertIn("state identity is missing", result.stdout)
        self.assertNotIn("status = ready", result.stdout)
        self.assertNotIn("status = restored", result.stdout)
        self.assertFalse((data / "wallet.json").exists())
        self.assertEqual((data / "validator-control/exit.json").read_bytes(), expected)

    def test_recovery_custom_config(self):
        data, config, wallet, _ = self.recovery_identity("custom_config")
        custom = data.parent / "settings" / "node.env"
        custom.parent.mkdir()
        copy_private(config, custom)
        with mock.patch("validator_recover.emit") as output:
            recover(custom)
        self.assertEqual(output.call_args.kwargs["status"], "ready")
        self.assertEqual(load_wallet(data / "wallet.json"), wallet)
        values = parse_env(custom) | {"OCTRA_API_PORT": "8080"}
        with mock.patch("validator_store.rpc_status", return_value={"head_epoch": 99}):
            self.assertEqual(live_state(values, custom), (data, wallet))
        self.assertEqual(upgrade_tool.disk_state(values, custom).address, wallet["address"])

    def test_recovery_external_prior(self):
        data, config, wallet, _ = self.recovery_identity("external-prior")
        saved = preserved_state_path(data, 99)
        data.replace(saved)
        with (
            mock.patch("validator_config.IDENTITY_WALLET", WORK / "absent.json"),
            mock.patch("validator_recover.pm2_entries", return_value=[]),
        ):
            recover(config, prior=saved)
        self.assertEqual(load_wallet(data / "wallet.json"), wallet)
        self.assertFalse(saved.exists())

    def test_recovery_data_link(self):
        home = WORK / "home"
        volume = WORK / "volume"
        target = volume / "data"
        data = home / "data"
        (target / "irmin_store").mkdir(parents=True)
        (target / "chaindata").mkdir()
        (target / "HEAD.json").write_text(
            '{"epoch_id":99,"state_root":"' + "3" * 64 + '","txid_hi":"500"}\n',
            encoding="utf-8",
        )
        home.mkdir()
        data.symlink_to(target, target_is_directory=True)
        config = WORK / "keys" / "node.env"
        identity_path = config.parent / "wallet.json"
        wallet = self.recovery_wallet(identity_path)
        (target / "wallet.json").write_bytes(identity_path.read_bytes())
        (target / "wallet.json").chmod(0o600)
        bundle = WORK / "network.env"
        sync_binary = WORK / "state_sync_client"
        sync_binary.write_bytes(b"client")
        network = network_values()
        write_env(bundle, network)
        write_env(config, {
            **network,
            "OCTRA_DATA_DIR": str(data),
            "OCTRA_OPERATOR_NETWORK_BUNDLE": str(bundle),
            "OCTRA_OPERATOR_NETWORK_SHA256": hashlib.sha256(bundle.read_bytes()).hexdigest(),
            "OCTRA_OPERATOR_SYNC_BINARY": str(sync_binary),
            "OCTRA_OPERATOR_SYNC_BINARY_HASH": hashlib.sha256(b"client").hexdigest(),
            "OCTRA_OPERATOR_SYNC_CONCURRENCY": "4",
            "OCTRA_OPERATOR_SYNC_SOURCE_CONCURRENCY": "1",
            "OCTRA_OPERATOR_SYNC_STAGE": str(WORK / "stage"),
        })

        def install(*args, **options):
            selected = args[2]
            (selected / "irmin_store").mkdir(parents=True)
            (selected / "chaindata").mkdir()
            (selected / "HEAD.json").write_text(
                '{"epoch_id":100,"state_root":"' + "4" * 64 + '","txid_hi":"501"}\n',
                encoding="utf-8",
            )
            copy_private(options["identity"][0], selected / "wallet.json")

        with mock.patch("validator_recover.pm2_entries", return_value=[]), mock.patch(
            "validator_recover.sync_snapshot", side_effect=install
        ):
            recover(config, replace_state=True)
        prior = target.with_name("data.prior-99")
        self.assertTrue(data.is_symlink())
        self.assertEqual(data.resolve(), target.resolve())
        self.assertTrue((prior / "HEAD.json").is_file())
        self.assertEqual(load_wallet(target / "wallet.json"), wallet)
        self.assertFalse(home.joinpath("data.prior-99").exists())
        head_bytes = (target / "HEAD.json").read_bytes()
        with mock.patch("validator_recover.sync_head", return_value = {"head": 101, "snapshot": 101}), \
                mock.patch("validator_recover.pm2_entries", return_value=[]), mock.patch(
            "validator_recover.sync_snapshot",
            side_effect=ValidatorError("source unavailable"),
        ):
            with self.assertRaisesRegex(ValidatorError, "source unavailable"):
                recover(config, replace_state=True)
        self.assertTrue(data.is_symlink())
        self.assertEqual((target / "HEAD.json").read_bytes(), head_bytes)
        self.assertFalse(target.with_name("data.prior-100").exists())

    def test_recovery_sync_failure(self):
        data = WORK / "data"
        (data / "irmin_store").mkdir(parents=True)
        (data / "chaindata").mkdir()
        head_bytes = (
            '{"epoch_id":99,"state_root":"' + "3" * 64 + '","txid_hi":"500"}\n'
        ).encode("utf-8")
        (data / "HEAD.json").write_bytes(head_bytes)
        config = WORK / "keys" / "node.env"
        identity_path = config.parent / "wallet.json"
        self.recovery_wallet(identity_path)
        (data / "wallet.json").write_bytes(identity_path.read_bytes())
        (data / "wallet.json").chmod(0o600)
        bundle = WORK / "network.env"
        sync_binary = WORK / "state_sync_client"
        sync_binary.write_bytes(b"client")
        network = network_values()
        write_env(bundle, network)
        write_env(config, {
            **network,
            "OCTRA_DATA_DIR": str(data),
            "OCTRA_OPERATOR_NETWORK_BUNDLE": str(bundle),
            "OCTRA_OPERATOR_NETWORK_SHA256": hashlib.sha256(bundle.read_bytes()).hexdigest(),
            "OCTRA_OPERATOR_SYNC_BINARY": str(sync_binary),
            "OCTRA_OPERATOR_SYNC_BINARY_HASH": hashlib.sha256(b"client").hexdigest(),
            "OCTRA_OPERATOR_SYNC_CONCURRENCY": "4",
            "OCTRA_OPERATOR_SYNC_SOURCE_CONCURRENCY": "1",
            "OCTRA_OPERATOR_SYNC_STAGE": str(WORK / "stage"),
        })
        def interrupted(*_args, **_kwargs):
            signal.raise_signal(signal.SIGHUP)

        cases = [(ValidatorError("source unavailable"), ValidatorError),
            (KeyboardInterrupt(), KeyboardInterrupt), (SystemExit(3), SystemExit),
            (interrupted, ValidatorError)]
        for failure, expected in cases:
            with self.subTest(failure = expected), \
                    mock.patch("validator_recover.pm2_entries", return_value = []), \
                    mock.patch("validator_recover.sync_snapshot", side_effect = failure):
                with self.assertRaises(expected):
                    recover(config, replace_state = True)
            self.assertEqual((data / "HEAD.json").read_bytes(), head_bytes)
            self.assertFalse(preserved_state_path(data, 99).exists())

        pulse = WORK / "sync-pulse"
        stop = threading.Event()
        reached = threading.Event()
        child = (
            "import pathlib, sys, time\n"
            "path = pathlib.Path(sys.argv[1])\n"
            "while True:\n"
            " with path.open('a') as stream: stream.write('x')\n"
            " time.sleep(0.02)\n"
        )

        def signal_ready():
            deadline = time.monotonic() + 5
            while not stop.wait(0.01) and time.monotonic() < deadline:
                if pulse.exists() and pulse.stat().st_size > 0:
                    reached.set()
                    os.kill(os.getpid(), signal.SIGHUP)
                    return

        def download(*_args, **_kwargs):
            from validator_config import run
            run([sys.executable, "-c", child, str(pulse)], timeout = 10, interruptible = True)

        watcher = threading.Thread(target = signal_ready)
        watcher.start()
        try:
            with mock.patch("validator_recover.pm2_entries", return_value = []), \
                    mock.patch("validator_recover.sync_snapshot", side_effect = download):
                with self.assertRaisesRegex(ValidatorError, "recovery interrupted"):
                    recover(config, replace_state = True)
        finally:
            stop.set()
            watcher.join(timeout = 6)
        self.assertTrue(reached.is_set())
        self.assertFalse(watcher.is_alive())
        self.assertEqual((data / "HEAD.json").read_bytes(), head_bytes)
        before = pulse.stat().st_size
        time.sleep(0.1)
        self.assertEqual(pulse.stat().st_size, before)
        self.assertFalse(preserved_state_path(data, 99).exists())

        values = parse_env(config)
        plan = make_need(values["OCTRA_CHAIN_ID"], "range", 100, 99, 10_000)
        from upgrade import remember_plan
        remember_plan(config, values, {"head_epoch": 99, "rpc": "ready"}, plan)
        with mock.patch("validator_recover.pm2_entries", return_value = []), \
                mock.patch("validator_recover.sync_head", return_value = {"head": 10_000, "snapshot": 7000}), \
                mock.patch("validator_recover.sync_snapshot", side_effect = ValidatorError("source busy")) as sync:
            with self.assertRaisesRegex(ValidatorError, "source busy"):
                recover(config, replace_state = True)
            self.assertEqual(sync.call_args.kwargs["min_epoch"], 7000)
        self.assertEqual((data / "HEAD.json").read_bytes(), head_bytes)

    def test_recovery_snapshot_old(self):
        data = WORK / "data"
        (data / "irmin_store").mkdir(parents=True)
        (data / "chaindata").mkdir()
        head_bytes = (
            '{"epoch_id":99,"state_root":"' + "3" * 64 + '","txid_hi":"500"}\n'
        ).encode("utf-8")
        (data / "HEAD.json").write_bytes(head_bytes)
        config = WORK / "keys" / "node.env"
        identity_path = config.parent / "wallet.json"
        self.recovery_wallet(identity_path)
        (data / "wallet.json").write_bytes(identity_path.read_bytes())
        (data / "wallet.json").chmod(0o600)
        network = network_values()
        write_need(data, network["OCTRA_CHAIN_ID"])
        bundle = WORK / "network.env"
        sync_binary = WORK / "state_sync_client"
        sync_binary.write_bytes(b"client")
        write_env(bundle, network)
        write_env(config, {
            **network,
            "OCTRA_DATA_DIR": str(data),
            "OCTRA_OPERATOR_NETWORK_BUNDLE": str(bundle),
            "OCTRA_OPERATOR_NETWORK_SHA256": hashlib.sha256(bundle.read_bytes()).hexdigest(),
            "OCTRA_OPERATOR_SYNC_BINARY": str(sync_binary),
            "OCTRA_OPERATOR_SYNC_BINARY_HASH": hashlib.sha256(b"client").hexdigest(),
            "OCTRA_OPERATOR_SYNC_CONCURRENCY": "4",
            "OCTRA_OPERATOR_SYNC_SOURCE_CONCURRENCY": "1",
            "OCTRA_OPERATOR_SYNC_STAGE": str(WORK / "stage"),
        })

        def install(*_, **__):
            (data / "irmin_store").mkdir(parents=True)
            (data / "chaindata").mkdir()
            (data / "HEAD.json").write_bytes(head_bytes)

        with mock.patch("validator_recover.pm2_entries", return_value=[]), mock.patch(
            "validator_recover.sync_snapshot", side_effect=install
        ), mock.patch("validator_recover.sync_head", return_value = {"head": 3100, "snapshot": 100}
        ):
            with self.assertRaisesRegex(ValidatorError, "^signed snapshot is below recovery floor$"):
                recover(config, replace_state=True)
        self.assertEqual((data / "HEAD.json").read_bytes(), head_bytes)
        self.assertIsNotNone(read_need(data, network["OCTRA_CHAIN_ID"]))
        self.assertTrue(data.with_name(data.name + ".rejected-99").is_dir())

    def test_recovery_snapshot_ready(self):
        data = WORK / "data"
        (data / "irmin_store").mkdir(parents=True)
        (data / "chaindata").mkdir()
        (data / "HEAD.json").write_text(
            '{"epoch_id":99,"state_root":"' + "3" * 64 + '","txid_hi":"500"}\n',
            encoding="utf-8",
        )
        config = WORK / "keys" / "node.env"
        identity_path = config.parent / "wallet.json"
        wallet = self.recovery_wallet(identity_path)
        (data / "wallet.json").write_bytes(identity_path.read_bytes())
        (data / "wallet.json").chmod(0o600)
        network = network_values()
        write_need(data, network["OCTRA_CHAIN_ID"])
        bundle = WORK / "network.env"
        sync_binary = WORK / "state_sync_client"
        sync_binary.write_bytes(b"client")
        write_env(bundle, network)
        write_env(config, {
            **network,
            "OCTRA_DATA_DIR": str(data),
            "OCTRA_OPERATOR_NETWORK_BUNDLE": str(bundle),
            "OCTRA_OPERATOR_NETWORK_SHA256": hashlib.sha256(bundle.read_bytes()).hexdigest(),
            "OCTRA_OPERATOR_SYNC_BINARY": str(sync_binary),
            "OCTRA_OPERATOR_SYNC_BINARY_HASH": hashlib.sha256(b"client").hexdigest(),
            "OCTRA_OPERATOR_SYNC_CONCURRENCY": "4",
            "OCTRA_OPERATOR_SYNC_SOURCE_CONCURRENCY": "1",
            "OCTRA_OPERATOR_SYNC_STAGE": str(WORK / "stage"),
        })

        def install(*_, **options):
            self.snapshot_install(data, options)

        with mock.patch("validator_recover.pm2_entries", return_value=[]), mock.patch(
            "validator_recover.sync_snapshot", side_effect=install
        ), mock.patch("validator_recover.sync_head", return_value = {"head": 3100, "snapshot": 100}
        ):
            recover(config, replace_state=True)
        prior = preserved_state_path(data, 99)
        self.assertEqual(read_need(data, network["OCTRA_CHAIN_ID"]),
            read_need(prior, network["OCTRA_CHAIN_ID"]))
        self.assertIsNotNone(read_need(prior, network["OCTRA_CHAIN_ID"]))
        self.assertEqual(load_wallet(data / "wallet.json"), wallet)

    def test_config_root_matches_layout(self):
        source = Path(__file__).resolve()
        expected = source.parents[2] if source.parents[1].name == "controls" else source.parents[3]
        self.assertEqual(CONFIG_ROOT, expected)

    def test_tool_version(self):
        self.assertEqual(tool_version("rustc 1.85.1 (test)"), (1, 85, 1))
        self.assertEqual(tool_version("rustc 1.80"), (1, 80, 0))
        with self.assertRaises(ValidatorError):
            tool_version("rustc invalid")

    def test_toolchains_local(self):
        for opam in (None, str(WORK / "opam")):
            inherited = {"PATH": os.defpath}
            if opam is not None:
                inherited["OPAMROOT"] = opam
            with self.subTest(opam = opam), mock.patch.dict(
                os.environ, inherited, clear = True
            ), mock.patch.object(Path, "mkdir") as mkdir:
                environment = rust_environment()
                self.assertEqual(dict(os.environ), inherited)
            mkdir.assert_called_once_with(parents = True, exist_ok = True)
            self.assertEqual(TOOLCHAIN_ROOT, CONFIG_ROOT / "runtime_data/toolchains")
            self.assertEqual(environment["TMPDIR"], str(BUILD_WORK))
            self.assertEqual(environment["CARGO_HOME"], str(CARGO_HOME))
            self.assertEqual(environment["RUSTUP_HOME"], str(RUSTUP_HOME))
            self.assertEqual(environment["RUSTUP_TOOLCHAIN"], "1.88.0")
            self.assertEqual(OPAM_SWITCH, TOOLCHAIN_ROOT / "ocaml")
            self.assertEqual("OPAMROOT" in environment, opam is not None)
            self.assertEqual(environment.get("OPAMROOT"), opam)
            self.assertEqual(
                environment["PATH"],
                os.pathsep.join([str(CARGO_HOME / "bin"), os.defpath]),
            )

    def test_build_metadata(self):
        self.assertTrue((CONFIG_ROOT / "octra_node.opam.locked").is_file())
        lock = (CONFIG_ROOT / "octra_node.opam.locked").read_text(encoding="utf-8")
        for name, version in [
            ("alcotest", "1.9.1"), ("alcotest-lwt", "1.9.1"),
            ("coq", "9.0.0"), ("coq-core", "9.0.0"),
            ("coq-stdlib", "9.0.0"), ("coqide-server", "9.0.0"),
            ("rocq-core", "9.0.0"), ("rocq-runtime", "9.0.0"),
            ("rocq-stdlib", "9.0.0"),
        ]:
            self.assertIn(f'"{name}" {{= "{version}" & with-test}}', lock)
        install_path = Path(__file__).resolve().parent / "install.sh"
        exported_install = Path(__file__).resolve().parent.parent / "install.sh"
        installer = install_path if install_path.is_file() else exported_install
        install_value = installer.read_text(encoding="utf-8")
        self.assertIn("build-essential", install_value)
        self.assertIn("clang", install_value)
        self.assertIn("liblmdb-dev", install_value)
        self.assertIn("liblmdb0", install_value)
        self.assertIn('validator_config.py" --install-rust', install_value)
        self.assertIn("OCAML_TOOLCHAIN=4.14.2", install_value)
        self.assertIn("RUST_TOOLCHAIN=1.88.0", install_value)
        config_path = Path(__file__).resolve().with_name("validator_config.py")
        config_value = config_path.read_text(encoding="utf-8")
        self.assertIn('"--max-time", "300"', config_value)
        self.assertIn('"toolchain", "install", RUST_TOOLCHAIN', config_value)
        self.assertIn("switch = str(OPAM_SWITCH)", config_value)
        self.assertIn('"--locked"', config_value)
        self.assertIn('"--require-checksums"', config_value)

    def test_build_exports(self):
        (WORK / "octra_node.opam.locked").write_text(
            'opam-version: "2.0"\n',
            encoding="utf-8",
        )
        commands = []
        names = [
            "octra_node.exe",
            "octra_pvac_worker.exe",
            "octra_state_sync_client.exe",
            "octra_state_sync_manifest.exe",
            "bft_control_tx.exe",
            "vote_floor.exe",
            "check_store.exe",
        ]
        missing = "check_store.exe"
        points = b"public proof points"

        def run_build(command, cwd=WORK, env=None):
            commands.append((command, cwd, env))
            if "dune" in command:
                target = WORK / "_build/default/bin"
                target.mkdir(parents = True, exist_ok = True)
                for arg in command:
                    if arg.startswith("bin/") and arg.endswith(".exe"):
                        name = Path(arg).name
                        if name != missing:
                            (target / name).write_bytes(name.encode("ascii"))
                if "bin/proof_points.img" in command and missing != "check_store.exe":
                    path = target / "proof_points.img"
                    if missing == "wrong":
                        path.write_bytes(points[:-1])
                    elif missing == "link":
                        path.unlink(missing_ok = True)
                        saved = target / "saved.img"
                        saved.write_bytes(points)
                        path.symlink_to(saved)
                    elif missing is None:
                        if path.is_symlink():
                            path.unlink()
                        path.write_bytes(points)

        def run_probe(command, **_):
            if command == ["opam", "switch", "list", "--short"]:
                return subprocess.CompletedProcess(
                    command,
                    0,
                    str(OPAM_SWITCH) + "\n",
                    "",
                )
            if command[-2:] == ["ocamlc", "-version"]:
                return subprocess.CompletedProcess(command, 0, "4.14.2\n", "")
            raise AssertionError(command)

        with mock.patch("validator_config.ROOT", WORK):
            with mock.patch("validator_config.sys.platform", "linux"):
                with mock.patch(
                    "validator_config.os.uname",
                    return_value=mock.Mock(machine="aarch64"),
                ):
                    with mock.patch(
                        "validator_config.ensure_build_toolchain",
                        return_value={"PATH": "test"},
                    ):
                        with mock.patch(
                            "validator_config.subprocess.run",
                            side_effect=run_probe,
                        ):
                            with mock.patch(
                                "validator_config.run",
                                side_effect=run_build,
                            ):
                                with self.assertRaisesRegex(ValidatorError, r"source build artifact is missing: check_store\.exe$"):
                                    build_node()
                                with mock.patch.object(validator_config, "POINT_FILE_SHA256",
                                    hashlib.sha256(points).hexdigest()):
                                    for missing, why in (("proof_points.img", "missing"), ("wrong", "digest"), ("link", "is not regular")):
                                        with self.subTest(image = missing), self.assertRaisesRegex(ValidatorError, "proof point file " + why):
                                            build_node()
                                    missing = None
                                    commands.clear()
                                    build_node()
        command_values = [command for command, _, _ in commands]
        refresh = next(command for command in command_values if command[:2] == ["opam", "update"])
        install = next(command for command in command_values if command[:2] == ["opam", "install"])
        build = next(command for command in command_values if "dune" in command)
        build_env = next(env for command, _, env in commands if command == build)
        self.assertEqual(
            refresh,
            ["opam", "update", "--switch", str(OPAM_SWITCH), "-y"],
        )
        self.assertLess(command_values.index(refresh), command_values.index(install))
        self.assertIn("--locked", install)
        self.assertIn("--require-checksums", install)
        self.assertNotIn("--with-test", install)
        self.assertNotIn("@all", build)
        self.assertNotIn("runtest", build)
        self.assertNotIn("@runtest", build)
        self.assertIn(str(WORK / "controls/lib/gc_build.py"), build)
        self.assertIn("bin/proof_points.img", build)
        self.assertLess(build.index("python3"), build.index("dune"))
        self.assertEqual(
            [arg for arg in build if arg.endswith(".exe")],
            [f"bin/{name}" for name in names],
        )
        self.assertEqual(build_env["OCTRA_SRC_ROOT"], str(WORK))
        self.assertLessEqual(set(START_PROGRAMS.values()), {Path(arg).name for arg in build if arg.endswith(".exe")})
        self.assertTrue((WORK / "mcl/obj").is_dir())
        self.assertTrue((WORK / "mcl/lib").is_dir())
        for name in names:
            self.assertIn(f"bin/{name}", build)
            self.assertEqual(
                (WORK / "_build/default/bin" / name).read_bytes(),
                name.encode("ascii"),
            )

    def test_build_switch(self):
        (WORK / "octra_node.opam.locked").write_text(
            'opam-version: "2.0"\n',
            encoding="utf-8",
        )
        switch = WORK / "runtime_data/toolchains/ocaml"
        (switch / "_opam").mkdir(parents=True)
        names = [
            "octra_node.exe",
            "octra_pvac_worker.exe",
            "octra_state_sync_client.exe",
            "octra_state_sync_manifest.exe",
            "bft_control_tx.exe",
            "vote_floor.exe",
            "check_store.exe",
        ]
        commands = []

        def run_build(command, cwd=WORK, env=None):
            commands.append((command, cwd, env))
            if "dune" in command:
                target = WORK / "_build/default/bin"
                target.mkdir(parents=True)
                for name in names:
                    (target / name).write_bytes(name.encode("ascii"))
                if "bin/proof_points.img" in command:
                    (target / "proof_points.img").write_bytes(b"switch points")

        def run_probe(command, **_):
            if command == ["opam", "switch", "list", "--short"]:
                return subprocess.CompletedProcess(command, 0, "", "")
            if command[-2:] == ["ocamlc", "-version"]:
                return subprocess.CompletedProcess(command, 0, "4.14.2\n", "")
            raise AssertionError(command)

        with mock.patch.multiple(
            "validator_config",
            ROOT=WORK,
            OPAM_SWITCH=switch,
            POINT_FILE_SHA256=hashlib.sha256(b"switch points").hexdigest(),
        ):
            with mock.patch("validator_config.sys.platform", "linux"):
                with mock.patch(
                    "validator_config.os.uname",
                    return_value=mock.Mock(machine="aarch64"),
                ):
                    with mock.patch(
                        "validator_config.ensure_build_toolchain",
                        return_value={"PATH": "test"},
                    ):
                        with mock.patch(
                            "validator_config.subprocess.run",
                            side_effect=run_probe,
                        ):
                            with mock.patch(
                                "validator_config.run",
                                side_effect=run_build,
                            ):
                                build_node()
        values = [command for command, _, _ in commands]
        self.assertNotIn(
            ["opam", "switch", "create", str(switch), "4.14.2", "-y"],
            values,
        )
        self.assertIn(
            ["opam", "switch", "link", str(switch), str(WORK), "-y"],
            values,
        )

    def test_file_digest(self):
        worker = WORK / "octra_pvac_worker.exe"
        worker.write_bytes(b"worker")
        values = {
            "OCTRA_PVAC_VERIFY_WORKER": str(worker),
            "OCTRA_PVAC_VERIFY_WORKER_HASH": hashlib.sha256(b"worker").hexdigest(),
        }
        self.assertEqual(
            require_hashed_file(
                values,
                "OCTRA_PVAC_VERIFY_WORKER",
                "OCTRA_PVAC_VERIFY_WORKER_HASH",
            ),
            worker,
        )
        worker.write_bytes(b"tampered")
        with self.assertRaises(ValidatorError):
            require_hashed_file(
                values,
                "OCTRA_PVAC_VERIFY_WORKER",
                "OCTRA_PVAC_VERIFY_WORKER_HASH",
            )

    def test_gc_keep_validation(self):
        self.assertEqual(validate_gc_keep({}), 8192)
        self.assertIsNone(validate_gc_keep({"OCTRA_GC_KEEP_EPOCHS": "all", "OCTRA_CONSENSUS_MODE": "observer"}))
        with self.assertRaises(ValidatorError):
            validate_gc_keep({"OCTRA_GC_KEEP_EPOCHS": "all", "OCTRA_CONSENSUS_MODE": "bft"})
        self.assertEqual(
            validate_gc_keep({"OCTRA_GC_KEEP_EPOCHS": "4096"}),
            4096,
        )
        for value in ["4095", "65537", "4_096", "many"]:
            with self.assertRaises(ValidatorError):
                validate_gc_keep({"OCTRA_GC_KEEP_EPOCHS": value})

    def test_control_bond(self):
        built = CONFIG_ROOT / "_build/default/bin/bft_control_tx.exe"
        packaged = CONFIG_ROOT / "artifacts/bft_control_tx.exe"
        binary = built if built.is_file() else packaged
        if json.loads((CONFIG_ROOT / "node_runtime/opening_pins.json").read_bytes()) is not None:
            binary = CONFIG_ROOT / "_build/default/test/prior_control.exe"
            self.assertTrue(binary.is_file(), "prior operator missing")
        if not binary.is_file():
            self.skipTest("bft_control_tx is not built")
        if binary.read_bytes()[:4] == b"\x7fELF" and sys.platform != "linux":
            self.skipTest("packaged bft_control_tx requires Linux")
        wallet_path = WORK / "wallet.json"
        wallet = ensure_wallet(wallet_path)
        result = subprocess.run(
            [
                str(binary),
                "--wallet",
                str(wallet_path),
                "--rpc",
                "http://127.0.0.1:1/rpc",
                "--chain-id",
                "octra-devnet-9871-cluster",
                "--op",
                "validator_bond",
                "--amount",
                "1000000",
                "--nonce",
                "7",
                "--print-only",
            ],
            check=True,
            capture_output=True,
            text=True,
        )
        tx = json.loads(result.stdout)
        payload = json.loads(tx["message"])
        public_key = base64.b64decode(wallet["pub"])
        fields = [
            b"octra:validator_bond",
            b"octra-devnet-9871-cluster",
            wallet["address"].encode("ascii"),
            b"1000000",
            b"7",
            public_key,
        ]
        message = b"".join(
            str(len(field)).encode("ascii") + b":" + field
            for field in fields
        )
        SigningKey(base64.b64decode(wallet["priv"])).verify_key.verify(
            message,
            base64.b64decode(payload["proof"]),
        )
        escrow = address_from_pubkey(
            hashlib.sha256(b"octra:validator_bond:escrow").digest()
        )
        self.assertEqual(tx["to_"], escrow)
        self.assertEqual(tx["nonce"], 7)
        self.assertEqual(payload["consensus_pubkey"], wallet["pub"])

    def test_process_old_owner(self):
        entries = [
            {
                "name": "octra-old",
                "pm2_env": {
                    "OCTRA_DATA_DIR": "/data/octra",
                    "status": "stopped",
                },
            },
        ]
        self.assertEqual(
            process_plan(entries, "octra-new", "/data/octra"),
            ["octra-old"],
        )

    def test_process_install(self):
        self.assertEqual(
            process_plan([], "octra-new", "/data/octra"),
            [],
        )

    def test_process_active_owner(self):
        entries = [
            {
                "name": "octra-old",
                "pm2_env": {
                    "OCTRA_DATA_DIR": "/data/octra",
                    "status": "online",
                },
            },
        ]
        with self.assertRaises(ValidatorError):
            process_plan(entries, "octra-new", "/data/octra")

    def test_process_deleted(self):
        entries = [
            {
                "name": "octra-new",
                "pid": 201,
                "pm2_env": {
                    "OCTRA_DATA_DIR": "/data/octra",
                    "status": "online",
                },
            },
            {
                "name": "octra-old",
                "pid": 199,
                "pm2_env": {
                    "OCTRA_DATA_DIR": "/data/octra",
                    "status": "stopped",
                },
            },
            {
                "name": "other",
                "pid": 301,
                "pm2_env": {
                    "OCTRA_DATA_DIR": "/data/other",
                    "status": "online",
                },
            },
        ]
        self.assertEqual(
            process_pids(entries, ["octra-new", "octra-old"]),
            [199, 201],
        )

    def test_data_owner_active(self):
        entries = [
            {
                "name": "octra-validator",
                "pm2_env": {
                    "OCTRA_DATA_DIR": "/data/octra",
                    "status": "online",
                },
            },
            {
                "name": "octra-observer",
                "pm2_env": {
                    "OCTRA_DATA_DIR": "/data/other",
                    "status": "online",
                },
            },
        ]
        self.assertEqual(
            active_data_owners(entries, "/data/octra"),
            ["octra-validator"],
        )

    def test_data_owner_systemd(self):
        root = WORK / "proc"
        process = root / "41"
        process.mkdir(parents=True)
        data = WORK / "data"
        (process / "environ").write_bytes(
            b"PATH=/usr/bin\0OCTRA_DATA_DIR=" + os.fsencode(str(data.resolve())) + b"\0"
        )
        self.assertEqual(data_pids(data, root=root), [41])

    def test_worker_owners(self):
        root, values = worker_case()
        pids = data_pids(WORK, root=root)
        self.assertEqual(pids, [17, 18])
        self.assertTrue(node_owners(pids, 17, values, root=root))
        self.assertTrue(node_owners([17], 17, {}, root=root))
        for owners, pid in (([], 17), ([18], 17), (pids, 0), (pids + [19], 17)):
            with self.subTest(owners=owners, pid=pid):
                self.assertFalse(node_owners(owners, pid, values, root=root))
        self.assertEqual(data_pids(WORK, root=root), [17, 18])

    def test_worker_identity(self):
        root, values = worker_case()
        path = root / "18/stat"
        original = path.read_text()
        for text in ("", "invalid", original.replace("S 17", "S 19")):
            with self.subTest(text=text):
                path.write_text(text)
                self.assertFalse(node_owners([17, 18], 17, values, root=root))
        path.write_text(original)
        cases = [
            {},
            {**values, "OCTRA_PVAC_VERIFY_WORKER": "worker"},
            {**values, "OCTRA_PVAC_VERIFY_WORKER_HASH": ""},
            {**values, "OCTRA_PVAC_VERIFY_WORKER_HASH": "0" * 64},
            {**values, "OCTRA_PVAC_VERIFY_WORKER_HASH": "z" * 64},
        ]
        for case in cases:
            with self.subTest(case=case):
                self.assertFalse(node_owners([17, 18], 17, case, root=root))
        other = WORK / "other/worker"
        other.parent.mkdir()
        other.write_bytes(Path(values["OCTRA_PVAC_VERIFY_WORKER"]).read_bytes())
        (root / "18/exe").unlink()
        (root / "18/exe").symlink_to(other)
        self.assertFalse(node_owners([17, 18], 17, values, root=root))
        (root / "18/exe").unlink()
        self.assertFalse(node_owners([17, 18], 17, values, root=root))

    def test_worker_process_change(self):
        root, values = worker_case()
        path = root / "18/stat"
        original = path.read_text()
        digest = values["OCTRA_PVAC_VERIFY_WORKER_HASH"]
        with mock.patch("validator_process.sha256_file", return_value="0" * 64) as hashed:
            self.assertFalse(node_owners([17, 18], 17, values, root=root))
        hashed.assert_called_once_with(root / "18/exe")
        for changed in (original.replace("S 17", "S 19"), original.replace("10\n", "11\n")):
            def change(_):
                path.write_text(changed)
                return digest

            path.write_text(original)
            with self.subTest(changed=changed), mock.patch(
                "validator_process.sha256_file", side_effect=change,
            ):
                self.assertFalse(node_owners([17, 18], 17, values, root=root))
        path.write_text(original)
        with mock.patch("validator_process.sha256_file", side_effect=PermissionError):
            self.assertFalse(node_owners([17, 18], 17, values, root=root))

    def reader_case(self):
        root, worker = worker_case()
        binary = Path(worker["OCTRA_PVAC_VERIFY_WORKER"])
        (root / "17/exe").symlink_to(binary)
        (root / "17/stat").write_text("17 (node) S 1 " + "0 " * 17 + "5\n")
        args = ["/proc/self/exe", "--sync-head", "17", "chain", str(WORK), str(WORK / "chaindata"), "42", "12"]
        (root / "18/cmdline").write_bytes("\0".join(args).encode() + b"\0")
        return root, {"OCTRA_DATA_DIR": str(WORK), "OCTRA_CHAIN_ID": "chain",
            "OCTRA_BINARY_HASH": worker["OCTRA_PVAC_VERIFY_WORKER_HASH"]}, args

    def test_reader_owner(self):
        root, values, _ = self.reader_case()
        self.assertEqual(data_pids(WORK, root = root), [17, 18])
        self.assertTrue(node_owners([17, 18], 17, values, root = root))
        self.assertFalse(node_owners([18], 17, values, root = root))
        self.assertEqual(data_pids(WORK, root = root), [17, 18])

    def test_reader_arguments(self):
        root, values, original = self.reader_case()
        cases = [original + ["extra"], original[:-1]]
        for index, value in ((0, "node"), (1, "--other"), (2, "19"), (3, "other"),
                (4, "/other"), (5, str(WORK / "other")), (6, "042"), (6, "-2"),
                (7, "-1"), (7, str(2 ** 62))):
            changed = list(original)
            changed[index] = value
            cases.append(changed)
        for args in cases:
            with self.subTest(args = args):
                (root / "18/cmdline").write_bytes("\0".join(args).encode() + b"\0")
                self.assertFalse(node_owners([17, 18], 17, values, root = root))
        original[-2:] = ["-1", "-1"]
        (root / "18/cmdline").write_bytes("\0".join(original).encode() + b"\0")
        self.assertTrue(node_owners([17, 18], 17, values, root = root))

    def test_reader_identity(self):
        root, values, _ = self.reader_case()
        other = WORK / "other-node"
        other.write_bytes((WORK / "worker").read_bytes())
        (root / "18/exe").unlink()
        (root / "18/exe").symlink_to(other)
        self.assertFalse(node_owners([17, 18], 17, values, root = root))
        (root / "18/exe").unlink()
        (root / "18/exe").symlink_to(WORK / "worker")
        self.assertFalse(node_owners([17, 18], 17, {**values, "OCTRA_BINARY_HASH": "0" * 64}, root = root))
        before = (root / "17/stat").read_text()
        def changed(_):
            (root / "17/stat").write_text(before.replace("5\n", "6\n"))
            return values["OCTRA_BINARY_HASH"]
        with mock.patch("validator_process.sha256_file", side_effect = changed):
            self.assertFalse(node_owners([17, 18], 17, values, root = root))

    def test_reader_process(self):
        root, values, _ = self.reader_case()
        path = root / "18/stat"
        original = path.read_text()
        for state in ("invalid", original.replace("S 17", "S 19"),
                original.replace("10\n", "4\n")):
            with self.subTest(state = state):
                path.write_text(state)
                self.assertFalse(node_owners([17, 18], 17, values, root = root))
        path.write_text(original)
        def changed(_):
            path.write_text(original.replace("10\n", "11\n"))
            return values["OCTRA_BINARY_HASH"]
        with mock.patch("validator_process.sha256_file", side_effect = changed):
            self.assertFalse(node_owners([17, 18], 17, values, root = root))

    def test_reader_uid(self):
        root, values, _ = self.reader_case()
        original = Path.stat
        def changed(path, *args, **kwargs):
            row = original(path, *args, **kwargs)
            if path != root / "18":
                return row
            fields = list(row)
            fields[4] += 1
            return os.stat_result(fields)
        with mock.patch.object(Path, "stat", changed):
            self.assertFalse(node_owners([17, 18], 17, values, root = root))

    def test_reader_preflight(self):
        root, values, _ = self.reader_case()
        check = lambda pids, pid, config: node_owners(pids, pid, config, root = root)
        with mock.patch.object(upgrade_tool, "node_owners", side_effect = check), \
                mock.patch.object(upgrade_tool, "data_pids", return_value = [17, 18]) as owners, \
                mock.patch.object(upgrade_tool.shutil, "disk_usage",
                    return_value = mock.Mock(free = 9 * 1024 ** 3)), \
                mock.patch.object(upgrade_tool, "emit"):
            for kind in ("pm2", "systemd"):
                supervisor = {"kind": kind, "pid": 17,
                    "restart": {"Restart": "on-failure", "RestartPreventExitStatus": "78"}}
                upgrade_tool.preflight(WORK, supervisor, values, False)
                owners.return_value = [17, 18, 19]
                with self.assertRaisesRegex(ValidatorError, "unexpected processes: 17,18,19"):
                    upgrade_tool.preflight(WORK, supervisor, values, False)
                owners.return_value = [17, 18]
            (root / "18/cmdline").write_bytes(b"other\0")
            with self.assertRaisesRegex(ValidatorError, "unexpected processes: 17,18"):
                upgrade_tool.preflight(WORK, {"kind": "pm2", "pid": 17}, values, False)

    def test_upgrade_artifacts(self):
        root = WORK / "source"
        folder = root / "artifacts"
        folder.mkdir(parents = True)
        with mock.patch.object(upgrade_tool, "data_pids") as owners:
            for name in ("octra_node.exe", "octra_pvac_worker.exe", "octra_state_sync_client.exe",
                         "bft_control_tx.exe", "vote_floor.exe"):
                path = folder / name
                path.write_bytes(b"binary")
                with self.assertRaisesRegex(ValidatorError, "runtime_layout_artifacts"):
                    upgrade_tool.preflight(root, {}, {}, False)
                path.unlink()
            path = folder / "octra_node.exe"
            path.symlink_to(folder / "missing")
            with self.assertRaisesRegex(ValidatorError, "runtime_layout_artifacts"):
                upgrade_tool.preflight(root, {}, {}, False)
            owners.assert_not_called()

    def test_upgrade_worker_owners(self):
        root, values = worker_case()
        check = lambda pids, pid, config: node_owners(pids, pid, config, root=root)
        with mock.patch.object(
            upgrade_tool, "node_owners", side_effect=check,
        ), mock.patch.object(
            upgrade_tool, "data_pids", return_value=[17, 18],
        ) as owners, mock.patch.object(
            upgrade_tool.shutil, "disk_usage", return_value = mock.Mock(free = 9 * 1024 ** 3),
        ) as usage, mock.patch.object(upgrade_tool, "emit"):
            for kind in ("pm2", "systemd"):
                supervisor = {"kind": kind, "pid": 17,
                              "restart": {"Restart": "on-failure", "RestartPreventExitStatus": "78"}}
                upgrade_tool.preflight(WORK, supervisor, values, False)
                owners.return_value = [17, 18, 19]
                with self.assertRaisesRegex(ValidatorError, "unexpected processes: 17,18,19"):
                    upgrade_tool.preflight(WORK, supervisor, values, False)
                owners.return_value = [17, 18]
            with self.assertRaisesRegex(ValidatorError, "unexpected processes"):
                upgrade_tool.preflight(WORK, {"kind": "pm2", "pid": 0}, values, False)
            usage.return_value.free = 8 * 1024 ** 3
            with self.assertRaisesRegex(ValidatorError, "less than 9 GiB"):
                upgrade_tool.preflight(WORK, {"kind": "pm2", "pid": 17}, values, False)

    def test_rejoin_worker_owners(self):
        root, values = worker_case()
        entries = [{
            "name": "octra-test",
            "pid": 17,
            "pm2_env": {"OCTRA_DATA_DIR": str(WORK), "status": "online"},
        }]
        check = lambda pids, pid, config: node_owners(pids, pid, config, root=root)
        with mock.patch(
            "validator_rejoin.node_owners", side_effect=check,
        ), mock.patch(
            "validator_rejoin.pm2_entries", return_value=entries,
        ), mock.patch(
            "validator_rejoin.data_pids", return_value=[17, 18],
        ) as owners, mock.patch(
            "validator_rejoin.running_binary", return_value=WORK / "octra_node.exe",
        ), mock.patch("validator_rejoin.rpc_status", return_value=None):
            confirmed_node(values, WORK, 17)
            self.assertEqual(snapshot(values, WORK)["state"], "waiting_rpc")
            for pids in ([18], [17, 18, 19]):
                owners.return_value = pids
                with self.assertRaisesRegex(ValidatorError, "unexpected processes"):
                    confirmed_node(values, WORK, 17)
                with self.assertRaisesRegex(ValidatorError, "unexpected processes"):
                    snapshot(values, WORK)

    def test_pm2_optional(self):
        with mock.patch("validator_process.shutil.which", return_value=None):
            self.assertEqual(pm2_entries(required=False), [])
            with self.assertRaisesRegex(ValidatorError, "PM2 process table"):
                pm2_entries()

    def test_pm2_failure(self):
        with mock.patch(
            "validator_process.shutil.which",
            return_value="/usr/bin/pm2",
        ):
            with mock.patch("validator_process.subprocess.run", side_effect=OSError):
                with self.assertRaisesRegex(ValidatorError, "PM2 process table"):
                    pm2_entries(required=False)

    def test_pm2_json(self):
        entry = {"name": "octra-test", "pid": 42}
        with mock.patch("validator_process.shutil.which", return_value = "pm2"), \
                mock.patch("validator_process.subprocess.run") as run:
            for entries in [[], [entry]]:
                run.return_value = subprocess.CompletedProcess(
                    [], 0, stdout = json.dumps(entries), stderr = "",
                )
                self.assertEqual(pm2_entries(), entries)
                self.assertEqual(run.call_args.args[0], ["pm2", "jlist", "--silent"])
                self.assertEqual(pm2_process("octra-test"), entry if entries else None)
                self.assertEqual(run.call_args.args[0], ["pm2", "jlist", "--silent"])
            run.return_value.stdout = "[PM2] starting\n[]"
            with self.assertRaisesRegex(ValidatorError, "PM2 process table"):
                pm2_entries()
            self.assertIsNone(pm2_process("octra-test"))

    def test_remaining_owners(self):
        entries = [
            {
                "name": "octra-new",
                "pm2_env": {
                    "OCTRA_DATA_DIR": "/data/new",
                },
            },
            {
                "name": "octra-renamed",
                "pm2_env": {
                    "OCTRA_DATA_DIR": "/data/octra",
                },
            },
            {
                "name": "other",
                "pm2_env": {
                    "OCTRA_DATA_DIR": "/data/other",
                },
            },
        ]
        self.assertEqual(
            remaining_owners(entries, ["octra-new"], "/data/octra"),
            ["octra-new", "octra-renamed"],
        )

    def test_wait_process_exit(self):
        with mock.patch(
            "validator_process.process_alive",
            side_effect=[True, False],
        ) as alive:
            with mock.patch("validator_process.time.sleep"):
                wait_stopped([41], timeout=5.0, poll=0.0)
        self.assertEqual(alive.call_count, 2)

    def test_wait_process_running(self):
        with mock.patch(
            "validator_process.process_alive",
            return_value=True,
        ):
            with mock.patch(
                "validator_process.time.monotonic",
                side_effect=[0.0, 2.0],
            ):
                with self.assertRaises(ValidatorError):
                    wait_stopped([41], timeout=1.0, poll=0.0)

if __name__ == "__main__":
    unittest.main()