# SPDX-License-Identifier: BSD-3-Clause
# Copyright (c) 2023-2026 Octra Labs <dev@octra.org>

import argparse
import json
import subprocess
import sys
import time
from dataclasses import dataclass
from enum import Enum
from pathlib import Path

from validator_common import ValidatorError
from validator_common import JOIN_EPOCH
from validator_common import load_wallet
from validator_common import parse_env
from validator_common import private_mode
from validator_common import rpc_url
from validator_common import sha256_file
from validator_common import write_env
from validator_common import write_private_json
from validator_rpc import call
from validator_rpc import transaction
from validator_rpc import wait_transaction
import validator_exit
import entry_cost

SOURCE = Path(__file__).resolve()
ROOT = SOURCE.parents[2] if SOURCE.parents[1].name == "controls" else SOURCE.parents[3]
DEFAULT_CONFIG = ROOT / ".keys/validator/node.env"
STATE_VERSION = "octra-validator-enrollment"
MIN_BOND = 1000000

class EnrollmentState(Enum):
    ABSENT = "absent"
    BONDED = "bonded"
    READY = "ready"
    EXITING = "exiting"

class JoinStep(Enum):
    ACTIVATE = "activate"
    SUBMIT_BOND = "submit_bond"
    SUBMIT_READY = "submit_ready"
    WAIT_SELECTION = "wait_selection"
    REFUSE = "refuse"

@dataclass(frozen=True)
class MemberView:
    active: bool
    scheduled: bool
    activate_epoch: int | None
    next_set_epoch: int | None
    validator_set_hash: str

@dataclass(frozen=True)
class Enrollment:
    state: EnrollmentState
    head_epoch: int
    bond: int | None
    bonded_epoch: int | None
    ready_epoch: int | None
    exit_epoch: int | None
    withdraw_epoch: int | None = None
    state_root: str | None = None
    membership: MemberView | None = None

def emit(**fields):
    print(" ".join(f"{key} = {value}" for key, value in fields.items()))

def local_rpc(values):
    return rpc_url(f"http://127.0.0.1:{values['OCTRA_API_PORT']}/rpc")

def state_path(config):
    return Path(config).resolve().parent / "enrollment.json"

def load_state(config):
    path = state_path(config)
    if not path.is_file():
        return {"version": STATE_VERSION, "transactions": {}}
    try:
        value = json.loads(path.read_text(encoding="utf-8"))
    except Exception as error:
        raise ValidatorError("invalid validator enrollment state") from error
    if value.get("version") != STATE_VERSION:
        raise ValidatorError("validator enrollment state version mismatch")
    if not isinstance(value.get("transactions"), dict):
        raise ValidatorError("invalid validator enrollment transactions")
    return value

def record_transaction(config, operation, tx_hash):
    state = load_state(config)
    state["transactions"][operation] = {
        "tx_hash": tx_hash,
        "submitted_at": int(time.time()),
    }
    write_private_json(state_path(config), state)

def node_status(url):
    value = call(url, "node_status", [])
    if not isinstance(value, dict):
        raise ValidatorError("invalid local node status")
    head_epoch = value.get("head_epoch")
    state_root = value.get("state_root")
    if not isinstance(head_epoch, int) or not isinstance(state_root, str):
        raise ValidatorError("local node has no committed head")
    return head_epoch, state_root

def require_join(values, *, entry = True):
    if values.get("OCTRA_CHAIN_ID") == "octra-mainnet":
        import join_client
        if JOIN_EPOCH in values:
            raise ValidatorError("unexpected validator activation setting")
        url = local_rpc(values)
        if values.get("OCTRA_OPERATOR_RPC_URL") != url:
            raise ValidatorError("mainnet enrollment requires the local RPC")
        return join_client.confirm(values, lambda method, args: call(url, method, args), entry = entry)
    try:
        activation_epoch = int(values[JOIN_EPOCH])
    except (KeyError, TypeError, ValueError) as error:
        raise ValidatorError("invalid validator join activation epoch") from error
    if activation_epoch < 0:
        raise ValidatorError("validator join is inactive")
    head_epoch, _ = node_status(local_rpc(values))
    if head_epoch < activation_epoch:
        raise ValidatorError(
            f"validator join activates at epoch {activation_epoch}, current head is {head_epoch}"
        )

def next_nonce(values, wallet):
    value = call(
        local_rpc(values),
        "octra_balance",
        [wallet["address"]],
    )
    if not isinstance(value, dict):
        raise ValidatorError("invalid local account response")
    nonce = optional_nonnegative_integer(value.get("nonce"), "nonce")
    pending = optional_nonnegative_integer(value.get("pending_nonce"), "pending nonce")
    if nonce is None or pending is None or pending < nonce:
        raise ValidatorError("local account has no valid nonce view")
    if pending != nonce:
        raise ValidatorError(
            "account has pending transactions; wait before enrollment; "
            f"nonce = {nonce} pending_nonce = {pending}"
        )
    return nonce + 1

def exact_member(entries, wallet):
    if not isinstance(entries, list):
        raise ValidatorError("invalid validator set")
    matches = [
        entry
        for entry in entries
        if isinstance(entry, dict) and entry.get("address") == wallet["address"]
    ]
    if len(matches) > 1:
        raise ValidatorError("duplicate local address in validator set")
    if not matches:
        return False
    if matches[0].get("pubkey") != wallet["pub"]:
        raise ValidatorError("validator set public key mismatch")
    return True

def membership(values, wallet):
    proof = call(local_rpc(values), "octra_validatorSetProof", [])
    if not isinstance(proof, dict):
        raise ValidatorError("invalid validator set proof")
    if proof.get("chain_id") != values["OCTRA_CHAIN_ID"]:
        raise ValidatorError("validator set proof chain mismatch")
    active = exact_member(proof.get("validators"), wallet)
    scheduled_value = proof.get("scheduled")
    if scheduled_value is None:
        scheduled = False
        activate_epoch = None
        next_set_epoch = None
    elif isinstance(scheduled_value, dict):
        scheduled = exact_member(scheduled_value.get("validators"), wallet)
        activate_raw = scheduled_value.get("activate_epoch")
        try:
            next_set_epoch = int(activate_raw)
        except (TypeError, ValueError) as error:
            raise ValidatorError("invalid scheduled activation epoch") from error
        activate_epoch = next_set_epoch if scheduled else None
    else:
        raise ValidatorError("invalid scheduled validator set")
    return {
        "active": active,
        "scheduled": scheduled,
        "activate_epoch": activate_epoch,
        "next_set_epoch": next_set_epoch,
        "validator_set_hash": proof.get("validator_set_hash", "unknown"),
    }

def optional_nonnegative_integer(value, name):
    if value is None:
        return None
    if isinstance(value, bool) or not (
        isinstance(value, int)
        or (
            isinstance(value, str)
            and value.isascii()
            and value.isdecimal()
        )
    ):
        raise ValidatorError(f"invalid committed validator {name}")
    number = int(value)
    if number < 0:
        raise ValidatorError(f"negative committed validator {name}")
    return number

def optional_epoch(value, name):
    return optional_nonnegative_integer(value, name)

def committed_membership(value, head):
    if value is None:
        return None
    if not isinstance(value, dict):
        raise ValidatorError("invalid committed validator membership")
    if optional_epoch(value.get("epoch"), "membership epoch") != head:
        raise ValidatorError("committed validator membership head differs")
    active = value.get("active")
    scheduled = value.get("scheduled")
    if not isinstance(active, bool) or not isinstance(scheduled, bool):
        raise ValidatorError("invalid committed validator membership flags")
    activate = optional_epoch(value.get("activate_epoch"), "activation epoch")
    next_set = optional_epoch(value.get("next_set_epoch"), "next set epoch")
    if next_set is not None and next_set <= head:
        raise ValidatorError("committed validator next set is not in the future")
    if (scheduled and (next_set is None or activate != next_set)) or (
        not scheduled and activate is not None
    ):
        raise ValidatorError("invalid committed validator activation")
    set_hash = value.get("validator_set_hash")
    if not isinstance(set_hash, str) or len(set_hash) != 64 or any(
        char not in "0123456789abcdef" for char in set_hash
    ):
        raise ValidatorError("invalid committed validator set hash")
    return MemberView(active, scheduled, activate, next_set, set_hash)

def committed_enrollment(values, wallet, value=None):
    if value is None:
        value = call(local_rpc(values), "octra_validatorEnrollment", [])
    if not isinstance(value, dict):
        raise ValidatorError("invalid committed validator enrollment")
    if value.get("address") != wallet["address"]:
        raise ValidatorError("committed validator enrollment address differs")
    if value.get("consensus_pubkey") != wallet["pub"]:
        raise ValidatorError("committed validator enrollment public key differs")
    if value.get("identity") != "self_reported":
        raise ValidatorError("committed validator enrollment identity is invalid")
    try:
        state = EnrollmentState(value.get("state"))
    except (TypeError, ValueError) as error:
        raise ValidatorError("invalid committed validator enrollment state") from error
    head_epoch = optional_epoch(value.get("head_epoch"), "head epoch")
    bond = optional_nonnegative_integer(value.get("bond"), "bond")
    bonded_epoch = optional_epoch(value.get("bonded_epoch"), "bonded epoch")
    ready_epoch = optional_epoch(value.get("ready_epoch"), "ready epoch")
    exit_epoch = optional_epoch(value.get("exit_epoch"), "exit epoch")
    withdraw_epoch = optional_epoch(value.get("withdraw_epoch"), "withdraw epoch")
    if withdraw_epoch is not None and (exit_epoch is None or withdraw_epoch <= exit_epoch):
        raise ValidatorError("invalid committed validator withdrawal epoch")
    if head_epoch is None:
        raise ValidatorError("committed validator head epoch is missing")
    state_root = value.get("state_root")
    if state_root is not None and (
        not isinstance(state_root, str) or len(state_root) not in (64, 128)
        or any(char not in "0123456789abcdef" for char in state_root)
        or value.get("chain_id") != values.get("OCTRA_CHAIN_ID")
    ):
        raise ValidatorError("invalid committed validator snapshot identity")
    member = committed_membership(value.get("membership"), head_epoch)
    if member is not None and state_root is None:
        raise ValidatorError("committed validator membership has no state root")
    local_head, local_root = node_status(local_rpc(values))
    if head_epoch != local_head:
        raise ValidatorError("committed validator enrollment head changed")
    if state_root is not None and state_root != local_root:
        raise ValidatorError("committed validator enrollment root changed")
    if state is EnrollmentState.ABSENT:
        if any(item is not None for item in (bond, bonded_epoch, ready_epoch, exit_epoch)):
            raise ValidatorError("absent validator enrollment carries state")
    elif bond is None or bond <= 0 or bonded_epoch is None:
        raise ValidatorError("bonded validator enrollment is incomplete")
    elif state is EnrollmentState.BONDED and (
        ready_epoch is not None or exit_epoch is not None
    ):
        raise ValidatorError("bonded validator enrollment has invalid epochs")
    elif state is EnrollmentState.READY and (
        ready_epoch is None or exit_epoch is not None
    ):
        raise ValidatorError("ready validator enrollment has invalid epochs")
    elif state is EnrollmentState.EXITING and exit_epoch is None:
        raise ValidatorError("exiting validator enrollment has no exit epoch")
    return Enrollment(
        state=state,
        head_epoch=head_epoch,
        bond=bond,
        bonded_epoch=bonded_epoch,
        ready_epoch=ready_epoch,
        exit_epoch=exit_epoch,
        withdraw_epoch=withdraw_epoch,
        state_root=state_root,
        membership=member,
    )

def join_step(member, enrollment):
    if member["active"] or member["scheduled"]:
        return JoinStep.ACTIVATE
    if enrollment.state is EnrollmentState.EXITING:
        return JoinStep.REFUSE
    if enrollment.state is EnrollmentState.ABSENT:
        return JoinStep.SUBMIT_BOND
    if enrollment.state is EnrollmentState.BONDED:
        return JoinStep.SUBMIT_READY
    return JoinStep.WAIT_SELECTION

def ready_message(value, values, wallet):
    ready = value.get("ready")
    if not isinstance(ready, dict):
        raise ValidatorError("node does not expose readiness parameters; upgrade required")
    epoch = optional_epoch(value.get("head_epoch"), "head epoch")
    head = optional_epoch(ready.get("head_epoch"), "ready head")
    catchup = optional_epoch(ready.get("catchup_head_epoch"), "catchup head")
    if epoch is None or head != epoch or catchup != epoch:
        raise ValidatorError("readiness head differs from committed enrollment")
    if ready.get("chain_id") != values["OCTRA_CHAIN_ID"]:
        raise ValidatorError("readiness chain differs from configuration")
    if ready.get("consensus_pubkey") != wallet["pub"]:
        raise ValidatorError("readiness public key differs from wallet")
    for name, lengths in (("config_hash", (64,)), ("state_root", (64, 128))):
        field = ready.get(name)
        if not isinstance(field, str) or len(field) not in lengths or any(
            char not in "0123456789abcdef" for char in field
        ):
            raise ValidatorError(f"invalid readiness {name}")
    payload = {
        "consensus_pubkey": wallet["pub"],
        "head_epoch": str(epoch),
        "state_root": ready["state_root"],
        "chain_id": values["OCTRA_CHAIN_ID"],
        "config_hash": ready["config_hash"],
        "catchup_head_epoch": str(epoch),
    }
    if "head_proposal_id" in ready:
        proposal = ready["head_proposal_id"]
        if not isinstance(proposal, str) or len(proposal) != 64 or any(
            char not in "0123456789abcdef" for char in proposal
        ):
            raise ValidatorError("invalid readiness head_proposal_id")
        payload["head_proposal_id"] = proposal
    return payload

def control_error(result):
    raw = (result.stderr or result.stdout or "no error detail").strip()
    detail = json.dumps(raw[:2048], ensure_ascii=True)
    return f"control transaction failed exit = {result.returncode} detail = {detail}"

def control_result(
    values,
    wallet,
    wallet_path,
    operation,
    amount=0,
    message=None,
    rpc=None,
    head=None,
    prepare=False,
    prior = None,
):
    binary = Path(values["OCTRA_OPERATOR_CONTROL_BINARY"])
    if sha256_file(binary) != values["OCTRA_OPERATOR_CONTROL_BINARY_HASH"]:
        raise ValidatorError("validator control binary hash mismatch")
    if prepare:
        validator_exit.require_prepare(binary)
    nonce = next_nonce(values, wallet)
    if prior is not None and nonce != prior["nonce"]:
        raise ValidatorError("saved payment nonce changed before preparation; nothing signed")
    command = [
        str(binary),
        "--wallet",
        str(wallet_path),
        "--rpc",
        rpc or values["OCTRA_OPERATOR_RPC_URL"],
        "--chain-id",
        values["OCTRA_CHAIN_ID"],
        "--op",
        operation,
        "--amount",
        str(amount),
        "--nonce",
        str(nonce if prior is None else prior["nonce"]),
    ]
    if prior is not None:
        if not prepare or operation not in {"validator_bond", "validator_exit", "validator_withdraw"}:
            raise ValidatorError("saved payment requires validator transaction preparation")
        fee = prior.get("ou")
        if not isinstance(fee, str) or not fee.isascii() or not fee.isdecimal():
            raise ValidatorError("saved payment fee is invalid; nothing signed")
        command.extend(["--ou", fee])
    if message is not None:
        command.extend([
            "--message",
            json.dumps(message, separators=(",", ":"), sort_keys=True),
        ])
    if prepare:
        command.append("--prepare")
    if head is not None:
        current = node_status(local_rpc(values))
        if current[0] != head[0] or (head[1] is not None and current[1] != head[1]):
            raise ValidatorError("enrollment head changed before preparation; nothing sent")
    import join_client
    try:
        result = subprocess.run(
            command,
            env = join_client.environment(values),
            cwd=ROOT,
            check=False,
            capture_output=True,
            text=True,
            timeout=30,
        )
    except subprocess.TimeoutExpired as error:
        reason = ("transaction preparation timed out; nothing sent" if prepare
                  else "submission result unknown; inspect account before retrying")
        raise ValidatorError(reason) from error
    if result.returncode != 0:
        raise ValidatorError(control_error(result))
    try:
        payload = json.loads(result.stdout.strip())
        tx_hash = payload["tx_hash"]
    except Exception as error:
        raise ValidatorError("invalid validator control response") from error
    if not prepare and payload.get("status") not in {"accepted", "pending"}:
        raise ValidatorError("validator control transaction was not accepted")
    if not isinstance(tx_hash, str) or len(tx_hash) != 64 or any(
        char not in "0123456789abcdef" for char in tx_hash
    ):
        raise ValidatorError("validator control transaction hash is invalid")
    return payload if prepare else tx_hash

def wait_confirmed(values, tx_hash, args):
    if args.no_wait:
        return
    confirmed = wait_transaction(
        local_rpc(values),
        tx_hash,
        args.wait_seconds,
        args.poll_seconds,
    )
    emit(
        event="transaction",
        status=confirmed["status"],
        tx=tx_hash,
        epoch=confirmed["epoch"],
    )

def resume_join_transaction(config, values, operation, args, *, enrollment, missing_ok = False):
    record = load_state(config)["transactions"].get(operation)
    if not isinstance(record, dict):
        return False
    tx_hash = record.get("tx_hash")
    if not isinstance(tx_hash, str) or len(tx_hash) != 64:
        raise ValidatorError("invalid saved enrollment transaction")
    value = transaction(local_rpc(values), tx_hash)
    if not isinstance(value, dict):
        if missing_ok:
            return False
        raise ValidatorError(f"saved {operation} transaction is unavailable: {tx_hash}")
    status = value.get("status")
    if status == "confirmed":
        epoch = optional_epoch(value.get("epoch"), "saved transaction epoch")
        if epoch is None or epoch > enrollment.head_epoch:
            raise ValidatorError("saved enrollment confirmation is ahead of committed enrollment")
        previous = (
            operation == "bond" and enrollment.state is EnrollmentState.ABSENT
        ) or (
            operation == "ready" and enrollment.bonded_epoch is not None
            and epoch < enrollment.bonded_epoch
        )
        if previous:
            emit(event = operation, status = "previous_cycle", tx = tx_hash, epoch = epoch)
            return False
        emit(
            event = operation,
            status = "resumed",
            tx = tx_hash,
            epoch = epoch,
        )
        return True
    if status in {"rejected", "dropped"}:
        detail = json.dumps(value, separators=(",", ":"), sort_keys=True)
        raise ValidatorError(f"saved {operation} transaction {status}: {detail}")
    emit(event=operation, status="waiting", tx=tx_hash)
    wait_confirmed(values, tx_hash, args)
    return True

def mainnet_amount(terms, amount):
    if amount is None:
        raise ValidatorError("mainnet requires an explicit --amount in raw units")
    if not isinstance(terms, list):
        raise ValidatorError("missing validator set terms")
    values = {}
    for row in terms:
        if not isinstance(row, list) or len(row) != 2:
            raise ValidatorError("invalid validator set terms")
        name, value = row
        if not isinstance(name, str) or name in values or not isinstance(value, str):
            raise ValidatorError("invalid validator set terms")
        if not value.isascii() or not value.isdecimal() or len(value) > 64 or str(int(value)) != value:
            raise ValidatorError("invalid validator set terms")
        values[name] = int(value)
    minimum = values.get("min_bond", 0)
    if minimum <= 0:
        raise ValidatorError("invalid validator set terms minimum")
    if amount < minimum:
        raise ValidatorError(f"validator bond must be at least {minimum} raw ({entry_cost.oct_text(minimum)})")
    return values

def pending_bond(prior, url, amount):
    if prior is None or prior[1] is None or prior[2] is not None:
        return None
    saved = prior[1]
    if saved["tx"]["amount"] != str(amount):
        raise ValidatorError("saved bond amount differs. Check the previous request")
    tx_hash = saved["tx_hash"]
    result = transaction(url, tx_hash)
    if result is None:
        return None
    if result.get("tx_hash") != tx_hash:
        raise ValidatorError("saved bond hash differs")
    if result["status"] == "confirmed":
        raise ValidatorError("bond confirmed during the check. Read status before continuing")
    return tx_hash if result["status"] in {"pending", "staging"} else None

def submit_bond(config, values, wallet, wallet_path, amount, args):
    url = local_rpc(values)
    if values.get("OCTRA_CHAIN_ID") == "octra-mainnet":
        row = call(url, "octra_validatorEnrollment", [])
        enrollment = committed_enrollment(values, wallet, row)
        if enrollment.state_root is None or enrollment.membership is None:
            raise ValidatorError("missing committed validator membership")
        terms = mainnet_amount(row.get("set_terms"), amount)
    else:
        if amount is None:
            amount = MIN_BOND
        if amount < MIN_BOND:
            raise ValidatorError(f"validator bond must be at least {MIN_BOND}")
        enrollment = committed_enrollment(values, wallet)
    prior = validator_exit.bond_attempt(values, wallet, url, enrollment.head_epoch)
    confirmed = prior[2] if prior is not None else None
    if enrollment.state is not EnrollmentState.ABSENT:
        if confirmed is not None and confirmed[1] == enrollment.bonded_epoch:
            saved = confirmed[0]
            if saved["tx"]["amount"] != str(amount):
                raise ValidatorError("confirmed bond amount differs; nothing signed")
            record_transaction(config, "bond", saved["tx_hash"])
            emit(event = "bond", status = "previously_confirmed", tx = saved["tx_hash"],
                 epoch = confirmed[1], action = "nothing_submitted")
            return saved["tx_hash"]
        raise ValidatorError("validator bond already exists in committed state")
    if prior is None and not validator_exit.can_rebond(
        values, wallet, url, enrollment.head_epoch,
    ) and resume_join_transaction(
        config, values, "bond", args, enrollment = enrollment,
    ):
        return load_state(config)["transactions"]["bond"]["tx_hash"]
    epoch = prior[0] if prior is not None and confirmed is None else enrollment.head_epoch
    if confirmed is not None and enrollment.head_epoch <= confirmed[1]:
        raise ValidatorError("new bond requires a later committed absent state")
    if values.get("OCTRA_CHAIN_ID") == "octra-mainnet":
        pending = pending_bond(prior, url, amount)
        if pending is not None:
            record_transaction(config, "bond", pending)
            emit(event = "bond", status = "waiting", tx = pending, action = "nothing_submitted")
            wait_confirmed(values, pending, args)
            return pending
        def read(name, params):
            return call(url, name, params)
        price = entry_cost.preview(values["OCTRA_CHAIN_ID"], read, wallet, enrollment, terms, amount)
        emit(event = "bond_estimate", epoch = enrollment.head_epoch, **price)
        if price["pulse_shortfall"]:
            emit(event = "pulse_reserve_warning", shortfall = entry_cost.oct_text(price["pulse_shortfall"]))
    validator_exit.begin_bond(values, wallet, epoch)
    tx_hash = validator_exit.submit(
        values, wallet, "validator_bond", epoch, url,
        lambda prior = None: control_result(
            values, wallet, wallet_path, "validator_bond", amount = amount, prepare = True,
            head = (enrollment.head_epoch, enrollment.state_root), prior = prior,
        ),
        renew = getattr(args, "renew", False) is True, amount = amount,
    )
    record_transaction(config, "bond", tx_hash)
    emit(event = "bond", status = "submitted", tx = tx_hash, amount = amount, oct = entry_cost.oct_text(amount))
    wait_confirmed(values, tx_hash, args)
    return tx_hash

def submit_ready(config, values, wallet, wallet_path, args, *, resume=False):
    value = call(local_rpc(values), "octra_validatorEnrollment", [])
    enrollment = committed_enrollment(values, wallet, value=value)
    control = value.get("local_control")
    if isinstance(control, dict) and (
        control.get("exit_requested") is True or control.get("error") is not None
    ):
        raise ValidatorError("duty is paused by exit control; inspect enroll.sh status")
    if enrollment.state is EnrollmentState.ABSENT:
        raise ValidatorError("validator bond is absent from committed state")
    if enrollment.state is EnrollmentState.EXITING:
        raise ValidatorError("exiting validator cannot become ready")
    if enrollment.state is EnrollmentState.READY:
        emit(
            event="ready",
            status="committed",
            epoch=enrollment.ready_epoch,
        )
        return None
    duty = value.get("duty")
    if isinstance(duty, dict) and duty.get("automatic") is True:
        head = optional_epoch(duty.get("head_epoch"), "duty head")
        pulse = optional_epoch(duty.get("last_pulse"), "duty pulse")
        if head != enrollment.head_epoch or (pulse is not None and pulse > head):
            raise ValidatorError("validator duty differs from committed enrollment")
        emit(
            event="ready", status="automatic", state=enrollment.state.value,
            head_epoch=head, last_pulse=pulse, action="leave_running",
        )
        return None
    if resume and resume_join_transaction(
        config, values, "ready", args, enrollment = enrollment, missing_ok = True,
    ):
        return None
    message = ready_message(value, values, wallet)
    head_epoch = enrollment.head_epoch
    tx_hash = control_result(
        values,
        wallet,
        wallet_path,
        "validator_ready",
        message=message,
        rpc=local_rpc(values),
        head=(head_epoch, message["state_root"]),
    )
    record_transaction(config, "ready", tx_hash)
    emit(event="ready", status="submitted", tx=tx_hash, head_epoch=head_epoch, rpc=local_rpc(values))
    wait_confirmed(values, tx_hash, args)
    if not args.no_wait:
        current = committed_enrollment(values, wallet)
        emit(event="readiness", state=current.state.value, ready_epoch=current.ready_epoch)
    return tx_hash

def submit_self(config, values, wallet, wallet_path, operation, args):
    enrollment = committed_enrollment(values, wallet)
    if enrollment.state is EnrollmentState.ABSENT:
        completed = validator_exit.completed_withdraw(
            values, wallet, local_rpc(values), enrollment.head_epoch,
        ) if operation == "validator_withdraw" else None
        if completed is not None:
            tx_hash, bonded_epoch = completed
            record_transaction(config, operation, tx_hash)
            emit(event = operation, status = "previously_confirmed", tx = tx_hash,
                 bonded_epoch = bonded_epoch, action = "nothing_submitted")
            return tx_hash
        raise ValidatorError("no committed validator bond")
    if operation == "validator_exit":
        if enrollment.state is EnrollmentState.EXITING:
            emit(event=operation, status="confirmed", exit_epoch=enrollment.exit_epoch)
            return None
        validator_exit.intent(
            values, wallet, wallet_path, enrollment.bonded_epoch,
            local_rpc(values), "request",
        )
        emit(event="validator_exit_intent", status="acknowledged", duty="paused")
        current = committed_enrollment(values, wallet)
        if current.bonded_epoch != enrollment.bonded_epoch or current.state is EnrollmentState.ABSENT:
            raise ValidatorError("validator registration changed; exit not signed")
        if current.state is EnrollmentState.EXITING:
            emit(event=operation, status="confirmed", exit_epoch=current.exit_epoch)
            return None
    elif operation == "validator_withdraw":
        if enrollment.state is not EnrollmentState.EXITING:
            raise ValidatorError("withdrawal requires a confirmed exit; run enroll.sh exit first")
        if enrollment.withdraw_epoch is None:
            raise ValidatorError("withdrawal epoch unavailable; update the local node")
        remaining = max(0, enrollment.withdraw_epoch - enrollment.head_epoch)
        if remaining:
            raise ValidatorError(
                f"unbonding period incomplete; withdraw_epoch = {enrollment.withdraw_epoch} "
                f"remaining_epochs = {remaining}"
            )
        member = enrollment.membership
        if enrollment.state_root is not None and member is None:
            raise ValidatorError("committed validator set unavailable; withdrawal not signed")
        if member is None:
            state = membership(values, wallet)
            occupied = state["active"] or state["scheduled"]
        else:
            occupied = member.active or member.scheduled
        if occupied:
            raise ValidatorError("withdrawal waits for removal from the validator set")
    else:
        raise ValidatorError("unsupported validator exit operation")
    tx_hash = validator_exit.submit(
        values, wallet, operation, enrollment.bonded_epoch, local_rpc(values),
        lambda prior = None: control_result(
            values, wallet, wallet_path, operation, prepare = True, prior = prior,
        ),
        renew=getattr(args, "renew", False) is True,
    )
    record_transaction(config, operation, tx_hash)
    emit(event=operation, status="submitted", tx=tx_hash)
    wait_confirmed(values, tx_hash, args)
    return tx_hash

def resume_duty(values, wallet, wallet_path):
    enrollment = committed_enrollment(values, wallet)
    if enrollment.state not in {EnrollmentState.BONDED, EnrollmentState.READY}:
        raise ValidatorError("duty resume requires a bond without confirmed exit")
    url = local_rpc(values)
    validator_exit.allow_resume(values, wallet, enrollment.bonded_epoch, url)
    validator_exit.intent(
        values, wallet, wallet_path, enrollment.bonded_epoch, url, "cancel",
    )
    emit(event="validator_duty", status="resumed")

def wait_scheduled(values, wallet, args):
    deadline = time.monotonic() + args.wait_seconds
    while time.monotonic() < deadline:
        state = membership(values, wallet)
        if state["active"] or state["scheduled"]:
            return state
        time.sleep(args.poll_seconds)
    return None

def wait_active_commit(values, wallet, state, args):
    if state["scheduled"] or not state["active"]:
        return state
    initial_head, _ = node_status(local_rpc(values))
    deadline = time.monotonic() + args.wait_seconds
    while time.monotonic() < deadline:
        current = membership(values, wallet)
        head, _ = node_status(local_rpc(values))
        if current["active"] and head > initial_head:
            return current
        time.sleep(args.poll_seconds)
    raise ValidatorError("validator activation commit timed out")

def set_validator_mode(config, values, state, restart):
    if not state["active"] and not state["scheduled"]:
        raise ValidatorError("validator is not active or scheduled")
    next_values = dict(values)
    next_values["OCTRA_CONSENSUS_MODE"] = "bft"
    next_values["OCTRA_OPERATOR_ROLE"] = "validator"
    write_env(config, next_values)
    emit(
        event="validator_mode",
        status="armed",
        active=str(state["active"]).lower(),
        scheduled=str(state["scheduled"]).lower(),
        activate_epoch=state["activate_epoch"],
    )
    if restart:
        subprocess.run(
            ["sh", str(ROOT / "controls/run.sh")],
            cwd=ROOT,
            check=True,
        )

def transaction_status(url, tx_hash):
    try:
        value = transaction(url, tx_hash)
    except ValidatorError as error:
        return str(error)
    return value.get("status", "missing") if isinstance(value, dict) else "missing"

def show_status(config, values, wallet):
    emit(event = "validator_pointer", **validator_exit.pointer_status(values, wallet))
    value = call(local_rpc(values), "octra_validatorEnrollment", [])
    enrollment = committed_enrollment(values, wallet, value=value)
    if enrollment.state_root is None:
        state = membership(values, wallet)
        head_epoch, state_root = node_status(local_rpc(values))
        if head_epoch != enrollment.head_epoch:
            raise ValidatorError("committed validator enrollment head changed")
    else:
        member = enrollment.membership
        state = {
            "active": member.active if member is not None else None,
            "scheduled": member.scheduled if member is not None else None,
            "activate_epoch": member.activate_epoch if member is not None else None,
            "next_set_epoch": member.next_set_epoch if member is not None else None,
            "validator_set_hash": member.validator_set_hash if member is not None else "unknown",
        }
        head_epoch, state_root = enrollment.head_epoch, enrollment.state_root
    emit(event="identity", address=wallet["address"], role=values["OCTRA_OPERATOR_ROLE"])
    emit(
        event="chain",
        head_epoch=head_epoch,
        state_root=state_root,
        validator_set=state["validator_set_hash"],
    )
    emit(
        event="membership",
        active=str(state["active"]).lower(),
        scheduled=str(state["scheduled"]).lower(),
        activate_epoch=state["activate_epoch"],
        next_set_epoch=state["next_set_epoch"],
    )
    emit(
        event="committed_enrollment",
        state=enrollment.state.value,
        head_epoch=enrollment.head_epoch,
        bond=enrollment.bond,
        bonded_epoch=enrollment.bonded_epoch,
        ready_epoch=enrollment.ready_epoch,
        exit_epoch=enrollment.exit_epoch,
        withdraw_epoch=enrollment.withdraw_epoch,
        remaining_epochs=(max(0, enrollment.withdraw_epoch - enrollment.head_epoch)
                          if enrollment.withdraw_epoch is not None else None),
    )
    control = value.get("local_control")
    if isinstance(control, dict):
        emit(
            event="validator_exit_intent",
            requested=control.get("exit_requested", "unknown"),
            intent=control.get("intent_id"),
            error=control.get("error"),
        )
    saved = load_state(config)
    for operation, record in sorted(saved["transactions"].items()):
        tx_hash = record.get("tx_hash", "")
        emit(
            event="enrollment_tx",
            operation=operation,
            status=transaction_status(local_rpc(values), tx_hash),
            tx=tx_hash,
        )

def parser():
    value = argparse.ArgumentParser(prog="enroll.sh")
    value.add_argument(
        "command",
        choices=[
            "activate",
            "bond",
            "exit",
            "join",
            "ready",
            "repair-pointer",
            "resume-duty",
            "status",
            "withdraw",
        ],
    )
    value.add_argument("--amount", type = int, help = "Mainnet bond in raw units (1 OCT = 1000000 raw). Repeat the original amount for bond recovery")
    value.add_argument("--config", default=str(DEFAULT_CONFIG))
    value.add_argument("--no-restart", action="store_true")
    value.add_argument("--no-wait", action="store_true")
    value.add_argument("--renew", action = "store_true",
                       help = "Re-sign an unspent bond/exit/withdraw nonce; join renews only its bond step")
    value.add_argument("--poll-seconds", type=float, default=2.0)
    value.add_argument("--rpc", help="Submission endpoint; readiness always uses local RPC")
    value.add_argument("--from", dest = "pointer", help = "Latest private last.json backup for repair-pointer")
    value.add_argument("--wait-seconds", type=float, default=3600.0)
    return value

def main():
    args = parser().parse_args()
    if args.poll_seconds <= 0 or args.wait_seconds <= 0:
        raise ValidatorError("wait and poll intervals must be positive")
    if args.command == "join" and args.no_wait:
        raise ValidatorError("join requires transaction confirmation")
    if args.renew and args.command not in {"bond", "join", "exit", "withdraw"}:
        raise ValidatorError("--renew is only valid for bond, join, exit or withdraw")
    pointer = getattr(args, "pointer", None)
    if (args.command == "repair-pointer") != (pointer is not None):
        raise ValidatorError("repair-pointer requires --from with the latest private last.json backup")
    private_mode(args.config)
    values = parse_env(args.config)
    if args.rpc:
        values["OCTRA_OPERATOR_RPC_URL"] = rpc_url(args.rpc)
    wallet_path = Path(values["OCTRA_DATA_DIR"]) / "wallet.json"
    wallet = load_wallet(wallet_path)
    if args.command == "status":
        show_status(args.config, values, wallet)
        return
    with validator_exit.command_lock(values):
        restart = run_command(args, values, wallet, wallet_path)
    if restart:
        subprocess.run(["sh", str(ROOT / "controls/run.sh")], cwd=ROOT, check=True)

def selected(args, values, state):
    if values.get("OCTRA_CHAIN_ID") != "octra-mainnet":
        set_validator_mode(args.config, values, state, False)
        return not args.no_restart
    if not state["active"] and not state["scheduled"]:
        raise ValidatorError("validator is not active or scheduled")
    emit(event = "selection", status = "active" if state["active"] else "scheduled",
        activate_epoch = state["activate_epoch"])
    return False

def run_command(args, values, wallet, wallet_path):
    if args.command == "repair-pointer":
        tx_hash = validator_exit.repair_pointer(values, wallet, args.pointer)
        emit(event = "validator_pointer", status = "ready", tx = tx_hash, action = "nothing_submitted")
        return False
    mainnet = values.get("OCTRA_CHAIN_ID") == "octra-mainnet"
    if mainnet and args.command in {"join", "activate", "bond", "ready"} and (
        values.get("OCTRA_CONSENSUS_MODE") != "bft" or values.get("OCTRA_OPERATOR_ROLE") != "validator"
    ):
        raise ValidatorError("validator mode required before enrollment")
    if mainnet and args.command in {"exit", "withdraw", "resume-duty"}:
        require_join(values, entry = False)
    else:
        require_join(values)
    if args.command == "bond":
        submit_bond(
            args.config,
            values,
            wallet,
            wallet_path,
            args.amount,
            args,
        )
    elif args.command == "ready":
        submit_ready(args.config, values, wallet, wallet_path, args)
    elif args.command == "activate":
        return selected(args, values, membership(values, wallet))
    elif args.command == "exit":
        submit_self(
            args.config,
            values,
            wallet,
            wallet_path,
            "validator_exit",
            args,
        )
    elif args.command == "withdraw":
        submit_self(
            args.config,
            values,
            wallet,
            wallet_path,
            "validator_withdraw",
            args,
        )
    elif args.command == "resume-duty":
        resume_duty(values, wallet, wallet_path)
    else:
        state = membership(values, wallet)
        enrollment = committed_enrollment(values, wallet)
        step = join_step(state, enrollment)
        if step is JoinStep.REFUSE or mainnet and enrollment.state is EnrollmentState.EXITING:
            raise ValidatorError("validator exit is already committed")
        if values.get("OCTRA_CHAIN_ID") == "octra-mainnet" and args.amount is not None and (
            enrollment.bond is not None and args.amount != enrollment.bond
        ):
            raise ValidatorError("committed bond amount differs. Join does not add funds")
        if step is JoinStep.SUBMIT_BOND:
            submit_bond(args.config, values, wallet, wallet_path, args.amount, args)
            enrollment = committed_enrollment(values, wallet)
            step = join_step(state, enrollment)
            if step is JoinStep.SUBMIT_BOND:
                raise ValidatorError("confirmed validator bond is absent from committed state")
        if step is JoinStep.SUBMIT_READY:
            submit_ready(args.config, values, wallet, wallet_path, args, resume=True)
            step = JoinStep.WAIT_SELECTION
        if step is JoinStep.WAIT_SELECTION:
            state = wait_scheduled(values, wallet, args)
            if state is None:
                emit(event="selection", status="pending")
                return
        state = wait_active_commit(values, wallet, state, args)
        return selected(args, values, state)

if __name__ == "__main__":
    try:
        main()
    except (
        KeyError,
        OSError,
        subprocess.CalledProcessError,
        ValidatorError,
        ValueError,
    ) as error:
        emit(status="refused", reason=str(error))
        sys.exit(1)