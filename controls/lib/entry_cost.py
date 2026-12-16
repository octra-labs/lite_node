# SPDX-License-Identifier: BSD-3-Clause
# Copyright (c) 2023-2026 Octra Labs <dev@octra.org>

from validator_common import ValidatorError

def require(condition, reason):
    if not condition:
        raise ValidatorError(reason)

def oct_text(raw):
    units, fraction = divmod(raw, 1000000)
    return f"{units}.{fraction:06d} OCT"

def integer(value, label):
    require(isinstance(value, str) and 0 < len(value) <= 64 and value.isascii()
        and value.isdecimal() and str(int(value)) == value, "invalid " + label)
    return int(value)

def fee(row, enrollment):
    require(isinstance(row, dict) and row.get("charge") == "required", "expected a listed fee")
    require(row.get("parent_epoch") == enrollment.head_epoch and row.get("parent_root") == enrollment.state_root,
        "fee head differs")
    raw = integer(row.get("limit"), "fee limit")
    require(raw > 0, "fee limit must be positive")
    return raw

def weights(view, wallet):
    require(isinstance(view, dict) and view.get("weighted") is True, "weighted set required")
    rows = view.get("validators")
    require(isinstance(rows, list) and rows, "missing set")
    result = {}
    keys = set()
    for item in rows:
        require(isinstance(item, dict), "invalid member")
        address, key = item.get("address"), item.get("pubkey")
        require(isinstance(address, str) and address and address not in result, "invalid member address")
        require(isinstance(key, str) and key and key not in keys, "invalid member key")
        require(address != wallet["address"] and key != wallet["pub"], "already selected")
        weight = integer(item.get("weight"), "member weight")
        require(weight > 0, "invalid member weight")
        result[address] = weight
        keys.add(key)
    return result

def estimate(current, slots, amount):
    retained = sorted(current.values(), reverse = True)[:slots - 1]
    total = sum(retained) + amount
    if len(retained) >= 3 and 3 * amount >= total:
        raise ValidatorError("amount reaches one third projected from current or scheduled voting weights")
    return total

def projection(chain, proof, wallet, enrollment, slots, amount):
    member = enrollment.membership
    require(isinstance(proof, dict) and proof.get("chain_id") == chain
        and proof.get("validator_set_hash") == member.validator_set_hash, "validator set differs")
    current = weights(proof, wallet)
    require(len(current) == proof.get("n") and sum(current.values()) ==
        integer(proof.get("total_weight"), "total weight"), "validator total differs")
    totals = [estimate(current, slots, amount)]
    next_set = proof.get("scheduled")
    if next_set is None:
        require(member.next_set_epoch is None, "scheduled set missing")
    else:
        upcoming = weights(next_set, wallet)
        require(integer(next_set.get("activate_epoch"), "activation epoch") == member.next_set_epoch,
            "scheduled epoch differs")
        totals.append(estimate(upcoming, slots, amount))
    return totals

def preview(chain, read, wallet, enrollment, terms, amount):
    slots = terms.get("max_validators", 0)
    gap = terms.get("pulse_gap", 0)
    span = terms.get("rejoin_span", 0)
    require(slots >= 4 and gap > 0 and span > 0, "invalid validator set terms")
    proof = read("octra_validatorSetProof", [])
    totals = projection(chain, proof, wallet, enrollment, slots, amount)
    account = read("octra_balance", [wallet["address"]])
    require(isinstance(account, dict) and account.get("address") == wallet["address"], "balance account differs")
    nonce = account.get("nonce")
    pending = account.get("pending_nonce")
    require(type(nonce) is int and type(pending) is int and 0 <= nonce == pending, "account nonce pending")
    available = integer(account.get("balance_raw"), "balance")
    bond = fee(read("octra_recommendedFee", ["validator_bond"]), enrollment)
    ready = fee(read("octra_recommendedFee", ["validator_ready"]), enrollment)
    pulses = (span + gap - 1) // gap
    reserve = ready * (1 + pulses)
    end = read("node_status", [])
    require(isinstance(end, dict) and end.get("head_epoch") == enrollment.head_epoch
        and end.get("state_root") == enrollment.state_root, "preview head changed")
    needed = amount + bond + reserve
    require(available >= amount + bond + ready, "balance needs " + oct_text(amount + bond + ready) + " with fees")
    return dict(amount = amount, oct = oct_text(amount), bond_fee = bond, ready_fee = ready,
        reserve = reserve, pulse_shortfall = max(0, needed - available), estimated_remaining = available - needed, projected_totals = totals)