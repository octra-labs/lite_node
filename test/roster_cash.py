# SPDX-License-Identifier: BSD-3-Clause
# Copyright (c) 2023-2026 Octra Labs <dev@octra.org>

from collections import Counter, defaultdict
from copy import deepcopy
import json

def check(rows, names, expected, after):
    first, last = [row for row in rows if "wallets" in row]
    period = int(last["period"]) - 1
    if first["height"] != 13 or int(first["period"]) != 1 or period <= 1 or last["closed"] != 0:
        raise ValueError("paid period did not turn")
    weights = dict(zip(names, [120000, 100000, 100000, 80000], strict = True))
    amount = {who: int(values[0]) for who, values in first["wallets"].items()}
    nonce = {who: values[1] for who, values in first["wallets"].items()}
    pots = Counter({4: int(first["pool"])})
    groups = defaultdict(set)
    witnessed = defaultdict(set)
    burn = 0
    calls = [row for row in rows if "call" in row]
    if [row["call"] for row in calls] != ([expected] if expected else []):
        raise ValueError("signed payment missing")
    if calls:
        call = calls[0]
        if not 13 < after < call["height"] <= last["height"]:
            raise ValueError("circle inclusion height differs")
        if first["wallets"][call["payer"]] != ["19999993", 1] or first["wallets"][call["recipient"]] != ["7", 0]:
            raise ValueError("circle opening balances differ")
    call_slot = None
    for row in rows:
        if "mark" in row:
            if not 0 <= row["slot"] < 4 or int(row["period"]) < 0:
                raise ValueError("work window differs")
            slot = int(row["period"]) * 4 + row["slot"]
            if row["mark"] not in weights or row["mark"] in groups[slot]:
                raise ValueError("work identity differs")
            groups[slot].add(row["mark"])
            if 13 < row["height"] <= after:
                witnessed[slot].add(row["mark"])
        if "charge" in row:
            fee = int(row["fee"])
            funded = expected is not None and row["hash"] == expected
            if funded:
                call = calls[0]
                if call_slot is not None or row["charge"] != call["payer"] or int(call["amount"]) != 11:
                    raise ValueError("payment transfer differs")
                call_slot = row["ms"] // 60000
                amount[call["payer"]] -= 11
                amount[call["recipient"]] += 11
            if fee != (19000000 if funded else 1000):
                raise ValueError("wallet fee differs from signed fee policy")
            tax = (fee + 4) // 5
            tip = (fee - tax) // 10
            pots[row["ms"] // 60000] += fee - tax - tip
            burn += tax
            amount[row["charge"]] -= fee
            nonce[row["charge"]] += 1
            amount[row["creator"]] += tip
    if expected and (call_slot is None or witnessed[call_slot] != weights.keys()):
        raise ValueError("paid window lacks prior wallet work")
    issuance, shares = Counter(), Counter()
    paid = []
    for slot, members in groups.items():
        if slot // 4 != period or 3 * sum(weights[x] for x in members) <= 2 * sum(weights.values()):
            continue
        paid.append(slot)
        for who in members:
            issue, left = divmod(100000 * weights[who], 400000)
            part, rest = divmod(pots[slot] * weights[who], 400000)
            if left or rest:
                raise ValueError("window share is not an integer")
            issuance[who] += issue
            shares[who] += part
            amount[who] += issue + part
    if not paid or not shares.total():
        raise ValueError("no paid work with fees")
    if expected and call_slot not in paid:
        raise ValueError("call fee was not in a paid window")
    pending = sum(v for slot, v in pots.items() if slot >= 4 * (period + 1))
    escrow = first["escrow"]
    if amount[escrow] != int(first["pool"]):
        raise ValueError("starting escrow differs")
    amount[escrow] = pending
    if {who: [str(amount[who]), nonce[who]] for who in amount} != last["wallets"]:
        raise ValueError("individual payout differs")
    destroyed = burn + pots.total() - pending - shares.total()
    supply = int(first["supply"]) + issuance.total() - destroyed
    if pending != int(last["pool"]) or supply != int(last["supply"]) or int(last["reserve"]) != int(first["reserve"]) - issuance.total() + destroyed:
        raise ValueError("payout supply differs")
    for state in (first, last):
        if int(state["public"]) + 600000 != int(state["supply"]) or int(state["reserve"]) + int(state["supply"]) != 10 ** 15:
            raise ValueError("private or remaining supply differs")
    return paid, issuance.total(), shares.total(), destroyed

def verify(report, names, expected = None, after = 13):
    rows = [json.loads(line) for line in report.splitlines() if line.startswith(b"{")]
    if expected:
        fees = [row["ms"] // 60000 for row in rows if row.get("hash") == expected]
        marks = [(row["height"], int(row["period"]) * 4 + row["slot"], row["mark"]) for row in rows
            if "mark" in row and 13 < row["height"] <= after]
        print("event = payout_window observed =", after, "charged =", fees, "prior_marks =", marks, flush = True)
    paid, issue, fees, burned = check(rows, names, expected, after)
    def refuse(changed, reason = "individual payout differs"):
        try:
            check(changed, names, expected, after)
        except ValueError as error:
            if str(error) == reason:
                return
            raise
        raise ValueError("incorrect payout passed")
    swapped = deepcopy(rows)
    wallets = [row["wallets"] for row in swapped if "wallets" in row][-1]
    for who, change in zip(names[:2], [1, -1], strict = True):
        wallets[who][0] = str(int(wallets[who][0]) + change)
    refuse(swapped)
    shifted = deepcopy(rows)
    charge = next(row for row in shifted if "charge" in row and row["hash"] != expected and row["ms"] // 60000 in paid)
    charge["ms"] = (max(paid) // 4 + 1) * 240000
    refuse(shifted)
    if expected:
        slot = next(row["ms"] // 60000 for row in rows if row.get("hash") == expected)
        def member(values):
            return next(row for row in values if "mark" in row and int(row["period"]) * 4 + row["slot"] == slot)
        for height in (13, after + 1):
            late = deepcopy(rows)
            member(late)["height"] = height
            refuse(late, "paid window lacks prior wallet work")
        other = deepcopy(rows)
        mark = member(other)
        mark["period"] = str(int(mark["period"]) + 20)
        refuse(other, "paid window lacks prior wallet work")
        alias = deepcopy(rows)
        mark = member(alias)
        mark["period"] = str(int(mark["period"]) - 1)
        mark["slot"] += 4
        refuse(alias, "work window differs")
        refuse([row for row in rows if "call" not in row], "signed payment missing")
        early = deepcopy(rows)
        next(row for row in early if "call" in row)["height"] = after
        refuse(early, "circle inclusion height differs")
        moved = deepcopy(rows)
        next(row for row in moved if "call" in row)["amount"] = "10"
        refuse(moved, "payment transfer differs")
    print("case = payout issue =", issue, "fee_shares =", fees, "burn =", burned, "windows =", paid, flush = True)