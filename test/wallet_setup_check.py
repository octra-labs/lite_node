# SPDX-License-Identifier: BSD-3-Clause
# Copyright (c) 2023-2026 Octra Labs <dev@octra.org>

from unittest.mock import patch

import roster_start as stand

def refused(action, reason):
    try:
        action()
    except ValueError as error:
        if reason in str(error):
            return
        raise
    raise ValueError("expected refusal: " + reason)

def clock():
    with patch.object(stand.time, "time", side_effect = [120., 243.]), \
         patch.object(stand.time, "monotonic", side_effect = [70., 193.]), \
         patch.object(stand.time, "sleep") as sleep:
        if stand.funded_clock() != 553.:
            raise ValueError("wallet setup spent payout time")
        sleep.assert_called_once_with(123.)
    with patch.object(stand.time, "time", side_effect = [120., 243.]), \
         patch.object(stand.time, "monotonic", side_effect = [70., 198.]), \
         patch.object(stand.time, "sleep"):
        refused(stand.funded_clock, "funded window start missed")

def member():
    data = "wallet loaded addr = signer\nevent = consensus_start role = validator"
    proof = {"finalize": "signed", "validator_set": "voters"}
    fields = {"state_root": "root", "tx_hashes": ["call"], "receipts_json": ["receipt"]}
    row = dict(fields, epoch_id = "13", finality = proof)
    expected = dict(fields, **proof)
    def ready():
        return stand.member_ready(data, "signer", 42, "root", expected)
    with patch.object(stand, "records", return_value = [row]) as read:
        if not ready():
            raise ValueError("certified wallet member not recognized")
        read.assert_called_once_with(42, 13, 1)
        if stand.member_ready(data, "other", 42, "root", expected):
            raise ValueError("other wallet accepted")
    with patch.object(stand, "records", return_value = []):
        if stand.member_ready(data + "\nvote_floor_seeded head = 13", "signer", 42, "root", expected):
            raise ValueError("seed log replaced wallet certificate")
    for changed in (dict(row, epoch_id = "14"), dict(row, state_root = "other"),
                    dict(row, finality = None), dict(row, finality = dict(proof, finalize = "other"))):
        with patch.object(stand, "records", return_value = [changed]):
            refused(ready, "observer certificate differs")

if __name__ == "__main__":
    clock()
    member()