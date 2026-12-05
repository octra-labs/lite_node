# SPDX-License-Identifier: BSD-3-Clause
# Copyright (c) 2023-2026 Octra Labs <dev@octra.org>

import base64
import json
import sys

sys.path.insert(0, sys.argv[1])
from validator_enroll import ValidatorError, ready_message

rows = [json.loads(line) for line in sys.stdin]
assert len(rows) == 5, len(rows)
wallet = {"pub": base64.b64encode(b"k" * 32).decode("ascii")}
for row, (height, required, proposal) in zip(rows, [
    (41, False, None), (42, False, None), (42, True, None),
    (43, True, None), (42, True, "e" * 64),
]):
    assert row["head_epoch"] == height and row["state"] == "bonded"
    try:
        message = ready_message(row, {"OCTRA_CHAIN_ID": "octra-mainnet"}, wallet)
    except ValidatorError as error:
        assert required and proposal is None and str(error) == "invalid readiness head_proposal_id", error
    else:
        assert ("head_proposal_id" in message) == required
        assert not required or proposal is not None and message["head_proposal_id"] == proposal
        assert message["head_epoch"] == str(height)
print("status = pass test = ready_rows")