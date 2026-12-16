// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2023-2026 Octra Labs <dev@octra.org>

use super::*;

pub(super) fn mismatch_reply() -> JsonValue {
    json!({"check_receipt_mismatch": true})
}

pub(super) fn refusal(reason: String, entries: Vec<HfheReceiptEntryJson>) -> JsonValue {
    json!({"check_refusal": reason, "hfhe_receipt_entries": entries})
}

pub(super) fn early(state: &HostState, error: HostFailure) -> HostFailure {
    if state.check_work.is_none() { return error; }
    if let Some(reason) = &state.unavailable {
        return HostFailure::Unavailable(reason.clone());
    }
    if let HostFailure::Rejected(reason) = error {
        if mismatch(state) { return HostFailure::ReceiptMismatch; }
        if !state.hfhe_receipt_entries.is_empty() {
            return HostFailure::Refused(reason, state.hfhe_receipt_entries.clone());
        }
        return HostFailure::Rejected(reason);
    }
    error
}

pub(super) fn action(method: &str) -> Result<(&'static str, &'static str), HostFailure> {
    match method {
        "fhe_verify_zero" => Ok(("verify_zero", "inputs_zero")),
        "fhe_verify_range" => Ok(("verify_range", "inputs_range")),
        "fhe_verify_keyed" => Ok(("verify_keyed", "inputs_keyed")),
        _ => Err(HostFailure::Unavailable("circle check method differs".into())),
    }
}

pub(super) fn payload(state: &HostState, action: &str, args: &[FrameValue])
    -> Result<JsonValue, HostFailure>
{
    let arg = |index, name| rejected(parse_string_param(args, index, name));
    let mut payload = json!({
        "action": action, "proof_key": state.proof_key, "math": state.math,
        "cap": state.is_view || state.hfhe_strict, "pubkey_b64": arg(0, "pubkey_b64")?,
        "ciphertext": arg(1, "ciphertext")?, "proof": arg(2, "proof")?,
    });
    if action != "verify_zero" && action != "inputs_zero" {
        payload["amount_commitment"] = json!(arg(3, "amount_commitment")?);
        payload["strict"] = json!(state.hfhe_strict);
    }
    Ok(payload)
}

pub(super) fn mismatch(state: &HostState) -> bool {
    state.check_work.is_some() && state.hfhe_receipt_mode == "consume"
        && (state.check_mismatch || state.hfhe_receipt_index != state.hfhe_receipt_expected.len())
        && state.unavailable.is_none()
}

pub(super) fn consume(caller: &mut Caller<'_, HostState>, method: &str, request: &[u8])
    -> Result<Vec<u8>, HostFailure>
{
    let result = expected_hfhe_receipt_entry(caller).and_then(|expected| {
        let response = frame_bool(expected.result.ok_or("hfhe verifier result missing")?);
        let entry = hfhe_receipt_entry(caller.data().host_name.as_ref(), caller.data().hfhe_strict, caller.data().proof_key,
            method, request, &response)?;
        consume_hfhe_receipt_entry(caller, entry)?;
        Ok(response)
    });
    result.map_err(|_| HostFailure::ReceiptMismatch)
}

pub(super) fn work(caller: &mut Caller<'_, HostState>, request: &[u8]) -> Result<(), WasmiError> {
    let cost = caller.data().check_work.filter(|_| {
        let Some(body) = request.strip_prefix(REQUEST_MAGIC) else { return false; };
        let Some(length) = body.get(..2) else { return false; };
        let size = u16::from_be_bytes([length[0], length[1]]) as usize;
        body.get(2..2 + size).and_then(|name| std::str::from_utf8(name).ok())
            .is_some_and(|wire| is_hfhe_verify_method(HostName::method(caller.data().host_name.as_ref(), wire)))
    }).unwrap_or(HFHE_INVOKE_FUEL);
    charge_host_fuel(caller, cost)
}

pub(super) fn start(caller: &mut Caller<'_, HostState>) -> Result<(), HostFailure> {
    if caller.data().check_count >= MAX_HFHE_VERIFIER_ENTRIES {
        return Err(HostFailure::Rejected("hfhe verifier entry limit exceeded".into()));
    }
    let fuel = caller.get_fuel().map_err(|e| HostFailure::Unavailable(e.to_string()))?;
    let reply = call_hfhe_backend(json!({"check_fuel": fuel}))?;
    let cut = reply.as_u64().filter(|cut| *cut <= fuel)
        .ok_or_else(|| HostFailure::Unavailable("circle check fuel differs".into()))?;
    caller.set_fuel(fuel - cut).map_err(|e| HostFailure::Unavailable(e.to_string()))?;
    caller.data_mut().check_cut += cut;
    caller.data_mut().check_count += 1;
    Ok(())
}