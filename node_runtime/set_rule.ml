(* SPDX-License-Identifier: BSD-3-Clause *)
(* Copyright (c) 2023-2026 Octra Labs <dev@octra.org> *)

let consensus_id = "set_fold:standard_then_participating"

let start rules =
  match Octra_core.Rule_graph.set_fold_activation rules with
  | None -> 0L
  | Some activation -> Int64.of_int activation.Octra_core.Rule_graph.activation_epoch

let profile_start rules =
  match Octra_core.Rule_graph.standard_activation rules with
  | None -> start rules
  | Some activation ->
    Int64.of_int activation.Octra_core.Rule_graph.activation_epoch

type policy = {
  ready_mode : Octra_core.Rule_graph.mode;
  ready_ref_mode : Octra_core.Rule_graph.mode;
  live_mode : Octra_core.Rule_graph.mode;
  seat_mode : Octra_core.Rule_graph.mode;
  open_mode : Octra_core.Rule_graph.mode;
  account_mode : Octra_core.Rule_graph.mode;
  standard_mode : Octra_core.Rule_graph.mode;
  plan_mode : Octra_core.Rule_graph.mode;
  exit_mode : Octra_core.Rule_graph.mode;
  ready_exec_mode : Octra_core.Rule_graph.mode;
  program_mode : Octra_core.Rule_graph.mode;
  program_overlap : bool;
  fhe_work : Octra_core.Rule_graph.mode;
  proof_exec : Octra_core.Rule_graph.mode;
  proof_key : Octra_core.Rule_graph.mode;
  registered : bool;
  slots : bool;
  scalar_work : bool;
  vm_bytes : Octra_core.Rule_graph.mode;
  program_records : Octra_core.Rule_graph.mode;
  duty_marks : Octra_core.Rule_graph.mode;
  wasm_float : Octra_core.Rule_graph.mode;
  math : bool;
  cap_mode : Octra_core.Set_fold.cap_mode;
}

let registered rules epoch =
  Octra_core.Rule_graph.program_inputs rules ~epoch
  |> Result.map (fun mode -> mode = Octra_core.Rule_graph.Active)
  |> Result.map_error Octra_core.Rule_graph.fault_message

let key_fold rules epoch =
  let ( let* ) = Result.bind in
  let* registered = registered rules epoch in
  let* ctx = Octra_core.Epoch_exec.prior_fold epoch in
  Ok {ctx with registered}

let policy rules epoch =
  let ( let* ) = Result.bind in
  let* slots = Octra_core.Rule_graph.program_slots rules ~epoch ~stamp:Octra_vm.Source_stamp.id
    |> Result.map_error Octra_core.Rule_graph.fault_message in
  let* scalar_work = Octra_core.Rule_graph.scalar_work rules ~epoch
    |> Result.map_error Octra_core.Rule_graph.fault_message in
  let* _ = Octra_core.Rule_graph.source_create rules ~epoch
    |> Result.map_error Octra_core.Rule_graph.fault_message in
  let* _ = Octra_core.Rule_graph.program_result rules ~epoch
    |> Result.map_error Octra_core.Rule_graph.fault_message in
  let* _ = Octra_core.Rule_graph.tx_envelope rules ~epoch
    |> Result.map_error Octra_core.Rule_graph.fault_message in
  let* exit_mode = Octra_core.Rule_graph.exit rules ~epoch
    |> Result.map_error Octra_core.Rule_graph.fault_message in
  let* ready_exec_mode = Octra_core.Rule_graph.ready_exec rules ~epoch
    |> Result.map_error Octra_core.Rule_graph.fault_message in
  let* program_mode = Octra_core.Rule_graph.program_source rules ~epoch
    |> Result.map_error Octra_core.Rule_graph.fault_message in
  let* program_overlap = Octra_core.Rule_graph.program_overlap rules ~epoch
    |> Result.map_error Octra_core.Rule_graph.fault_message in
  let* fhe_work = Octra_core.Rule_graph.fhe_work rules ~epoch
    |> Result.map_error Octra_core.Rule_graph.fault_message in
  let* proof_exec = Octra_core.Rule_graph.proof_exec rules ~epoch
    |> Result.map_error Octra_core.Rule_graph.fault_message in
  let* proof_key = Octra_core.Rule_graph.proof_key rules ~epoch
    |> Result.map_error Octra_core.Rule_graph.fault_message in
  let* registered = registered rules epoch in
  let* vm_bytes = Octra_core.Rule_graph.vm_bytes rules ~epoch
    |> Result.map_error Octra_core.Rule_graph.fault_message in
  let* program_records = Octra_core.Rule_graph.program_records rules ~epoch
    |> Result.map_error Octra_core.Rule_graph.fault_message in
  let* duty_marks = Octra_core.Rule_graph.duty_marks rules ~epoch
    |> Result.map_error Octra_core.Rule_graph.fault_message in
  let* wasm_float = Octra_core.Rule_graph.wasm_float rules ~epoch
    |> Result.map_error Octra_core.Rule_graph.fault_message in
  let* math =
    Octra_core.Rule_graph.math rules ~epoch
    |> Result.map (fun mode -> mode = Octra_core.Rule_graph.Active)
    |> Result.map_error Octra_core.Rule_graph.fault_message
  in
  match
    Octra_core.Rule_graph.validator_ready rules ~epoch,
    Octra_core.Rule_graph.ready_ref rules ~epoch,
    Octra_core.Rule_graph.set_live rules ~epoch,
    Octra_core.Rule_graph.set_fold_cap rules ~epoch,
    Octra_core.Rule_graph.set_open rules ~epoch,
    Octra_core.Rule_graph.account_pack rules ~epoch,
    Octra_core.Rule_graph.standard rules ~epoch,
    Octra_core.Rule_graph.set_plan rules ~epoch
  with
  | Error fault, _, _, _, _, _, _, _
  | _, Error fault, _, _, _, _, _, _
  | _, _, Error fault, _, _, _, _, _
  | _, _, _, Error fault, _, _, _, _
  | _, _, _, _, Error fault, _, _, _
  | _, _, _, _, _, Error fault, _, _
  | _, _, _, _, _, _, Error fault, _
  | _, _, _, _, _, _, _, Error fault ->
    Error (Octra_core.Rule_graph.fault_message fault)
  | Ok ready_mode, Ok ready_ref_mode, Ok live_mode, Ok seat_mode, Ok open_mode,
    Ok account_mode, Ok standard_mode, Ok plan_mode ->
    let cap_mode =
      match seat_mode with
      | Octra_core.Rule_graph.Prior -> Octra_core.Set_fold.Reject
      | Octra_core.Rule_graph.Active -> Octra_core.Set_fold.Prune
    in
    Ok {
      ready_mode;
      ready_ref_mode;
      live_mode;
      seat_mode;
      open_mode;
      account_mode;
      standard_mode;
      plan_mode;
      exit_mode;
      ready_exec_mode;
      program_mode;
      program_overlap;
      fhe_work;
      proof_exec;
      proof_key;
      registered;
      slots = slots = Octra_core.Rule_graph.Active;
      scalar_work = scalar_work = Octra_core.Rule_graph.Active;
      vm_bytes;
      program_records;
      duty_marks;
      wasm_float;
      math;
      cap_mode;
    }

let shaped rules ~chain_id ~parent ~members epoch =
  if chain_id <> Octra_core.Rule_graph.chain_id rules then Error "set rule network differs"
  else match Octra_core.Rule_graph.set_fold rules ~epoch, policy rules epoch with
  | _, Error error -> Error error
  | Error fault, _ -> Error (Octra_core.Rule_graph.fault_message fault)
  | Ok mode, Ok policy ->
    let ( let* ) = Result.bind in
    let* members = members mode in
    let* terms = Octra_core.Set_terms.at rules ~epoch in
    let* bonded = Octra_core.Rule_graph.bonded_entry rules ~epoch
      |> Result.map_error Octra_core.Rule_graph.fault_message in
    Ok Octra_core.Epoch_exec.{
      mode;
      ready_mode = policy.ready_mode;
      ready_ref_mode = policy.ready_ref_mode;
      live_mode = policy.live_mode;
      seat_mode = policy.seat_mode;
      open_mode = policy.open_mode;
      account_mode = policy.account_mode;
      standard_mode = policy.standard_mode;
      plan_mode = policy.plan_mode;
      exit_mode = policy.exit_mode;
      ready_exec_mode = policy.ready_exec_mode;
      program_mode = policy.program_mode;
      program_overlap = policy.program_overlap;
      fhe_work = policy.fhe_work;
      proof_exec = policy.proof_exec;
      proof_key = policy.proof_key;
      registered = policy.registered;
      slots = policy.slots;
      scalar_work = Some policy.scalar_work;
      vm_bytes = policy.vm_bytes;
      program_records = policy.program_records;
      duty_marks = policy.duty_marks;
      wasm_float = policy.wasm_float;
      math = policy.math;
      cap_mode = policy.cap_mode;
      bond_order = bonded = Active && policy.seat_mode = Active;
      ready_config_hash = Octra_core.Rule_graph.ready_config_hash rules;
      start = start rules;
      profile_start = profile_start rules;
      parent;
      members;
      terms;
    }

let resolve rules ~chain_id ~parent epoch =
  let ( let* ) = Result.bind in
  shaped rules ~chain_id ~parent epoch ~members:(function
    | Octra_core.Rule_graph.Prior -> Ok []
    | Active ->
      let* source = Octra_core.Opening_successor.duty (Some rules) ~at:(Int64.of_int epoch) parent in
      match source with
      | Opening s -> Ok (Octra_core.Opening_successor.members s)
      | Missing -> Error "validator set fold parent commit missing"
      | Signed commit -> Result.map (fun (_, _, members) -> members) (Octra_core.Set_fold.read_parent ~rules ~chain_id commit))

let pinned epoch =
  Result.map (fun ctx target ->
    if target = epoch then Ok ctx
    else Error "validator set fold epoch mismatch")

let bind rules ~chain_id ~parent ~epoch =
  pinned epoch (resolve rules ~chain_id ~parent epoch)

let execution rules ~chain_id ~epoch =
  pinned epoch (shaped rules ~chain_id ~parent:None epoch ~members:(fun _ -> Ok []))