(* SPDX-License-Identifier: BSD-3-Clause *)
(* Copyright (c) 2023-2026 Octra Labs <dev@octra.org> *)

module Circle_exec = Octra_circle_runtime.Circle_exec
module Epoch_exec = Octra_core.Epoch_exec
module Preverify_receipt = Octra_core.Preverify_receipt
module Preverify_worker = Octra_core.Preverify_worker
module Rule_graph = Octra_core.Rule_graph
module State_preview = Octra_core.State_preview
module Store_irmin = Octra_core.Store_irmin
module Transaction = Octra_core.Transaction

type runtime = {
  store : Octra_core.Store_irmin.t;
  ledger : Octra_core.Ledger.t;
  program_trust : Octra_vm.Program_trust.t;
  rules : Rule_graph.t;
  env : pre_state_root:string -> Epoch_exec.env;
}

let circle_state ?hosts pre_state_hash (binding : Circle_exec.hfhe_binding) =
  Preverify_receipt.{
    host = Option.bind hosts (fun names -> Octra_core.Circle_host_names.find names ~address:binding.circle_id ~image:binding.code_hash);
    snapshot_hash = pre_state_hash;
    circle_id = binding.circle_id;
    code_hash = binding.code_hash;
    stable_root = binding.stable_root;
    public_reads_hash = binding.public_reads_hash;
    context_hash = binding.context_hash;
    transcript = binding.transcript;
  }

let run runtime ~pre_state_hash ~pre_state_root tx =
  if
    not
      (String.equal
         pre_state_hash
         (Preverify_worker.state_hash pre_state_root))
  then
    Lwt.return_error (`Invalid "circle_preverify_state_hash_mismatch")
  else
    let env = runtime.env ~pre_state_root in
    match Rule_graph.circle runtime.rules ~epoch:env.epoch_id with
    | Error fault ->
      Lwt.return_error (`Unavailable (Rule_graph.fault_message fault))
    | Ok circle_mode ->
    match Rule_graph.wasm_compute runtime.rules ~epoch:env.epoch_id with
    | Error fault ->
      Lwt.return_error (`Unavailable (Rule_graph.fault_message fault))
    | Ok wasm_compute_mode ->
    match Rule_graph.object_cost runtime.rules ~epoch:env.epoch_id with
    | Error fault ->
      Lwt.return_error (`Unavailable (Rule_graph.fault_message fault))
    | Ok object_cost_mode ->
    match Rule_graph.account_pack runtime.rules ~epoch:env.epoch_id with
    | Error fault ->
      Lwt.return_error (`Unavailable (Rule_graph.fault_message fault))
    | Ok account_mode ->
    match Rule_graph.standard runtime.rules ~epoch:env.epoch_id with
    | Error fault ->
      Lwt.return_error (`Unavailable (Rule_graph.fault_message fault))
    | Ok proof_mode ->
    match Rule_graph.proof_key runtime.rules ~epoch:env.epoch_id with
    | Error fault -> Lwt.return_error (`Unavailable (Rule_graph.fault_message fault))
    | Ok proof_key ->
    match Rule_graph.math runtime.rules ~epoch:env.epoch_id with
    | Error fault ->
      Lwt.return_error (`Unavailable (Rule_graph.fault_message fault))
    | Ok math_mode ->
    match Rule_graph.fhe_work runtime.rules ~epoch:env.epoch_id,
          Rule_graph.wasm_float runtime.rules ~epoch:env.epoch_id,
          Rule_graph.proof_exec runtime.rules ~epoch:env.epoch_id,
          Rule_graph.vm_bytes runtime.rules ~epoch:env.epoch_id with
    | Error fault, _, _, _ | _, Error fault, _, _
    | _, _, Error fault, _ | _, _, _, Error fault ->
      Lwt.return_error (`Unavailable (Rule_graph.fault_message fault))
    | Ok fhe_work, Ok wasm_float, Ok proof_exec, Ok vm_bytes ->
    let math = math_mode = Rule_graph.Active in
    let object_cost = object_cost_mode = Rule_graph.Active in
    let proposal_id = "circle-" ^ Transaction.hash tx in
    let open Lwt.Syntax in
    let* result = Lwt.catch
      (fun () ->
        let* preview =
          State_preview.with_preview ~rules:runtime.rules
            ~base_store:runtime.store
            ~base_ledger:runtime.ledger
            ~proof_mode
            ~math
            ~fold:(fun epoch ->
              Result.map
                (fun ctx -> { ctx with Epoch_exec.account_mode;
                  fhe_work; wasm_float; proof_exec; proof_key; vm_bytes })
                (Set_rule.key_fold runtime.rules epoch))
            ~epoch_id:env.epoch_id
            ~proposal_id
            ~expected_prev_root:pre_state_root
            (fun backend ->
              let* () = backend.Epoch_exec.begin_batch account_mode in
              Lwt.finalize
                (fun () ->
                  let* result =
                    Consensus_vm_transition.preverify_circle
                      ~circle_mode
                      ~wasm_compute_mode
                      ~backend
                      ~env
                      ~program_trust:runtime.program_trust
                      ~object_cost
                      tx
                  in
                  Lwt.return_ok result)
                (fun () ->
                  Store_irmin.abort_epoch_batch backend.store;
                  Lwt.return_unit))
        in
        match preview with
        | Ok (Ok binding) -> Lwt.return_ok binding
        | Ok (Error reason) -> Lwt.return_error (`Invalid reason)
        | Error reason -> Lwt.return_error (`Unavailable reason))
      (fun error ->
        match error with
        | Circle_exec.Execution_unavailable reason ->
          Lwt.return_error (`Unavailable reason)
        | _ ->
          Lwt.return_error (`Unavailable "circle_preverify_exception"))
    in
    match result with
    | Ok binding ->
      begin match Rule_graph.circle_host_names runtime.rules ~epoch:env.epoch_id with
      | Ok hosts -> Lwt.return_ok (circle_state ?hosts pre_state_hash binding)
      | Error fault -> Lwt.return_error (`Unavailable (Rule_graph.fault_message fault))
      end
    | Error error ->
      Lwt.return_error error