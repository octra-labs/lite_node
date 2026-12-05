(* SPDX-License-Identifier: BSD-3-Clause *)
(* Copyright (c) 2023-2026 Octra Labs <dev@octra.org> *)

exception Policy_unavailable of string

val paid_methods :
  backend:Octra_core.Epoch_exec.backend ->
  env:Octra_core.Epoch_exec.env ->
  block:Octra_core.Fee_state.block ->
  parent_commit:Octra_consensus.C_types.parent_commit option ->
  program_trust:Octra_vm.Program_trust.t ->
  (Yojson.Safe.t -> (Octra_vm.Program.exec_result * Octra_core.Fee_policy.payment, Program_payment.error) result Lwt.t, string) result

val method_effect :
  record:(Octra_vm.Program.exec_result -> unit) ->
  (Yojson.Safe.t -> (Octra_vm.Program.exec_result * Octra_core.Fee_policy.payment, Program_payment.error) result Lwt.t, string) result Lazy.t ->
  Octra_core.Transaction.fee_order ->
  (Octra_core.Epoch_exec.tx_effect, string * string) result Lwt.t

val capture_circle :
  ?slot:(Octra_core.Resource_lanes.lane -> bool) ->
  ?save_receipt_raw:(tx_hash:string -> json:string -> unit) ->
  circle_mode:Octra_core.Rule_graph.mode ->
  wasm_compute_mode:Octra_core.Rule_graph.mode ->
  backend:Octra_core.Epoch_exec.backend ->
  env:Octra_core.Epoch_exec.env ->
  program_trust:Octra_vm.Program_trust.t ->
  object_cost:bool ->
  Octra_core.Transaction.t ->
  ((Octra_core.Epoch_exec.tx_effect, string * string) result *
   Octra_circle_runtime.Circle_exec.hfhe_binding option) Lwt.t

val preverify_circle :
  circle_mode:Octra_core.Rule_graph.mode ->
  wasm_compute_mode:Octra_core.Rule_graph.mode ->
  backend:Octra_core.Epoch_exec.backend ->
  env:Octra_core.Epoch_exec.env ->
  program_trust:Octra_vm.Program_trust.t ->
  object_cost:bool ->
  Octra_core.Transaction.t ->
  (Octra_circle_runtime.Circle_exec.hfhe_binding, string) result Lwt.t

val process_tx :
  ?source_create:Octra_core.Rule_graph.mode ->
  ?preverify:Octra_core.Preverify_commit.t ->
  ?save_receipt_raw:(tx_hash:string -> json:string -> unit) ->
  ?slot:(Octra_core.Resource_lanes.lane -> bool) ->
  backend:Octra_core.Epoch_exec.backend ->
  env:Octra_core.Epoch_exec.env ->
  circle_mode:Octra_core.Rule_graph.mode ->
  wasm_compute_mode:Octra_core.Rule_graph.mode ->
  program_trust:Octra_vm.Program_trust.t ->
  object_cost:bool ->
  Octra_core.Transaction.t ->
  (Octra_core.Epoch_exec.tx_effect, string * string) result Lwt.t