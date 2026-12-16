(* SPDX-License-Identifier: BSD-3-Clause *)
(* Copyright (c) 2023-2026 Octra Labs <dev@octra.org> *)

type runtime = {
  store : Octra_core.Store_irmin.t;
  ledger : Octra_core.Ledger.t;
  program_trust : Octra_vm.Program_trust.t;
  rules : Octra_core.Rule_graph.t;
  env : pre_state_root:string -> Octra_core.Epoch_exec.env;
}

val circle_state :
  ?hosts:Octra_core.Circle_host_names.t ->
  string ->
  Octra_circle_runtime.Circle_exec.hfhe_binding ->
  Octra_core.Preverify_receipt.circle_state

val run :
  runtime ->
  pre_state_hash:string ->
  pre_state_root:string ->
  Octra_core.Transaction.t ->
  (Octra_core.Preverify_receipt.circle_state,
   [ `Invalid of string | `Unavailable of string ]) result Lwt.t