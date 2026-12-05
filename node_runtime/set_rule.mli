(* SPDX-License-Identifier: BSD-3-Clause *)
(* Copyright (c) 2023-2026 Octra Labs <dev@octra.org> *)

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

val consensus_id : string

val start : Octra_core.Rule_graph.t -> int64
val profile_start : Octra_core.Rule_graph.t -> int64

val key_fold : Octra_core.Rule_graph.t -> int -> (Octra_core.Epoch_exec.fold_ctx, string) result

val policy :
  Octra_core.Rule_graph.t ->
  int ->
  (policy, string) result

val resolve :
  Octra_core.Rule_graph.t ->
  chain_id:string ->
  parent:Octra_consensus.C_types.parent_commit option ->
  int ->
  (Octra_core.Epoch_exec.fold_ctx, string) result

val bind :
  Octra_core.Rule_graph.t ->
  chain_id:string ->
  parent:Octra_consensus.C_types.parent_commit option ->
  epoch:int ->
  (int -> (Octra_core.Epoch_exec.fold_ctx, string) result, string) result

val execution :
  Octra_core.Rule_graph.t ->
  chain_id:string ->
  epoch:int ->
  (int -> (Octra_core.Epoch_exec.fold_ctx, string) result, string) result