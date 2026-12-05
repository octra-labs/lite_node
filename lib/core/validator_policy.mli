(* SPDX-License-Identifier: BSD-3-Clause *)
(* Copyright (c) 2023-2026 Octra Labs <dev@octra.org> *)

type active = {
  activation_epoch : int;
  parameters : Validator_entry.parameters;
  snapshot_interval : int64;
  evidence_epochs : int64;
  exit_wait : int64;
  exit_window : int64;
}

type t =
  | Inactive
  | Bonded of active

val env_name : string
val standard_name : string
val min_bond : Z.t
val max_validators : int
val activation_delay : int64
val snapshot_interval : int64
val unbonding_epochs : int64
val evidence_epochs : int64
val parameters : Validator_entry.parameters
val exit_window : int64
val exit_wait : int64
val exit_parameters :
  Rule_graph.mode -> Validator_entry.parameters -> Validator_entry.parameters
val evidence_age : Rule_graph.mode -> int64 -> int64
val exit_id : string
val exit_id_of : t -> string
val terms : Set_terms.t
val withdraw_parameters : Rule_graph.mode -> active -> Validator_entry.parameters
val evidence_window : Rule_graph.mode -> active -> int64
val opening_at : Rule_graph.t -> epoch:int -> (t, string) result
val min_bond_at : Rule_graph.t -> int64 -> Z.t
val withdraw_epoch :
  rules:Rule_graph.t option -> chain_id:string -> epoch:int -> Validator_entry.entry -> (int64, string) result
val of_env : (string -> string option) -> (t, string) result
val assignment : Rule_graph.t option -> t option
val voting : Rule_graph.t option -> chain_id:string -> Octra_consensus.C_quorum_policy.t option
val seatless : Rule_graph.t option -> chain_id:string -> epoch:int -> Rule_graph.mode
val opening : Rule_graph.t -> t
val at : Rule_graph.t option -> chain_id:string -> epoch:int -> t -> (t, string) result
val of_env_exn : (string -> string option) -> t
val configured : t option -> (string -> string option) -> (t, string) result
val historical : Rule_graph.t option -> (string -> string option) -> t
val activation_epoch : t -> int option
val consensus_id : t -> string
val lifecycle_enabled : t -> bool
val snapshot_activation : t -> source_epoch:int64 -> int64 option
val snapshot_at :
  t ->
  source_epoch:int64 ->
  cadence:int64 ->
  delay:int64 ->
  int64 option