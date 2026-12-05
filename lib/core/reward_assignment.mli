(* SPDX-License-Identifier: BSD-3-Clause *)
(* Copyright (c) 2023-2026 Octra Labs <dev@octra.org> *)

val unseeded : (string -> string option Lwt.t) -> bool Lwt.t
val seed : Store_irmin.t -> ledger:Ledger.t -> write:(string -> string -> unit Lwt.t) ->
  clock:Reward_time.schedule -> epoch:int -> epoch_ts:float -> Octra_consensus.C_types.validator_set -> unit Lwt.t
val origin_members : (string -> string option Lwt.t) -> clock:Reward_time.schedule -> epoch:int ->
  Octra_consensus.C_types.validator_set Lwt.t
val changes : (string -> string option Lwt.t) -> clock:Reward_time.schedule -> epoch:int ->
  authority:Reward_time.authority option -> Octra_consensus.C_types.validator_set -> bool Lwt.t
val note : Store_irmin.t -> ledger:Ledger.t -> write:(string -> string -> unit Lwt.t) ->
  clock:Reward_time.schedule -> epoch:int -> epoch_ts:float -> Octra_consensus.C_types.validator_set -> unit Lwt.t
val in_block : Store_irmin.t -> clock:Reward_time.schedule -> epoch:int -> epoch_ts:float ->
  (slot:Z.t -> (int * Octra_consensus.C_types.validator_set) Lwt.t)
val in_epoch : Store_irmin.t -> clock:Reward_time.schedule -> epoch:int ->
  (slot:Z.t -> (int * Octra_consensus.C_types.validator_set) Lwt.t)
val at : Store_irmin.t -> clock:Reward_time.schedule -> epoch:int -> slot:Z.t ->
  (int * Octra_consensus.C_types.validator_set) Lwt.t
val certified : ?rules:Rule_graph.t -> ?index_root:string -> Store_irmin.t -> clock:Reward_time.schedule ->
  policy:Octra_consensus.C_quorum_policy.t -> epoch:int -> state_root:string -> proposal:string -> set_hash:string ->
  Octra_consensus.C_types.parent_commit -> (Reward_time.authority, string) result Lwt.t
val certified_snapshot : ?rules:Rule_graph.t -> ?index_root:string -> Store_irmin.read_snapshot -> clock:Reward_time.schedule ->
  policy:Octra_consensus.C_quorum_policy.t -> epoch:int -> state_root:string -> proposal:string -> set_hash:string ->
  Octra_consensus.C_types.parent_commit -> (Reward_time.authority, string) result Lwt.t
type election
val voting_snapshot : ?rules:Rule_graph.t -> ?index_root:string -> Store_irmin.read_snapshot -> clock:Reward_time.schedule ->
  policy:Octra_consensus.C_quorum_policy.t -> epoch:int -> state_root:string -> proposal:string -> set_hash:string ->
  Octra_consensus.C_types.parent_commit -> (Reward_time.authority *
    (Octra_consensus.C_types.validator_set -> (election option, string) result Lwt.t) option, string) result Lwt.t
val election_members : election -> Octra_consensus.C_types.validator_set
val elected_snapshot : ?index_root:string -> rules:Rule_graph.t -> Store_irmin.read_snapshot ->
  clock:Reward_time.schedule -> epoch:int -> state_root:string -> proposal:string -> set_hash:string ->
  Octra_consensus.C_types.parent_commit -> next:Octra_consensus.C_types.validator_set ->
  (election option, string) result Lwt.t
val funding_key : string
val founder_height : (string -> string option Lwt.t) -> rules:Rule_graph.t -> clock:Reward_time.schedule ->
  epoch:int -> int Lwt.t
val founder_stake : ?index_root:string -> rules:Rule_graph.t -> Store_irmin.read_snapshot ->
  clock:Reward_time.schedule -> epoch:int -> state_root:string -> proposal:string -> set_hash:string ->
  Octra_consensus.C_types.parent_commit -> next:Octra_consensus.C_types.validator_set ->
  (Z.t option, string) result Lwt.t
val seed_elected : Store_irmin.t -> write:(string -> string -> unit Lwt.t) -> rules:Rule_graph.t ->
  clock:Reward_time.schedule -> epoch:int -> stamp:int64 -> election -> unit Lwt.t
val confirm_elected : (string -> string option Lwt.t) -> rules:Rule_graph.t ->
  clock:Reward_time.schedule -> epoch:int -> stamp:int64 -> authority:Reward_time.authority option ->
  voters:Octra_consensus.C_types.validator_set -> election -> unit Lwt.t
type funded_period = private { first : Z.t; skipped : int; initial : Octra_consensus.C_types.validator_set }
val funded_period : (string -> string option Lwt.t) -> rules:Rule_graph.t -> clock:Reward_time.schedule ->
  epoch:int -> Reward_cycle.period -> funded_period option Lwt.t
val at_snapshot : Store_irmin.read_snapshot -> clock:Reward_time.schedule -> epoch:int -> slot:Z.t ->
  (int * Octra_consensus.C_types.validator_set) Lwt.t
val for_block : Store_irmin.t -> clock:Reward_time.schedule -> epoch:int -> epoch_ts:float -> slot:Z.t ->
  (int * Octra_consensus.C_types.validator_set) Lwt.t
val spans : Store_irmin.t -> clock:Reward_time.schedule -> epoch:int -> start:Z.t -> stop:Z.t ->
  (Z.t * Z.t) list Lwt.t
val committed : (string -> string option Lwt.t) -> clock:Reward_time.schedule -> epoch:int ->
  stamp:int64 -> (Z.t -> Octra_consensus.C_types.validator_set Lwt.t) Lwt.t
val finalized : Store_irmin.t -> clock:Reward_time.schedule -> epoch:int -> start:Z.t -> stop:Z.t ->
  (Z.t * Octra_consensus.C_types.validator_set) list Lwt.t
val finalized_snapshot : Store_irmin.read_snapshot -> clock:Reward_time.schedule -> epoch:int ->
  start:Z.t -> stop:Z.t -> (Z.t * Octra_consensus.C_types.validator_set) list Lwt.t