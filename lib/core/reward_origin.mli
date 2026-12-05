(* SPDX-License-Identifier: BSD-3-Clause *)
(* Copyright (c) 2023-2026 Octra Labs <dev@octra.org> *)

val output_key : string
val entry_roster : [ `Parent | `Applied ] -> Rule_graph.t option -> (string -> string option Lwt.t) -> epoch:int ->
  Octra_consensus.C_types.validator_set option Lwt.t
val stopped_registry : head:Head_record.t -> Store_irmin.Store.tree -> registry:string option ->
  (string option, string) result Lwt.t
val funding_inputs : Rule_graph.t -> Store_irmin.Store.tree -> head:string -> registry:string option -> amounts:string ->
  (Store_irmin.Store.tree, string) result Lwt.t
val check_outputs : ?epoch:int -> (string -> string option Lwt.t) -> Rule_graph.t -> (unit, string) result Lwt.t
val install : ?rules:Rule_graph.t -> ?public_keys:Opening_keys.t -> Store_irmin.t -> source:Store_irmin.t -> chain_id:string -> head:string ->
  record:string -> expected:string -> profile:string -> amounts:string -> amounts_hash:string ->
  (unit, string) result Lwt.t

val check_unopened : ?ready:string -> (string -> string option Lwt.t) -> Reward_cycle.t -> unit Lwt.t
val check_waiting : [ `Parent | `Successor ] -> Rule_graph.t -> (string -> string option Lwt.t) ->
  balance:(string -> Z.t Lwt.t) -> epoch:int ->
  Reward_profile.t -> unit Lwt.t

val stage : rules:Rule_graph.t -> Store_irmin.t -> funded:Store_irmin.t -> chain_id:string -> head:string ->
  record:string -> profile:string -> amounts:string -> (unit, string) result Lwt.t

val unopened_parent : ?rules:Rule_graph.t -> (string -> string option Lwt.t) -> epoch:int -> Reward_profile.t ->
  (Reward_cycle.t * Octra_consensus.C_types.validator_set) Lwt.t

val prepare : ?rules:Rule_graph.t -> ?election:Reward_assignment.election ->
  Store_irmin.t -> write:(string -> string -> unit Lwt.t) ->
  epoch:int -> epoch_ts:float -> Reward_profile.t -> Reward_profile.t Lwt.t