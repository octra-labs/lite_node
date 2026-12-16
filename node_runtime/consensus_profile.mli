(* SPDX-License-Identifier: BSD-3-Clause *)
(* Copyright (c) 2023-2026 Octra Labs <dev@octra.org> *)

val standard : string

val time_components : Octra_consensus.Epoch_time.rule -> (string * string) list

val compat_wire_profile : int

val compat_wire_rules_id : string

val circle_update_hash : active:bool -> write_work:string -> max_ou:Z.t -> input_bytes:int -> string

val circle_update_input : calls:Octra_core.Rule_graph.mode -> enhanced_update:bool -> string

val standard_hash :
  ?policy:Octra_consensus.C_quorum_policy.t ->
  chain_id:string ->
  epoch:int ->
  (string -> string option) ->
  string

val hash :
  ?policy:Octra_consensus.C_quorum_policy.t ->
  chain_id:string ->
  epoch:int ->
  (string -> string option) ->
  string

type peer_profile

val peer_enrollment : peer_profile option -> Octra_core.Validator_policy.t option

val payment_archive_hash : Octra_core.Rule_graph.t -> (int * string, string) result

val assigned_profile : ?rate:Octra_core.Resource_lanes.call_rate -> Octra_core.Rule_graph.t option -> chain_id:string -> height:int64 ->
  (string -> string option) -> (peer_profile option, string) result

val peer_policy : peer_profile option -> Octra_consensus.C_quorum_policy.t option ->
  Octra_consensus.C_quorum_policy.t option

val peer_hash : ?profile:peer_profile -> ?policy:Octra_consensus.C_quorum_policy.t ->
  chain_id:string -> epoch:int -> (string -> string option) -> string

val status_hash : peer_profile option -> chain_id:string -> epoch:int -> config_hash:string ->
  (string -> string option) -> string option

val report : peer_profile option -> chain_id:string -> epoch:int -> (string -> string option) ->
  string * string * (int * string) list

val switch_after :
  chain_id:string ->
  applied_epoch:int ->
  bool

val execution_profile :
  ?policy:Octra_consensus.C_quorum_policy.t ->
  chain_id:string ->
  epoch:int ->
  (string -> string option) ->
  string option

val execution_reader : Octra_core.Rule_graph.t option -> (string -> string option) ->
  (chain_id:string -> epoch:int -> string option, string) result

val check_execution_parent :
  ?rules:Octra_core.Rule_graph.t ->
  chain_id:string ->
  (string -> string option) ->
  epoch:int ->
  store:Octra_core.Store_irmin.t ->
  head:Octra_core.Head_manifest.t option ->
  (unit, string) result Lwt.t

val epochs : ?profile:peer_profile -> ?policy:Octra_consensus.C_quorum_policy.t -> string -> int list
val switch_for : Octra_consensus.C_quorum_policy.t -> chain_id:string -> applied_epoch:int -> bool

val activation_graph_hash : chain_id:string -> string

val compat_hash :
  (string -> string option) ->
  string

val ready_inputs : ?rules:Octra_core.Rule_graph.t -> chain_id:string -> (string -> string option) -> (Octra_vm.Program_trust.t * string, string) result

val result_env : ?rules:Octra_core.Rule_graph.t -> chain_id:string -> (string -> string option) ->
  (string -> string option, string) result

val validate :
  ?chain_id:string ->
  (string -> string option) ->
  (unit, string) result