(* SPDX-License-Identifier: BSD-3-Clause *)
(* Copyright (c) 2023-2026 Octra Labs <dev@octra.org> *)

type source

val first_header : Octra_core.Rule_graph.stopped -> Octra_consensus.C_types.epoch_header -> (unit, string) result

val validate : ?rules:Octra_core.Rule_graph.t -> ?policy:Octra_consensus.C_quorum_policy.t -> chain_id:string ->
  Octra_consensus.C_types.parent_commit -> (Octra_consensus.C_types.parent_commit, string) result

val parent_root : rules:Octra_core.Rule_graph.t -> (unit -> Octra_core.Head_manifest.t option) ->
  Octra_consensus.C_types.validator_set -> Octra_consensus.C_types.finalize -> (string, string) result

val apply_parent : rules:Octra_core.Rule_graph.t -> Consensus_finality_state.t -> int ->
  Octra_core.Head_manifest.t option -> (string option, string) result

val floor_clock :
  chain_id:string -> data_dir:string -> chaindata:Octra_core.Store_chaindata.t ->
  Octra_core.Head_manifest.t -> float option

val parent_clock :
  chain_id:string -> data_dir:string -> chaindata:Octra_core.Store_chaindata.t ->
  Octra_core.Head_manifest.t -> float option

val create :
  ?rules:Octra_core.Rule_graph.t ->
  chain_id:string ->
  data_dir:string ->
  chaindata:Octra_core.Store_chaindata.t ->
  (string -> string option) ->
  (source, string) result

val required :
  source ->
  int64 ->
  bool

val load :
  source ->
  epoch_id:int64 ->
  (Octra_consensus.C_types.parent_commit option, string) result

val load_head :
  source ->
  epoch_id:int64 ->
  (Octra_consensus.C_types.parent_commit option, string) result

val proposal :
  source ->
  epoch_id:int64 ->
  (Octra_consensus.C_types.parent_commit option, string) result

val durable_parent :
  claim:Octra_core.Validator_registry.ready_payload ->
  source -> Octra_core.Head_manifest.t ->
  (Octra_consensus.C_types.parent_commit * (unit -> bool), string) result

val set_at_head :
  source ->
  epoch_id:int64 ->
  Octra_core.Head_manifest.t ->
  (Octra_consensus.C_types.validator_set, string) result

val parent_at_head :
  ?rules:Octra_core.Rule_graph.t ->
  ?policy:Octra_consensus.C_quorum_policy.t -> ?on_prepared:(string -> unit) -> chain_id:string -> data_dir:string ->
  read_floor:(unit -> (Octra_core.History_floor.t option, string) result) -> epoch_id:int64 ->
  Octra_core.Head_manifest.t -> (Octra_consensus.C_types.parent_commit, string) result

val set_at_head_read :
  ?rules:Octra_core.Rule_graph.t ->
  chain_id:string ->
  data_dir:string ->
  read_floor:(unit -> (Octra_core.History_floor.t option, string) result) ->
  epoch_id:int64 ->
  Octra_core.Head_manifest.t ->
  (Octra_consensus.C_types.validator_set, string) result

val verify :
  source ->
  epoch_id:int64 ->
  Octra_consensus.C_types.parent_commit option ->
  (unit, string) result