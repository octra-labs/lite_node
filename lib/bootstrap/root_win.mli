(* SPDX-License-Identifier: BSD-3-Clause *)
(* Copyright (c) 2023-2026 Octra Labs <dev@octra.org> *)

val width : int
val name : string

val encode :
  Octra_consensus.C_types.finalize list ->
  string

val decode :
  string ->
  (Octra_consensus.C_types.finalize list, string) result

val bind :
  ?policy:Octra_consensus.C_quorum_policy.t ->
  current:Octra_consensus.C_types.finalize ->
  validator_set:Octra_consensus.C_types.validator_set ->
  Octra_consensus.C_types.finalize ->
  (Octra_consensus.C_types.finalize, string) result

val verify :
  ?policy:Octra_consensus.C_quorum_policy.t ->
  anchor:Octra_consensus.C_types.finalize ->
  Octra_consensus.C_types.finalize list ->
  ((int * string) list, string) result

val opening_name : string
val history_length : Octra_core.Rule_graph.t option -> int64 -> (int, string) result
val max_file : int
val opening_count : Octra_core.Rule_graph.activation -> int64 -> int64
val opening_size : count:int64 -> int64 -> bool

val saved_parent : checkpoint:int64 -> size:int64 -> sha256:string -> string ->
  int64 -> (Octra_consensus.C_types.parent_commit, string) result

val write_opening : rules:Octra_core.Rule_graph.t -> plan:Octra_core.Rule_graph.activation -> anchor:Sync_anchor.t ->
  values:Octra_consensus.C_types.finalize list -> read:(int64 -> (Octra_consensus.C_types.parent_commit, string) result) ->
  string -> (unit, string) result

val check_opening : rules:Octra_core.Rule_graph.t -> plan:Octra_core.Rule_graph.activation -> anchor:Sync_anchor.t ->
  values:Octra_consensus.C_types.finalize list -> string -> (string, string) result

val select :
  stored:string option ->
  signed:string option ->
  (string option, string) result

val read :
  string ->
  (Octra_consensus.C_types.finalize list, string) result