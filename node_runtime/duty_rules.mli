(* SPDX-License-Identifier: BSD-3-Clause *)
(* Copyright (c) 2023-2026 Octra Labs <dev@octra.org> *)

type t = {cfg : Octra_core.Set_fold.cfg; point : (int64 * Octra_core.Rule_graph.mode) option; marks : bool}

val empty : t
val guarded : head:(unit -> Octra_core.Head_manifest.t option) ->
  current:(claim:Octra_core.Validator_registry.ready_payload -> Octra_core.Head_manifest.t ->
    (string * (unit -> bool) option, string) result) ->
  history:(Octra_core.Head_manifest.t -> (Octra_core.Set_fold.t, string) result) ->
  epoch:int64 -> Octra_core.Validator_registry.ready_payload -> (unit -> bool, string) result
val reference : head:(unit -> Octra_core.Head_manifest.t option) ->
  current:(Octra_core.Head_manifest.t -> (string, string) result) ->
  history:(Octra_core.Head_manifest.t -> (Octra_core.Set_fold.t, string) result) ->
  epoch:int64 -> Octra_core.Validator_registry.ready_payload -> (unit -> bool, string) result
val for_epoch : Octra_core.Rule_graph.t -> head:(unit -> int option) -> int64 -> (bool, string) result
val read : Octra_core.Rule_graph.t -> lifecycle:bool -> int option -> (t, string) result