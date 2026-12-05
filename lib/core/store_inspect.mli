(* SPDX-License-Identifier: BSD-3-Clause *)
(* Copyright (c) 2023-2026 Octra Labs <dev@octra.org> *)

type output_book = {pending : int; first : int64}
val output_book : Store_irmin.Store.tree -> epoch:int -> output_book Lwt.t
val unclaimed : Store_irmin.Store.tree -> epoch:int -> int Lwt.t
val public_accounts : Rule_graph.t option -> Store_irmin.Store.tree -> unit Lwt.t
val check :
  rules:Rule_graph.t option ->
  money:(Store_chaindata.t -> Head_manifest.t -> (string -> string option Lwt.t) ->
    balance:(string -> Z.t Lwt.t) -> metadata:((string -> unit Lwt.t) -> unit Lwt.t) -> unit Lwt.t) ->
  strict:bool -> string -> Recovery_phase.plan Lwt.t