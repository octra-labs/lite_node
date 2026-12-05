(* SPDX-License-Identifier: BSD-3-Clause *)
(* Copyright (c) 2023-2026 Octra Labs <dev@octra.org> *)

type limits = { fhe : int; stealth : int }
type t

exception Full

val pvac_units : int
val fhe_units : int
val limits : rate:Resource_lanes.call_rate -> Rule_graph.t -> epoch:int -> ((limits * int option) option, Rule_graph.fault) result
val assigned : Rule_graph.t -> epoch:int -> ((limits * int option) option, string) result
val create : ?keys:int -> limits -> t
val reserve : t -> Transaction.t -> t option
val choose : keys:int option -> limits:limits -> inputs:Transaction.t list ->
  ready:Transaction.t list -> Transaction.t list
val select : limits:limits -> inputs:Transaction.t list ->
  ready:Transaction.t list -> Transaction.t list