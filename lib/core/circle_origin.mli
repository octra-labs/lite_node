(* SPDX-License-Identifier: BSD-3-Clause *)
(* Copyright (c) 2023-2026 Octra Labs <dev@octra.org> *)

type t

val images : ?hosts:Circle_host_names.t -> limit:int -> epoch:int -> root:string -> string -> (t, string) result
val addresses : t -> string list
val matches : t -> address:string -> string -> bool
type reader
val reader : t -> reader
val at : Rule_graph.t -> epoch:int -> (reader option, Rule_graph.fault) result
val accepts : reader -> address:string -> string -> bool
val host : reader option -> address:string -> code:string -> (string * string) option

val produce : ?hosts:Circle_host_names.t -> Store_irmin.t -> limit:int -> epoch:int -> commit:string -> root:string ->
  (string * string list, string) result Lwt.t