(* SPDX-License-Identifier: BSD-3-Clause *)
(* Copyright (c) 2023-2026 Octra Labs <dev@octra.org> *)

type t = { min_bond : Z.t; max_validators : int; exit_wait : int64; exit_window : int64; fold : Set_fold.cfg }

val names : string list
val parse : string -> (t, string) result
val encode : t -> string
val read : Rule_graph.t -> (t option, string) result
val at : Rule_graph.t -> epoch:int -> (t option, string) result
val fold : Rule_graph.t option -> epoch:int -> Set_fold.cfg
val duty : Rule_graph.t option -> epoch:int -> Set_fold.cfg
val duty_at : (Rule_graph.t * int64) option -> Set_fold.cfg
val change : prior:t -> next:t -> (unit, string) result