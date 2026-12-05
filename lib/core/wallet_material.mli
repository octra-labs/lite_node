(* SPDX-License-Identifier: BSD-3-Clause *)
(* Copyright (c) 2023-2026 Octra Labs <dev@octra.org> *)

type t

val consensus_id : unit -> string
val vm_keys : Rule_graph.t -> epoch:int -> bool
val reader : Rule_graph.t option -> epoch:int -> Store_irmin.t -> t option
val payment : Transaction.op_type -> bool
val absent : string * string
val check : ?tree:Store_irmin.Store.tree -> ?priority:Proof_pool.priority -> t -> string -> (unit, string * string) result Lwt.t