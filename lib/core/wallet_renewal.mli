(* SPDX-License-Identifier: BSD-3-Clause *)
(* Copyright (c) 2023-2026 Octra Labs <dev@octra.org> *)

val shaped : Yojson.Safe.t -> bool

val keep_wire : ?priority:Compute_pool.priority -> address:string -> digest:string -> string -> unit Lwt.t

val check_wire : ?priority:Compute_pool.priority -> Ledger.t -> Transaction.t -> unit Lwt.t

val apply : ?prepared:Private_ledger.key_switch_artifact -> rules:Rule_graph.t -> epoch:int -> ledger:Ledger.t ->
  expected:string -> fee:Z.t ->
  Transaction.t -> (Z.t, string * string) result Lwt.t