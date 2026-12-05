(* SPDX-License-Identifier: BSD-3-Clause *)
(* Copyright (c) 2023-2026 Octra Labs <dev@octra.org> *)

val apply : rules:Rule_graph.t -> epoch:int -> ledger:Ledger.t -> expected:string -> fee:Z.t ->
  Transaction.t -> (Z.t, string * string) result Lwt.t