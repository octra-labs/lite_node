(* SPDX-License-Identifier: BSD-3-Clause *)
(* Copyright (c) 2023-2026 Octra Labs <dev@octra.org> *)

type opening = {chain : string; first : int; signing : Octra_core.Tx_signature.t}

val main : ?args:string list -> ?opening:(unit -> (opening option, string) result) -> ?priced:(int option -> (bool, string) result) ->
  network:(string -> Octra_core.Rule_graph.activation option) -> unit -> unit