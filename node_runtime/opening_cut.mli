(* SPDX-License-Identifier: BSD-3-Clause *)
(* Copyright (c) 2023-2026 Octra Labs <dev@octra.org> *)

val ordered : Octra_core.Store_chaindata.t -> Octra_core.Head_manifest.t -> int -> Octra_core.Transaction.request list -> unit

val run : restore:bool -> dir:string -> data:Octra_core.Store_chaindata.t -> store:Octra_core.Store_irmin.t ->
  stop:Octra_core.Rule_graph.stopped -> head:Octra_core.Head_manifest.t -> extent:Octra_core.Head_manifest.t ->
  header:Octra_consensus.C_types.epoch_header -> txs:Octra_core.Transaction.request list -> entry:Octra_core.Wal.entry -> unit