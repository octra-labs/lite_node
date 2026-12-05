(* SPDX-License-Identifier: BSD-3-Clause *)
(* Copyright (c) 2023-2026 Octra Labs <dev@octra.org> *)

val keep : finality_dir:string -> sync_dir:(string -> unit) -> child:int64 ->
  Octra_consensus.C_types.parent_commit -> unit

val find : finality_dir:string -> child:int64 ->
  (Octra_consensus.C_types.parent_commit, string) result