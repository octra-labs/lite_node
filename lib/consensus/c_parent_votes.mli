(* SPDX-License-Identifier: BSD-3-Clause *)
(* Copyright (c) 2023-2026 Octra Labs <dev@octra.org> *)

type t

val create : C_types.parent_commit -> t
val note : t -> C_types.vote -> unit
val observe : t -> C_types.finalize -> unit
val same : t -> C_types.parent_commit -> bool
val choose : t -> check:(C_types.parent_commit -> (unit, string) result) ->
  C_types.parent_commit -> (C_types.parent_commit, string) result