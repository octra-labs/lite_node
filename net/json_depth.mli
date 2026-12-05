(* SPDX-License-Identifier: BSD-3-Clause *)
(* Copyright (c) 2023-2026 Octra Labs <dev@octra.org> *)

val limit : int
val check : string -> (unit, string) result
val read : string -> Yojson.Safe.t