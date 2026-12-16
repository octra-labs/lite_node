(* SPDX-License-Identifier: BSD-3-Clause *)
(* Copyright (c) 2023-2026 Octra Labs <dev@octra.org> *)

val present : (string -> string option) -> bool
val select : (string -> string option) -> empty:bool -> archive:bool -> (Sync_cert.trust option, string) result