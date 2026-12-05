(* SPDX-License-Identifier: BSD-3-Clause *)
(* Copyright (c) 2023-2026 Octra Labs <dev@octra.org> *)

type t

val acquire : ?wait_seconds:float -> string -> t
val take : t -> string -> t
val release : t -> unit