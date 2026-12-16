(* SPDX-License-Identifier: BSD-3-Clause *)
(* Copyright (c) 2023-2026 Octra Labs <dev@octra.org> *)

val room : int
val learned_room : int
val wallet : string
val historical : string
val digest : profile:string -> string -> string
val find : string -> bool option
val keep : string -> bool -> unit
val verdict : profile:string -> string -> (unit -> bool) -> bool
val learned : unit -> (string * bool) list