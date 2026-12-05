(* SPDX-License-Identifier: BSD-3-Clause *)
(* Copyright (c) 2023-2026 Octra Labs <dev@octra.org> *)

type fact = Material | Offered | Wire | Current

type slot

val room : int
val slot : fact -> address:string -> digest:string -> slot
val known : slot -> bool
val keep : slot -> unit
val count : fact -> int