(* SPDX-License-Identifier: BSD-3-Clause *)
(* Copyright (c) 2023-2026 Octra Labs <dev@octra.org> *)

type t

type step = Refused of string | Started of { count : int; limit : int; cut : int }

val reason : string
val unpriced : string
val create : work:int -> price:Z.t -> ou:Z.t -> grant:(Z.t -> int) -> slot:(unit -> bool) -> t
val closed : work:int -> t
val next : price:Z.t -> ou:Z.t -> grant:(Z.t -> int) -> count:int -> limit:int -> used:int -> frame:int -> step
val start : t -> used:int -> frame:int -> bool
val work : t -> int
val count : t -> int
val counted : t -> int option
val cut : t -> int
val refusal : t -> string option