(* SPDX-License-Identifier: BSD-3-Clause *)
(* Copyright (c) 2023-2026 Octra Labs <dev@octra.org> *)

type row = private {address : string; image : string; wire : string; host : string}
type t

val read : string -> (t, string) result
val rows : t -> row list
val encode : t -> string
val find : t -> address:string -> image:string -> row option
val method_for : row option -> address:string -> image:string -> (string * string) option
val at : t -> address:string -> code:string -> (string * string) option