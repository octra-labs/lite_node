(* SPDX-License-Identifier: BSD-3-Clause *)
(* Copyright (c) 2023-2026 Octra Labs <dev@octra.org> *)

type t
type preserve = C_types.validator_set -> C_types.vote -> C_types.propose ->
  (string list * string list * string list) -> (unit, string) result Lwt.t

val create : preserve:preserve -> timeout:float -> input:Lwt_unix.file_descr -> output:Lwt_unix.file_descr -> t
val sign : t -> members:C_types.validator_set -> proposal:C_types.propose option ->
  bundle:(string -> (string list * string list * string list) option) ->
  current:(unit -> bool) -> C_types.vote -> (string option, string) result Lwt.t
val close : t -> unit Lwt.t
val inherited : input:int -> output:int -> owner:int -> preserve:preserve -> t
type action = Inspect | First | Resume | Restore of int * C_types.vote_type * string * string
  | Resume_vote of int * C_types.vote_type * string * string
type history = private {digest : string; action : action}
type position = {latest : C_types.vote; locked : C_types.vote option}
val permits : t -> height:int64 -> pubkey_raw:string -> restored:(position -> bool) -> bool
val confirm : t -> binding:string -> pubkey_raw:string -> height:int64 -> device:string option ->
  check:(history -> position option) -> (unit, string) result Lwt.t