(* SPDX-License-Identifier: BSD-3-Clause *)
(* Copyright (c) 2023-2026 Octra Labs <dev@octra.org> *)

type 'a refused = {
  position : int;
  tx : 'a;
  error_type : string;
  reason : string;
  charged : bool;
}

type rejection = Transaction.t refused

type 'a rows = {
  preverify : string list;
  rejections : 'a refused list;
}

type partition = Transaction.t rows

type 'a note =
  | Preverify of string
  | Rejection of 'a refused

type item = Transaction.t note

val encode_rejection : rejection -> string
val parse : string -> (item, string) result
val split : string list -> (partition, string) result
val split_admit : string list -> (partition, string) result
val build :
  ?charged:Transaction.t list ->
  inputs:Transaction.t list ->
  (Transaction.t * string * string) list ->
  (rejection list, string) result
val merge :
  confirmed:Transaction.t list ->
  rejections:rejection list ->
  (Transaction.t list, string) result
val executed : confirmed:Transaction.t list -> rejection list -> Transaction.t list
val decode :
  confirmed:Transaction.t list ->
  string list ->
  (partition, string) result
val decode_admit :
  confirmed:Transaction.t list ->
  string list ->
  (partition, string) result
val decode_final :
  confirmed:Transaction.t list ->
  string list ->
  (partition, string) result
val encode : string list -> rejection list -> string list
val equal : rejection list -> rejection list -> bool

val verify_replay : inputs:Transaction.t list -> confirmed:Transaction.t list -> rejections:rejection list ->
  observed:Transaction.t list -> charged:Transaction.t list -> (Transaction.t * string * string) list ->
  (unit, string) result

module Signed : sig
  val build : ?charged:Transaction.request list -> inputs:Transaction.request list ->
    (Transaction.request * string * string) list -> (Transaction.request refused list, string) result
  val encode : string list -> Transaction.request refused list -> string list
  val split : string list -> (Transaction.request rows, string) result
  val merge : confirmed:Transaction.request list -> rejections:Transaction.request refused list ->
    (Transaction.request list, string) result
  val verify_replay : inputs:Transaction.request list -> confirmed:Transaction.request list ->
    rejections:Transaction.request refused list -> observed:Transaction.request list -> charged:Transaction.request list ->
    (Transaction.request * string * string) list -> (unit, string) result
end