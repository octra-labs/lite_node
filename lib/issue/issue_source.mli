(* SPDX-License-Identifier: BSD-3-Clause *)
(* Copyright (c) 2023-2026 Octra Labs <dev@octra.org> *)

type t

type binding = {
  initial : Z.t;
  remaining : Z.t;
  retired : Z.t;
  active : bool;
  activated : bool;
  writes : (string * string) list;
}

val inactive : t
val of_env : ?chain_id:string -> (string -> string option) -> (t, string) result
val of_env_exn : (string -> string option) -> t
val check_chain : chain_id:string -> t -> (unit, string) result
val consensus_id : t -> string
val activation_epoch : t -> int option
val standard_key : string
val activation_key : string
val initial_key : string
val retired_key : string
val bind : schedule:t -> epoch_id:int -> remaining:Z.t -> headroom:Z.t ->
  stored_standard:string option -> stored_activation:string option -> stored_initial:string option ->
  stored_retired:string option -> (binding, string) result
val reward : schedule:t -> epoch_id:int -> binding -> (Z.t, string) result