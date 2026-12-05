(* SPDX-License-Identifier: BSD-3-Clause *)
(* Copyright (c) 2023-2026 Octra Labs <dev@octra.org> *)

type t
type payment = private {
  amounts : (string * Z.t) list;
  credits : (string * Z.t) list;
  loss : Z.t;
  carry : Z.t;
  liability : Z.t;
}

val factor : int -> Z.t
val precision : Reward_cycle.policy -> Z.t
val start :
  carry:Z.t -> Reward_cycle.t -> validators:Octra_consensus.C_types.validator_set ->
  credits:(string * Z.t) list -> (t, string) result
val advance :
  ?joining:(string * Z.t) list -> ?spans:(Z.t * Z.t) list -> t ->
  money:Reward_cycle.t -> progress:Reward_time.progress ->
  (t * payment, string) result
val encode : t -> string
val credits : t -> (string * Z.t) list
val first_funded : clock:Reward_time.schedule -> at_ms:Z.t -> Reward_cycle.t ->
  validators:Octra_consensus.C_types.validator_set -> (Reward_cycle.t * Reward_time.t * t, string) result
val credit_key : string -> string
val opening_carry : t -> Z.t
val empty_span : width:Z.t -> first:Z.t -> stop:Z.t -> stake:Z.t -> opening:Z.t -> rounding:Z.t ->
  (Z.t * Z.t * Z.t, string) result
type allocation = private { earned : (string * Z.t) list; missing : Z.t; disqualified : Z.t; rounding : Z.t }
val fee_rate : Z.t -> Z.t -> (Z.t * Z.t, string) result
val fee_window : Reward_time.progress -> slot:Reward_time.slot -> ticks:Z.t -> (allocation, string) result
val decode : Reward_cycle.t -> validators:Octra_consensus.C_types.validator_set ->
  string -> (t, string) result
val restore : ?skip:int ->
  read:(string -> string option Lwt.t) -> Reward_cycle.t ->
  validators:Octra_consensus.C_types.validator_set ->
  history:(int * Octra_consensus.C_types.validator_set) list ->
  string -> (t, string) result Lwt.t
val persist : write:(string -> string -> unit Lwt.t) -> t -> string Lwt.t