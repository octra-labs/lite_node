(* SPDX-License-Identifier: BSD-3-Clause *)
(* Copyright (c) 2023-2026 Octra Labs <dev@octra.org> *)

type policy
type period = private { id : int64; stake : Z.t; quota : Z.t; closed : int; active : int; opening : string }
type t = private {
  policy : policy;
  origin : string option;
  remaining : Z.t;
  retired : Z.t;
  credit : Z.t;
  period : period option;
}
type fees = { burned : Z.t; proposer : Z.t; security : Z.t }
type payment = { issued : Z.t; fees : fees }

val policy :
  scale:Z.t -> period_seconds:Z.t -> year_seconds:Z.t -> windows:int ->
  stake_rate:(Z.t * Z.t) -> capacity_rate:(Z.t * Z.t) -> (policy, string) result
val policy_id : policy -> string
val uses_clock : policy -> Reward_time.schedule -> bool
val scale : policy -> Z.t
val windows : policy -> int
val issue_room : prior:Z.t -> burned:Z.t -> issued:Z.t -> (Z.t, string) result
val encode_policy : policy -> string
val decode_policy : clock:Reward_time.schedule -> string -> (policy, string) result
val timed_policy :
  clock:Reward_time.schedule -> scale:Z.t -> year_seconds:Z.t ->
  stake_rate:(Z.t * Z.t) -> capacity_rate:(Z.t * Z.t) -> (policy, string) result
val create : policy -> supply:Z.t -> remaining:Z.t -> credit:Z.t -> (t, string) result
val observed : policy -> string -> (t, string) result
val ceiling : t -> Z.t
val total : t -> Z.t option
val counters : t -> (string * string) list
val start_period : t -> id:int64 -> stake:Z.t -> (t, string) result
val close_windows : t -> period_id:int64 -> through:int -> eligible:int -> (t * Z.t, string) result
val burn : t -> Z.t -> (t, string) result
val retire : t -> Z.t -> (t, string) result
val matches_retired : t -> string option -> bool
val fees : Z.t -> (fees, string) result
val charged : fees -> Z.t
val collect : t -> excluded:bool -> Z.t list -> (t * fees, string) result
val held_after : t -> held:Z.t -> fees -> (Z.t, string) result
val hold_fees : t -> held:Z.t -> excluded:bool -> Z.t list -> (t * fees * Z.t, string) result
val commitment : t -> string
val settle :
  t -> progress:Reward_time.progress -> paid:Z.t list -> burned:Z.t ->
  (t * payment, string) result
val encode : t -> string
val decode : ?origin:string -> policy -> string -> (t, string) result