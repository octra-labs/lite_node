(* SPDX-License-Identifier: BSD-3-Clause *)
(* Copyright (c) 2023-2026 Octra Labs <dev@octra.org> *)

type activation = {
  anchor_epoch : int;
  anchor_state_root : string;
  activation_epoch : int;
}

type rule = Prior | Capped | Stake

type t

val make : count_epoch:int64 -> stake_epoch:int64 option -> round_epoch:int64 option -> t
val of_plans :
  chain_id:string -> count:activation option -> stake:activation option ->
  seatless:activation option -> round_epoch:int64 option -> t
val with_round_epoch : t -> int64 option -> t
val with_seatless_epoch : t -> int64 option -> t
val with_bond_step : t -> int64 -> t
val bond_step : t -> int64 -> bool
val for_chain : string -> t
val select : t -> int64 -> rule
val seatless : t -> int64 -> bool
val round_wait : t -> int64 -> bool
val round_wait_id : string
val id_at : t -> chain_id:string -> epoch_id:int64 -> string
val epochs : t -> int64 list
val rewind : t -> from_epoch:int64 -> to_epoch:int64 -> bool

val rule_at : count_epoch:int64 -> stake_epoch:int64 option -> epoch_id:int64 -> rule
val rule : chain_id:string -> epoch_id:int64 -> rule
val rewind_at :
  count_epoch:int64 -> stake_epoch:int64 option ->
  from_epoch:int64 -> to_epoch:int64 -> bool

val activation_for_chain : string -> activation option
val stake_activation_for_chain : string -> activation option
val seatless_activation_for_chain : string -> activation option
val active : chain_id:string -> epoch_id:int64 -> bool
val consensus_id : chain_id:string -> string
val consensus_id_at : chain_id:string -> epoch_id:int64 -> string
val linear_epoch : chain_id:string -> int64 option
val round_epoch : chain_id:string -> int64 option
val linear_weight : chain_id:string -> epoch_id:int64 -> bool
val rewind_allowed :
  chain_id:string ->
  from_epoch:int64 ->
  to_epoch:int64 ->
  bool