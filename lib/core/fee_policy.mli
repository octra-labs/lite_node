(* SPDX-License-Identifier: BSD-3-Clause *)
(* Copyright (c) 2023-2026 Octra Labs <dev@octra.org> *)

type split = {
  burned : Z.t;
  rewarded : Z.t;
}

val burn_numerator : Z.t
val burn_denominator : Z.t
val consensus_id : string

type market
type reserve = private { minimum : Z.t; price : Z.t; work : Z.t; held : Z.t }

type payment = {
  charged : Z.t;
  refund : Z.t;
}

val market : target:Z.t -> capacity:Z.t -> speed:Z.t -> floor:Z.t ->
  ceiling:Z.t -> (market, string) result
val advance : market -> price:Z.t -> used:Z.t -> (Z.t, string) result
val ahead : market -> price:Z.t -> windows:int -> (Z.t, string) result

type series = private { terms : market; activation : int64; lane : Resource_lanes.lane; clock : Reward_time.schedule; id : string }
type window = private { series : series; at : Reward_time.slot; height : int64; next_price : Z.t; work : Z.t }

val series : market -> budget:int -> activation:int64 -> lane:Resource_lanes.lane -> clock:Reward_time.schedule ->
  (series, string) result
val bind_work : series -> record:string -> series
val open_window : series -> height:int64 -> at:Reward_time.slot -> work:Z.t -> (window, string) result
val observe : window -> height:int64 -> at:Reward_time.slot -> work:Z.t -> (window, string) result
val encode : window -> string
val minimum : series -> Z.t
val maximum : series -> Z.t
type tariff = private { priced : series; floors : (Transaction.op_type * Z.t) list }
type due = { required : Z.t; charge : Z.t }
type quote = private { minimum_fee : Z.t; surcharge : Z.t; required : Z.t }
type basis = Listed | Work
val floor : tariff -> Transaction.op_type -> Z.t option
val basis : Transaction.op_type -> basis
val sized : Transaction.op_type -> bool
val basis_label : basis -> string
val service : Transaction.op_type -> bool
val counts_load : Transaction.op_type -> bool
val due : basis -> required:Z.t -> signed:Z.t -> (due, string) result
val tariff_id : series -> string -> string
val opening_tariff : series -> record:string -> string -> (tariff, string) result
val tariff : series -> expected:string -> string -> (tariff, string) result
val quote_size : tariff -> price:Z.t -> Transaction.op_type -> wire_len:int -> (quote, string) result
val quote : tariff -> price:Z.t -> 'price Transaction.body -> (quote, string) result
val restore : series -> height:int64 -> at:Reward_time.slot -> string -> (window, string) result
val carry : series -> window -> window

val reserve : price:Z.t -> work:Z.t -> cap:Z.t -> (reserve, string) result
val work_offer : minimum:Z.t -> price:Z.t -> work:Z.t -> (reserve, string) result
val cover : reserve -> cap:Z.t -> (reserve, string) result
val reserve_work : minimum:Z.t -> price:Z.t -> work:Z.t -> cap:Z.t -> (reserve, string) result
val settle : reserve -> used:Z.t -> (payment, string) result

val split : active:bool -> Z.t -> (split, string) result