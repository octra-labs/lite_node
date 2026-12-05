(* SPDX-License-Identifier: BSD-3-Clause *)
(* Copyright (c) 2023-2026 Octra Labs <dev@octra.org> *)

val read : Store_irmin.t -> Fee_policy.series -> Head_record.t -> (Fee_policy.window, string) result Lwt.t
val check_saved : Rule_graph.t -> read:(string -> string option Lwt.t) -> epoch:int -> stamp:float -> (unit, string) result Lwt.t
type prior = Opening | Recorded of Fee_policy.window
val prior : ?book:Fee_opening.t -> Fee_policy.series -> Head_record.t -> string option -> (prior, string) result
type block
val price : ?opening:block -> ?book:Fee_opening.t -> Store_irmin.t -> Fee_policy.series -> parent:Head_record.t -> (Z.t, string) result Lwt.t
val quote : ?opening:block -> ?book:Fee_opening.t -> Store_irmin.t -> Fee_policy.tariff -> parent:Head_record.t -> Transaction.t ->
  (Fee_policy.quote, string) result Lwt.t
val check : ?opening:block -> ?book:Fee_opening.t -> Store_irmin.t -> Fee_policy.tariff -> parent:Head_record.t -> Transaction.t ->
  (Fee_policy.quote, string) result Lwt.t
type pin = { stable : Tx_envelope.entry option -> bool; head : Head_record.t; required : Z.t; full : bool }
val pin : ?opening:block -> Store_irmin.t -> Fee_opening.t option -> head:(unit -> Head_record.t option) ->
  at:Tx_envelope.entry option -> Transaction.t -> (pin option, string) result Lwt.t
val check_import : Store_irmin.t -> Rule_graph.t -> (unit, string) result Lwt.t
val block : ?opening:block -> Store_irmin.t -> Fee_opening.t -> parent:Head_record.t -> (block, string) result Lwt.t
val input_block : Store_irmin.t -> Fee_opening.t -> Head_record.t -> (block, string) result Lwt.t
val parent : block -> Head_record.t
val full : block -> bool
val full_book : block option -> bool
val at_tip : Store_irmin.t -> block -> bool Lwt.t
val program_offer : ?target:string -> block -> rules:Rule_graph.t -> Transaction.op_type -> work:Z.t -> (Fee_policy.reserve, string) result
type ticket
val pool_order : Store_irmin.t -> block -> rules:Rule_graph.t -> head:(unit -> Head_record.t option) ->
  Yojson.Safe.t -> (Transaction.fee_order * Fee_policy.reserve, string) result Lwt.t
val program_reserve : Store_irmin.t -> block -> rules:Rule_graph.t -> parent:Head_record.t -> Yojson.Safe.t ->
  (Transaction.fee_order * Fee_policy.reserve * ticket, string) result Lwt.t
val program_charge : Store_irmin.t -> ticket -> used:Z.t -> (Fee_policy.payment, string) result Lwt.t
val required : block -> Transaction.t -> (Z.t, string) result
val due : block option -> Transaction.t -> (Fee_policy.due, string) result
val threshold : block option -> Transaction.t -> (Z.t, string) result
val listed : block option -> Transaction.op_type -> bool
val pays_refusal : block option -> Transaction.op_type -> bool
val call_rate : ?rules:Rule_graph.t -> chain_id:string -> int64 -> block option -> (Resource_lanes.call_rate, string) result
val check_price : block option -> Z.t option
val block_checks : Store_irmin.t -> (int, string) result Lwt.t
val note_checks : Store_irmin.t -> int -> (unit, string) result Lwt.t
type ladder = { minimum : Fee_policy.quote; recommended : Z.t; fast : Z.t; limit : Z.t; basis : Fee_policy.basis }
val ladder : block -> Transaction.op_type -> wire_len:int -> (ladder, string) result
val check_offers : block -> rules:Rule_graph.t -> Transaction.request list -> (unit, string) result
val order_quote : block -> Transaction.fee_order -> (Fee_policy.quote, string) result
val active : Rule_graph.t option -> int64 -> bool
val matches : Rule_graph.t option -> chain_id:string -> epoch:int64 -> block option -> bool
val execution : Store_irmin.t -> rules:Rule_graph.t option -> chain_id:string -> epoch:int64 -> root:string ->
  head:(unit -> Head_record.t option) -> Transaction.request list -> (block option, string) result Lwt.t
val close : Store_irmin.t -> block -> rules:Rule_graph.t -> epoch_ts:float -> paid:(Transaction.t * Z.t) list ->
  Preverify_receipt.t list -> (unit, string) result Lwt.t
type demand
val demand : rules:Rule_graph.t -> height:int64 -> parent_root:string -> confirmed:Transaction.t list ->
  string list -> (demand, string) result
val units : demand -> Resource_lanes.lane -> Z.t
val stage : Store_irmin.t -> Fee_policy.series -> parent:Head_record.t -> epoch_ts:float -> demand ->
  (Fee_policy.window, string) result Lwt.t