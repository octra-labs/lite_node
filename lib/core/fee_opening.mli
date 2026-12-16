(* SPDX-License-Identifier: BSD-3-Clause *)
(* Copyright (c) 2023-2026 Octra Labs <dev@octra.org> *)

type work = private { series : Fee_policy.series; limit : int; call_floor : Z.t; deploy_floor : Z.t }
type t = private { plan : Rule_graph.activation; tariffs : Fee_policy.tariff list; work : work option; record : string; imported : (Head_record.t * Rule_graph.opening_ledger) option;
  table : string; start : int; carried : Fee_policy.series list; next : t option }
val read : Rule_graph.t -> (t option, string) result
val at : ?book:t -> Rule_graph.t -> epoch:int -> (t option, string) result
val hold : Rule_graph.t -> (t option, string) result
val child : ?book:t -> Rule_graph.t -> Head_record.t -> (t, string) result
val current : t -> Rule_graph.t -> epoch:int -> bool
val lanes : t -> Fee_policy.series list
val previous : t -> Fee_policy.series -> height:int -> Fee_policy.series
val find : t -> Transaction.op_type -> Fee_policy.tariff option
val least : t -> Transaction.op_type -> (Z.t, string) result
val limit : t -> Transaction.op_type -> (Z.t, string) result
val covers : t -> Transaction.op_type list -> (unit, string) result
val full : t -> bool
val signed : t -> Transaction.op_type -> bool
val pays_refusal : t -> Transaction.op_type -> bool
val pays_at : (Rule_graph.t * int64) option -> (Transaction.op_type -> bool, string) result
val book_rate : ?rules:Rule_graph.t -> chain_id:string -> int64 -> t option -> (Resource_lanes.call_rate, string) result
val call_rate : ?rules:Rule_graph.t -> chain_id:string -> int64 -> (Resource_lanes.call_rate, string) result
val gate_terms : ?rules:Rule_graph.t -> chain_id:string -> int64 ->
  (Rule_graph.mode * int option * Resource_lanes.call_rate * bool, string) result
val meets_cost : Transaction.t -> (unit, string) result
val needs : t -> Transaction.op_type list -> Transaction.op_type list
val limit_at : ?book:t -> (Rule_graph.t * int64) option -> Transaction.t -> (Z.t, string) result
val least_at : ?book:t -> (Rule_graph.t * int64) option -> Transaction.t -> (Z.t, string) result
val full_at : ?book:t -> Rule_graph.t -> int option -> (bool, string) result
val full_held : Rule_graph.t -> int option -> (bool, string) result
val assigned : ?book:t -> (Rule_graph.t * int64) option -> Transaction.op_type -> bool
val metered : t -> Transaction.op_type -> bool
val payable : t -> Transaction.op_type list -> (unit, string) result
val keeps : prior:t -> next:t -> (unit, string) result
val floors : t -> epoch:int -> Transaction.t list -> (unit, string) result
val after : t -> Head_record.t -> (bool, string) result
val select : t -> Head_record.t -> Transaction.op_type -> (Fee_policy.tariff option, string) result