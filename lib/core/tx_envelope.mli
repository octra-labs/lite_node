(* SPDX-License-Identifier: BSD-3-Clause *)
(* Copyright (c) 2023-2026 Octra Labs <dev@octra.org> *)

type entry = Rule_graph.t * int64
type ingress = Transaction.t list -> (entry option, string) result

val normalize :
  sender_pk:string option ->
  Transaction.t ->
  (Transaction.t, string * string) result

val consensus_id : string

val check_compute : settle:Rule_graph.mode -> Rule_graph.mode ->
  Transaction.t list -> (unit, string) result

val compute_modes : Rule_graph.t -> epoch:int -> (Rule_graph.mode * Rule_graph.mode, string) result

val wallet_payment : Rule_graph.t option -> epoch:int -> Transaction.t -> bool

val check_private : ?payment:(Transaction.t -> bool) -> chain_id:string -> keyed:(unit -> (Rule_graph.mode, string) result) ->
  Transaction.t list -> (unit, string) result

val permits : ?rules:Rule_graph.t -> chain_id:string -> epoch:int64 -> Transaction.op_type -> bool
val program_call : Rule_graph.t -> int -> (unit, string) result
val program_image : Rule_graph.t -> epoch:int -> string -> (Rule_graph.mode, string) result
val program_destination : Rule_graph.t -> epoch:int -> Transaction.op_type -> string -> (Rule_graph.mode, string) result
val program_target : Rule_graph.t -> epoch:int -> 'price Transaction.body -> (Rule_graph.mode, string) result
val batch_targets : 'price Transaction.body -> string list
val batch_rule : Rule_graph.t -> epoch:int64 -> (bool, string) result
val batch_check : Rule_graph.t -> epoch:int -> 'price Transaction.body -> (unit, string) result
val circle_code_op : Transaction.op_type -> bool
val child_image : entry option ->
  ((Yojson.Safe.t -> (unit, string) result) option, [ `Denied of string | `Rule of Rule_graph.fault ]) result
val child_fees : Rule_graph.t -> epoch:int -> (bool, Rule_graph.fault) result
val circle_write : Rule_graph.t option -> epoch:int -> Transaction.t -> (unit, string * string) result
val permits_tx : ?rules:Rule_graph.t -> chain_id:string -> epoch:int64 -> Transaction.t -> bool
val table_ops : Rule_graph.t -> epoch:int64 -> Transaction.op_type list
val work_ops : Rule_graph.t -> epoch:int64 -> Transaction.op_type list
val quorum_at : ?rules:Rule_graph.t -> chain_id:string -> int64 -> (Octra_consensus.C_quorum_policy.t option, string) result
val table_at : ?rules:Rule_graph.t -> chain_id:string -> int64 -> (Rule_graph.t option, string) result
val check_time : active:bool -> Transaction.t list -> (unit, string) result
val check_balance : ?rules:Rule_graph.t -> chain_id:string -> epoch:int ->
  Transaction.t list -> (unit, string) result
val check_payment_rules : ?rules:Rule_graph.t -> chain_id:string -> epoch:int ->
  Transaction.t list -> (unit, string) result
val check_block_payments : ?rules:Rule_graph.t -> chain_id:string -> epoch:int -> Transaction.t list -> (unit, string) result
val check_ops : Rule_graph.t -> epoch:int -> Transaction.t list -> (unit, string) result

val check_epoch :
  ?rules:Rule_graph.t -> ?timed:bool ->
  chain_id:string -> epoch:int64 -> Transaction.t list -> (unit, string) result

val check_rule :
  ?timed:bool -> Rule_graph.t -> epoch:int -> Transaction.t list -> (unit, string) result

val check_requests : ?timed:bool -> Rule_graph.t -> epoch:int64 -> Transaction.request list -> (unit, string) result

val check_outcome :
  ?rules:Rule_graph.t -> chain_id:string -> epoch:int64 -> receipts:string list ->
  Transaction.t list -> (unit, string) result
val charged_operation : compute:Rule_graph.mode -> program:Rule_graph.mode ->
  error_type:string -> Transaction.op_type -> bool
val update_refusal : string * string
val omit_update : Rule_graph.t option -> epoch:int64 -> Transaction.op_type -> string -> bool
val check_updates : Rule_graph.t option -> epoch:int64 -> Tx_outcome.rejection list -> (unit, string) result
val charged_tx : ?at:(Rule_graph.t * int) -> pays:(Transaction.op_type -> bool) -> compute:Rule_graph.mode ->
  program:Rule_graph.mode ->
  error_type:string -> 'price Transaction.body -> bool
val check_charged : ?at:(Rule_graph.t * int) -> program:Rule_graph.mode -> Rule_graph.mode ->
  Tx_outcome.rejection list -> (unit, string) result
val check_signed_charges : Rule_graph.t -> epoch:int64 -> Transaction.request Tx_outcome.refused list -> (unit, string) result