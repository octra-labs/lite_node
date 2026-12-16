(* SPDX-License-Identifier: BSD-3-Clause *)
(* Copyright (c) 2023-2026 Octra Labs <dev@octra.org> *)

module Transaction = Octra_core.Transaction

type accepted = {
  tx_hashes : string list;
  txs : Transaction.t list;
  receipts_json : string list;
  rejections : Octra_core.Tx_outcome.rejection list;
}

val check_inputs :
  ?rules:Octra_core.Rule_graph.t -> historical_charges:bool ->
  header:Octra_consensus.C_types.epoch_header -> rejections:Octra_core.Tx_outcome.rejection list ->
  Transaction.t list -> (unit, string) result

type 'a decoded = {
  confirmed : 'a list;
  inputs : 'a list;
  notes : 'a Octra_core.Tx_outcome.rows;
}

type request_body = Transaction.request decoded

val check_priced : Octra_core.Rule_graph.t -> Octra_consensus.C_types.epoch_header -> request_body -> (unit, string) result

val read_requests : header:Octra_consensus.C_types.epoch_header ->
  string list * string list * string list -> (request_body, string) result

val fee_parent : Octra_core.Rule_graph.t option -> Octra_core.Fee_state.block option ->
  Octra_consensus.C_types.epoch_header -> bool

val priced_inputs : Octra_core.Store_irmin.t -> rules:Octra_core.Rule_graph.t ->
  limits:Proposal_budget.limits -> head:(unit -> Octra_core.Head_record.t option) -> header:Octra_consensus.C_types.epoch_header ->
  string list * string list * string list -> (request_body * Octra_core.Fee_state.block, string) result Lwt.t

val body :
  ?rules:Octra_core.Rule_graph.t -> header:Octra_consensus.C_types.epoch_header ->
  string list * string list * string list -> (accepted, string) result

val certified : ?rules:Octra_core.Rule_graph.t -> header:Octra_consensus.C_types.epoch_header ->
  string list * string list * string list -> (Transaction.request list, string) result

val certified_with :
  body:(header:Octra_consensus.C_types.epoch_header -> string list * string list * string list -> (accepted, string) result) ->
  ?rules:Octra_core.Rule_graph.t -> header:Octra_consensus.C_types.epoch_header ->
  string list * string list * string list -> (Transaction.request list, string) result

val finalized :
  ?rules:Octra_core.Rule_graph.t ->
  header:Octra_consensus.C_types.epoch_header ->
  Octra_consensus.C_driver.bundle_response_record ->
  (accepted, string) result

val read_response : (unit -> ('a, string) result) -> ('a, string) result
val members : hashes:string list -> string list -> (Transaction.request list, string) result
val exact_members : hashes:string list -> string list -> (Transaction.t list, string) result

val proposal :
  ?rules:Octra_core.Rule_graph.t ->
  header:Octra_consensus.C_types.epoch_header ->
  expected_hashes:string list ->
  Octra_consensus.C_driver.bundle_response_record ->
  (accepted, string) result