(* SPDX-License-Identifier: BSD-3-Clause *)
(* Copyright (c) 2023-2026 Octra Labs <dev@octra.org> *)

module C_types = Octra_consensus.C_types
module C_driver = Octra_consensus.C_driver
module Bundle_fetch = Consensus_bundle_fetch

type deps = {
  check_finality : C_types.finalize -> unit;
  finish_applied : C_types.finalize -> bool;
  write_finality : C_types.finalize -> unit;
  persist_finality_certificate :
    validator_set:C_types.validator_set ->
    C_types.finalize ->
    C_types.finalize;
  store_proposer : C_types.finalize -> unit;
  persist_finality_bundle :
    C_types.finalize ->
    Consensus_finality_journal.bundle ->
    unit;
  chaos_after_finality_log : unit -> unit;
  cached_bundle_data :
    C_types.epoch_header ->
    (string list * Octra_core.Transaction.request list * string list) option;
  checked_bundle_data :
    rules:Octra_core.Rule_graph.t option ->
    C_types.epoch_header ->
    (string list * Octra_core.Transaction.request list * string list) option;
  check_bundle :
    ?rules:Octra_core.Rule_graph.t ->
    C_types.finalize ->
    Consensus_finality_journal.bundle ->
    (unit, string) result;
  header_has_empty_bundle : C_types.epoch_header -> bool;
  store_empty_bundle : C_types.epoch_header -> unit;
  query_bundle :
    C_types.epoch_header ->
    validate:(C_driver.bundle_response_record -> bool) ->
    C_driver.bundle_response_record option Lwt.t;
  store_accepted_bundle :
    proposal_id:string ->
    Bundle_fetch.certified ->
    unit;
  sleep : float -> unit Lwt.t;
  range_bundle : C_types.epoch_header -> timeout:float -> Bundle_fetch.certified option Lwt.t;
  bundle_wait_timeout_seconds : float;
  bundle_wait_expired : epoch_id:int64 -> unit;
  post_finalize : epoch_id:int64 -> proposed_root:string -> Consensus_post_finalize.result Lwt.t;
}

type node_deps = {
  check_finality : C_types.finalize -> unit;
  finish_applied : C_types.finalize -> bool;
  write_finality : C_types.finalize -> unit;
  persist_finality_certificate :
    validator_set:C_types.validator_set ->
    C_types.finalize ->
    C_types.finalize;
  store_proposer : C_types.finalize -> unit;
  persist_finality_bundle :
    C_types.finalize ->
    Consensus_finality_journal.bundle ->
    unit;
  chaos_after_finality_log : unit -> unit;
  cached_bundle_data :
    C_types.epoch_header ->
    (string list * Octra_core.Transaction.request list * string list) option;
  checked_bundle_data :
    rules:Octra_core.Rule_graph.t option ->
    C_types.epoch_header ->
    (string list * Octra_core.Transaction.request list * string list) option;
  wait_bundle : C_types.epoch_header -> unit Lwt.t;
  header_has_empty_bundle : C_types.epoch_header -> bool;
  store_empty_bundle : C_types.epoch_header -> unit;
  driver : unit -> C_driver.t option;
  set_proposal : Octra_core.Transaction.request list -> string list -> unit;
  store_proposal_bundle :
    proposal_id:string ->
    tx_hashes:string list ->
    txs:Octra_core.Transaction.request list ->
    receipts_json:string list ->
    unit;
  sleep : float -> unit Lwt.t;
  bundle_wait_timeout_seconds : float;
  bundle_wait_expired : epoch_id:int64 -> unit;
  post_finalize : epoch_id:int64 -> proposed_root:string -> Consensus_post_finalize.result Lwt.t;
}

val node_deps :
  ?rules:Octra_core.Rule_graph.t ->
  node_deps ->
  deps

val peer_body : ?rules:Octra_core.Rule_graph.t -> header:C_types.epoch_header ->
  C_driver.bundle_response_record -> (Consensus_finality_journal.bundle, string) result

val range_payload :
  ?rules:Octra_core.Rule_graph.t ->
  header:C_types.epoch_header -> C_driver.catchup_range_response_record ->
  Bundle_fetch.certified option

val run :
  ?rules:Octra_core.Rule_graph.t ->
  deps ->
  validator_set:C_types.validator_set ->
  C_types.finalize ->
  Consensus_post_finalize.result Lwt.t