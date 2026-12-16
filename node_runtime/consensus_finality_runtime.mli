(* SPDX-License-Identifier: BSD-3-Clause *)
(* Copyright (c) 2023-2026 Octra Labs <dev@octra.org> *)

type replay_deps = {
  committed_head_epoch : unit -> int;
  catchup_active : unit -> bool;
  quarantine_active : unit -> bool;
  finality : Consensus_finality_state.callbacks;
  read_local_root_raw : unit -> string Lwt.t;
}

type deps = {
  apply : Consensus_finalized_apply.node_deps;
  replay : replay_deps;
}

type node_deps = {
  finish_applied : Octra_consensus.C_types.finalize -> bool;
  check_finality : Octra_consensus.C_types.finalize -> unit;
  write_finality : Octra_consensus.C_types.finalize -> unit;
  persist_finality_certificate :
    validator_set:Octra_consensus.C_types.validator_set ->
    Octra_consensus.C_types.finalize ->
    Octra_consensus.C_types.finalize;
  persist_finality_bundle :
    Octra_consensus.C_types.finalize ->
    Consensus_finality_journal.bundle ->
    unit;
  chaos_after_finality_log : unit -> unit;
  cached_body :
    Octra_consensus.C_types.epoch_header ->
    (string list * Octra_core.Transaction.request list * string list) option;
  checked_body :
    rules:Octra_core.Rule_graph.t option ->
    Octra_consensus.C_types.epoch_header ->
    (string list * Octra_core.Transaction.request list * string list) option;
  wait_bundle : Octra_consensus.C_types.epoch_header -> unit Lwt.t;
  header_has_empty_bundle : Octra_consensus.C_types.epoch_header -> bool;
  store_empty_bundle : Octra_consensus.C_types.epoch_header -> unit;
  driver : unit -> Octra_consensus.C_driver.t option;
  set_proposal : Octra_core.Transaction.request list -> string list -> unit;
  store_proposal_bundle :
    proposal_id:string ->
    tx_hashes:string list ->
    txs:Octra_core.Transaction.request list ->
    receipts_json:string list ->
    unit;
  deactivate_gap : unit -> unit;
  set_consensus_finalized : bool -> unit;
  current_epoch : unit -> int;
  committed_head_epoch : unit -> int;
  sleep : float -> unit Lwt.t;
  read_pre_finalize_root : unit -> string option;
  read_commit_root : unit -> string option Lwt.t;
  read_local_root_raw : unit -> string Lwt.t;
  commit_finality_journal : unit -> unit;
  remove_pending_finalized : epoch:int -> unit;
  set_state_attested : head:int -> root:string -> unit;
  apply_timeout_seconds : float;
  stall_timeout_seconds : float;
  defer_apply : epoch:int -> reason:string -> unit;
  recover_apply : epoch:int -> reason:string -> unit;
  bundle_wait_expired : epoch_id:int64 -> unit;
  require_sync : Sync_need.t -> unit;
  fatal_exit : unit -> unit;
  catchup_active : unit -> bool;
  quarantine_active : unit -> bool;
  finality : Consensus_finality_state.callbacks;
}

type node_runtime = {
  committed_epoch_root_raw : int -> string option;
  data_dir : string;
  bundles : Consensus_bundle_cache.node_runtime;
  driver_ref : Octra_consensus.C_driver.t option ref;
  proposal_state : Consensus_proposal_state.t;
  catchup_queue : Consensus_catchup_queue.t;
  consensus_finalized : bool ref;
  current_epoch : int ref;
  committed_head_epoch : unit -> int;
  sleep : float -> unit Lwt.t;
  read_pre_finalize_root : unit -> string option;
  read_commit_root : unit -> string option Lwt.t;
  read_local_root_raw : unit -> string Lwt.t;
  apply_timeout_seconds : float;
  stall_timeout_seconds : float;
  require_sync : Sync_need.t -> unit;
  fatal_exit : unit -> unit;
  catchup_active : bool ref;
  runtime_state : Consensus_runtime_state.t;
  set_state_attested : head:int -> root:string -> unit;
  finality : Consensus_finality_state.callbacks;
}

type t = {
  apply_finalized :
    validator_set:Octra_consensus.C_types.validator_set ->
    Octra_consensus.C_types.finalize ->
    unit Lwt.t;
  drain_pending : unit -> unit Lwt.t;
  replay_stashed_while_safe : source:string -> unit Lwt.t;
}

val create : deps -> t

val create_node :
  ?rules:Octra_core.Rule_graph.t ->
  ?head:(unit -> Octra_core.Head_manifest.t option) ->
  ?before_apply:(Octra_consensus.C_types.validator_set ->
    Octra_consensus.C_types.finalize -> unit Lwt.t) -> node_deps -> t

val node_deps_of_runtime : ?rules:Octra_core.Rule_graph.t -> node_runtime -> node_deps

val create_node_runtime :
  rules:Octra_core.Rule_graph.t ->
  ?before_apply:(Octra_consensus.C_types.validator_set ->
    Octra_consensus.C_types.finalize -> unit Lwt.t) -> node_runtime -> t