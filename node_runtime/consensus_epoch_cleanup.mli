(* SPDX-License-Identifier: BSD-3-Clause *)
(* Copyright (c) 2023-2026 Octra Labs <dev@octra.org> *)

type deps = {
  trace : string -> unit;
  log_deferred : int -> unit;
  log_expired : int -> unit;
  log_broadcast : Consensus_epoch_apply_broadcast.log_view -> peers:int -> unit;
  set_last_epoch_time : float -> unit;
  reset_tree : epoch_id:int -> parent_commit:string -> unit;
  remove_processed : string list -> unit;
  clear_deferred : unit -> int;
  reset_private_counters : unit -> unit;
  expire_old : unit -> Octra_core.Tx_staging.drop_record list;
  save_drops : Octra_core.Tx_staging.drop_record list -> unit;
  cleanup_dropped : unit -> unit;
  sweep_low_fee : unit -> unit;
  retain_live_preverify : unit -> unit;
  prune_preverify : unit -> unit;
  notify_staging_update : unit -> unit;
  peer_count : unit -> int;
  broadcast : Consensus_epoch_apply_broadcast.message -> unit Lwt.t;
}

type ctx = {
  now : float;
  epoch_id : int;
  parent_commit : string;
  post_consensus_root : string;
  confirmed_count : int;
  producer : string;
  processed_hashes : string list;
  txs_serialized : string list;
}

type node_refs

val refs :
  last_epoch_time:float ref ->
  tree:Octra_core.Tree.t ref ->
  deferred_stealth_txs:Octra_core.Transaction.t list ref ->
  stealth_in_epoch_counter:int ref ->
  stealth_defer_count:(string, int) Hashtbl.t ->
  fhe_in_epoch_counter:int ref ->
  swarm_opt:Octra_net.P2p_swarm.t option ref ->
  save_drops:(Octra_core.Tx_staging.drop_record list -> unit) ->
  confirmed_nonce:(string -> int option) ->
  node_refs

val run : deps -> ctx -> unit Lwt.t

val run_node : ?rules:Octra_core.Rule_graph.t -> node_refs -> ctx -> unit Lwt.t