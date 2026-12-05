(* SPDX-License-Identifier: BSD-3-Clause *)
(* Copyright (c) 2023-2026 Octra Labs <dev@octra.org> *)

module Env = Consensus_epoch_apply_env
module Finalize = Consensus_epoch_apply_finalize
module Footer = Consensus_epoch_apply_footer
module Post = Consensus_epoch_apply_post
module Proposer = Consensus_epoch_apply_proposer
module Transaction = Octra_core.Transaction

type deps = {
  current_epoch : unit -> int;
  validator_pubkeys : Env.node_env -> (string * string) list;
  validator_context : (string * string) list -> Footer.validator_context;
  proposer : Proposer.runtime_request -> Proposer.runtime_result;
  reward :
    consensus_mode:bool ->
    epoch_id:int ->
    proposer_addr:string ->
    validator_pubkeys:(string * string) list ->
    (Consensus_reward_attribution.t, string) result;
  trace : unit -> Footer.trace;
  emit_replay_proposer :
    Footer.trace ->
    epoch_id:int ->
    proposer_source:string ->
    proposer:string ->
    validators_sha:string ->
    unit;
  finalize : Finalize.input -> Finalize.result Lwt.t;
  post : Post.node_input -> Post.result Lwt.t;
  after_post : chain_id:string -> applied_epoch:int -> unit Lwt.t;
}

type request = {
  now : float;
  consensus_mode : bool;
  override_proposer_info : Octra_core.Epochlog.proposer_info option;
  override_reward : Consensus_reward_attribution.t option;
  voting_set : (int * Octra_consensus.C_types.validator_set) option;
  epoch_env : Env.node_env;
  tree_ref : Octra_core.Tree.t ref;
  epoch_start : float;
  validator_addr : string;
  ready_state_root_at : int -> string option Lwt.t;
  ready_max_lag : int;
  pending_tx_saves : Transaction.request list ref;
  confirmed_fees : Z.t ref;
  paid_fees : Z.t list ref;
  processed_hashes : string list ref;
  pre_state_hash : string;
  pre_consensus_root : string;
  epoch_receipts_json : string list;
  ordered_txs_count : int;
  deferred_stealth_txs : Transaction.t list ref;
  producer : string;
  short : string -> string;
}

type result = {
  proposer_source : string;
  proposer_addr : string;
  post : Post.result;
}

type node_deps = {
  data_dir : string;
  store : Octra_core.Store_irmin.t;
  ledger : Octra_core.Ledger.t;
  chaindata : Octra_core.Store_chaindata.t;
  save_drops : Octra_core.Tx_staging.drop_record list -> unit;
  finality_state : Consensus_finality_state.t;
  current_epoch : int ref;
  last_epoch_time : float ref;
  tree : Octra_core.Tree.t ref;
  stealth_in_epoch_counter : int ref;
  stealth_defer_count : (string, int) Hashtbl.t;
  fhe_in_epoch_counter : int ref;
  swarm_opt : Octra_net.P2p_swarm.t option ref;
  get_meta : string -> string option;
  env : string -> string option;
  hash : string -> string -> string;
  raw_to_hex : string -> string;
  stdout : string -> unit;
  log_epoch : string -> unit;
  fatal_epoch : string -> unit;
  short : string -> string;
  require_sync : Sync_need.t -> unit;
  exit : unit -> unit;
  set_profile : string -> unit;
}

val voting_pubkeys :
  epoch_id:int ->
  (int * Octra_consensus.C_types.validator_set) option ->
  (string * string) list

val cutover :
  Octra_core.Rule_graph.t option ->
  switch:(int -> unit Lwt.t) ->
  chain_id:string ->
  applied_epoch:int ->
  unit Lwt.t

val switch_profile :
  Octra_core.Rule_graph.t option ->
  swarm:Octra_net.P2p_swarm.t option ->
  chain_id:string ->
  epoch:int ->
  env:(string -> string option) ->
  (string, string) Stdlib.result Lwt.t

val finalized_reward :
  ?rules:Octra_core.Rule_graph.t -> Consensus_finality_state.t ->
  chain_id:string -> consensus_mode:bool -> epoch_id:int -> proposer_addr:string ->
  validator_pubkeys:(string * string) list -> (Consensus_reward_attribution.t, string) Stdlib.result

val run : ?rules:Octra_core.Rule_graph.t -> deps -> request -> result Lwt.t
val run_node : ?rules:Octra_core.Rule_graph.t -> ?closing:Octra_core.Epoch_exec.closing -> node_deps -> request -> result Lwt.t