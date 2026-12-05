(* SPDX-License-Identifier: BSD-3-Clause *)
(* Copyright (c) 2023-2026 Octra Labs <dev@octra.org> *)

type rpc_result = (Yojson.Safe.t, Octra_core.Rpc.rpc_error) result Lwt.t

type enrollment_snapshot = {
  head_epoch : int;
  head_proposal_id : string option;
  recent : (int64 * string) list;
  state_root : string;
  chain_id : string;
  config_hash : string;
  entry : Octra_core.Validator_entry.entry option;
  duty : Octra_core.Set_fold.receipt option;
  sets : string option * string option;
}

type read_ctx = {
  signing : unit -> Octra_core.Tx_signature.t;
  rules : Octra_core.Rule_graph.t;
  data_dir : string;
  ledger : Octra_core.Ledger.t;
  store : Octra_core.Store_irmin.t;
  chaindata : Octra_core.Store_chaindata.t;
  tree_ref : Octra_core.Tree.t ref;
  validator_address : string;
  validator_pubkey : string;
  validator_priv_b64 : string;
  chain_id : string;
  program_trust_hash : string option;
  profile : Consensus_profile.peer_profile option;
  runtime_profile_hash : string option;
  validator_view_pub : string;
  validator_set_ref : Octra_consensus.C_types.validator_set ref;
  scheduled_validator_set_ref : Octra_consensus.C_config.scheduled option ref;
  current_epoch : int ref;
  total_tx_count : int ref;
  supply : Supply_read.reader;
  swarm : unit -> Octra_net.P2p_swarm.t option;
  driver_ref : Octra_consensus.C_driver.t option ref;
  validator_enrollment : unit -> (enrollment_snapshot, string) result;
}

type 'handler dispatch_adapters = {
  node_read : (tree_ref:Octra_core.Tree.t ref -> validator:string -> wallet_duty:Ready_actor.activity option -> rpc_result) -> 'handler;
  status_read : (Yojson.Safe.t -> read_ctx -> rpc_result) -> 'handler;
}

val signer :
  chain_id:string ->
  validator_addr:string ->
  validator_pubkey:string ->
  validator_priv_b64:string ->
  config_hash:string ->
  Light_rpc.signer

val node_version :
  unit ->
  rpc_result

val runtime_version :
  signing:Octra_core.Tx_signature.t ->
  profile:Consensus_profile.peer_profile option ->
  chain_id:string ->
  epoch:int ->
  validator_address:string ->
  program_trust_hash:string option ->
  runtime_profile_hash:string option ->
  validator_set_ref:Octra_consensus.C_types.validator_set ref ->
  scheduled_validator_set_ref:Octra_consensus.C_config.scheduled option ref ->
  rpc_result

val validator_view_pubkey :
  validator_view_pub:string ->
  validator_address:string ->
  rpc_result

val epoch_tags :
  Octra_core.Store_irmin.t ->
  rpc_result

val signed_root :
  Light_rpc.signer ->
  Octra_core.Head_manifest.t option ->
  rpc_result

val validator_set_proof :
  chain_id:string ->
  program_trust_hash:string option ->
  runtime_profile_hash:string option ->
  validator_set_ref:Octra_consensus.C_types.validator_set ref ->
  scheduled_validator_set_ref:Octra_consensus.C_config.scheduled option ref ->
  rpc_result

val head_proposal_id :
  source:(Consensus_parent_commit.source, string) result ->
  chain_id:string ->
  head:Octra_core.Head_manifest.t ->
  (string, string) result

val pin_duty :
  source:(Consensus_parent_commit.source, string) result -> chain_id:string ->
  head:(unit -> Octra_core.Head_manifest.t option) ->
  history:(Octra_core.Head_manifest.t -> (Octra_core.Set_fold.t, string) result) ->
  epoch:int64 -> Octra_core.Validator_registry.ready_payload -> (unit -> bool, string) result

val duty_state :
  store:Octra_core.Store_irmin.t ->
  head:Octra_core.Head_manifest.t ->
  (Octra_core.Set_fold.t, string) result Lwt.t

val load_validator_enrollment :
  store:Octra_core.Store_irmin.t ->
  head:Octra_core.Head_manifest.t option ->
  validator_address:string ->
  chain_id:string ->
  config_hash:string ->
  automatic:bool ->
  (enrollment_snapshot, string) result Lwt.t

val validator_enrollment :
  rules:Octra_core.Rule_graph.t option ->
  snapshot:(enrollment_snapshot, string) result ->
  validator_address:string ->
  validator_pubkey:string ->
  rpc_result

val local_control :
  data_dir:string ->
  snapshot:enrollment_snapshot ->
  address:string ->
  pubkey:string ->
  Yojson.Safe.t

val consensus_peer_states :
  swarm:Octra_net.P2p_swarm.t option ->
  driver_ref:Octra_consensus.C_driver.t option ref ->
  rpc_result

val node_status :
  tree_ref:Octra_core.Tree.t ref ->
  validator:string ->
  wallet_duty:Ready_actor.activity option ->
  rpc_result

type sync_target

val sync_reader : unit -> unit

val sync_head_read :
  chain_id:string ->
  data_dir:string ->
  chaindata:Octra_core.Store_chaindata.t ->
  epoch_id:int64 ->
  unit ->
  (Octra_core.Head_manifest.t * Octra_consensus.C_types.validator_set * float, string) result Lwt.t

val sync_head_data :
  chain_id:string ->
  data_dir:string ->
  base_dir:string ->
  hint:(int * int) option ->
  unit ->
  (Octra_core.Head_manifest.t * Octra_consensus.C_types.validator_set * float, string) result

val create_sync_target :
  chain_id:string ->
  data_dir:string ->
  chaindata:Octra_core.Store_chaindata.t ->
  driver_ref:Octra_consensus.C_driver.t option ref ->
  sync_target

val sync_target : sync_target -> rpc_result
val start_sync_target : sync_target -> unit
val sync_snapshot : sync_target -> rpc_result
val close_sync_target : sync_target -> bool Lwt.t

val node_stats :
  ledger:Octra_core.Ledger.t ->
  chaindata:Octra_core.Store_chaindata.t ->
  current_epoch:int ->
  total_confirmed:int ->
  supply:Supply_read.reader ->
  rpc_result

val node_version_params :
  Yojson.Safe.t ->
  read_ctx ->
  rpc_result

val runtime_version_params :
  Yojson.Safe.t ->
  read_ctx ->
  rpc_result

val validator_view_pubkey_params :
  Yojson.Safe.t ->
  read_ctx ->
  rpc_result

val epoch_tags_params :
  Yojson.Safe.t ->
  read_ctx ->
  rpc_result

val signed_root_params :
  Yojson.Safe.t ->
  read_ctx ->
  rpc_result

val account_proof_params :
  Yojson.Safe.t ->
  read_ctx ->
  rpc_result

val validator_set_proof_params :
  Yojson.Safe.t ->
  read_ctx ->
  rpc_result

val validator_enrollment_params :
  Yojson.Safe.t ->
  read_ctx ->
  rpc_result

val epoch_proof_params :
  Yojson.Safe.t ->
  read_ctx ->
  rpc_result

val tx_inclusion_proof_params :
  Yojson.Safe.t ->
  read_ctx ->
  rpc_result

val consensus_peer_states_params :
  Yojson.Safe.t ->
  read_ctx ->
  rpc_result

val node_stats_params :
  Yojson.Safe.t ->
  read_ctx ->
  rpc_result

val node_metrics_params :
  Yojson.Safe.t ->
  read_ctx ->
  rpc_result

val core_dispatch :
  'handler dispatch_adapters ->
  'handler Rpc_dispatch.route list

val proof_dispatch :
  'handler dispatch_adapters ->
  'handler Rpc_dispatch.route list

val dispatch :
  'handler dispatch_adapters ->
  'handler Rpc_dispatch.route list