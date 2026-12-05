(* SPDX-License-Identifier: BSD-3-Clause *)
(* Copyright (c) 2023-2026 Octra Labs <dev@octra.org> *)

module Wallet = Octra_core.Crypto.Wallet
module Ledger = Octra_core.Ledger
module Store_irmin = Octra_core.Store_irmin
module Store_chaindata = Octra_core.Store_chaindata
module Tree = Octra_core.Tree

type deps = {
  signing : unit -> Octra_core.Tx_signature.t;
  accept : Submit_rpc.accept;
  required : Octra_core.Transaction.t -> Tx_view.price Lwt.t;
  program : Submit_rpc.program option;
  notify_staging_update : unit -> unit;
  bft_mode : unit -> bool;
  account_path_profile_enabled : bool;
  swarm : unit -> Octra_net.P2p_swarm.t option;
  find_drop : string -> Octra_core.Tx_drop.row option;
  drops_by_addr :
    string ->
    limit:int ->
    offset:int ->
    Octra_core.Tx_drop.row list;
  wallet_duty : unit -> Ready_actor.activity option;
  validator_enrollment :
    unit ->
    (Status_read_rpc.enrollment_snapshot, string) result;
}

type config = {
  opening_fees : unit -> Octra_core.Fee_state.block option;
  snapshot : Snapshot_authority.t;
  port : int;
  grpc : Grpc_config.setting;
  data_dir : string;
  store : Store_irmin.t;
  ledger : Ledger.t;
  tree_ref : Tree.t ref;
  wallet : Wallet.t;
  chain_id : string;
  consensus_config_hash_ref : string ref;
  consensus_validator_set_ref : Octra_consensus.C_types.validator_set ref;
  scheduled_validator_set_ref : Octra_consensus.C_config.scheduled option ref;
  current_epoch : int ref;
  total_tx_count : int ref;
  validator_view_sk : string;
  validator_view_pub : string;
  program_trust : Octra_vm.Program_trust.t;
  migration_checks : Octra_core.Pvac_migration_check.t;
  rules : Octra_core.Rule_graph.t;
  chaindata : Store_chaindata.t;
  consensus_driver_ref : Octra_consensus.C_driver.t option ref;
  epoch_visibility : Epoch_visibility.t;
  resource_compute : Resource_compute_service.t;
  deps : deps;
}

val migration_policy :
  Octra_core.Rule_graph.t -> epoch:int ->
  ((Octra_core.Rule_graph.mode * Octra_core.Rule_graph.mode * Octra_core.Rule_graph.mode *
    Octra_core.Rule_graph.mode * Octra_core.Rule_graph.mode), Octra_core.Rule_graph.fault) result

val run_s :
  'a Lwt.t ->
  'a

val start :
  config ->
  unit Lwt.t