(* SPDX-License-Identifier: BSD-3-Clause *)
(* Copyright (c) 2023-2026 Octra Labs <dev@octra.org> *)

module Ledger = Octra_core.Ledger
module Transaction = Octra_core.Transaction
module Store_irmin = Octra_core.Store_irmin
module Store_chaindata = Octra_core.Store_chaindata
module Tree = Octra_core.Tree
module Wallet = Octra_core.Crypto.Wallet

type runtime = {
  signing : unit -> Octra_core.Tx_signature.t;
  swarm_ref : Octra_net.P2p_swarm.t option ref;
  duty : unit -> (Duty_rules.t, string) result;
  pin_duty : epoch:int64 -> Octra_core.Validator_registry.ready_payload -> (unit -> bool, string) result;
  reward_state : unit -> (Reward_pool.parent option, string) result;
  proof_mode : int64 option -> (Octra_core.Rule_graph.mode, string) result;
  check_ingress : Octra_core.Tx_envelope.ingress;
  queue_head : unit -> int64 option;
  preverify_admit : Transaction.t -> (unit, string) result;
  save_drops : Octra_core.Tx_staging.drop_record list -> unit;
  find_drop : string -> Octra_core.Tx_drop.row option;
  drops_by_addr :
    string ->
    limit:int ->
    offset:int ->
    Octra_core.Tx_drop.row list;
}

val run_s :
  'a Lwt.t ->
  'a

val notify_staging_update :
  ?total_txs:int ->
  ?total_ou:Z.t ->
  ?max_ou:Z.t ->
  unit ->
  unit

val sweep_low_fee_stealth :
  ?at:Octra_core.Tx_envelope.entry ->
  unit ->
  int

val prepare_tx : Ledger.t -> Transaction.t -> (Transaction.t, string * string) result

val check_ingress : Octra_core.Rule_graph.t -> head:(unit -> int option) -> Octra_core.Tx_envelope.ingress

val add_tx_to_staging :
  ?relay:bool ->
  ?bft_mode:bool ->
  runtime ->
  Ledger.t ->
  Transaction.t ->
  (string, string) result

type guard = (unit -> (string, string) result) -> (string, string) result

val stage_tx : ?frame:Opening_frame.t -> ?opening:Octra_core.Fee_state.block -> ?fees:Octra_core.Fee_opening.t -> ?relay:bool -> ?bft_mode:bool ->
  ?guard:guard ->
  runtime -> Ledger.t -> Transaction.t -> (string, string) result Lwt.t

val stage_pinned : ?frame:Opening_frame.t -> ?opening:Octra_core.Fee_state.block -> ?fees:Octra_core.Fee_opening.t -> ?relay:bool -> ?bft_mode:bool ->
  ?guard:guard ->
  runtime -> Ledger.t -> Transaction.t -> (string * Tx_view.price option, string) result Lwt.t

val expire_duty : ?sender:string -> runtime -> unit -> unit

val owed : ?opening:Octra_core.Fee_state.block -> ?fees:Octra_core.Fee_opening.t -> runtime -> Ledger.t -> Transaction.t ->
  Tx_view.price Lwt.t

val max_timestamp_drift :
  float

val program_intake : ?accounts:(string -> (Z.t * int) option) -> ?now:(unit -> float) -> ?rpc:bool -> ?available:(unit -> bool) -> mode:(unit -> Consensus_mode.t) -> window:(unit -> int) ->
  opening:(unit -> Octra_core.Fee_state.block option) -> head:(unit -> Octra_core.Head_record.t option) ->
  rules:Octra_core.Rule_graph.t -> fees:Octra_core.Fee_opening.t option ->
  saved:(Octra_core.Tx_staging.drop_record list -> unit) -> Store_irmin.t -> Submit_rpc.program option

val program_pool : rpc:bool -> route:Submit_relay.route -> runtime -> opening:(unit -> Octra_core.Fee_state.block option) ->
  rules:Octra_core.Rule_graph.t -> fees:Octra_core.Fee_opening.t option -> ledger:Ledger.t -> Store_irmin.t -> P2p_tx_handler.orders option

val validate_and_submit_tx :
  ?frame:Opening_frame.t ->
  ?opening:Octra_core.Fee_state.block ->
  ?fees:Octra_core.Fee_opening.t ->
  ?now:(unit -> float) ->
  ?route:Submit_relay.route ->
  runtime ->
  Ledger.t ->
  Transaction.t ->
  (string, string * string) result Lwt.t

val submit_pinned :
  ?frame:Opening_frame.t ->
  ?opening:Octra_core.Fee_state.block ->
  ?fees:Octra_core.Fee_opening.t ->
  ?now:(unit -> float) ->
  ?route:Submit_relay.route ->
  runtime ->
  Ledger.t ->
  Submit_rpc.accept

val list_saved_epochs :
  Store_chaindata.t ->
  int list

val program_submit : route:Submit_relay.route -> announce:(string -> unit) -> P2p_tx_handler.orders -> Submit_rpc.program

val start :
  runtime ->
  route:Submit_relay.route ->
  orders:P2p_tx_handler.orders option ->
  snapshot:Snapshot_authority.t ->
  opening_frame:(unit -> Opening_frame.t option) ->
  port:int ->
  grpc:Grpc_config.setting ->
  data_dir:string ->
  store:Store_irmin.t ->
  ledger:Ledger.t ->
  tree_ref:Tree.t ref ->
  wallet:Wallet.t ->
  chain_id:string ->
  consensus_config_hash_ref:string ref ->
  consensus_validator_set_ref:Octra_consensus.C_types.validator_set ref ->
  scheduled_validator_set_ref:Octra_consensus.C_config.scheduled option ref ->
  current_epoch:int ref ->
  total_tx_count:int ref ->
  validator_view_sk:string ->
  validator_view_pub:string ->
  program_trust:Octra_vm.Program_trust.t ->
  migration_checks:Octra_core.Pvac_migration_check.t ->
  rules:Octra_core.Rule_graph.t ->
  chaindata:Store_chaindata.t ->
  consensus_driver_ref:Octra_consensus.C_driver.t option ref ->
  epoch_visibility:Epoch_visibility.t ->
  resource_compute:Resource_compute_service.t ->
  wallet_duty:(unit -> Ready_actor.activity option) ->
  validator_enrollment:(unit ->
    (Status_read_rpc.enrollment_snapshot, string) result) ->
  unit Lwt.t

val start_task :
  runtime ->
  route:Submit_relay.route ->
  orders:P2p_tx_handler.orders option ->
  snapshot:Snapshot_authority.t ->
  opening_frame:(unit -> Opening_frame.t option) ->
  port:int ->
  grpc:Grpc_config.setting ->
  data_dir:string ->
  store:Store_irmin.t ->
  ledger:Ledger.t ->
  tree_ref:Tree.t ref ->
  wallet:Wallet.t ->
  chain_id:string ->
  consensus_config_hash_ref:string ref ->
  consensus_validator_set_ref:Octra_consensus.C_types.validator_set ref ->
  scheduled_validator_set_ref:Octra_consensus.C_config.scheduled option ref ->
  current_epoch:int ref ->
  total_tx_count:int ref ->
  validator_view_sk:string ->
  validator_view_pub:string ->
  program_trust:Octra_vm.Program_trust.t ->
  migration_checks:Octra_core.Pvac_migration_check.t ->
  rules:Octra_core.Rule_graph.t ->
  chaindata:Store_chaindata.t ->
  consensus_driver_ref:Octra_consensus.C_driver.t option ref ->
  epoch_visibility:Epoch_visibility.t ->
  resource_compute:Resource_compute_service.t ->
  wallet_duty:(unit -> Ready_actor.activity option) ->
  validator_enrollment:(unit ->
    (Status_read_rpc.enrollment_snapshot, string) result) ->
  unit ->
  unit Lwt.t