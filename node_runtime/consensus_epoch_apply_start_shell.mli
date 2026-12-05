(* SPDX-License-Identifier: BSD-3-Clause *)
(* Copyright (c) 2023-2026 Octra Labs <dev@octra.org> *)

type deps = {
  source : Consensus_epoch_apply_source.node_deps;
  preflight : Consensus_epoch_apply_preflight.effects;
  epoch_env : Consensus_epoch_apply_env.node_env;
  now : unit -> float;
  staging_size : unit -> int;
  clear_spent_nonces : unit -> unit;
  log_processing :
    epoch_id:int ->
    tx_count:int ->
    deferred:int ->
    elapsed:float ->
    unit;
}

type request = {
  epoch_id : int;
  override_ordered_txs : Octra_core.Transaction.t list option;
  override_receipts_json : string list option;
  consensus_mode : bool;
  elapsed : float;
}

type result = {
  ordered_txs : Octra_core.Transaction.t list;
  epoch_receipts_json : string list;
  preverify_receipts_json : string list;
  epoch_rejections : Octra_core.Tx_outcome.rejection list;
  epoch_start : float;
  pending_tx_saves : Octra_core.Transaction.request list ref;
  confirmed_fees : Z.t ref;
  paid_fees : Z.t list ref;
  processed_hashes : string list ref;
  pre_state_hash : string;
  pre_consensus_root : string;
  epoch_env : Consensus_epoch_apply_env.node_env;
}

val run : deps -> request -> result Lwt.t