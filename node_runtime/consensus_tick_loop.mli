(* SPDX-License-Identifier: BSD-3-Clause *)
(* Copyright (c) 2023-2026 Octra Labs <dev@octra.org> *)

type deps = {
  now : unit -> float;
  last_epoch_time : unit -> float;
  current_epoch : unit -> int;
  consensus_finalized : unit -> bool;
  find_finalized : int -> Octra_consensus.C_types.finalize option;
  has_body : Octra_consensus.C_types.epoch_header -> bool;
  header_has_empty_bundle : Octra_consensus.C_types.epoch_header -> bool;
  store_empty_bundle_for_header : Octra_consensus.C_types.epoch_header -> unit;
  queue_missing_bundle : target_epoch:int64 -> reason:string -> unit;
  warn : string -> unit;
  info : string -> unit;
  clear_finalized : unit -> unit;
  apply :
    finalize:Octra_consensus.C_types.finalize option ->
    now:float ->
    elapsed:float ->
    unit Lwt.t;
  sleep : float -> unit Lwt.t;
}

type node_runtime = {
  now : unit -> float;
  last_epoch_time : float ref;
  current_epoch : int ref;
  consensus_finalized : bool ref;
  finality : Consensus_finality_state.callbacks;
  bundle : Consensus_bundle_cache.node_runtime;
  queue_missing_bundle : target_epoch:int64 -> reason:string -> unit;
  warn : string -> unit;
  info : string -> unit;
  apply :
    finalize:Octra_consensus.C_types.finalize option ->
    now:float ->
    elapsed:float ->
    unit Lwt.t;
  sleep : float -> unit Lwt.t;
}

val step :
  deps ->
  consensus_mode:bool ->
  float Lwt.t

val run :
  deps ->
  consensus_mode:bool ->
  unit Lwt.t

val node_deps :
  node_runtime ->
  deps

val run_node :
  node_runtime ->
  consensus_mode:bool ->
  unit Lwt.t