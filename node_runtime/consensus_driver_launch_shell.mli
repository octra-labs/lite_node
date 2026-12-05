(* SPDX-License-Identifier: BSD-3-Clause *)
(* Copyright (c) 2023-2026 Octra Labs <dev@octra.org> *)

type runtime = {
  driver_config : Consensus_driver_wiring.node_driver_config_runtime;
  stake_set : Octra_consensus.C_types.validator_set;
  validator_set : Octra_consensus.C_types.validator_set;
  swarm : Octra_net.P2p_swarm.t;
  activate_validator_set :
    Octra_consensus.C_types.validator_set ->
    string ->
    unit Lwt.t;
  activate_validator_set_relief :
    Octra_consensus.C_types.validator_set ->
    string ->
    unit Lwt.t;
  finality_proof_needed : bool;
  check_finality_proof :
    Octra_consensus.C_types.validator_set ->
    Octra_consensus.C_types.finalize ->
    (unit, string) result;
  on_finality_proof :
    Octra_consensus.C_types.validator_set ->
    Octra_consensus.C_types.finalize ->
    bool Lwt.t;
  driver_ref : Octra_consensus.C_driver.t option ref;
  on_driver : Octra_consensus.C_driver.t -> unit;
  data_dir : string;
  start_height : int64;
  sleep : float -> unit Lwt.t;
  health : Consensus_health_wiring.node_driver_health_runtime;
  pending : Consensus_pending_commit_recovery.node_driver_runtime;
  recovery_pending : unit -> bool;
  replay_pending : unit -> unit;
  poll_interval : float;
  pending_delay : float;
  role_label : string;
}

type health_runtime_input = {
  validator_set : Octra_consensus.C_types.validator_set;
  sleep : float -> unit Lwt.t;
  replay_stashed : source:string -> unit Lwt.t;
  health : Consensus_health_wiring.node_driver_health_runtime;
  pending : Consensus_pending_commit_recovery.node_driver_runtime;
  recovery_pending : unit -> bool;
  replay_pending : unit -> unit;
  poll_interval : float;
  pending_delay : float;
  role_label : string;
}

val recover_before_start :
  recover_pending:(unit -> bool Lwt.t) ->
  replay_stashed:(source:string -> unit Lwt.t) ->
  replay_pending:(unit -> unit) ->
  recovery_pending:(unit -> bool) ->
  bool Lwt.t

val health_runtime :
  health_runtime_input ->
  Consensus_health_wiring.node_consensus_driver_runtime

val health_runtime_of_node :
  runtime ->
  Consensus_health_wiring.node_consensus_driver_runtime

type pending_error =
  | Store_unreadable of string
  | Record_invalid of string

type vote_plan =
  | Observe
  | Hold

val vote_plan :
  observer:bool ->
  bootstrap:bool ->
  vote_plan

val pending_vote_wires_of_entries :
  epoch_id:int64 ->
  Octra_core.Wal.pending_commit list ->
  (string list, pending_error) result

val pending_vote_wires :
  data_dir:string ->
  epoch_id:int64 ->
  (string list, pending_error) result

val prepare_votes :
  runtime ->
  Octra_consensus.C_driver.t ->
  bool

val create_driver :
  policy:Octra_consensus.C_quorum_policy.t ->
  ?opening_height:int64 ->
  ?opening_signer:Octra_consensus.C_opening_pipe.t ->
  ?time_for:(epoch_id:int64 -> Octra_consensus.Epoch_time.rule) ->
  ?resolve:(int64 -> (Octra_consensus.C_types.validator_set, string) result) ->
  ?set_epoch:int64 ->
  runtime ->
  Octra_consensus.C_driver.t

val publish :
  'a option ref ->
  ('a -> unit) ->
  'a ->
  unit

val run :
  policy:Octra_consensus.C_quorum_policy.t ->
  ?opening_height:int64 ->
  ?opening_signer:Octra_consensus.C_opening_pipe.t ->
  ?time_for:(epoch_id:int64 -> Octra_consensus.Epoch_time.rule) ->
  ?resolve:(int64 -> (Octra_consensus.C_types.validator_set, string) result) ->
  ?set_epoch:int64 ->
  runtime ->
  Octra_consensus.C_driver.t