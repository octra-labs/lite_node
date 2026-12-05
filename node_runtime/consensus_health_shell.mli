(* SPDX-License-Identifier: BSD-3-Clause *)
(* Copyright (c) 2023-2026 Octra Labs <dev@octra.org> *)

module C_driver = Octra_consensus.C_driver

type config = {
  state_attest_configured : int;
  snapshot_policy_threshold : int;
  soft_catchup_max_lag : int;
  quarantine_ahead_streak_threshold : int;
  quarantine_ahead_grace_epochs : int;
  quarantine_ahead_drift_tolerance : int;
}

type deps = {
  normalize_next_epoch_for_head : source:string -> unit;
  committed_head_epoch : unit -> int;
  head_time : int -> float option;
  time_for : epoch_id:int64 -> Octra_consensus.Epoch_time.rule;
  now : unit -> float;
  root_weights : epoch_id:int64 -> C_driver.root_weights option;
  current_epoch : unit -> int;
  catchup_next_target : unit -> int64 option;
  attested_head : int -> bool;
  clear_state_attested : unit -> unit;
  catchup_active : unit -> bool;
  set_state_attested : head:int -> root:string -> unit;
  clear_quarantine : string -> unit;
  mark_quarantine : string -> unit;
  query_epoch_root :
    epoch_id:int64 ->
    timeout_seconds:float ->
    C_driver.epoch_root_response_record list Lwt.t;
  root_consensus_quorum :
    epoch_id:int64 ->
    root:string ->
    C_driver.epoch_root_response_record list ->
    bool;
  read_local_root_raw : unit -> string Lwt.t;
  committed_epoch_root_raw : int -> string option;
  peer_snapshot : unit -> string;
  drain_pending_finalized : unit -> unit Lwt.t;
  wake_ready : unit -> unit Lwt.t;
  require_sync : Sync_need.t -> unit;
  run_catchup_to_target :
    target_epoch:int64 ->
    reason:string ->
    unit Lwt.t;
  quarantine_active : unit -> bool;
  quarantine_reason : unit -> string;
  ahead_streak : unit -> int;
  incr_ahead_streak : unit -> unit;
  reset_ahead_streak : unit -> unit;
}

type fork_repair_deps = {
  committed_head_epoch : unit -> int;
  rewind_allowed : target:int -> head:int -> bool;
  target_matches : target:int -> root:string -> bool;
  empty_after : target:int -> head:int -> bool;
  finality_target_ready : target:int -> root:string -> (unit, string) result;
  stage_empty : target:int -> root:string -> Octra_core.Fork_head_repair.result Lwt.t;
  mark_quarantine : string -> unit;
  stop : string -> unit;
}

val repair_empty_fork :
  fork_repair_deps ->
  target_epoch:int64 ->
  target_root:string ->
  required:int ->
  current_root_quorum:bool ->
  bool Lwt.t

val run :
  ?stale_retries:int ->
  ?repair:(
    target_epoch:int64 ->
    target_root:string ->
    required:int ->
    current_root_quorum:bool ->
    bool Lwt.t) ->
  ?http_target:(unit -> int64 option Lwt.t) ->
  config ->
  deps ->
  unit Lwt.t