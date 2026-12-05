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

let recover_before_start ~recover_pending ~replay_stashed ~replay_pending
    ~recovery_pending =
  let open Lwt.Syntax in
  let* () = replay_stashed ~source:"startup_finality" in
  if recovery_pending () then replay_pending ();
  if recovery_pending () then
    Lwt.return_false
  else
    recover_pending ()

let health_runtime (input : health_runtime_input) =
  let health = Consensus_health_wiring.node_driver_health_deps input.health in
  let pending =
    Consensus_pending_commit_recovery.node_driver_runtime input.pending in
  let pending_recovery driver =
    let open Lwt.Syntax in
    let* ready =
      recover_before_start
        ~recover_pending:(fun () ->
          Consensus_pending_commit_recovery.run_with_driver pending driver)
        ~replay_stashed:input.replay_stashed
        ~replay_pending:input.replay_pending
        ~recovery_pending:input.recovery_pending in
    if not ready then Lwt.return_false
    else
      let* restored = Octra_consensus.C_driver.restore_relief driver in
      match restored with
      | Error reason ->
        Octra_log.error "consensus"
          "event = pending_commit_recovery action = hold reason = relief_proof error = %s"
          reason;
        Lwt.fail (Consensus_pending_commit_recovery.Store_fault
          ("relief proof invalid: " ^ reason))
      | Ok () -> Lwt.return_true
  in
  let validator_set = input.validator_set in
  Consensus_health_wiring.{
    sleep = input.sleep;
    catchup_active = input.health.catchup_active;
    runtime_state = input.health.runtime_state;
    replay_stashed = input.replay_stashed;
    probe = health.probe;
    liveness = health.liveness;
    pending_recovery;
    poll_interval = input.poll_interval;
    pending_delay = input.pending_delay;
    role_label = input.role_label;
    validator_count = validator_set.n;
    quorum = validator_set.quorum;
  }

type pending_error =
  | Store_unreadable of string
  | Record_invalid of string

type vote_plan =
  | Observe
  | Hold

let vote_plan ~observer ~bootstrap =
  if observer || bootstrap then Observe else Hold

let pending_vote_wires_of_entries ~epoch_id entries =
  entries
  |> List.fold_left
    (fun result (entry : Octra_core.Wal.pending_commit) ->
      match result with
      | Error _ -> result
      | Ok wires when not (Int64.equal (Int64.of_int entry.epoch_id) epoch_id) ->
        Ok wires
      | Ok wires ->
        (match entry.vote_b64 with
         | None ->
           Error (Record_invalid "pending commit has no stored vote")
         | Some encoded ->
           (try Ok (Base64.decode_exn encoded :: wires)
            with exn ->
              Error
                (Record_invalid
                   ("pending commit vote decode failed: "
                    ^ Printexc.to_string exn)))))
    (Ok [])
  |> Result.map List.rev

let pending_vote_wires ~data_dir ~epoch_id =
  try
    Octra_core.Wal.read_pending_commits data_dir
    |> pending_vote_wires_of_entries ~epoch_id
  with exn ->
    Error (Store_unreadable (Printexc.to_string exn))

let prepare_votes runtime driver =
  match
    pending_vote_wires
      ~data_dir:runtime.data_dir
      ~epoch_id:runtime.start_height
  with
  | Error (Store_unreadable error) ->
    Octra_log.error "consensus"
      "event = pending_vote_restore action = hold reason = store_unreadable error = %s"
      error;
    raise (Consensus_pending_commit_recovery.Store_fault error)
  | Error (Record_invalid error) ->
    Octra_log.error "consensus"
      "event = pending_vote_restore action = hold reason = record_invalid error = %s"
      error;
    raise (Consensus_pending_commit_recovery.Store_fault error)
  | Ok wires ->
    (match Octra_consensus.C_driver.prepare_vote_log driver (Ok wires) with
     | Ok () -> true
     | Error error ->
       let plan =
         vote_plan
           ~observer:(String.equal runtime.role_label "observer")
           ~bootstrap:
             (Octra_consensus.C_driver.vote_log_bootstrap_pending driver)
       in
       match plan with
       | Observe ->
         Octra_log.warn "consensus"
           "event = pending_vote_restore action = observe reason = vote_restore_invalid error = %s"
           error;
         true
       | Hold ->
         Octra_log.error "consensus"
           "event = pending_vote_restore action = hold reason = vote_restore_invalid error = %s"
           error;
         raise (Consensus_pending_commit_recovery.Store_fault error))

let health_runtime_of_node (runtime : runtime) =
  let base =
    health_runtime
      {
        validator_set = runtime.validator_set;
        sleep = runtime.sleep;
        replay_stashed = runtime.driver_config.replay_stashed_while_safe;
        health = runtime.health;
        pending = runtime.pending;
        recovery_pending = runtime.recovery_pending;
        replay_pending = runtime.replay_pending;
        poll_interval = runtime.poll_interval;
        pending_delay = runtime.pending_delay;
        role_label = runtime.role_label;
      }
  in
  let recover = base.Consensus_health_wiring.pending_recovery in
  {
    base with
    pending_recovery = (fun driver ->
      let open Lwt.Syntax in
      let* ready = recover driver in
      if ready then Lwt.return (prepare_votes runtime driver)
      else Lwt.return_false);
  }

let create_driver ~policy ?opening_height ?opening_signer ?time_for ?resolve ?set_epoch runtime =
  let config =
    Consensus_driver_wiring.node_driver_config runtime.driver_config
  in
  let resolve = if Octra_consensus.C_quorum_policy.seatless policy runtime.start_height then resolve else None in
  let set_epoch = Option.bind resolve (fun _ -> set_epoch) in
  Octra_consensus.C_driver.create_for_policy ?opening_height ?opening_signer ?time_for ?resolve ?set_epoch
    ~parent_pending:runtime.recovery_pending
    ~parent_pull_ready:(fun () ->
      let state = runtime.health.runtime_state in
      not !(runtime.health.catchup_active) && not (Consensus_runtime_state.quarantine_active state)
      && Consensus_runtime_state.state_attested state) policy
    ~config
    ~validator_set:runtime.stake_set
    ~swarm:runtime.swarm
    ~start_height:runtime.start_height
    ~sync_log:(Octra_consensus.C_sync_log.disk ~data_dir:runtime.data_dir)
    ~relief_log:(Octra_consensus.C_relief_log.disk ~data_dir:runtime.data_dir)
    ~vote_log:(Octra_consensus.C_vote_log.disk ~data_dir:runtime.data_dir)

let publish slot on_driver driver =
  slot := Some driver;
  on_driver driver

let run ~policy ?opening_height ?opening_signer ?time_for ?resolve ?set_epoch runtime =
  let driver = create_driver ~policy ?opening_height ?opening_signer ?time_for ?resolve ?set_epoch runtime in
  Octra_consensus.C_driver.set_validator_set_activation_handler
    driver
    runtime.activate_validator_set;
  Octra_consensus.C_driver.set_validator_set_relief_handler
    driver
    runtime.activate_validator_set_relief;
  Octra_consensus.C_driver.set_finality_proof_handler
    ?resolve
    driver
    ~needed:runtime.finality_proof_needed
    ~check:runtime.check_finality_proof
    runtime.on_finality_proof;
  publish runtime.driver_ref runtime.on_driver driver;
  Consensus_health_wiring.launch_node_consensus_driver
    (health_runtime_of_node runtime)
    driver;
  driver