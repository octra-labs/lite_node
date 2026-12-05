(* SPDX-License-Identifier: BSD-3-Clause *)
(* Copyright (c) 2023-2026 Octra Labs <dev@octra.org> *)

module Log = Octra_log

type deps = {
  sleep : float -> unit Lwt.t;
  catchup_active : unit -> bool;
  quarantine_active : unit -> bool;
  replay_stashed : source:string -> unit Lwt.t;
  probe_health : unit -> unit Lwt.t;
  reset_ahead_streak : unit -> unit;
  reset_liveness : source:string -> unit Lwt.t;
}

type launch_deps = {
  start_driver : unit -> unit Lwt.t;
  startup_probe : unit -> unit Lwt.t;
  poll_loop : unit -> unit Lwt.t;
  pending_recovery : unit -> bool Lwt.t;
  hold_startup : unit -> unit;
  log_started : unit -> unit;
}

type state_refs = {
  catchup : bool ref;
  quarantine : bool ref;
}

type runtime_state_ops_deps = {
  state : Consensus_runtime_state.t;
  current_epoch : unit -> int;
  warn_quarantine : epoch:int -> reason:string -> unit;
  info_quarantine : epoch:int -> reason:string -> unit;
}

type node_runtime_state_ops_deps = {
  state : Consensus_runtime_state.t;
  current_epoch : unit -> int;
}

type runtime_state_ops = {
  clear_state_attested : unit -> unit;
  set_state_attested : head:int -> root:string -> unit;
  attested_head : int -> bool;
  mark_quarantine : string -> unit;
  clear_quarantine : string -> unit;
}

type 'driver driver_deps = {
  sleep : float -> unit Lwt.t;
  state : state_refs;
  hold_startup : unit -> unit;
  replay_stashed : source:string -> unit Lwt.t;
  start_driver : 'driver -> unit Lwt.t;
  probe_health : 'driver -> unit Lwt.t;
  reset_ahead_streak : unit -> unit;
  reset_liveness : 'driver -> source:string -> unit Lwt.t;
  pending_recovery : 'driver -> bool Lwt.t;
  poll_interval : float;
  pending_delay : float;
  log_started : unit -> unit;
}

type fork_repair_runtime = {
  committed_head_epoch : unit -> int;
  rewind_allowed : target:int -> head:int -> bool;
  target_matches : target:int -> root:string -> bool;
  empty_after : target:int -> head:int -> bool;
  finality_target_ready : target:int -> root:string -> (unit, string) result;
  stage_empty : target:int -> root:string -> Octra_core.Fork_head_repair.result Lwt.t;
  mark_quarantine : string -> unit;
  stop : string -> unit;
}

type driver_probe_deps = {
  root_set : int64 -> Octra_consensus.C_types.validator_set option;
  head_time : int -> float option;
  now : unit -> float;
  reset_ahead_streak : unit -> unit;
  probe_range : Octra_consensus.C_driver.t -> unit Lwt.t;
  env_int : string -> int -> int;
  getenv : string -> string option;
  soft_catchup_max_lag : int;
  quarantine_ahead_streak_threshold : int;
  quarantine_ahead_grace_epochs : int;
  quarantine_ahead_drift_tolerance : int;
  normalize_next_epoch_for_head : source:string -> unit;
  committed_head_epoch : unit -> int;
  current_epoch : unit -> int;
  catchup_next_target : unit -> int64 option;
  attested_head : int -> bool;
  clear_state_attested : unit -> unit;
  catchup_active : unit -> bool;
  set_state_attested : head:int -> root:string -> unit;
  clear_quarantine : string -> unit;
  mark_quarantine : string -> unit;
  read_local_root_raw : unit -> string Lwt.t;
  committed_epoch_root_raw : int -> string option;
  drain_pending_finalized : unit -> unit Lwt.t;
  quarantine_active : unit -> bool;
  quarantine_reason : unit -> string;
  ahead_streak : unit -> int;
  incr_ahead_streak : unit -> unit;
  require_sync : Sync_need.t -> unit;
  run_catchup_to_target :
    Octra_consensus.C_driver.t ->
    target_epoch:int64 ->
    reason:string ->
    unit Lwt.t;
  fork_repair : fork_repair_runtime;
}

type node_fork_repair_runtime = {
  chain_id : string;
  committed_head_epoch : unit -> int;
  data_dir : string;
  store : Octra_core.Store_irmin.t;
  chaindata : Octra_core.Store_chaindata.t;
  mark_quarantine : string -> unit;
  exit_error : unit -> unit;
}

type node_driver_probe_runtime = {
  root_set : int64 -> Octra_consensus.C_types.validator_set option;
  head_time : int -> float option;
  now : unit -> float;
  probe_range : Octra_consensus.C_driver.t -> unit Lwt.t;
  env_int : string -> int -> int;
  getenv : string -> string option;
  soft_catchup_max_lag : int;
  quarantine_ahead_streak_threshold : int;
  quarantine_ahead_grace_epochs : int;
  quarantine_ahead_drift_tolerance : int;
  normalize_next_epoch_for_head : source:string -> unit;
  committed_head_epoch : unit -> int;
  current_epoch : unit -> int;
  catchup_queue : Consensus_catchup_queue.t;
  catchup_active : bool ref;
  runtime_state : Consensus_runtime_state.t;
  set_state_attested : head:int -> root:string -> unit;
  clear_quarantine : string -> unit;
  mark_quarantine : string -> unit;
  read_local_root_raw : unit -> string Lwt.t;
  committed_epoch_root_raw : int -> string option;
  drain_pending_finalized : unit -> unit Lwt.t;
  require_sync : Sync_need.t -> unit;
  fork_repair : fork_repair_runtime;
  run_catchup_to_target :
    Octra_consensus.C_driver.t ->
    target_epoch:int64 ->
    reason:string ->
    unit Lwt.t;
}

type 'driver liveness_deps = {
  state : Consensus_liveness.state ref;
  snapshot : 'driver -> Consensus_liveness.driver_snapshot;
  expected : unit -> int64;
  now : unit -> float;
  stall_sec : float;
  observer : unit -> bool;
  voting : unit -> bool;
  catchup_active : unit -> bool;
  quarantine_active : unit -> bool;
  state_attested : unit -> bool;
  pending_finalized : unit -> bool;
  proposal_active : 'driver -> bool;
  log_reset : Consensus_liveness.reset -> unit;
  realign_progress :
    'driver ->
    height:int64 ->
    round:int ->
    unit Lwt.t;
}

type node_liveness_deps = {
  state : Consensus_liveness.state ref;
  current_epoch : unit -> int;
  now : unit -> float;
  stall_sec : float;
  observer : unit -> bool;
  voting : unit -> bool;
  catchup_active : unit -> bool;
  runtime_state : Consensus_runtime_state.t;
  finality : Consensus_finality_state.callbacks;
}

type node_driver_health_runtime = {
  root_set : int64 -> Octra_consensus.C_types.validator_set option;
  head_time : int -> float option;
  probe_range : Octra_consensus.C_driver.t -> unit Lwt.t;
  env_int : string -> int -> int;
  getenv : string -> string option;
  soft_catchup_max_lag : int;
  quarantine_ahead_streak_threshold : int;
  quarantine_ahead_grace_epochs : int;
  quarantine_ahead_drift_tolerance : int;
  normalize_next_epoch_for_head : source:string -> unit;
  committed_head_epoch : unit -> int;
  current_epoch : unit -> int;
  catchup_queue : Consensus_catchup_queue.t;
  catchup_active : bool ref;
  runtime_state : Consensus_runtime_state.t;
  set_state_attested : head:int -> root:string -> unit;
  clear_quarantine : string -> unit;
  mark_quarantine : string -> unit;
  read_local_root_raw : unit -> string Lwt.t;
  committed_epoch_root_raw : int -> string option;
  drain_pending_finalized : unit -> unit Lwt.t;
  require_sync : Sync_need.t -> unit;
  fork_repair : fork_repair_runtime;
  run_catchup_to_target :
    Octra_consensus.C_driver.t ->
    target_epoch:int64 ->
    reason:string ->
    unit Lwt.t;
  liveness_state : Consensus_liveness.state ref;
  now : unit -> float;
  stall_sec : float;
  observer : unit -> bool;
  voting : unit -> bool;
  finality : Consensus_finality_state.callbacks;
}

type node_driver_health_deps = {
  probe : driver_probe_deps;
  liveness : Octra_consensus.C_driver.t liveness_deps;
}

type consensus_driver_runtime = {
  sleep : float -> unit Lwt.t;
  state : state_refs;
  hold_startup : unit -> unit;
  replay_stashed : source:string -> unit Lwt.t;
  probe : driver_probe_deps;
  liveness : Octra_consensus.C_driver.t liveness_deps;
  pending_recovery : Octra_consensus.C_driver.t -> bool Lwt.t;
  poll_interval : float;
  pending_delay : float;
  log_started : unit -> unit;
}

type node_consensus_driver_runtime = {
  sleep : float -> unit Lwt.t;
  catchup_active : bool ref;
  runtime_state : Consensus_runtime_state.t;
  replay_stashed : source:string -> unit Lwt.t;
  probe : driver_probe_deps;
  liveness : Octra_consensus.C_driver.t liveness_deps;
  pending_recovery : Octra_consensus.C_driver.t -> bool Lwt.t;
  poll_interval : float;
  pending_delay : float;
  role_label : string;
  validator_count : int;
  quorum : int;
}

let runtime_state_ops (deps : runtime_state_ops_deps) =
  {
    clear_state_attested = (fun () ->
      Consensus_runtime_state.clear_state_attested deps.state);
    set_state_attested = (fun ~head ~root ->
      Consensus_runtime_state.set_state_attested deps.state ~head ~root);
    attested_head = Consensus_runtime_state.attested_head deps.state;
    mark_quarantine = (fun reason ->
      let epoch = deps.current_epoch () in
      if
        Consensus_runtime_state.enter_quarantine
          deps.state
          ~epoch
          ~reason
      then
        deps.warn_quarantine ~epoch ~reason);
    clear_quarantine = (fun reason ->
      let epoch = deps.current_epoch () in
      match
        Consensus_runtime_state.clear_quarantine deps.state ~evidence:reason
      with
      | Consensus_runtime_state.Cleared ->
        deps.info_quarantine ~epoch ~reason
      | Consensus_runtime_state.Inactive -> ()
      | Consensus_runtime_state.Refused active_reason ->
        Octra_log.warn "consensus"
          "event = quarantine_clear_refused active_reason = %s evidence = %s epoch = %d"
          active_reason reason epoch);
  }

let node_runtime_state_ops (deps : node_runtime_state_ops_deps) =
  runtime_state_ops
    {
      state = deps.state;
      current_epoch = deps.current_epoch;
      warn_quarantine = (fun ~epoch ~reason ->
        Octra_log.warn "consensus"
          "event = self_quarantine_enter epoch = %d reason = %s"
          epoch
          reason);
      info_quarantine = (fun ~epoch ~reason ->
        Octra_log.info "consensus"
          "event = self_quarantine_exit epoch = %d reason = %s"
          epoch
          reason);
    }

let maybe_reset_liveness (deps : 'driver liveness_deps) driver ~source =
  let result =
    Consensus_liveness.record_snapshot
      !(deps.state)
      (deps.snapshot driver)
      ~expected:(deps.expected ())
      ~now:(deps.now ())
      ~source
      ~stall_sec:deps.stall_sec
      ~observer:(deps.observer ())
      ~voting:(deps.voting ())
      ~catchup_active:(deps.catchup_active ())
      ~quarantine_active:(deps.quarantine_active ())
      ~state_attested:(deps.state_attested ())
      ~pending_finalized:(deps.pending_finalized ())
      ~proposal_active:(deps.proposal_active driver)
  in
  deps.state := result.state;
  match result.reset with
  | None ->
    Lwt.return_unit
  | Some reset ->
    deps.log_reset reset;
    deps.realign_progress
      driver
      ~height:reset.expected
      ~round:reset.round

let log_liveness_reset (reset : Consensus_liveness.reset) =
  let step_timeout_sec =
    Option.value reset.Consensus_liveness.step_timeout_sec ~default:0.0
  in
  Octra_log.warn "consensus"
    "liveness realign height = %Ld round = %d step = %s source = %s stall_sec = %.0f step_timeout_sec = %.0f state_age = %.0f height_age = %.0f resets = %d"
    reset.Consensus_liveness.height
    reset.round
    reset.step
    reset.source
    reset.stall_sec
    step_timeout_sec
    reset.state_age
    reset.height_age
    reset.resets

let node_liveness_deps (deps : node_liveness_deps) =
  {
    state = deps.state;
    snapshot = Consensus_liveness.driver_snapshot;
    expected = (fun () ->
      Int64.of_int (deps.current_epoch ()));
    now = deps.now;
    stall_sec = deps.stall_sec;
    observer = deps.observer;
    voting = deps.voting;
    catchup_active = deps.catchup_active;
    quarantine_active = (fun () ->
      Consensus_runtime_state.quarantine_active deps.runtime_state);
    state_attested = (fun () ->
      Consensus_runtime_state.state_attested deps.runtime_state);
    pending_finalized = (fun () ->
      deps.finality.has_finalized (deps.current_epoch ()));
    proposal_active = Octra_consensus.C_driver.proposal_work_active;
    log_reset = log_liveness_reset;
    realign_progress = (fun driver ~height ~round ->
      Octra_consensus.C_driver.realign_progress driver ~height ~round);
  }

let snapshot_policy_threshold ~getenv =
  let retained =
    Consensus_finality_journal.history_limit
    |> Int64.to_int
  in
  Sync_need.history_limit ~retained (getenv "OCTRA_CATCHUP_MAX_LAG")

let peer_state_label (record : Octra_consensus.C_driver.peer_state_record) =
  let root =
    match record.Octra_consensus.C_driver.state_root with
    | Some s -> Consensus_proposal.raw_hex8 s
    | None -> "-"
  in
  Printf.sprintf "peer = %s head = %Ld check = %Ld root = %s source = %s"
    (String.sub
       record.responder_addr
       0
       (min 12 (String.length record.responder_addr)))
    record.head_epoch
    record.checked_epoch
    root
    record.source

let peer_snapshot_text records =
  records
  |> List.map peer_state_label
  |> String.concat ","

let node_fork_repair_runtime (runtime : node_fork_repair_runtime) =
  let entry target =
    Octra_consensus.Finality_log.find
      (Octra_consensus.Finality_log.index runtime.data_dir)
      target
  in
  {
    committed_head_epoch = runtime.committed_head_epoch;
    rewind_allowed = (fun ~target ~head ->
      Octra_consensus.C_quorum_policy.rewind_allowed
        ~chain_id:runtime.chain_id
        ~from_epoch:(Int64.of_int head)
        ~to_epoch:(Int64.of_int target));
    target_matches = (fun ~target ~root ->
      Octra_core.Fork_head_repair.target_matches
        runtime.chaindata
        ~target
        ~root);
    empty_after = (fun ~target ~head ->
      Octra_core.Fork_head_repair.empty_after
        runtime.chaindata
        ~target
        ~head);
    finality_target_ready = (fun ~target ~root ->
      match entry target with
      | None -> Error "finality entry is missing"
      | Some entry
        when not
          (String.equal
             entry.Octra_consensus.Finality_log.state_root
             (Octra_core.Epoch_index_commitment.root_hex root)) ->
        Error "finality entry root mismatch"
      | Some entry ->
        begin
          match Octra_core.Head_manifest.load_result runtime.data_dir with
          | Octra_core.Head_manifest.Present head
            when head.txid_hi <> entry.txid_hi ->
            Error "finality entry txid boundary mismatch"
          | Octra_core.Head_manifest.Missing -> Error "HEAD is missing"
          | Octra_core.Head_manifest.Corrupt reason -> Error reason
          | Octra_core.Head_manifest.Present _
            when Consensus_finality_journal.committed runtime.data_dir ->
            Consensus_finality_journal.committed_for
              ~chain_id:runtime.chain_id
              ~entry
              runtime.data_dir
          | Octra_core.Head_manifest.Present _ -> Ok ()
        end
      );
    stage_empty = (fun ~target ~root ->
      Octra_core.Fork_head_repair.stage_empty
        ~data_dir:runtime.data_dir
        ~store:runtime.store
        ~chaindata:runtime.chaindata
        ~target
        ~root);
    mark_quarantine = runtime.mark_quarantine;
    stop = (fun reason ->
      Log.fatal "catchup"
        "event = fork_repair status = restart reason = %s"
        reason;
      runtime.exit_error ());
  }

let fork_repair_deps (runtime : fork_repair_runtime) =
  Consensus_health_shell.{
    committed_head_epoch = runtime.committed_head_epoch;
    rewind_allowed = runtime.rewind_allowed;
    target_matches = runtime.target_matches;
    empty_after = runtime.empty_after;
    stage_empty = runtime.stage_empty;
    finality_target_ready = runtime.finality_target_ready;
    mark_quarantine = runtime.mark_quarantine;
    stop = runtime.stop;
  }

let repair_empty_fork (runtime : fork_repair_runtime)
    ~target_epoch ~target_root ~required ~current_root_quorum =
  Consensus_health_shell.repair_empty_fork
    (fork_repair_deps runtime)
    ~target_epoch
    ~target_root
    ~required
    ~current_root_quorum

let node_driver_probe_deps (runtime : node_driver_probe_runtime) =
  {
    root_set = runtime.root_set;
    head_time = runtime.head_time;
    now = runtime.now;
    reset_ahead_streak = (fun () ->
      Consensus_runtime_state.reset_ahead_streak runtime.runtime_state);
    probe_range = runtime.probe_range;
    env_int = runtime.env_int;
    getenv = runtime.getenv;
    soft_catchup_max_lag = runtime.soft_catchup_max_lag;
    quarantine_ahead_streak_threshold =
      runtime.quarantine_ahead_streak_threshold;
    quarantine_ahead_grace_epochs =
      runtime.quarantine_ahead_grace_epochs;
    quarantine_ahead_drift_tolerance =
      runtime.quarantine_ahead_drift_tolerance;
    normalize_next_epoch_for_head =
      runtime.normalize_next_epoch_for_head;
    committed_head_epoch = runtime.committed_head_epoch;
    current_epoch = runtime.current_epoch;
    catchup_next_target = (fun () ->
      Consensus_catchup_queue.target runtime.catchup_queue);
    attested_head = Consensus_runtime_state.attested_head runtime.runtime_state;
    clear_state_attested = (fun () ->
      Consensus_runtime_state.clear_state_attested runtime.runtime_state);
    catchup_active = (fun () -> !(runtime.catchup_active));
    set_state_attested = runtime.set_state_attested;
    clear_quarantine = runtime.clear_quarantine;
    mark_quarantine = runtime.mark_quarantine;
    read_local_root_raw = runtime.read_local_root_raw;
    committed_epoch_root_raw = runtime.committed_epoch_root_raw;
    drain_pending_finalized = runtime.drain_pending_finalized;
    quarantine_active = (fun () ->
      Consensus_runtime_state.quarantine_active runtime.runtime_state);
    quarantine_reason = (fun () ->
      Consensus_runtime_state.quarantine_reason runtime.runtime_state);
    ahead_streak = (fun () ->
      Consensus_runtime_state.ahead_streak runtime.runtime_state);
    incr_ahead_streak = (fun () ->
      Consensus_runtime_state.incr_ahead_streak runtime.runtime_state);
    require_sync = runtime.require_sync;
    run_catchup_to_target = (fun driver ~target_epoch ~reason ->
      runtime.run_catchup_to_target driver ~target_epoch ~reason);
    fork_repair = runtime.fork_repair;
  }

let node_driver_health_deps (runtime : node_driver_health_runtime) =
  {
    probe =
      node_driver_probe_deps
        ({
          root_set = runtime.root_set;
          head_time = runtime.head_time;
          now = runtime.now;
          probe_range = runtime.probe_range;
          env_int = runtime.env_int;
          getenv = runtime.getenv;
          soft_catchup_max_lag = runtime.soft_catchup_max_lag;
          quarantine_ahead_streak_threshold =
            runtime.quarantine_ahead_streak_threshold;
          quarantine_ahead_grace_epochs =
            runtime.quarantine_ahead_grace_epochs;
          quarantine_ahead_drift_tolerance =
            runtime.quarantine_ahead_drift_tolerance;
          normalize_next_epoch_for_head =
            runtime.normalize_next_epoch_for_head;
          committed_head_epoch = runtime.committed_head_epoch;
          current_epoch = runtime.current_epoch;
          catchup_queue = runtime.catchup_queue;
          catchup_active = runtime.catchup_active;
          runtime_state = runtime.runtime_state;
          set_state_attested = runtime.set_state_attested;
          clear_quarantine = runtime.clear_quarantine;
          mark_quarantine = runtime.mark_quarantine;
          read_local_root_raw = runtime.read_local_root_raw;
          committed_epoch_root_raw = runtime.committed_epoch_root_raw;
          drain_pending_finalized = runtime.drain_pending_finalized;
          require_sync = runtime.require_sync;
          fork_repair = runtime.fork_repair;
          run_catchup_to_target = runtime.run_catchup_to_target;
        } : node_driver_probe_runtime);
    liveness =
      node_liveness_deps
        ({
          state = runtime.liveness_state;
          current_epoch = runtime.current_epoch;
          now = runtime.now;
          stall_sec = runtime.stall_sec;
          observer = runtime.observer;
          voting = runtime.voting;
          catchup_active = (fun () -> !(runtime.catchup_active));
          runtime_state = runtime.runtime_state;
          finality = runtime.finality;
        } : node_liveness_deps);
  }

let driver_probe_config (deps : driver_probe_deps) =
  Consensus_health_shell.{
    state_attest_configured =
      deps.env_int "OCTRA_STATE_ATTEST_MIN_PEERS" 0;
    snapshot_policy_threshold =
      snapshot_policy_threshold ~getenv:deps.getenv;
    soft_catchup_max_lag = deps.soft_catchup_max_lag;
    quarantine_ahead_streak_threshold =
      deps.quarantine_ahead_streak_threshold;
    quarantine_ahead_grace_epochs = deps.quarantine_ahead_grace_epochs;
    quarantine_ahead_drift_tolerance =
      deps.quarantine_ahead_drift_tolerance;
  }

let driver_probe_deps (deps : driver_probe_deps) driver =
  let wake_ready = Octra_consensus.C_driver.health_wake driver in
  Consensus_health_shell.{
    head_time = deps.head_time;
    time_for = driver.Octra_consensus.C_driver.time_for;
    now = deps.now;
    root_weights = (fun ~epoch_id ->
      let module D = Octra_consensus.C_driver in
      match deps.root_set epoch_id with
      | Some validator_set -> D.epoch_root_weights ~validator_set driver ~epoch_id
      | None when epoch_id = -1L -> D.epoch_root_weights driver ~epoch_id
      | None -> None);
    reset_ahead_streak = deps.reset_ahead_streak;
    normalize_next_epoch_for_head = deps.normalize_next_epoch_for_head;
    committed_head_epoch = deps.committed_head_epoch;
    current_epoch = deps.current_epoch;
    catchup_next_target = deps.catchup_next_target;
    attested_head = deps.attested_head;
    clear_state_attested = deps.clear_state_attested;
    catchup_active = deps.catchup_active;
    set_state_attested = deps.set_state_attested;
    clear_quarantine = deps.clear_quarantine;
    mark_quarantine = deps.mark_quarantine;
    query_epoch_root = (fun ~epoch_id ~timeout_seconds ->
      Octra_consensus.C_driver.query_epoch_root
        ~fresh:true
        ~wait_for:Octra_consensus.C_driver.Collection_window
        driver
        ~epoch_id
        ~timeout_seconds);
    root_consensus_quorum = (fun ~epoch_id ~root responses ->
      match deps.root_set epoch_id with
      | Some validator_set -> Octra_consensus.C_driver.epoch_root_consensus_quorum
          ~validator_set driver ~epoch_id ~root responses
      | None -> false);
    read_local_root_raw = deps.read_local_root_raw;
    committed_epoch_root_raw = deps.committed_epoch_root_raw;
    peer_snapshot = (fun () ->
      Octra_consensus.C_driver.peer_state_snapshot driver
      |> peer_snapshot_text);
    drain_pending_finalized = deps.drain_pending_finalized;
    wake_ready;
    require_sync = deps.require_sync;
    run_catchup_to_target = (fun ~target_epoch ~reason ->
      deps.run_catchup_to_target driver ~target_epoch ~reason);
    quarantine_active = deps.quarantine_active;
    quarantine_reason = deps.quarantine_reason;
    ahead_streak = deps.ahead_streak;
    incr_ahead_streak = deps.incr_ahead_streak;
  }

let run_driver_probe (deps : driver_probe_deps) driver =
  let open Lwt.Syntax in
  let module D = Octra_consensus.C_driver in
  let* () = Consensus_health_shell.run
    ~repair:(repair_empty_fork deps.fork_repair)
    ~http_target:(fun () ->
      let* plan = D.load_validator_set_plan driver in
      let chain_id = driver.D.config.chain_id in
      let validator_hash epoch =
        D.planned_set driver ~epoch plan
        |> Octra_consensus.C_config.validator_set_hash
      in
      Consensus_join_rpc.http_head ~policy:driver.policy deps.getenv ~chain_id ~validator_hash
        ~after:(Int64.of_int (deps.committed_head_epoch ())))
    (driver_probe_config deps)
    (driver_probe_deps deps driver) in
  if deps.catchup_active () then Lwt.return_unit else deps.probe_range driver

let startup_probe ?(delay = 5.0) (deps : deps) =
  let open Lwt.Syntax in
  if deps.catchup_active () then Lwt.return_unit else
  let* () = deps.sleep delay in
  if deps.catchup_active () then Lwt.return_unit else
  let* () = deps.probe_health () in
  deps.reset_liveness ~source:"startup_probe"

let after (deps : deps) ~delay f =
  let open Lwt.Syntax in
  let* () = deps.sleep delay in
  f ()

let await_pending_recovery (deps : deps) ~delay recover =
  let open Lwt.Syntax in
  let rec loop iterations =
    let* ready = recover () in
    if ready then Lwt.return_true
    else begin
      let iterations = iterations + 1 in
      if iterations >= 75 then
        Log.warn "consensus"
          "event = startup_hold iterations = %d action = retry"
          iterations;
      let* () = deps.sleep delay in
      loop (if iterations >= 75 then 0 else iterations)
    end
  in
  loop 0

let poll_once (deps : deps) =
  let open Lwt.Syntax in
  if deps.catchup_active () then begin
    deps.reset_ahead_streak ();
    Lwt.return_unit
  end
  else
    let* () =
      if deps.quarantine_active () then
        deps.replay_stashed ~source:"quarantine_poll"
      else
        Lwt.return_unit
    in
    if deps.catchup_active () then begin
      deps.reset_ahead_streak ();
      Lwt.return_unit
    end else
    let* () = deps.probe_health () in
    deps.reset_liveness ~source:"health_poll"

let probe_failed event = function
  | (Lwt.Canceled
    | Consensus_pending_commit_recovery.Store_fault _
    | Octra_core.Private_ledger.Worker_stopped _
    | Out_of_memory
    | Stack_overflow) as error -> Lwt.fail error
  | error ->
    Log.error "consensus"
      "event = %s error = %s" event (Printexc.to_string error);
    Lwt.return_unit

let poll_step (deps : deps) =
  Lwt.catch
    (fun () -> poll_once deps)
    (fun error ->
      deps.reset_ahead_streak ();
      probe_failed "health_poll_failed" error)

let rec poll_loop (deps : deps) ~interval =
  let open Lwt.Syntax in
  let* () = deps.sleep interval in
  let* () = poll_step deps in
  poll_loop deps ~interval

let launch ?(own = Lwt.async) (deps : launch_deps) =
  deps.hold_startup ();
  own (fun () ->
    let open Lwt.Syntax in
    let* ready = deps.pending_recovery () in
    if not ready then Lwt.return_unit
    else
      let* () = deps.start_driver () in
      let* () = Lwt.catch deps.startup_probe (probe_failed "health_startup_failed") in
      let polling = Lwt.apply deps.poll_loop () in
      deps.log_started ();
      polling)

let launch_health ?own (deps : deps) ~hold_startup ~start_driver ~poll_interval
    ~pending_delay ~pending_recovery ~log_started =
  launch ?own {
    start_driver;
    startup_probe = (fun () -> startup_probe deps);
    poll_loop = (fun () -> poll_loop deps ~interval:poll_interval);
    pending_recovery = (fun () ->
      await_pending_recovery deps ~delay:pending_delay pending_recovery);
    hold_startup;
    log_started;
  }

let health_deps_of_driver (deps : 'driver driver_deps) driver =
  {
    sleep = deps.sleep;
    catchup_active = (fun () -> !(deps.state.catchup));
    quarantine_active = (fun () -> !(deps.state.quarantine));
    replay_stashed = deps.replay_stashed;
    probe_health = (fun () -> deps.probe_health driver);
    reset_ahead_streak = deps.reset_ahead_streak;
    reset_liveness = (fun ~source ->
      deps.reset_liveness driver ~source);
  }

let launch_driver ?own (deps : 'driver driver_deps) driver =
  launch_health ?own
    (health_deps_of_driver deps driver)
    ~hold_startup:deps.hold_startup
    ~start_driver:(fun () -> deps.start_driver driver)
    ~poll_interval:deps.poll_interval
    ~pending_delay:deps.pending_delay
    ~pending_recovery:(fun () -> deps.pending_recovery driver)
    ~log_started:deps.log_started

let consensus_driver_deps (deps : consensus_driver_runtime) =
  {
    sleep = deps.sleep;
    state = deps.state;
    hold_startup = deps.hold_startup;
    replay_stashed = deps.replay_stashed;
    start_driver = Octra_consensus.C_driver.start;
    probe_health = (fun driver ->
      run_driver_probe deps.probe driver);
    reset_ahead_streak = deps.probe.reset_ahead_streak;
    reset_liveness = (fun driver ~source ->
      maybe_reset_liveness deps.liveness driver ~source);
    pending_recovery = deps.pending_recovery;
    poll_interval = deps.poll_interval;
    pending_delay = deps.pending_delay;
    log_started = deps.log_started;
  }

let node_consensus_driver_runtime runtime =
  {
    sleep = runtime.sleep;
    state = {
      catchup = runtime.catchup_active;
      quarantine =
        Consensus_runtime_state.quarantine_active_ref runtime.runtime_state;
    };
    hold_startup = runtime.probe.clear_state_attested;
    replay_stashed = runtime.replay_stashed;
    probe = runtime.probe;
    liveness = runtime.liveness;
    pending_recovery = runtime.pending_recovery;
    poll_interval = runtime.poll_interval;
    pending_delay = runtime.pending_delay;
    log_started = (fun () ->
      Octra_log.info "init"
        "event = consensus_start role = %s validators = %d quorum = %d"
        runtime.role_label
        runtime.validator_count
        runtime.quorum);
  }

let prepared_start prepare start driver =
  prepare driver;
  start driver

let launch_consensus_driver ?(prepare = ignore) deps driver =
  let launch = consensus_driver_deps deps in
  let start_driver = prepared_start prepare launch.start_driver in
  launch_driver ~own:(Octra_consensus.C_driver.run_health driver) { launch with start_driver } driver

let launch_node_consensus_driver ?prepare runtime driver =
  launch_consensus_driver
    ?prepare
    (node_consensus_driver_runtime runtime)
    driver