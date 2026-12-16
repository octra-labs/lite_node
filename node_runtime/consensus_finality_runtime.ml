(* SPDX-License-Identifier: BSD-3-Clause *)
(* Copyright (c) 2023-2026 Octra Labs <dev@octra.org> *)

module Log = Octra_log

type replay_deps = {
  committed_head_epoch : unit -> int;
  catchup_active : unit -> bool;
  quarantine_active : unit -> bool;
  finality : Consensus_finality_state.callbacks;
  read_local_root_raw : unit -> string Lwt.t;
}

type deps = {
  apply : Consensus_finalized_apply.node_deps;
  replay : replay_deps;
}

type node_deps = {
  finish_applied : Octra_consensus.C_types.finalize -> bool;
  check_finality : Octra_consensus.C_types.finalize -> unit;
  write_finality : Octra_consensus.C_types.finalize -> unit;
  persist_finality_certificate :
    validator_set:Octra_consensus.C_types.validator_set ->
    Octra_consensus.C_types.finalize ->
    Octra_consensus.C_types.finalize;
  persist_finality_bundle :
    Octra_consensus.C_types.finalize ->
    Consensus_finality_journal.bundle ->
    unit;
  chaos_after_finality_log : unit -> unit;
  cached_body :
    Octra_consensus.C_types.epoch_header ->
    (string list * Octra_core.Transaction.request list * string list) option;
  checked_body :
    rules:Octra_core.Rule_graph.t option ->
    Octra_consensus.C_types.epoch_header ->
    (string list * Octra_core.Transaction.request list * string list) option;
  wait_bundle : Octra_consensus.C_types.epoch_header -> unit Lwt.t;
  header_has_empty_bundle : Octra_consensus.C_types.epoch_header -> bool;
  store_empty_bundle : Octra_consensus.C_types.epoch_header -> unit;
  driver : unit -> Octra_consensus.C_driver.t option;
  set_proposal : Octra_core.Transaction.request list -> string list -> unit;
  store_proposal_bundle :
    proposal_id:string ->
    tx_hashes:string list ->
    txs:Octra_core.Transaction.request list ->
    receipts_json:string list ->
    unit;
  deactivate_gap : unit -> unit;
  set_consensus_finalized : bool -> unit;
  current_epoch : unit -> int;
  committed_head_epoch : unit -> int;
  sleep : float -> unit Lwt.t;
  read_pre_finalize_root : unit -> string option;
  read_commit_root : unit -> string option Lwt.t;
  read_local_root_raw : unit -> string Lwt.t;
  commit_finality_journal : unit -> unit;
  remove_pending_finalized : epoch:int -> unit;
  set_state_attested : head:int -> root:string -> unit;
  apply_timeout_seconds : float;
  stall_timeout_seconds : float;
  defer_apply : epoch:int -> reason:string -> unit;
  recover_apply : epoch:int -> reason:string -> unit;
  bundle_wait_expired : epoch_id:int64 -> unit;
  require_sync : Sync_need.t -> unit;
  fatal_exit : unit -> unit;
  catchup_active : unit -> bool;
  quarantine_active : unit -> bool;
  finality : Consensus_finality_state.callbacks;
}

type node_runtime = {
  committed_epoch_root_raw : int -> string option;
  data_dir : string;
  bundles : Consensus_bundle_cache.node_runtime;
  driver_ref : Octra_consensus.C_driver.t option ref;
  proposal_state : Consensus_proposal_state.t;
  catchup_queue : Consensus_catchup_queue.t;
  consensus_finalized : bool ref;
  current_epoch : int ref;
  committed_head_epoch : unit -> int;
  sleep : float -> unit Lwt.t;
  read_pre_finalize_root : unit -> string option;
  read_commit_root : unit -> string option Lwt.t;
  read_local_root_raw : unit -> string Lwt.t;
  apply_timeout_seconds : float;
  stall_timeout_seconds : float;
  require_sync : Sync_need.t -> unit;
  fatal_exit : unit -> unit;
  catchup_active : bool ref;
  runtime_state : Consensus_runtime_state.t;
  set_state_attested : head:int -> root:string -> unit;
  finality : Consensus_finality_state.callbacks;
}

type t = {
  apply_finalized :
    validator_set:Octra_consensus.C_types.validator_set ->
    Octra_consensus.C_types.finalize ->
    unit Lwt.t;
  drain_pending : unit -> unit Lwt.t;
  replay_stashed_while_safe : source:string -> unit Lwt.t;
}

let create_with_failure ?rules ?(head = fun () -> None) ?(before_apply = fun _ _ -> Lwt.return_unit)
    deps on_failure on_deferred on_recovered =
  let apply_deps = Consensus_finalized_apply.node_deps ?rules deps.apply in
  let active_apply = ref None in
  let jobs = ref Lwt.return_unit in
  let rec apply_next ~validator_set finalize =
    let epoch = finalize.Octra_consensus.C_types.epoch_id in
    let validator_set_hash =
      Octra_consensus.C_config.validator_set_hash validator_set
    in
    match !active_apply with
    | Some (active_finalize, active_set_hash, pending) ->
      if
        Consensus_finality_journal.same_block active_finalize finalize
        && validator_set_hash = active_set_hash
      then begin
        Log.info "consensus"
          "event = finalized_apply_join epoch = %Ld"
          epoch;
        pending
      end else if
        Int64.equal
          epoch
          active_finalize.Octra_consensus.C_types.epoch_id
      then
        Lwt.fail_with "conflicting concurrent finalized apply"
      else
        let open Lwt.Syntax in
        let* () = pending in
        apply_next ~validator_set finalize
    | None ->
      let epoch_id = Int64.to_int epoch in
      let prior_error = deps.replay.finality.apply_error epoch_id in
      deps.replay.finality.clear_apply ~epoch:epoch_id;
      let pending, resolver = Lwt.wait () in
      active_apply := Some (finalize, validator_set_hash, pending);
      let running =
        Lwt.catch
          (fun () ->
            let open Lwt.Syntax in
            let* () = if apply_deps.finish_applied finalize then Lwt.return_unit
              else before_apply validator_set finalize in
            Consensus_finalized_apply.run ?rules
              apply_deps
              ~validator_set
              finalize)
          (on_failure finalize)
      in
      Lwt.on_any
        running
        (fun result ->
          active_apply := None;
          (match result, prior_error with
           | Consensus_post_finalize.Applied, Some reason ->
             on_recovered ~epoch:epoch_id ~reason
           | Deferred reason, _ -> on_deferred ~epoch:epoch_id ~reason
           | _ -> ());
          Lwt.wakeup_later resolver ())
        (fun exn ->
          active_apply := None;
          Lwt.wakeup_later_exn resolver exn);
      pending
  in
  let apply_finalized ~validator_set finalize =
    let work = apply_next ~validator_set finalize in
    let group = Lwt.join [!jobs; work] in
    jobs := group;
    let release _ = if !jobs == group then jobs := Lwt.return_unit in
    Lwt.on_any group release release;
    Lwt.protected work
  in
  let rec await_jobs () =
    let open Lwt.Syntax in
    let pending = !jobs in
    let* () = Lwt.protected pending in
    if pending == !jobs then Lwt.return_unit else await_jobs ()
  in
  let replay =
    let parent_root set (f : Octra_consensus.C_types.finalize) = match rules with
      | None -> Ok f.header.prev_state_root
      | Some rules -> Consensus_parent_commit.parent_root ~rules head set f in
    Consensus_finalized_replay.node_runner ~parent_root
      {
        committed_head_epoch = deps.replay.committed_head_epoch;
        catchup_active = deps.replay.catchup_active;
        quarantine_active = deps.replay.quarantine_active;
        finality = deps.replay.finality;
        read_local_root_raw = deps.replay.read_local_root_raw;
        apply_finalized;
      }
  in
  {
    apply_finalized;
    drain_pending = (fun () ->
      let open Lwt.Syntax in
      let* () = await_jobs () in
      replay.drain_pending ());
    replay_stashed_while_safe = replay.replay_stashed_while_safe;
  }

let create deps =
  create_with_failure deps (fun _ exn -> Lwt.fail exn)
    (fun ~epoch:_ ~reason:_ -> ())
    (fun ~epoch:_ ~reason:_ -> ())

let stop_after_fatal () =
  let pending, _ = Lwt.wait () in
  pending

let create_node ?rules ?head ?before_apply deps =
  create_with_failure ?rules ?head
    ?before_apply
    {
      apply =
        {
          check_finality = deps.check_finality;
          finish_applied = deps.finish_applied;
          write_finality = deps.write_finality;
          persist_finality_certificate = deps.persist_finality_certificate;
          store_proposer = (fun finalize ->
            Consensus_epoch_apply_proposer.proposer_from_finalized finalize
            |> Option.iter (deps.finality.store_proposer (Int64.to_int finalize.epoch_id)));
          persist_finality_bundle = deps.persist_finality_bundle;
          chaos_after_finality_log = deps.chaos_after_finality_log;
          cached_bundle_data = deps.cached_body;
          checked_bundle_data = deps.checked_body;
          header_has_empty_bundle = deps.header_has_empty_bundle;
          store_empty_bundle = deps.store_empty_bundle;
          driver = deps.driver;
          wait_bundle = deps.wait_bundle;
          set_proposal = deps.set_proposal;
          store_proposal_bundle = deps.store_proposal_bundle;
          sleep = deps.sleep;
          bundle_wait_timeout_seconds = deps.apply_timeout_seconds;
          bundle_wait_expired = deps.bundle_wait_expired;
          post_finalize = (fun ~epoch_id ~proposed_root ->
            Consensus_post_finalize.run
              {
                deactivate_gap = deps.deactivate_gap;
                set_consensus_finalized = deps.set_consensus_finalized;
                committed_head_epoch = deps.committed_head_epoch;
                apply_error = deps.finality.apply_error;
                sleep = deps.sleep;
                read_pre_finalize_root = deps.read_pre_finalize_root;
                read_commit_root = deps.read_commit_root;
                read_local_root_raw = deps.read_local_root_raw;
                commit_finality_journal = deps.commit_finality_journal;
                remove_pending_finalized = deps.remove_pending_finalized;
                set_state_attested = deps.set_state_attested;
                apply_timeout_seconds = deps.stall_timeout_seconds /. 2.;
                fatal_exit = deps.fatal_exit;
              }
              ~epoch_id
              ~proposed_root);
        };
      replay =
        {
          committed_head_epoch = deps.committed_head_epoch;
          catchup_active = deps.catchup_active;
          quarantine_active = deps.quarantine_active;
          finality = deps.finality;
          read_local_root_raw = deps.read_local_root_raw;
      };
    }
    (fun finalize exn ->
      match exn with
      | Octra_core.Private_ledger.Worker_stopped _ -> Lwt.fail exn
      | _ ->
      let epoch = finalize.Octra_consensus.C_types.epoch_id in
      Log.fatal "consensus"
        "event = finalized_apply_failure epoch = %Ld reason = %s action = exit"
        epoch
        (Printexc.to_string exn);
      begin
        match Consensus_finality_journal.classify_conflict exn with
        | Some conflict
          when Int64.compare epoch 0L >= 0
               && Int64.compare epoch (Int64.of_int max_int) <= 0 ->
            Log.fatal "consensus"
              "event = finality_conflict kind = %s epoch = %Ld action = signed_snapshot"
              (Consensus_finality_journal.conflict_label conflict)
              epoch;
            let epoch = Int64.to_int epoch in
            deps.require_sync
              (Sync_need.conflict ~epoch ~head:(max 0 (epoch - 1)))
        | _ -> deps.fatal_exit ()
      end;
      stop_after_fatal ())
    deps.defer_apply
    deps.recover_apply

let node_deps_of_runtime ?rules runtime =
  let bundle_wait_reason epoch_id =
    "finalized_bundle_unavailable:" ^ Int64.to_string epoch_id
  in
  {
    check_finality = (fun finalize ->
      Consensus_finality_journal.guard runtime.data_dir finalize (fun () ->
        Octra_consensus.Finality_log.check_write
          runtime.data_dir
          (Octra_consensus.Finality_log.of_finalize finalize)));
    finish_applied = (fun finalize ->
      let module J = Consensus_finality_journal in
      let epoch = Int64.to_int finalize.Octra_consensus.C_types.epoch_id in
      if runtime.committed_head_epoch () < epoch then false
      else match J.read_committed_epoch ?rules ~chain_id:finalize.chain_id
          ~epoch:finalize.epoch_id runtime.data_dir with
      | J.Valid record when J.same_block record.finalize finalize ->
        (match runtime.committed_epoch_root_raw epoch with
        | Some root when root = finalize.header.proposed_state_root ->
          runtime.finality.remove_finalized ~epoch;
          true
        | _ -> false)
      | _ -> false);
    write_finality = (fun finalize ->
      Consensus_finality_journal.guard runtime.data_dir finalize (fun () ->
        Octra_consensus.Finality_log.write runtime.data_dir
          (Octra_consensus.Finality_log.of_finalize finalize)));
    persist_finality_certificate = (fun ~validator_set finalize ->
      Consensus_finality_journal.prepare ?rules
        runtime.data_dir
        ~chain_id:finalize.Octra_consensus.C_types.chain_id
        ~validator_set
        finalize);
    persist_finality_bundle = (fun finalize bundle ->
      Consensus_finality_journal.persist_bundle ?rules
        runtime.data_dir
        finalize
        bundle);
    chaos_after_finality_log = (fun () ->
      Octra_core.Chaos.inject "after_finality_log");
    cached_body = runtime.bundles.saved_members;
    checked_body = runtime.bundles.checked_members;
    wait_bundle = runtime.bundles.wait_members;
    header_has_empty_bundle = runtime.bundles.header_has_empty_bundle;
    store_empty_bundle = runtime.bundles.store_empty_bundle;
    driver = (fun () -> !(runtime.driver_ref));
    set_proposal = Consensus_proposal_state.set_members runtime.proposal_state;
    store_proposal_bundle = runtime.bundles.restore_members;
    deactivate_gap = (fun () ->
      Consensus_catchup_queue.deactivate_gap runtime.catchup_queue);
    set_consensus_finalized = (fun finalized ->
      runtime.consensus_finalized := finalized);
    current_epoch = (fun () -> !(runtime.current_epoch));
    committed_head_epoch = runtime.committed_head_epoch;
    sleep = runtime.sleep;
    read_pre_finalize_root = runtime.read_pre_finalize_root;
    read_commit_root = runtime.read_commit_root;
    read_local_root_raw = runtime.read_local_root_raw;
    commit_finality_journal = (fun () ->
      Consensus_finality_journal.promote ?rules runtime.data_dir);
    apply_timeout_seconds = runtime.apply_timeout_seconds;
    stall_timeout_seconds = runtime.stall_timeout_seconds;
    defer_apply = (fun ~epoch ~reason ->
      runtime.finality.defer_apply ~epoch ~reason;
      ignore (Consensus_runtime_state.enter_quarantine
        runtime.runtime_state ~epoch ~reason);
      ignore (Consensus_catchup_queue.queue_gap runtime.catchup_queue
        ~target_epoch:(Int64.of_int epoch) ~reason));
    recover_apply = (fun ~epoch ~reason ->
      let state = runtime.runtime_state in
      if Consensus_runtime_state.quarantine_since_epoch state = epoch
         && Consensus_runtime_state.quarantine_reason state = reason
         && Consensus_runtime_state.attested_head state epoch
         && runtime.committed_head_epoch () >= epoch then
        match Consensus_runtime_state.clear_quarantine state ~evidence:reason with
        | Cleared -> Log.info "consensus" "event = finalized_apply_recovered epoch = %d" epoch
        | Inactive | Refused _ -> ());
    bundle_wait_expired = (fun ~epoch_id ->
      ignore
        (Consensus_runtime_state.enter_quarantine
           runtime.runtime_state
           ~epoch:(Int64.to_int epoch_id)
           ~reason:(bundle_wait_reason epoch_id)));
    remove_pending_finalized = runtime.finality.remove_finalized;
    set_state_attested = runtime.set_state_attested;
    require_sync = runtime.require_sync;
    fatal_exit = runtime.fatal_exit;
    catchup_active = (fun () -> !(runtime.catchup_active));
    quarantine_active = (fun () ->
      Consensus_runtime_state.quarantine_active runtime.runtime_state);
    finality = runtime.finality;
  }

let create_node_runtime ~rules ?before_apply runtime =
  create_node ~rules ~head:(fun () -> Octra_core.Head_manifest.load runtime.data_dir)
    ?before_apply (node_deps_of_runtime ~rules runtime)