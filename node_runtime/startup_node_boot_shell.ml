(* SPDX-License-Identifier: BSD-3-Clause *)
(* Copyright (c) 2023-2026 Octra Labs <dev@octra.org> *)

module Ledger = Octra_core.Ledger
module Store_chaindata = Octra_core.Store_chaindata
module Store_irmin = Octra_core.Store_irmin
module Epochlog = Octra_core.Epochlog
module Head_manifest = Octra_core.Head_manifest
module Emission_policy = Octra_core.Emission_policy
module Emission_schedule = Octra_core.Emission_schedule
module Denomination = Octra_core.Denomination

type wallet = {
  address : string;
  pub : string;
}

type store_deps = {
  data_dir : string;
  store : Store_irmin.t;
  exit_fatal : unit -> unit;
}

type deps = {
  data_dir : string;
  store : Store_irmin.t;
  chaindata : Store_chaindata.t;
  total_tx_count : int ref;
  observer_mode : bool;
  wallet : wallet;
  consensus_mode : bool;
  voting_consensus_mode : bool;
  consensus_port_configured : unit -> bool;
  validators : unit -> (string * string) list;
  int_value : string -> int -> int;
  env : string -> string option;
  exit_fatal : unit -> unit;
}

let run_s ?(timeout = 300.0) promise =
  try
    Lwt_main.run (Lwt_unix.with_timeout timeout (fun () -> promise))
  with Lwt_unix.Timeout ->
    failwith "startup: irmin I/O timeout"

let meta_int ~default = function
  | Some raw -> Startup_process_shell.parse_int ~default raw
  | None -> default

let last_epoch_id = function
  | Some header -> Some header.Epochlog.id
  | None -> None

let last_epoch_or ~default header =
  match last_epoch_id header with
  | Some epoch -> epoch
  | None -> default

let recovery_override_error ~consensus_mode ~recovery_required
    ~skip_recovery ~skip_index_match:skip_indexes =
  if consensus_mode && skip_recovery then
    Some "consensus mode rejects OCTRA_SKIP_RECOVERY"
  else if consensus_mode && skip_indexes then
    Some "consensus mode rejects OCTRA_SKIP_INDEX_MATCH"
  else if recovery_required && (skip_recovery || skip_indexes) then
    Some "recovery marker rejects startup overrides"
  else None

let get_meta (deps : deps) key =
  run_s (Store_irmin.get_meta deps.store key)

let set_meta deps ~key ~value =
  run_s (Store_irmin.set_meta deps.store key value)

let get_store_meta (deps : store_deps) key =
  run_s (Store_irmin.get_meta deps.store key)

let check_emission deps =
  match
    Emission_policy.check_remaining
      (Emission_policy.of_env deps.env)
      (get_meta deps "emission_remaining")
  with
  | Ok () -> ()
  | Error error ->
    Octra_log.fatal "init" "event = emission_guard reason = %s" error;
    deps.exit_fatal ()

let supply_envelope deps state =
  match Emission_schedule.of_env deps.env with
  | Error error -> Error error
  | Ok schedule ->
    let epoch_id =
      meta_int
        ~default:0
        (get_meta deps "current_epoch")
    in
    Emission_schedule.bind
      ~schedule
      ~epoch_id
      ~remaining:state.Emission_policy.emission_remaining
      ~headroom:(Z.sub Denomination.max_supply state.total_supply)
      ~stored_standard:(get_meta deps Emission_schedule.standard_key)
      ~stored_activation:(get_meta deps Emission_schedule.activation_key)
      ~stored_initial:(get_meta deps Emission_schedule.initial_key)
      ~stored_retired:(get_meta deps Emission_schedule.retired_key)

let check_historical_supply deps ledger =
  if Ledger.length ledger = 0 then ()
  else
    let total = get_meta deps "total_supply" in
    let legacy = Emission_policy.legacy_total deps.env in
    if deps.consensus_mode && Option.is_none total then begin
      Octra_log.fatal "init"
        "event = supply_guard reason = consensus mode rejects legacy supply bootstrap";
      deps.exit_fatal ()
    end else
      match
        Emission_policy.runtime_state
          ~policy:(Emission_policy.of_env deps.env)
          ~public_supply:(Ledger.get_total_supply ledger)
          ~emission:(get_meta deps "emission_remaining")
          ~total
          ~legacy
      with
      | Error error ->
        Octra_log.fatal "init" "event = supply_guard reason = %s" error;
        deps.exit_fatal ()
      | Ok state ->
        begin
          match supply_envelope deps state with
          | Ok _ -> ()
          | Error error ->
            Octra_log.fatal "init"
              "event = supply_guard reason = %s"
              error;
            deps.exit_fatal ()
        end

let measured_schedule deps state =
  let module E = Emission_schedule in
  let ( let* ) = Result.bind in
  let* schedule = E.of_env deps.env in
  let stored key = Option.is_some (get_meta deps key) in
  if Option.is_some (E.activation_epoch schedule)
    || List.exists stored [E.standard_key; E.activation_key; E.initial_key] then
    Error "unexpected emission schedule with timed rewards"
  else if Z.equal state.Octra_core.Reward_cycle.retired Z.zero && stored E.retired_key then
    Error "unexpected empty retired amount"
  else Ok ()

let timed_supply deps ~chain rules epoch ledger =
  let module C = Octra_core in
  let ( let* ) = Result.bind in
  let* raw = Option.to_result ~none:"opening reward profile missing" (C.Rule_graph.opening_profile rules) in
  let* terms = C.Reward_profile.decode_at (Some rules) ~chain_id:chain ~epoch raw in
  let* state = run_s (C.Reward_restart.money ~rules ~read:(Store_irmin.get_meta deps.store) ~epoch terms.policy) in
  let* () = match C.Reward_cycle.total state with
    | Some _ -> measured_schedule deps state
    | None -> Ok () in
  if Supply_read.public_within_ceiling state (Ledger.get_total_supply ledger) then Ok ()
  else Error "public balances exceed observed ceiling"

let check_supply deps ~chain ledger =
  let module C = Octra_core in
  let refuse reason =
    Octra_log.fatal "init" "event = supply_guard reason = %s" reason;
    deps.exit_fatal () in
  match deps.chaindata.rules with
  | None -> check_historical_supply deps ledger
  | Some rules ->
    let observed = Option.is_some (C.Opening_funds.assigned (Some rules)) in
    let fresh () =
      not observed && Ledger.length ledger = 0
      && List.for_all (fun key -> Option.is_none (get_meta deps key))
        ["current_epoch"; "last_epoch"; C.Reward_payout.money_key; C.Reward_epoch.epoch_key;
         "total_supply"; "emission_remaining"; C.Opening_funds.origin; Emission_schedule.retired_key;
         Emission_schedule.standard_key; Emission_schedule.activation_key; Emission_schedule.initial_key] in
    let period =
      if not (C.Rule_graph.has_table rules) then Supply_read.period rules ~chain_id:chain (fun () -> None)
      else match Head_manifest.load_result deps.data_dir with
        | Missing when C.Rule_graph.chain_id rules = chain && fresh () -> Ok Supply_read.Historical
        | Missing -> Error "supply head missing"
        | Corrupt why -> Error why
        | Present head -> Supply_read.period rules ~chain_id:chain (fun () -> Some head.epoch_id) in
    match period with
    | Error reason -> refuse reason
    | Ok (Historical | Stored) ->
      if observed then refuse "observed supply requires active reward rules"
      else check_historical_supply deps ledger
    | Ok (Timed height) ->
      match timed_supply deps ~chain rules height ledger with
      | Ok () -> ()
      | Error reason -> refuse reason

let chain_last_epoch deps () =
  match Store_chaindata.last_epoch_id deps.chaindata with
  | Ok value -> value
  | Error reason -> failwith reason

let chain_last_epoch_or deps ~default () =
  match Store_chaindata.last_epoch_id deps.chaindata with
  | Ok (Some value) -> value
  | Ok None -> default
  | Error reason -> failwith reason

let irmin_stealth_counter deps () =
  get_meta deps "stealth_counter"
  |> Option.map (Startup_process_shell.parse_int64 ~default:0L)
  |> Option.value ~default:0L

let run_store_integrity (deps : store_deps) (first, verify) =
  let ledger = ref first in
  Startup_store_shell.run_integrity {
    head_state = (fun () ->
      match Head_manifest.load_result deps.data_dir with
      | Head_manifest.Missing -> Startup_store_shell.Head_missing
      | Head_manifest.Corrupt reason ->
        Startup_store_shell.Head_corrupt reason
      | Head_manifest.Present head ->
        Startup_store_shell.Head_ready {
          epoch = head.Head_manifest.epoch_id;
          root = Head_manifest.ledger_state_root head;
        });
    store_root = (fun () -> run_s (Store_irmin.get_head_hash deps.store));
    epoch_root = (fun epoch ->
      match run_s (Store_irmin.epoch_binding deps.store epoch) with
      | Ok binding -> Some binding.Store_irmin.root
      | Error _ -> None);
    rollback_epoch = (fun epoch ->
      run_s (Store_irmin.rollback_to_epoch deps.store epoch));
    verify_integrity = (fun () ->
      let report, loaded = run_s (verify ()) in
      if report.Store_irmin.ok then ledger := loaded;
      report);
    save_state_root = (fun () ->
      run_s (Store_irmin.save_state_root deps.store));
    exit_fatal = (fun () -> deps.exit_fatal (); failwith "store integrity refused");
  };
  !ledger

let run_epoch_tags (deps : store_deps) =
  Startup_store_shell.run_epoch_tags {
    list_epoch_tags = (fun () ->
      run_s (Store_irmin.list_epoch_tags deps.store));
    last_epoch = (fun () -> get_store_meta deps "last_epoch");
    tag_epoch = (fun epoch ->
      run_s (Store_irmin.tag_epoch deps.store epoch));
  }

let run_fork_store (deps : store_deps) =
  match
    run_s
      (Octra_core.Fork_head_repair.resume_store
         ~data_dir:deps.data_dir
         ~store:deps.store)
  with
  | Ok Octra_core.Fork_head_repair.Idle -> ()
  | Ok (Octra_core.Fork_head_repair.Resumed epoch) ->
    Octra_log.warn "init"
      "event = fork_repair phase = store status = resumed epoch = %d"
      epoch
  | Error reason ->
    Octra_log.fatal "init"
      "event = fork_repair phase = store status = refused reason = %s"
      reason;
    raise (Octra_core.Startup_recovery.Refused ("fork repair store: " ^ reason))

let run_recovery ?restart deps =
  Startup_recovery_shell.run_atomic_recovery {
    skip_recovery = (fun () -> deps.env "OCTRA_SKIP_RECOVERY" = Some "1");
    run_recovery = (fun () ->
      let module R = Octra_core.Startup_recovery in
      run_s (R.recover_using ?archive:(Option.bind restart Startup_store_shell.archive) R.effects
        ~data_dir:deps.data_dir
        ~chaindata:deps.chaindata
        ~store:deps.store));
    txlog_position = (fun () -> Store_chaindata.txlog_position deps.chaindata);
    tx_count = (fun () -> Store_chaindata.tx_count deps.chaindata);
    set_total_tx_count = (fun n -> deps.total_tx_count := n);
  }

let run_fork_chain deps =
  match
    Octra_core.Fork_head_repair.resume_chain
      ~data_dir:deps.data_dir
      ~chaindata:deps.chaindata
  with
  | Ok Octra_core.Fork_head_repair.Idle -> ()
  | Ok (Octra_core.Fork_head_repair.Resumed epoch) ->
    Octra_log.warn "init"
      "event = fork_repair phase = chaindata status = resumed epoch = %d"
      epoch
  | Error reason ->
    Octra_log.fatal "init"
      "event = fork_repair phase = chaindata status = refused reason = %s"
      reason;
    raise (Octra_core.Startup_recovery.Refused ("fork repair chaindata: " ^ reason))

let run_index_match deps =
  Startup_recovery_shell.run_index_match {
    irmin_last_epoch = (fun () -> meta_int ~default:(-1) (get_meta deps "last_epoch"));
    chain_last_epoch = chain_last_epoch_or deps ~default:(-1);
    skip_index_match = (fun () -> deps.env "OCTRA_SKIP_INDEX_MATCH" = Some "1");
    exit_fatal = deps.exit_fatal;
  }

let run_history ?prefix ?restart deps =
  Startup_history_shell.run_startup_checks {
    int_value = deps.int_value;
    first_epoch = (fun () ->
      match prefix, restart with
      | None, _ -> (match Startup_store_shell.history_start ?restart deps.chaindata with
        | Error reason -> failwith reason | Ok epoch -> epoch)
      | Some proof, None ->
        (match Option.bind deps.chaindata.rules Octra_core.Rule_graph.stopped_parent with
         | Some stop when stop.head.epoch_id < max_int && Head_manifest.contents deps.data_dir = stop.bytes
           && Octra_core.Stopped_files.matches proof ~dir:deps.data_dir ~head:stop.bytes -> stop.head.epoch_id + 1
         | _ -> failwith "opening history prefix differs")
      | Some _, Some _ -> failwith "opening history has two origins");
    last_epoch = chain_last_epoch deps;
    status_at = (fun epoch ->
      Store_chaindata.get_epoch_index_status deps.chaindata epoch);
    marker_path = Filename.concat deps.data_dir "chaindata/.reindex_in_progress";
    marker_exists = Sys.file_exists;
    irmin_stealth_counter = irmin_stealth_counter deps;
    chaindata_next_txid = (fun () -> Store_chaindata.next_txid deps.chaindata);
    exit_fatal = deps.exit_fatal;
  }

let run_account ~chain_id deps ledger =
  Startup_account_shell.run ~chain_id {
    ledger_empty = (fun () -> Ledger.length ledger = 0);
    observer_mode = deps.observer_mode;
    wallet_addr = deps.wallet.address;
    wallet_pub = deps.wallet.pub;
    wallet_present = (fun () -> Ledger.mem ledger deps.wallet.address);
    consensus_port_configured = deps.consensus_port_configured;
    validators = deps.validators;
    add_account = (fun ~addr ~pub ~amount ->
      Ledger.add_account_with_pubkey ledger addr amount pub);
    set_meta = (fun ~key ~value -> set_meta deps ~key ~value);
    flush_dirty = (fun () -> Lwt_main.run (Ledger.flush_dirty_lwt ledger));
  }

let run_epoch ~chain deps =
  if chain = "octra-mainnet" then begin
    let head = match Head_manifest.load_result deps.data_dir with
      | Present head -> head | Missing -> failwith "mainnet epoch requires committed HEAD" | Corrupt why -> failwith why in
    match run_s (Startup_epoch_shell.committed head deps.store) with
    | Ok epoch -> epoch | Error why -> failwith why
  end else
  Startup_epoch_shell.run {
    last_epoch_meta = (fun () -> get_meta deps "last_epoch");
    saved_epochs = (fun () -> Node_rest_facade.list_saved_epochs deps.chaindata);
    set_current_epoch = (fun epoch ->
      set_meta deps ~key:"current_epoch" ~value:(string_of_int epoch));
  }

let run_store deps =
  run_fork_store deps

let run_node ?restart deps =
  let chain = (Startup_process_shell.network_config ~env:deps.env).chain_id in
  let skip_recovery = deps.env "OCTRA_SKIP_RECOVERY" = Some "1" in
  let skip_indexes = deps.env "OCTRA_SKIP_INDEX_MATCH" = Some "1" in
  let recovery_required =
    if not (skip_recovery || skip_indexes) then false
    else
      let module Marker = Octra_core.Epoch_commit_marker in
      try
        Marker.recovery_required deps.data_dir
        || Marker.file_exists (Marker.marker_path deps.data_dir)
      with exn ->
        raise (Octra_core.Startup_recovery.Refused
          ("recovery marker unavailable: " ^ Printexc.to_string exn))
  in
  match recovery_override_error
    ~consensus_mode:deps.consensus_mode
    ~recovery_required
    ~skip_recovery
    ~skip_index_match:skip_indexes with
  | Some reason ->
    Octra_log.fatal "init" "event = recovery_policy reason = %s" reason;
    raise (Octra_core.Startup_recovery.Refused reason)
  | None ->
    let ledger_read = run_s (Store_irmin.startup_accounts deps.store (Ledger.of_accounts ?rules:deps.chaindata.rules deps.store)) in
    run_fork_chain deps;
    run_recovery ?restart deps;
    let store_deps = {data_dir = deps.data_dir; store = deps.store;
      exit_fatal = deps.exit_fatal} in
    let ledger = run_store_integrity store_deps ledger_read in
    Octra_log.info "init" "event = ledger_loaded accounts = %d" (Ledger.length ledger);
    run_epoch_tags store_deps;
    run_index_match deps;
    run_history ?restart deps;
    check_supply deps ~chain ledger;
    check_emission deps;
    let created = run_account ~chain_id:chain deps ledger in
    let epoch = run_epoch ~chain deps in
    if not skip_recovery then
      Octra_core.Epoch_commit_marker.clear_recovery deps.data_dir;
    let genesis = Genesis_start.finish ~created ~data_dir:deps.data_dir
      ~chain
      ~epoch ~store:deps.store ~chaindata:deps.chaindata in
    ledger, epoch, genesis