(* SPDX-License-Identifier: BSD-3-Clause *)
(* Copyright (c) 2023-2026 Octra Labs <dev@octra.org> *)

open Octra_core.Crypto
module Ledger = Octra_core.Ledger
module Transaction = Octra_core.Transaction
module Staging = Octra_core.Tx_staging
module Webhooks = Octra_core.Webhooks
module Epochlog = Octra_core.Epochlog
module Store_chaindata = Octra_core.Store_chaindata
module Store_irmin = Octra_core.Store_irmin
module Tx_drop = Octra_core.Tx_drop
module Pvac_migration_check = Octra_core.Pvac_migration_check
module Pvac_verify_worker = Octra_core.Pvac_verify_worker
module Private_ledger = Octra_core.Private_ledger
module Consensus_bundle_cache = Octra_node_runtime.Consensus_bundle_cache
module Consensus_catchup_shell = Octra_node_runtime.Consensus_catchup_shell
module Consensus_circle_preverify = Octra_node_runtime.Consensus_circle_preverify
module Consensus_circle_cell_preverify = Octra_node_runtime.Consensus_circle_cell_preverify
module Consensus_driver_boot_shell = Octra_node_runtime.Consensus_driver_boot_shell
module Consensus_driver_read = Octra_node_runtime.Consensus_driver_read
module Consensus_epoch_apply_checked = Octra_node_runtime.Consensus_epoch_apply_checked
module Consensus_epoch_apply_env = Octra_node_runtime.Consensus_epoch_apply_env
module Consensus_epoch_apply_finish_shell = Octra_node_runtime.Consensus_epoch_apply_finish_shell
module Consensus_epoch_apply_shared = Octra_node_runtime.Consensus_epoch_apply_shared
module Consensus_epoch_apply_sender = Octra_node_runtime.Consensus_epoch_apply_sender
module Consensus_epoch_apply_source = Octra_node_runtime.Consensus_epoch_apply_source
module Consensus_epoch_apply_start_shell = Octra_node_runtime.Consensus_epoch_apply_start_shell
module Consensus_finality_state = Octra_node_runtime.Consensus_finality_state
module Consensus_finality_journal = Octra_node_runtime.Consensus_finality_journal
module Consensus_join_rpc = Octra_node_runtime.Consensus_join_rpc
module Consensus_key_switch_preverify = Octra_node_runtime.Consensus_key_switch_preverify
module Consensus_private_preverify = Octra_node_runtime.Consensus_private_preverify
module Consensus_preverify_role = Octra_node_runtime.Consensus_preverify_role
module Consensus_proposal_preview_shell = Octra_node_runtime.Consensus_proposal_preview_shell
module Consensus_proposal_state = Octra_node_runtime.Consensus_proposal_state
module Consensus_runtime_boot_shell = Octra_node_runtime.Consensus_runtime_boot_shell
module Consensus_tick_loop = Octra_node_runtime.Consensus_tick_loop
module Set_actor = Octra_node_runtime.Set_actor
module Set_post = Octra_node_runtime.Set_post
module Set_rule = Octra_node_runtime.Set_rule
module Epoch_atomic = Octra_node_runtime.Epoch_atomic
module Epoch_visibility = Octra_node_runtime.Epoch_visibility
module Grpc_config = Octra_node_runtime.Grpc_config
module Log = Octra_node_runtime.Log
module Rest = Octra_node_runtime.Node_rest_facade
module Rule_graph = Octra_core.Rule_graph
module History_floor = Octra_core.History_floor
module Preverify_cache = Octra_node_runtime.Preverify_cache
module Preverify_submit = Octra_node_runtime.Preverify_submit
module Resource_compute_config = Octra_node_runtime.Resource_compute_provider_config
module Resource_compute_engine = Octra_node_runtime.Resource_compute_provider_engine
module Resource_compute_service = Octra_node_runtime.Resource_compute_service
module Startup_process_shell = Octra_node_runtime.Startup_process_shell
module Startup_network_boot_shell = Octra_node_runtime.Startup_network_boot_shell
module Startup_node_boot_shell = Octra_node_runtime.Startup_node_boot_shell
module Startup_node_launch_shell = Octra_node_runtime.Startup_node_launch_shell
module Startup_private_profile = Octra_node_runtime.Startup_private_profile
module Startup_runtime_limits = Octra_node_runtime.Startup_runtime_limits
module Startup_store_shell = Octra_node_runtime.Startup_store_shell
module Snapshot_authority = Octra_node_runtime.Snapshot_authority
module State_sync_http = Octra_node_runtime.State_sync_http
module Status_read_rpc = Octra_node_runtime.Status_read_rpc
module Sync_publish = Octra_node_runtime.Sync_publish
module Sync_mark = Octra_node_runtime.Sync_mark
module Sync_need = Octra_node_runtime.Sync_need
module Wal_start = Octra_node_runtime.Wal_start
module Root_win = Octra_bootstrap.Root_win
module Program_trust = Octra_vm.Program_trust

let addr_short = Octra_node_runtime.Text.addr_short
let raw_to_hex = Octra_node_runtime.Text.raw_to_hex
let hex_to_raw32_lossy = Octra_node_runtime.Text.hex_to_raw32_lossy
let env_int = Octra_node_runtime.Env.int_value
let env_opt = Sys.getenv_opt

let exit_error = Octra_node_runtime.Startup_run_shell.exit_fatal
let exit_success () = exit 0

let cli_has_flag name =
  Array.exists (fun a -> a = name) Sys.argv

let validator_pubkeys_of_env = Octra_node_runtime.Validators.pubkeys_of_env
let validator_pubkeys_for_epoch = Octra_node_runtime.Validators.pubkeys_for_epoch

let swarm_ref : Octra_net.P2p_swarm.t option ref = ref None
let tx_gossip_guard = Octra_net.P2p_tx_gossip_guard.create ()

let irmin_get_meta store key = Rest.run_s (Store_irmin.get_meta store key)
let irmin_get_head_hash store = Rest.run_s (Store_irmin.get_head_hash store)

  let () =
    let module Pipe = Octra_consensus.C_opening_pipe in
    let signer_channel =
      if not (cli_has_flag "--opening-session") then None else
      match Array.to_list Sys.argv with
      | [_; "--opening-session"; input; output; owner] ->
        Some (Pipe.inherited ~input:(int_of_string input) ~output:(int_of_string output) ~owner:(int_of_string owner))
      | _ -> invalid_arg "unexpected opening session arguments" in
    if cli_has_flag "--check-archive" then begin
      try
        let offline ?(bond_release = false) dir file pin predecessor =
          let raw = Octra_core.Regular_input.read "opening" Octra_bootstrap.State_sync_manifest.manifest_limit file in
          dir, raw, pin, predecessor, bond_release in
        let dir, raw, sha256, predecessor, bond_release = match Array.to_list Sys.argv with
          | [_; "--check-archive"; dir] ->
            let source = Octra_node_runtime.Opening_release.archive () |> Result.fold ~ok:Fun.id ~error:failwith in
            dir, source.raw, source.sha256, source.predecessor, false
          | [_; "--check-archive"; dir; "--pinned"; head; sha256; "--stopped"; signers] ->
            let source = Octra_node_runtime.Opening_release.pinned_stopped ~head ~sha256 ~signers
              |> Result.fold ~ok:Fun.id ~error:failwith in
            dir, source.raw, source.sha256, source.predecessor, false
          | [_; "--check-archive"; dir; file; sha256; signers] ->
            offline dir file sha256 (`Certified signers)
          | [_; "--check-archive"; dir; file; sha256; "--stopped"; signers] ->
            offline dir file sha256 (`Stopped signers)
          | [_; "--check-archive"; dir; file; sha256; "--stopped"; signers; "--bond-release"] ->
            offline ~bond_release:true dir file sha256 (`Stopped signers)
          | _ -> invalid_arg "usage: octra_node --check-archive <offline_data> [<opening> <sha256> <set_hash> | <opening> <sha256> --stopped <set_hash> [--bond-release] | --pinned <head_sha256> <sha256> --stopped <set_hash>]" in
        let report = Octra_node_runtime.Opening_start.inspect ~bond_release ~env:env_opt ~dir ~predecessor ~sha256 raw in
        Printf.printf "event = archive_check status = checked height = %d epoch = %d parent = %s funded = %s\n%!"
          report.height report.epoch report.parent report.funded;
        if bond_release then Printf.printf "event = bond_release status = checked packet = %s\n%!" sha256;
        exit 0
      with Unix.Unix_error ((Unix.EWOULDBLOCK | Unix.EAGAIN), "flock", _) ->
        Printf.eprintf "event = archive_check status = refused reason = %S\n%!" "archive is in use";
        exit 2
      | exn ->
        Printf.eprintf "event = archive_check status = refused reason = %S\n%!" (Printexc.to_string exn);
        exit 2
    end;
    Status_read_rpc.sync_reader ();
    Startup_process_shell.configure_process ~exit_fatal:exit_error;

    begin match Staging.check_config () with
    | Ok () -> ()
    | Error reason ->
      Log.fatal "init" "event = staging_config status = rejected reason = %S" reason;
      exit_error ()
    end;

    let refuse_inputs ?(code = 1) reason =
      Log.fatal "init" "event = startup_inputs status = refused reason = %S" reason;
      exit code in
    let startup_network = try Startup_process_shell.network_config ~env:env_opt
      with Invalid_argument reason -> refuse_inputs reason in
    let operator_rpc = match Startup_process_shell.operator_rpc ~env:env_opt startup_network with
      | Ok url -> url | Error reason -> refuse_inputs reason in
    let init_mode = cli_has_flag "--init" in
    let publisher_mode = cli_has_flag "--state-sync-publisher" in
    let base_role = Octra_node_runtime.Consensus_mode.of_inputs
      ~cli_observer:(cli_has_flag "--observer" || publisher_mode)
      ~env_mode:(env_opt "OCTRA_CONSENSUS_MODE") in
    let data_dir = Startup_process_shell.data_dir ~env:env_opt in
    let local = if startup_network.chain_id <> "octra-mainnet" then None else
      match Startup_process_shell.check_mainnet ~role:base_role.role ~init_mode data_dir with
      | Ok addr -> Some addr
      | Error reason -> refuse_inputs reason in
    let opening = match Octra_node_runtime.Opening_release.for_chain ~chain_id:startup_network.chain_id with
    | Ok value -> value
    | Error reason ->
      Log.fatal "init"
        "event = rule_plan status = rejected reason = %s chain = %S"
        reason startup_network.chain_id;
      exit_error () in

    let opening_rules = opening.Octra_node_runtime.Sync_cert.rules in
    let env_opt = match Octra_node_runtime.Consensus_profile.result_env ?rules:opening_rules
      ~chain_id:startup_network.chain_id env_opt with
      | Ok read -> read | Error reason -> refuse_inputs ~code:Wal_start.exit_code reason in
    let program_trust, ready_config_hash = match Octra_node_runtime.Consensus_profile.ready_inputs
      ?rules:opening_rules ~chain_id:startup_network.chain_id env_opt with
      | Ok inputs -> inputs | Error reason -> refuse_inputs reason in
    let epoch_visibility = Epoch_visibility.create () in
    Epoch_visibility.with_term epoch_visibility (fun term ->
    let lock_wait = env_int "OCTRA_STORE_WAIT_SECONDS" 300 in
    if lock_wait < 0 || lock_wait > 300 then
      invalid_arg "store ownership wait must be between zero and 300 seconds";
    let require_wal = function
      | Ok value -> value
      | Error (error : Wal_start.error) ->
        Log.fatal "init"
          "event = wal_start status = refused path = %S reason = %S action = preserve"
          error.path error.reason;
        exit Wal_start.exit_code
    in
    let start (archive : Octra_node_runtime.Opening_start.node option) restart =
    let borrowed = Option.is_some archive in
    let received = Option.bind archive (fun (first : Octra_node_runtime.Opening_start.node) -> first.received) in
    let opening_parent = Option.bind archive (fun (first : Octra_node_runtime.Opening_start.node) -> first.parent) in
    let grpc =
      match Grpc_config.of_env env_opt with
      | Ok config -> config
      | Error reason ->
        Log.fatal
          "grpc"
          "event = config status = rejected reason = %s"
          reason;
        exit_error ()
    in

    begin
      match Pvac_verify_worker.ready_sync () with
      | Ok () ->
        Log.info "init" "event = pvac_worker status = ready"
      | Error reason ->
        Log.fatal "init"
          "event = pvac_worker status = rejected reason = %s"
          reason;
        exit_error ()
    end;

    begin match Lwt_main.run (Octra_core.Circle_wasm_worker.check ()) with
    | Ok () -> Log.info "init" "event = circle_worker status = ready"
    | Error reason ->
      Log.fatal "init" "event = circle_worker status = rejected reason = %s" reason;
      exit_error ()
    end;
    Startup_process_shell.ensure_data_dir
      ~init_mode
      ~data_dir
      ~exit_fatal:exit_error;
    require_wal (Wal_start.check data_dir);
    let recovery_need =
      match
        Sync_mark.read
          ~data_dir
          ~chain:startup_network.chain_id
        |> Sync_mark.need
      with
      | Ok value -> value
      | Error reason ->
          Log.fatal "init"
            "event = sync_recovery status = rejected reason = %s"
            reason;
          exit_error ()
    in
    let recovery_mode = Option.is_some recovery_need in
    let role =
      let selected =
        if publisher_mode then
          Octra_node_runtime.Consensus_mode.publisher base_role
        else
          base_role
      in
      Octra_node_runtime.Consensus_mode.with_need recovery_need selected
    in
    Option.iter
      (fun need ->
        Log.warn "init"
          "event = sync_recovery status = required cause = %s epoch = %d head = %d target = %s"
          (Sync_need.label need.Sync_need.cause)
          need.epoch
          need.head
          (match need.target with
           | Some target -> Int64.to_string target
           | None -> "-"))
      recovery_need;
    let consensus_role = role.role in
    let consensus_mode = role.consensus_enabled in
    let voting_consensus_mode = role.voting_enabled in
    let observer_mode = role.observer_enabled in
    let permissionless_validator_lifecycle =
      match Octra_core.Validator_policy.configured (Octra_core.Validator_policy.assignment opening_rules) env_opt with
      | Ok policy ->
        Octra_core.Validator_policy.lifecycle_enabled policy
      | Error error ->
        Log.fatal "init"
          "event = validator_policy status = rejected reason = %s"
          error;
        exit_error ()
    in
    let private_result_activation_epoch =
      match Octra_core.Private_result_policy.activation_epoch_of env_opt with
      | Ok epoch -> epoch
      | Error reason ->
        Log.fatal "init"
          "event = private_result_policy status = rejected reason = %s"
          reason;
        exit_error ()
    in
    let private_result_policy epoch =
      Octra_core.Private_result_policy.for_epoch
        ~activation_epoch:private_result_activation_epoch
        epoch
    in
    let migration_checks =
      match
        Pvac_migration_check.load_env
          ~chain_id:startup_network.chain_id
          ~data_dir
          ~getenv:env_opt
      with
      | Ok value -> value
      | Error reason ->
        Log.fatal "init"
          "event = migration_checks status = rejected reason = %s"
          reason;
        exit_error ()
    in
    Log.info "init"
      "event = migration_checks status = loaded entries = %d root = %s"
      (Pvac_migration_check.entry_count migration_checks)
      (Option.value
         ~default:"none"
         (Pvac_migration_check.root migration_checks));
    let legacy_replay ~epoch ~address ~cipher =
      Pvac_migration_check.decision
        migration_checks
        ~epoch
        ~address
        ~cipher
    in

    let wallet =
      Startup_process_shell.load_wallet
        ~path:(data_dir ^ "/wallet.json")
        ~ensure:(Wallet.for_chain ~chain_id:startup_network.chain_id)
        ~address:(fun wallet -> wallet.Wallet.address)
        ~exit_fatal:exit_error
    in
    Log.info "init" "event = consensus_mode role = %s consensus = %b voting = %b"
      role.label
      consensus_mode
      voting_consensus_mode;
    let opening_signer = Option.map (fun attach ->
      let first = match archive with
        | Some first when voting_consensus_mode -> first
        | _ -> refuse_inputs "opening signer requires stopped validator startup" in
      let binding, device, check = first.member_session ~address:wallet.address ~pubkey:wallet.pub in
      let channel = attach ~preserve:(Octra_node_runtime.Opening_offer.save ?rules:opening_rules ~dir:data_dir) in
      (match Lwt_main.run (Pipe.confirm channel ~binding ~device ~check ~height:(Int64.of_int first.epoch)
        ~pubkey_raw:(Base64.decode_exn wallet.pub)) with
       | Ok () -> ()
       | Error why -> refuse_inputs why);
      channel) signer_channel in

    let validator_view_sk, validator_view_pub =
      StealthAddress.derive_view_keypair wallet.Wallet.priv
    in
    Log.info "init" "event = validator_view_key pubkey = %s"
      (Base64.encode_exn validator_view_pub);

    Startup_process_shell.apply_gc_config
      (Startup_process_shell.gc_config ~env:env_opt);
    Startup_process_shell.start_gc_reporter ~prune:Preverify_cache.prune;

    let store_path = Startup_store_shell.irmin_path data_dir in
    let chaindata, store = match archive with
      | Some first -> first.data, first.store
      | None -> require_wal (Wal_start.recover ~data_dir
        (fun () -> Startup_store_shell.open_stores ?restart ~lock_wait:(float_of_int lock_wait) data_dir)) in
    let exit_error = Octra_node_runtime.Startup_run_shell.exit_store store in
    let exit_refused = Octra_node_runtime.Startup_run_shell.exit_store ~code:78 store in
    let require_sync = Octra_node_runtime.Startup_run_shell.require_sync
      ~data_dir ~chain:startup_network.chain_id ~store in
    Startup_process_shell.configure_lwt ~exit_fatal:exit_error ~exit_refused;
    Log.info "init" "event = storage_ready path = %s cwd = %s"
      store_path (Sys.getcwd ());
    require_wal (Wal_start.recover ~data_dir (fun () -> Startup_node_boot_shell.run_store
      Startup_node_boot_shell.{
        data_dir;
        store;
        exit_fatal = exit_error;
      }));
    Startup_private_profile.run
      ~enabled:(Startup_private_profile.required ~chain_id:startup_network.chain_id
        ~crypto:(Transaction.bft_crypto_active ()))
      ~full:(Transaction.bft_crypto_active ())
      ~store
      ~exit_fatal:exit_error;

    let history_floor =
      match Store_chaindata.history_floor chaindata with
      | Ok value -> value
      | Error reason ->
          Log.fatal "init" "event = history_floor status = rejected reason = %s" reason;
          exit_error ()
    in
    let floor_config_hash =
      match history_floor with
      | None -> None
      | Some floor when History_floor.chain_id floor <> startup_network.chain_id ->
          Log.fatal "init"
            "event = history_floor status = rejected reason = chain_id_mismatch";
          exit_error ()
      | Some floor when History_floor.config_hash floor = opening.config -> Some opening.config
      | Some _ ->
          Log.fatal "init"
            "event = history_floor status = rejected reason = config_hash_mismatch";
          exit_error ()
    in
    let rules, ready_roots =
      match Startup_store_shell.startup_rules ?received ?restart ~chain_id:startup_network.chain_id ~ready_config_hash ~data_dir
        ~floor:history_floor chaindata with
      | Ok result -> result
      | Error reason ->
        Log.fatal "init" "event = startup_rules status = rejected reason = %s" reason;
        exit_error ()
    in
    let snapshot = match Snapshot_authority.create ~chain:startup_network.chain_id ~rules:(Some rules) (Some opening) with
      | Ok authority -> authority | Error reason -> refuse_inputs reason in
    let opening_voters = match Snapshot_authority.opening_voters snapshot with
      | Ok voters -> voters | Error reason -> refuse_inputs reason in
    let (startup_txlog_seg, startup_txlog_off) =
      Store_chaindata.txlog_position chaindata in
    Log.info "init" "event = txlog_open seg = %d off = %d"
      startup_txlog_seg startup_txlog_off;
    let total_tx_count = ref (Store_chaindata.tx_count chaindata) in
    Log.info "init" "event = chaindata_open tx_count = %d mode = lmdb_txlog_epochlog"
      !total_tx_count;
    begin
      match Pvac_migration_check.root migration_checks with
      | None ->
        Log.info "init"
          "event = migration_snapshot status = disabled"
      | Some root ->
        let binding =
          match Pvac_migration_check.snapshot_epoch migration_checks with
          | None -> Error "migration snapshot epoch is missing"
          | Some epoch ->
              begin
                match Store_chaindata.checked_epoch_header chaindata epoch with
                | Ok header ->
                    Pvac_migration_check.bind_snapshot
                      migration_checks
                      (fun _ -> Ok header.Epochlog.state_root)
                | Error "epoch not found" ->
                    begin
                      match history_floor, floor_config_hash with
                      | Some floor, Some config_hash ->
                          Pvac_migration_check.bind_floor
                            migration_checks
                            ~config_hash
                            ~floor_config_hash:(History_floor.config_hash floor)
                            ~floor_epoch:(History_floor.epoch floor)
                      | _ -> Error "migration snapshot unavailable: epoch not found"
                    end
                | Error reason -> Error ("migration snapshot unavailable: " ^ reason)
              end
        in
        match binding
        with
        | Ok () ->
          Log.info "init"
            "event = migration_snapshot status = matched epoch = %s root = %s"
            (Pvac_migration_check.snapshot_epoch migration_checks
             |> Option.map string_of_int
             |> Option.value ~default:"none")
            root
        | Error reason ->
          Log.fatal "init"
            "event = migration_snapshot status = rejected reason = %s"
            reason;
          exit_error ()
    end;

    let boot = Startup_node_boot_shell.{
      data_dir;
      store;
      chaindata;
      total_tx_count;
      observer_mode;
      wallet = { address = wallet.address; pub = wallet.pub };
      consensus_mode;
      voting_consensus_mode;
      consensus_port_configured = (fun () -> env_opt "OCTRA_CONSENSUS_PORT" <> None);
      validators = (fun () -> validator_pubkeys_of_env ~wallet_addr:wallet.address ~wallet_pub:wallet.pub);
      int_value = env_int;
      env = env_opt;
      exit_fatal = exit_error;
    } in
    let ledger, epoch, genesis = match archive with
      | Some first ->
        Startup_node_boot_shell.run_history ?prefix:first.prefix boot;
        first.ledger, first.epoch, None
      | None -> require_wal (Wal_start.recover ~data_dir (fun () -> Startup_node_boot_shell.run_node ?restart boot))
    in
    let current_epoch = ref epoch in
    let profile_parent = Octra_node_runtime.Consensus_profile.check_execution_parent
      ~rules ~chain_id:startup_network.chain_id env_opt in
    let pending = ref (Option.map (fun (first : Octra_node_runtime.Opening_start.node) -> first.epoch, first.frame) archive) in
    let frame_at epoch = match !pending with
      | Some (at, frame) when at = epoch -> Some frame
      | _ -> None in
    let opening_frame () = Option.map snd !pending in
    let opening_fees () = Option.bind (opening_frame ()) Octra_node_runtime.Opening_frame.prices in
    let proposal_fees book ~parent = Octra_core.Fee_state.block ?opening:(opening_fees ()) store book ~parent in
    let fees = Octra_core.Fee_opening.hold rules |> Result.fold ~ok:Fun.id ~error:failwith in
    let price_event = match fees with
      | Some book when consensus_mode && not recovery_mode && Option.is_some book.work ->
        Octra_node_runtime.Pool_prices.create ~head:Octra_core.Head_manifest.get_cached
          ~block:(fun parent -> Lwt_result.bind (Lwt.return (Octra_core.Fee_opening.child ~book rules parent)) (proposal_fees ~parent)) ~store ~rules
          ~changed:(fun () -> Rest.notify_staging_update ())
          ~warn:(Log.warn "staging" "event = program_price_wait reason = %s")
      | _ -> (fun _ -> Lwt.return_unit) in
    let check_parent ~epoch ~store ~head = match frame_at epoch with
      | None -> profile_parent ~epoch ~store ~head
      | Some frame -> Octra_node_runtime.Opening_frame.inspect frame ~rules ~epoch
        ~head:Octra_core.Head_manifest.get_cached store (fun view -> profile_parent ~epoch ~store:view ~head) in
    let finish_epoch = Consensus_epoch_apply_finish_shell.run_node ~rules in
    let execution_check = Lwt_main.run (check_parent ~epoch ~store ~head:(Octra_core.Head_manifest.get_cached ())) in
    begin match execution_check with
    | Ok () -> ()
    | Error reason ->
      Log.fatal "init" "event = execution_profile action = refuse reason = %s" reason;
      exit_error ()
    end;
    let drop_db = Tx_drop.open_db data_dir in
    let drop_clock = Mtime_clock.counter () in
    let drop_sink = Octra_node_runtime.Drop_sink.create
      ~now:(fun () -> Mtime.Span.to_float_ns (Mtime_clock.count drop_clock) /. 1e9)
      ~write:(fun rows -> Lwt_preemptive.detach (Tx_drop.save_many drop_db) rows) in
    let save_drops drops =
      match Octra_node_runtime.Drop_sink.submit drop_sink (List.map Staging.drop_row drops) with
      | Ok () -> ()
      | Error reason ->
        Log.warn "staging"
          "event = drop_persist_failed reason = %s"
          reason
    in
    let private_field_policy epoch =
      match Private_ledger.fields_at rules ~epoch with
      | Ok fields -> fields
      | Error fault -> failwith (Rule_graph.fault_message fault)
    in
    let private_proof_strict epoch =
      match Rule_graph.standard rules ~epoch with
      | Ok Rule_graph.Active -> true
      | Ok Rule_graph.Prior -> false
      | Error fault -> failwith (Rule_graph.fault_message fault)
    in
    let math_at epoch =
      match Rule_graph.math rules ~epoch with
      | Ok mode -> mode = Rule_graph.Active
      | Error fault -> failwith (Rule_graph.fault_message fault)
    in
    let proof_key_at epoch =
      match Rule_graph.proof_key rules ~epoch with
      | Ok mode -> mode = Rule_graph.Active
      | Error fault -> failwith (Rule_graph.fault_message fault)
    in
    let cipher_at epoch =
      match Rule_graph.cipher_migration rules ~epoch with
      | Ok mode -> mode
      | Error fault -> failwith (Rule_graph.fault_message fault)
    in
    let registered_at epoch =
      match Rule_graph.program_inputs rules ~epoch with
      | Ok mode -> mode = Rule_graph.Active
      | Error fault -> failwith (Rule_graph.fault_message fault) in
    let key_switch_preverify =
      Consensus_key_switch_preverify.create
        ~registered:(fun () -> registered_at !current_epoch)
        ~keyed:(fun () -> proof_key_at !current_epoch)
        ~math:(fun () -> math_at !current_epoch)
        ~cipher_mode:(fun () -> cipher_at !current_epoch)
        ~field_policy:(fun () -> private_field_policy !current_epoch)
        ~strict:(fun () -> private_proof_strict !current_epoch)
        ledger
    in
    let private_preverify =
      Consensus_private_preverify.create
        ~registered:(fun () -> registered_at !current_epoch)
        ~keyed:(fun () -> proof_key_at !current_epoch)
        ~math:(fun () -> math_at !current_epoch)
        ~field_policy:(fun () -> private_field_policy !current_epoch)
        ~strict:(fun () -> private_proof_strict !current_epoch)
        ~result_policy:(fun () -> private_result_policy !current_epoch)
        ledger
    in
    let bind_rule (check : Rule_graph.check) =
      let name = check.name in
      match Rule_graph.check_start check ~epoch:!current_epoch with
      | Ok (Rule_graph.Awaiting activation) ->
        Log.info "init"
          "event = rule_graph rule = %s status = awaiting_anchor anchor_epoch = %d activation_epoch = %d"
          name
          activation.anchor_epoch
          activation.activation_epoch
      | Error fault ->
        Log.fatal "init"
          "event = rule_graph rule = %s status = rejected reason = %s"
          name
          (Rule_graph.fault_message fault);
        exit_error ()
      | Ok (Rule_graph.Checked mode) ->
        match mode, check.activation with
         | Rule_graph.Active, None ->
           Log.info "init"
             "event = rule_graph rule = %s status = active activation_epoch = 0"
             name
         | Rule_graph.Prior, None ->
           Log.info "init"
             "event = rule_graph rule = %s status = prior"
             name
         | Rule_graph.Prior, Some _ ->
           Log.fatal "init"
              "event = rule_graph rule = %s status = rejected reason = activation_unreachable"
              name;
           exit_error ()
         | Rule_graph.Active, Some activation ->
           Log.info "init"
             "event = rule_graph rule = %s status = active anchor_epoch = %d activation_epoch = %d"
             name
             activation.anchor_epoch
             activation.activation_epoch
    in
    List.iter bind_rule (Rule_graph.startup_checks rules);

    let validator_ready_max_lag =
      max 0 (env_int "OCTRA_VALIDATOR_READY_MAX_LAG_EPOCHS" 64)
    in
    let compute_verify = Octra_node_runtime.Compute_settle.make () in
    let ready_root epoch_id =
      if epoch_id < 0 then Ok None
      else
        let stored =
          match Store_chaindata.get_epoch_header chaindata epoch_id with
          | Some h when String.length h.Epochlog.state_root > 0 ->
              Some h.Epochlog.state_root
          | _ -> None
        in
        let signed = List.assoc_opt epoch_id ready_roots in
        Root_win.select ~stored ~signed in
    let ready_state_root_at epoch_id =
      match ready_root epoch_id with
      | Ok root -> Lwt.return root
      | Error reason ->
          Log.fatal "consensus"
            "event = ready_root status = rejected epoch = %d reason = %s"
            epoch_id
            reason;
          exit_error ()
    in

    let runtime_env = Startup_runtime_limits.{
      int_value = env_int;
      opt = env_opt;
    } in
    let Consensus_runtime_boot_shell.{
      last_epoch_time;
      stealth_defer_count;
      private_limits;
      stealth_in_epoch_counter;
      fhe_in_epoch_counter;
      tree;
      swarm_opt;
      consensus_finalized;
      catchup_in_progress;
      catchup_queue;
      consensus_state;
      consensus_limits;
      driver_ref;
      consensus_liveness;
      proposal_state;
      finality_state;
      finality_callbacks;
      proposal_bundles;
      proposal_bundle_runtime;
      bft_proposal_limits;
      current_consensus_round;
      clear_state_attested;
      set_state_attested;
      mark_quarantine;
      clear_quarantine;
      catchup_node_queue;
    } =
      Consensus_runtime_boot_shell.create ~rules
        Consensus_runtime_boot_shell.{
          current_epoch;
          chaindata;
          runtime_env;
          default_max_ou = Staging.max_ou_per_epoch;
          now = Unix.gettimeofday;
        }
    in
    let timed_duty epoch = Octra_core.Reward_profile.active (Some rules) ~chain_id:startup_network.chain_id ~epoch
      |> Octra_core.Reward_payout.unwrap in
    let closing_quorum () = match Rule_graph.table_quorum rules, !driver_ref with
      | Some plan, Some driver when plan <> driver.Octra_consensus.C_driver.policy -> None
      | plan, _ -> plan in
    let closing_reader = Octra_node_runtime.Reward_pool.closing_reader ~rules:(Some rules) ~store ~chain_id:startup_network.chain_id ~data_dir
      ~policy:closing_quorum ~read_floor:(fun () -> Store_chaindata.history_floor chaindata) in
    let closing_parent = Octra_node_runtime.Reward_pool.wallet_parent closing_reader in
    let closing_block = Octra_node_runtime.Reward_pool.block_parent ~policy:closing_quorum closing_reader
      ~head:Octra_core.Head_manifest.get_cached in
    let fold_wake = ref (fun ~head:_ -> ()) in
    let network_refs = Startup_network_boot_shell.create_refs () in
    let set_profile runtime_profile_hash =
      let config_hash =
        Startup_network_boot_shell.bind_profile
          network_refs
          ~chain_id:startup_network.chain_id
          ~program_trust_hash:(Program_trust.config_hash program_trust)
          ~runtime_profile_hash
      in
      Log.info "consensus"
        "event = profile_switch config = %s"
        (Octra_consensus.C_config.short config_hash)
    in
    let mark_state_attested = Octra_node_runtime.Sync_attest.create
      ~data_dir ~chain:startup_network.chain_id ~getenv:Sys.getenv_opt
      ~set:set_state_attested ~exit ~exit_error recovery_need
    in
    let set_state_attested ~head ~root =
      mark_state_attested ~head ~root;
      ignore (price_event (Head head));
      (!fold_wake) ~head
    in
    let Startup_runtime_limits.{
      max_stealth_defer;
      max_stealth_per_epoch;
      max_fhe_per_epoch;
      stealth_inline_verify_allowed;
    } = private_limits in
    let Startup_runtime_limits.{
      quarantine_mismatch_threshold;
      quarantine_poll_sec;
      quarantine_ahead_streak_threshold;
      quarantine_ahead_grace_epochs;
      quarantine_ahead_drift_tolerance;
      soft_catchup_max_lag;
      consensus_liveness_stall_sec;
      _;
    } = consensus_limits in

  let apply_finalized_epoch ?override_ordered_txs ?override_receipts_json
      ?override_proposer_info ?override_reward ?override_epoch_ts
      ?override_validator_set
      ~parent_commit
      ~now ~elapsed () =
    let open Lwt.Syntax in
    let* start =
      Consensus_epoch_apply_start_shell.run
        Consensus_epoch_apply_start_shell.{
          source = Consensus_epoch_apply_source.{
            rules;
            find_finalized = (fun epoch ->
              Consensus_finality_state.find_finalized finality_state epoch);
            cached_bundle = proposal_bundle_runtime.cached_bundle;
            receipt_root_matches = proposal_bundle_runtime.receipt_root_matches;
            header_has_empty_bundle = proposal_bundle_runtime.header_has_empty_bundle;
            staging_txs = (fun () ->
              Staging.get_epoch_txs ~capacity:Staging.max_ou_per_epoch);
            store_empty_bundle = proposal_bundle_runtime.store_empty_bundle;
            fatal = Log.fatal "epoch" "%s";
            exit = exit_error;
          };
          preflight = {
            begin_store_batch = (fun () -> Octra_node_runtime.Consensus_epoch_apply_preflight.store_batch
              ?opening:(frame_at !current_epoch) ~rules ~epoch:!current_epoch ~head:Octra_core.Head_manifest.get_cached ledger store);
            begin_chaindata_batch = (fun () -> Store_chaindata.begin_batch chaindata);
            ledger_hash = (fun () -> Ledger.hash ledger);
            cached_head = Octra_core.Head_manifest.get_cached;
            expected_prev_root = Octra_node_runtime.Consensus_parent_commit.apply_parent ~rules finality_state;
            check_execution = (fun epoch head -> check_parent ~epoch ~store ~head);
            fatal = Log.fatal "epoch" "%s";
            require_sync;
            exit = exit_error;
          };
          epoch_env = Consensus_epoch_apply_env.{
            chain_id = startup_network.chain_id;
            current_epoch = (fun () -> !current_epoch);
            epoch_ts = (fun epoch ->
              match override_epoch_ts with
              | Some epoch_ts when epoch = !current_epoch -> Some epoch_ts
              | _ ->
                Consensus_finality_state.find_finalized finality_state epoch
                |> Option.map (fun finalize ->
                  finalize.Octra_consensus.C_types.header.ts));
            driver = (fun () -> !driver_ref);
            validator_default = (fun epoch ->
              validator_pubkeys_for_epoch
                ~wallet_addr:wallet.address
                ~wallet_pub:wallet.pub
                ~epoch);
            ready_state_root_at;
            ready_max_lag = validator_ready_max_lag;
          };
          now = Unix.gettimeofday;
          staging_size = Staging.staging_size;
          clear_spent_nonces = (fun () -> Ledger.clear_spent_nonces ledger);
          log_processing = (fun ~epoch_id ~tx_count ~deferred ~elapsed ->
            Log.info "epoch"
              "event = epoch_processing epoch = %d txs = %d deferred = %d elapsed = %.2fs"
              epoch_id
              tx_count
              deferred
              elapsed);
        }
        Consensus_epoch_apply_start_shell.{
          epoch_id = !current_epoch;
          override_ordered_txs;
          override_receipts_json;
          consensus_mode;
          elapsed;
        }
    in
    let Consensus_epoch_apply_start_shell.{
      ordered_txs;
      epoch_receipts_json;
      preverify_receipts_json;
      epoch_rejections;
      epoch_start;
      pending_tx_saves;
      confirmed_fees;
      paid_fees;
      processed_hashes;
      pre_state_hash;
      pre_consensus_root;
      epoch_env;
    } = start in

    let epoch_id = !current_epoch in
    let* preverify =
      match
        Result.bind (Rule_graph.host_names_at ~rules ~chain_id:epoch_env.chain_id (Int64.of_int epoch_id))
          (fun hosts -> Octra_core.Preverify_commit.gate_of_strings ?hosts ~required:consensus_mode preverify_receipts_json)
      with
      | Ok None -> Lwt.return_none
      | Ok (Some gate) ->
        let* artifacts =
          if private_proof_strict !current_epoch then
            Consensus_private_preverify.collect private_preverify ordered_txs
          else
            Lwt.return (Consensus_private_preverify.artifacts private_preverify ordered_txs)
        in
        let* keys =
          if private_proof_strict !current_epoch then
            Consensus_key_switch_preverify.collect key_switch_preverify ordered_txs
          else
            Lwt.return (Consensus_key_switch_preverify.artifacts key_switch_preverify ordered_txs)
        in
        Octra_core.Preverify_commit.with_artifacts artifacts gate
        |> Octra_core.Preverify_commit.with_keys keys
        |> Lwt.return_some
      | Error reason ->
        failwith ("finalized preverify receipt parse failed: " ^ reason)
    in
    let voting_set =
      match override_validator_set with
      | Some set -> Some (epoch_id, set)
      | None ->
        Consensus_finality_state.find_finalized_with_set finality_state epoch_id
        |> Option.map (fun (_, set) -> epoch_id, set)
    in
    let validator_pubkeys =
      if Option.is_some voting_set
        || timed_duty epoch_id then
        Some (Consensus_epoch_apply_finish_shell.voting_pubkeys ~epoch_id voting_set)
      else None
    in
    let* shared_result =
      Consensus_epoch_apply_shared.run_node
        ~closing_source:(closing_block ~epoch:epoch_id ~root:pre_consensus_root parent_commit)
        ~compute:compute_verify
        ?voting_set
        ?preverify
        ?parent_commit
        {
          consensus_mode;
          ledger;
          store;
          chaindata;
          program_trust;
          rules;
          wallet_addr = wallet.address;
          pre_state_hash;
          standard_env = (fun () ->
            Consensus_epoch_apply_env.standard_for_proposer
              ?validator_pubkeys
              epoch_env
              ~proposer_addr:wallet.address
              ~prev_state_root:pre_consensus_root);
          current_epoch = (fun () -> !current_epoch);
          max_fhe_per_epoch;
          max_stealth_per_epoch;
          max_stealth_defer;
          stealth_inline_verify_allowed;
          fhe_in_epoch_counter;
          stealth_in_epoch_counter;
          stealth_defer_count;
          pending_tx_saves;
          total_tx_count;
          confirmed_fees;
          paid_fees;
          processed_hashes;
          log_shared = (fun ~tx_count ->
            Log.info "epoch"
              "event = shared_bft_executor epoch = %d txs = %d"
              !current_epoch tx_count);
          short = addr_short;
          fatal = Log.fatal "epoch" "%s";
          exit = exit_error;
          notify_new_account = (fun addr ->
            Webhooks.notify (Webhooks.NewAccount addr));
          notify_confirmed = (fun tx epoch ->
            Webhooks.notify (Webhooks.TxConfirmed (tx, epoch)));
          notify_rejected = (fun tx reason ->
            Webhooks.notify (Webhooks.TxRejected (tx, reason)));
          legacy_replay;
          private_result_policy;
        }
        ordered_txs
    in
    let deferred_stealth_txs = shared_result.deferred_stealth_txs in
    let epoch_ts =
      match
        Consensus_epoch_apply_env.resolve_epoch_ts
          ~consensus_mode
          epoch_env
          !current_epoch
      with
      | Ok value -> value
      | Error error -> failwith error
    in
    begin
      match
        Consensus_epoch_apply_sender.save_live_rejections
          ~chaindata
          ~epoch_id:!current_epoch
          ~ts:epoch_ts
          ~processed_hashes
          ~notify_rejected:(fun tx reason ->
            Webhooks.notify (Webhooks.TxRejected (tx, reason)))
          epoch_rejections
      with
      | Ok () -> ()
      | Error error -> failwith ("finalized rejection persist failed: " ^ error)
    end;
    let* _finish =
      finish_epoch ?closing:shared_result.closing
        Consensus_epoch_apply_finish_shell.{
          data_dir;
          store;
          ledger;
          chaindata;
          save_drops;
          finality_state;
          current_epoch;
          last_epoch_time;
          tree;
          stealth_in_epoch_counter;
          stealth_defer_count;
          fhe_in_epoch_counter;
          swarm_opt;
          get_meta = irmin_get_meta store;
          env = env_opt;
          hash = Octra_net.Hash_domain.hash;
          raw_to_hex;
          stdout = (fun line -> Log.stdout "%s\n%!" line);
          log_epoch = Log.info "epoch" "%s";
          fatal_epoch = Log.fatal "epoch" "%s";
          short = addr_short;
          require_sync;
          exit = exit_error;
          set_profile;
        }
        Consensus_epoch_apply_finish_shell.{
          now;
          consensus_mode;
          override_proposer_info;
          override_reward;
          voting_set;
          epoch_env;
          tree_ref = tree;
          epoch_start;
          validator_addr = wallet.address;
          ready_state_root_at;
          ready_max_lag = validator_ready_max_lag;
          pending_tx_saves;
          confirmed_fees;
          paid_fees;
          processed_hashes;
          pre_state_hash;
          pre_consensus_root;
          epoch_receipts_json;
          ordered_txs_count = List.length ordered_txs;
          deferred_stealth_txs;
          producer = wallet.address;
          short = addr_short;
        }
    in
    Lwt.return_unit
  in

  let finality_head_epoch () =
    match Octra_core.Head_manifest.get_cached () with
    | Some h -> h.Octra_core.Head_manifest.epoch_id
    | None -> !current_epoch - 1
  in

  let retry_busy () =
    Lwt.fail_with "epoch apply busy"
  in

  let apply_finalized_epoch_checked ?override_ordered_txs
      ?override_receipts_json ?override_proposer_info ?override_reward
      ?override_epoch_ts ?override_validator_set ~retry ~parent_commit ~now
      ~elapsed () =
    Consensus_epoch_apply_checked.run_node
      ~consensus_mode
      ~current_epoch
      ~head:finality_head_epoch
      ~catchup_queue
      ~catchup_in_progress
      ~clear_state_attested
      ~preflight:(fun () ->
        Set_rule.bind
          rules
          ~chain_id:startup_network.chain_id
          ~parent:parent_commit
          ~epoch:!current_epoch
        |> Result.map (fun _ -> ()))
      ~defer:(fun reason ->
        finality_callbacks.defer_apply ~epoch:!current_epoch ~reason;
        Log.error "finality" "event = refuse_apply reason = %s" reason;
        mark_quarantine reason;
        catchup_node_queue.queue_finalized_gap
          ~target_epoch:(Int64.of_int !current_epoch)
          ~reason)
      ~apply:(fun () ->
        let open Lwt.Syntax in
        let* attempt =
          Epoch_visibility.try_apply epoch_visibility (fun () ->
            Epoch_atomic.run_store ~store ~ledger ~chaindata
              (fun () ->
                apply_finalized_epoch
                  ?override_ordered_txs
                  ?override_receipts_json
                  ?override_proposer_info
                  ?override_reward
                  ?override_epoch_ts
                  ?override_validator_set
                  ~parent_commit
                  ~now
                  ~elapsed
                  ()))
        in
        match attempt with
        | Epoch_visibility.Applied () ->
          (match !pending, Octra_core.Head_manifest.get_cached () with
           | Some (at, _), Some head when head.epoch_id >= at -> pending := None
           | _ -> ());
          Lwt.return Consensus_epoch_apply_checked.Apply_done
        | Epoch_visibility.Busy ->
          Lwt.return Consensus_epoch_apply_checked.Apply_busy)
      ~retry
  in

  let tick_loop () =
    Consensus_tick_loop.run_node
      Consensus_tick_loop.{
        now = Unix.gettimeofday;
        last_epoch_time;
        current_epoch;
        consensus_finalized;
        finality = finality_callbacks;
        bundle = proposal_bundle_runtime;
        queue_missing_bundle = catchup_node_queue.queue_finalized_gap;
        warn = Log.warn "epoch" "%s";
        info = Log.info "epoch" "%s";
        apply = (fun ~finalize ~now ~elapsed ->
          let parent_commit =
            Option.bind
              finalize
              (fun value -> value.Octra_consensus.C_types.parent_commit)
          in
          apply_finalized_epoch_checked
            ~retry:(fun () ->
              if consensus_mode then
                consensus_finalized :=
                  Consensus_finality_state.find_finalized
                    finality_state
                    !current_epoch
                  |> Option.is_some;
              Lwt.return_unit)
            ~parent_commit
            ~now
            ~elapsed
            ());
        sleep = Lwt_unix.sleep;
      }
      ~consensus_mode
      in

    let Startup_network_boot_shell.{
      api_port;
      p2p_port;
      consensus_port;
      consensus_peers;
      chain_id;
      consensus_config_hash_ref;
      consensus_validator_set_ref;
      scheduled_validator_set_ref;
    } =
      Startup_network_boot_shell.run ~rules ?opening:opening_voters
        Startup_network_boot_shell.{
          env = env_opt;
          refs = network_refs;
          read_active_validator_meta = (fun () ->
            irmin_get_meta
              store
              Octra_core.Validator_set_update.active_meta_key);
          read_pending_validator_meta = (fun () ->
            irmin_get_meta
              store
              Octra_core.Validator_set_update.pending_meta_key);
          data_dir;
          store_path = Startup_store_shell.irmin_path data_dir;
          current_epoch;
          chaindata;
          finality = finality_callbacks;
          set_proposal = Consensus_proposal_state.set proposal_state;
          apply_finalized = (fun ?override_ordered_txs
              ?override_receipts_json ?override_proposer_info
              ?override_reward ?override_epoch_ts ?override_validator_set
              ?override_parent_commit
              ~now ~elapsed () ->
            apply_finalized_epoch_checked
              ?override_ordered_txs
              ?override_receipts_json
              ?override_proposer_info
              ?override_reward
              ?override_epoch_ts
              ?override_validator_set
              ~retry:retry_busy
              ~parent_commit:override_parent_commit
              ~now
              ~elapsed
              ());
          consensus_role = Octra_consensus.C_role.label consensus_role;
          recovery = recovery_mode;
          wallet = {
            address = wallet.address;
            pub = wallet.pub;
            priv = wallet.Wallet.priv;
          };
          exit_error;
          exit_success;
        }
    in
    let catchup_base_eic_root () =
      Consensus_join_rpc.base_eic_root_from_head
        (Octra_core.Head_manifest.get_cached ()) in
    let root_to_raw32 =
      Consensus_driver_read.eic_root_to_raw32_or_zero
        ~hex_to_raw32:hex_to_raw32_lossy
    in
    let driver_roots =
      Consensus_driver_read.node_store_root_deps ~received
        ~chaindata
        ~store
        ~current_epoch:(fun () -> !current_epoch)
        ~root_to_raw32
        ~cached_head:Octra_core.Head_manifest.get_cached
    in
    let preview_runtime =
      Consensus_proposal_preview_shell.{
        chain_id;
        rules;
        backend =
          Consensus_proposal_preview_shell.node_backend ~closing_parent:closing_block
            ~opening_at:frame_at
            ~compute:compute_verify
            ~voting_set:(fun ~epoch ->
              match !driver_ref with
              | Some driver when driver.Octra_consensus.C_driver.engine.state.height
                  = Int64.of_int epoch -> Ok (Some driver.engine.vs)
              | _ ->
                if Octra_core.Rule_graph.seatless_at ~chain_id ~epoch
                    = Octra_core.Rule_graph.Active then
                  Error "preview voting set is unavailable"
                else Ok None)
            ~private_artifacts:
              (Consensus_private_preverify.artifacts private_preverify)
            ~key_artifacts:
              (Consensus_key_switch_preverify.artifacts key_switch_preverify)
            ~program_trust
            ~rules
            ~legacy_replay
            ~private_result_policy
            ~max_fhe:max_fhe_per_epoch
            ~max_stealth:max_stealth_per_epoch
            store
            ledger;
        ready_state_root_at;
        ready_max_lag = validator_ready_max_lag;
        warn = (fun reason ->
          Log.warn "consensus"
            "event = preview_exception reason = %s"
            reason);
      }
    in
    let proposal_preview = Consensus_proposal_preview_shell.run preview_runtime in
    let prepare_at = Consensus_proposal_preview_shell.prepare_at
      ~mode:(Octra_core.Rule_graph.circle_batch rules) preview_runtime in
    let apply_catchup_record (validated : Consensus_catchup_shell.validated_record) =
      let record = validated.record in
      let now = Unix.gettimeofday () in
      let override_proposer_info = validated.proposer in
      let parent_commit =
        Option.bind
          validated.record.Octra_consensus.C_codec.finality
          (fun finality ->
            finality.Octra_consensus.C_codec.finalize.parent_commit)
      in
      let validator_set =
        match validated.record.Octra_consensus.C_codec.finality with
        | Some finality -> finality.validator_set
        | None -> failwith "catchup finality validator set is missing"
      in
      apply_finalized_epoch_checked
        ~override_ordered_txs:validated.parsed_txs
        ~override_receipts_json:record.receipts_json
        ?override_proposer_info
        ~override_reward:validated.reward
        ~override_epoch_ts:record.epoch_ts
        ~override_validator_set:validator_set
        ~retry:retry_busy
        ~parent_commit
        ~now
        ~elapsed:0.0
        ()
    in
    let circle_preverify =
      Consensus_circle_preverify.{
        store;
        ledger;
        program_trust;
        rules;
        env = (fun ~pre_state_root ->
          let epoch_id = !current_epoch in
          let validator_pubkeys =
            validator_pubkeys_for_epoch
              ~wallet_addr:wallet.address
              ~wallet_pub:wallet.pub
              ~epoch:epoch_id
          in
          Octra_core.Epoch_exec.{
            chain_id;
            epoch_id;
            proposer_addr = wallet.address;
            validator_addrs = List.map fst validator_pubkeys;
            validator_pubkeys;
            prev_state_root = pre_state_root;
            epoch_ts = 0.0;
            ready_state_root_at = Some ready_state_root_at;
            ready_max_lag = validator_ready_max_lag;
          });
      }
    in
    let circle_cell_preverify =
      Consensus_circle_cell_preverify.{
        store;
        ledger;
        rules;
        env = circle_preverify.env;
      }
    in
    if consensus_mode then
      List.iter
        (fun tx ->
           ignore (Consensus_key_switch_preverify.admit key_switch_preverify tx);
           ignore (Consensus_private_preverify.admit private_preverify tx))
        (Staging.all ());
    let stealth_preverify =
      Preverify_submit.{
        strict = (fun () -> private_proof_strict !current_epoch);
        math = (fun () -> math_at !current_epoch);
        keyed = (fun () -> proof_key_at !current_epoch);
        registered = (fun () -> registered_at !current_epoch);
        get_pvac_pubkey =
          (fun ~registered addr -> Ledger.get_pvac_pubkey ~registered ledger addr);
        sender_enc =
          (fun addr ->
            Option.value
              ~default:"0"
              (Ledger.find ledger addr).encrypted_balance);
        start_task = (fun ~registered ~keyed ~math -> Preverify_cache.start_task ~registered ~keyed ~math);
        verify_ranges =
          (fun ~keyed ~math ~strict ~pubkey_blob ~sender_enc ptd ->
            Octra_node_runtime.Tx_view.preverify_stealth_ranges
              ~keyed ~math
              ~strict
              ~pubkey_blob
              ~sender_enc
              ptd);
        now = Unix.gettimeofday;
      }
    in
    let preverify_admit tx =
      if consensus_mode then begin
        Consensus_key_switch_preverify.retain
          key_switch_preverify
          (fun hash -> Option.is_some (Staging.find_by_hash hash));
        Consensus_private_preverify.retain
          private_preverify
          (fun hash -> Option.is_some (Staging.find_by_hash hash));
        ignore (Consensus_key_switch_preverify.admit key_switch_preverify tx);
        ignore (Consensus_private_preverify.admit private_preverify tx);
        Ok ()
      end
      else
        match
          Preverify_submit.launch_for_tx
            stealth_preverify
            ~tx_hash:(Transaction.hash tx)
            tx
        with
        | Preverify_submit.Busy ->
          Error
            (Printf.sprintf
               "pre_verify_busy pending = %d limit = %d"
               (Preverify_cache.pending_count ())
               (Preverify_cache.pending_max ()))
        | Preverify_submit.Unmanaged
        | Preverify_submit.Started
        | Preverify_submit.Existing -> Ok ()
    in
    let duty_height () = Option.map (fun h -> h.Octra_core.Head_manifest.epoch_id)
      (Octra_core.Head_manifest.get_cached ()) in
    let duty_parent = Octra_node_runtime.Consensus_parent_commit.create ~rules
      ~chain_id ~data_dir ~chaindata Sys.getenv_opt in
    let module Relay = Octra_node_runtime.Submit_relay in
    let confirmed addr = Option.fold ~none:0 ~some:(fun a -> a.Ledger.nonce) (Ledger.find_opt ledger addr) in
    let route = Relay.{
      mode = (fun () -> role);
      available = (fun () -> Relay.following ~recovery:recovery_mode
        ~quarantine:(Octra_node_runtime.Consensus_runtime_state.quarantine_active consensus_state)
        ~head:(duty_height ()) ~finalized:(Consensus_finality_state.latest finality_state)
        ~queued:(Octra_node_runtime.Consensus_catchup_queue.furthest catchup_queue)
        ~linked:(fun () -> Option.fold ~none:false ~some:Octra_net.P2p_swarm.has_voter !swarm_ref));
      offer = Staging.Notices.submit ~confirmed;
    } in
    let reward_read = Octra_node_runtime.Reward_pool.head_reader ~rules ~history:ready_root ~policy:closing_quorum
      closing_parent ~store ~head:Octra_core.Head_manifest.get_cached ~chain_id in
    let rest_runtime =
      Rest.{
        swarm_ref;
        signing = (fun () ->
          Octra_core.Tx_signature.of_graph rules);
        check_ingress = Rest.check_ingress rules ~head:(fun () ->
          Option.map (fun head -> head.Octra_core.Head_manifest.epoch_id)
            (Octra_core.Head_manifest.get_cached ()));
        duty = (fun () -> Octra_node_runtime.Duty_rules.read rules
          ~lifecycle:permissionless_validator_lifecycle (duty_height ()));
        pin_duty = Status_read_rpc.pin_duty ~source:duty_parent ~chain_id ~head:Octra_core.Head_manifest.get_cached
          ~history:(fun head -> Rest.run_s (Status_read_rpc.duty_state ~store ~head));
        queue_head = (fun () -> Option.map (fun head ->
          Int64.of_int head.Octra_core.Head_manifest.epoch_id)
          (Octra_core.Head_manifest.get_cached ()));
        proof_mode = Octra_core.Resource_lanes.queue_after (Some rules) ~chain_id;
        reward_state = (fun () ->
          Rest.run_s (match !pending with
            | Some (_, frame) -> Octra_node_runtime.Opening_frame.reward frame ~rules ~head:Octra_core.Head_manifest.get_cached store
            | None -> reward_read ()));
        preverify_admit;
        save_drops;
        find_drop = Tx_drop.find drop_db;
        drops_by_addr = Tx_drop.by_addr drop_db;
      }
    in
    let paid_marks at = Rule_graph.paid_marks (Some (rules, at)) in
    let paid_claim at message = paid_marks at
      && Octra_core.Tx_payload.paid_claim ~cfg:(Octra_core.Set_terms.duty (Some rules) ~epoch:(Int64.to_int at)) ~chain_id message in
    let fold_enabled epoch =
      match Rule_graph.set_fold rules ~epoch with
      | Ok Rule_graph.Active -> not (timed_duty epoch)
        || consensus_mode && permissionless_validator_lifecycle && not (recovery_mode || publisher_mode)
      | Ok Rule_graph.Prior
      | Error _ -> false
    in
    let enrollment_ref =
      let absent = Error "committed validator enrollment unavailable" in
      ref (absent, absent)
    in
    let validator_control = Octra_core.Validator_control.create ~data_dir in
    let exit_identity (entry : Octra_core.Validator_entry.entry) =
      Octra_core.Validator_intent.{
        chain_id;
        address = wallet.address;
        pubkey = wallet.pub;
        bonded_epoch = entry.bonded_epoch;
      }
    in
    let refresh_enrollment () =
      let head = Octra_core.Head_manifest.get_cached () in
      let epoch = match head with
        | Some head when head.epoch_id >= 0 && head.epoch_id < max_int -> Some (head.epoch_id + 1)
        | _ -> None in
      let automatic = permissionless_validator_lifecycle && Option.fold ~none:false ~some:fold_enabled epoch in
      let head_proposal_id = match head with
        | Some head when head.epoch_id < max_int
                        && Rule_graph.ready_exec rules ~epoch:(head.epoch_id + 1)
                           = Ok Rule_graph.Active ->
          Status_read_rpc.head_proposal_id ~source:duty_parent ~chain_id ~head
          |> Result.to_option
        | _ -> None
      in
      let result =
        Rest.run_s
          (Status_read_rpc.load_validator_enrollment
             ~store
             ~head
             ~validator_address:wallet.address
             ~chain_id
             ~config_hash:ready_config_hash
             ~automatic)
      in
      let result =
        if Octra_core.Head_manifest.get_cached () <> head then
          Error "committed validator enrollment head changed"
        else Result.map (fun (snapshot : Status_read_rpc.enrollment_snapshot) ->
          {snapshot with head_proposal_id}) result
      in
      let views = match result, epoch with
        | Ok snapshot, Some epoch when automatic && timed_duty epoch ->
          let first () = match rest_runtime.reward_state () with
            | Ok (Some (Octra_node_runtime.Reward_pool.Unopened (_, at, lookup))) when at = Int64.of_int epoch ->
              Result.bind (lookup ~automatic:true ~address:wallet.address ~pubkey:wallet.pub) (function
                | None -> Ok None
                | Some bond ->
                  match head with
                  | Some head ->
                    Octra_node_runtime.First_ready.check ~rules ~store ~db:chaindata ~head
                      ~address:wallet.address ~pubkey:wallet.pub bond
                  | None -> Error "founder committed head unavailable")
            | Error _ as error -> error
            | _ -> Error "committed validator set is unavailable" in
          Octra_node_runtime.Set_control.enrollment_views ~first
            ~address:wallet.address ~pubkey:wallet.pub ~epoch snapshot
        | _ -> result, result in
      let views = if Octra_core.Head_manifest.get_cached () = head then views else
        let error = Error "committed validator enrollment head changed" in error, error in
      enrollment_ref := views;
      snd views
    in
    let fold_bonded epoch =
      match refresh_enrollment () with
      | Ok snapshot when timed_duty epoch
        && (snapshot.head_epoch <> epoch - 1 || snapshot.duty = None && not (paid_marks (Int64.of_int epoch)
          && Octra_consensus.C_types.is_validator !consensus_validator_set_ref wallet.address)) -> Ok false
      | result -> Octra_node_runtime.Set_control.bonded
        ~control:validator_control ~address:wallet.address ~pubkey:wallet.pub result
    in
    ignore (refresh_enrollment ());
    let fold_message action ~head_epoch ~state_root ~head_proposal_id =
      let fields = [
        "consensus_pubkey", `String wallet.pub;
        "head_epoch", `String (Int64.to_string head_epoch);
        "state_root", `String state_root;
        "chain_id", `String chain_id;
        "config_hash", `String ready_config_hash;
        "catchup_head_epoch", `String (Int64.to_string head_epoch);
      ] in
      let fields = fields @ Option.fold ~none:[]
        ~some:(fun value -> ["head_proposal_id", `String value]) head_proposal_id in
      let open Lwt.Syntax in
      let* added = match action with
        | Set_actor.Pulse -> Lwt.return_ok []
        | Set_actor.Appeal proof ->
          Lwt.return_ok (Octra_node_runtime.Set_delivery.proof_fields proof)
        | Set_actor.Appeals proofs ->
          Octra_node_runtime.Set_delivery.mark_fields_at ~base:fields ~store
            ~cfg:(Octra_core.Set_terms.duty (Some rules) ~epoch:(Int64.to_int (Int64.succ head_epoch)))
            ~head:Octra_core.Head_manifest.get_cached ~epoch:(Int64.succ head_epoch)
            ~state_root ~chain_id ~address:wallet.address proofs in
      Lwt.return (Result.map (fun added -> Yojson.Safe.to_string (`Assoc (fields @ added))) added)
    in
    let read_fold_body body =
      let stream = Cohttp_lwt.Body.to_stream body in
      let buffer = Buffer.create 4096 in
      let limit = 65_536 in
      let rec read total =
        let open Lwt.Syntax in
        let* chunk = Lwt_stream.get stream in
        match chunk with
        | None -> Lwt.return_ok (Buffer.contents buffer)
        | Some value ->
          let length = String.length value in
          if length > limit - total then
            Lwt.return_error "validator duty RPC response exceeds limit"
          else begin
            Buffer.add_string buffer value;
            read (total + length)
          end
      in
      read 0
    in
    let post_fold tx =
      match operator_rpc with
      | None -> Lwt.return_ok ()
      | Some url ->
        let id = 1 in
        let body =
          `Assoc [
            "jsonrpc", `String "2.0";
            "id", `Int id;
            "method", `String "octra_submit";
            "params", `List [Transaction.to_yojson tx];
          ]
          |> Yojson.Safe.to_string
          |> Cohttp_lwt.Body.of_string
        in
        let headers =
          Cohttp.Header.init ()
          |> fun value ->
            Cohttp.Header.add value "content-type" "application/json"
          |> fun value ->
            Cohttp.Header.add value "user-agent" "octra-validator-duty/1"
        in
        Lwt.catch
          (fun () ->
            Lwt_unix.with_timeout 5.0 (fun () ->
              let open Lwt.Syntax in
              let* response, response_body =
                Octra_node_runtime.Duty_rpc.post
                  ~headers
                  ~body
                  (Uri.of_string url)
              in
              let* raw = read_fold_body response_body in
              match raw with
              | Error reason -> Lwt.return_error (Set_post.Refused reason)
              | Ok raw ->
                let code =
                  Cohttp.Response.status response
                  |> Cohttp.Code.code_of_status
                in
                Lwt.return (Octra_node_runtime.Set_delivery.submit_reply ~id ~status:code tx raw)))
          (fun exn -> Lwt.return_error (Set_post.Retry (Printexc.to_string exn)))
    in
    let fold_eligibility ~bonded_epoch tx =
      let head = Option.map (fun h -> h.Octra_core.Head_manifest.epoch_id) (Octra_core.Head_manifest.get_cached ()) in
      Octra_node_runtime.Set_control.delivery_at ~rules ~signing:rest_runtime.signing ~timed:timed_duty
        ~head ~bonded_epoch ~snapshot:(snd !enrollment_ref) tx
    in
    let module Enroll_delivery = Octra_node_runtime.Set_delivery.Relay in
    let fold_delivery = Enroll_delivery.create ~post:post_fold
      ~broadcast:(fun frame ->
        match !swarm_ref with
        | None -> Lwt.return_unit
        | Some swarm -> Octra_net.P2p_swarm.broadcast swarm frame)
      ~warn:(Log.warn "validator" "event = set_post_failed reason = %s") () in
    let duty_running = ref true in
    let retry_fold ~bonded_epoch ~current:owned tx =
      let wait reason = Lwt.return_error (Set_post.Wait reason) in
      let head = Octra_core.Head_manifest.get_cached () in
      let current () = !duty_running && owned () && Octra_core.Head_manifest.get_cached () = head in
      match refresh_enrollment () with
      | Error reason -> wait reason
      | Ok { entry = Some entry; head_epoch; _ }
        when entry.bonded_epoch = bonded_epoch && entry.exit_epoch = None ->
        let ready () =
          match Octra_core.Head_manifest.get_cached (), Ledger.find_opt ledger tx.Transaction.from with
          | Some head, Some account -> current () && head.epoch_id = head_epoch
              && account.Ledger.nonce < tx.nonce
              && fold_eligibility ~bonded_epoch tx = Set_post.Eligible
          | _ -> false in
        let control action = Octra_core.Validator_control.guard validator_control (exit_identity entry) action in
        let guard stage = control (fun () -> if ready () then stage () else Error "validator duty head changed") in
        begin
          match control (fun () -> Ok (ready ())) with
          | Ok true -> Enroll_delivery.retry ~current ~guard ?frame:(opening_frame ()) ?opening:(opening_fees ()) ?fees
            ~bft_mode:consensus_mode rest_runtime ledger fold_delivery tx
          | Ok false -> wait "validator duty head changed"
          | Error reason ->
            Log.warn "validator" "event = %s reason = %s"
              (Set_actor.event Set_actor.Control) reason;
            wait reason
        end
      | Ok _ -> wait "validator duty enrollment changed"
    in
    let fold_post =
      Set_post.create Set_post.{
        now = Unix.gettimeofday;
        wait = Lwt_unix.sleep;
        staged = (fun hash -> Staging.find_by_hash hash <> None);
        landed = (fun tx ->
          match Ledger.find_opt ledger tx.Transaction.from with
          | Some account -> account.Ledger.nonce >= tx.nonce
          | None -> false);
        post = (fun _ -> Lwt.return_error
          (Set_post.Refused "validator duty retry policy is missing"));
        warn = (fun reason ->
          Log.warn "validator"
            "event = set_post_failed reason = %s"
            reason);
      }
    in
    let fold_point () =
      let epoch = !current_epoch in
      let head =
        match Octra_core.Head_manifest.get_cached () with
        | None -> None
        | Some head -> Some (Int64.of_int head.epoch_id)
      in
      Set_actor.{
        epoch = Int64.of_int epoch;
        head;
        finalized = Consensus_finality_state.has_finalized finality_state epoch;
      }
    in
    let module Wallet_duty = Octra_node_runtime.Ready_sender in
    let sign_ready ?(marks = false) ~timed ~epoch nonce message =
      let draft = Transaction.{from = wallet.address; to_ = wallet.address;
        amount = Z.zero; nonce; ou = Z.zero; timestamp = Unix.gettimeofday ();
        signature = ""; public_key = Some wallet.pub; message = Some message;
        op_type = ValidatorReady; encrypted_data = None} in
      Octra_node_runtime.Set_delivery.sign ~timed ~marks ?book:fees ~at:(Some (rules, epoch))
        ~signing:(rest_runtime.signing ()) ~key:wallet.priv draft in
    let wallet_slot ~nonce ~hash =
      !duty_running && not (Set_post.pending fold_post) &&
      match Ledger.find_opt ledger wallet.address with
      | Some account when account.nonce < max_int && nonce = account.nonce + 1 ->
        Staging.duty_nonce wallet.address account.nonce = Some nonce
        || Option.fold ~none:false ~some:(fun hash -> Option.is_some (Staging.find_by_hash hash)) hash
      | _ -> false in
    let reward_sender =
      if recovery_mode || publisher_mode || not consensus_mode || not (String.equal chain_id "octra-mainnet")
        || observer_mode && not permissionless_validator_lifecycle then None else
      let key = Base64.decode_exn wallet.Wallet.priv
        |> Mirage_crypto_ec.Ed25519.priv_of_octets |> Result.get_ok in
      let check bonded_epoch (tx : Transaction.t) =
        match refresh_enrollment () with
        | Error _ -> Set_post.Paused
        | Ok {entry = Some entry; duty; head_epoch; _} when entry.bonded_epoch = bonded_epoch
          && entry.exit_epoch = None && (Option.is_some duty || paid_claim (Int64.succ (Int64.of_int head_epoch)) tx.message) ->
          fold_eligibility ~bonded_epoch tx
        | Ok _ -> Set_post.Expired in
      let post ~current bonded_epoch tx =
        Lwt.map (function Ok () | Error (Set_post.Wait _) -> Ok ()
          | Error (Set_post.Refused reason | Set_post.Retry reason) -> Error reason)
          (retry_fold ~bonded_epoch ~current tx) in
      let sign (request : Wallet_duty.request) ~nonce =
        match refresh_enrollment () with
        | Ok snapshot when !duty_running && (Option.is_some snapshot.duty || paid_claim request.height (Some request.message))
            && Int64.of_int snapshot.head_epoch = Int64.pred request.height && snapshot.state_root = request.root
            && Option.is_some request.proposal && snapshot.head_proposal_id = request.proposal
            && Set_actor.plan ~epoch:request.height (fold_point ()) = Ok (Int64.pred request.height) ->
          begin match snapshot.entry with
          | Some entry when entry.bonded_epoch = request.bond && entry.exit_epoch = None ->
            begin match Octra_core.Validator_control.guard validator_control (exit_identity entry)
              (fun () -> Ok (if wallet_slot ~nonce ~hash:None then Result.map Option.some (sign_ready ~timed:true ~marks:(paid_marks request.height) ~epoch:request.height nonce request.message)
                else Ok None)) with
            | Ok result -> result | Error _ -> Ok None
            end
          | _ -> Ok None
          end
        | _ -> Ok None in
      let control : Wallet_duty.control = {available = wallet_slot; sign; check; post; rewards = not observer_mode} in
      Some (Wallet_duty.start_wallet_with ~rules closing_parent ~control ~chain_id ~store
        ~head:Octra_core.Head_manifest.get_cached ~address:wallet.address ~key ~directory:data_dir
        ~now_ms:(fun () -> Z.of_float (Unix.gettimeofday () *. 1000.))
        ~send:(fun tx -> Lwt_result.map ignore (Rest.stage_tx ?frame:(opening_frame ()) ?opening:(opening_fees ()) ?fees
          ~bft_mode:consensus_mode rest_runtime ledger tx))
        ~warn:(Log.warn "validator" "event = reward_sender reason = %s"))
    in
    let send_fold ~epoch action =
      let send ~head_epoch ~head_proposal_id state_root =
        let open Lwt.Syntax in
        let* message = match state_root with
          | None -> Lwt.return_error "validator set fold head root is unavailable"
          | Some state_root -> fold_message action ~head_epoch ~state_root ~head_proposal_id in
        if not !duty_running then Lwt.return_error (Set_actor.Control, "wallet duty stopped")
        else if timed_duty (Int64.to_int epoch) then
          match reward_sender, action, state_root, message, snd !enrollment_ref with
          | Some owner, (Set_actor.Pulse | Set_actor.Appeals _), Some root, Ok message, Ok {entry = Some entry; duty; _}
            when (action = Set_actor.Pulse && Option.is_some duty || paid_claim epoch (Some message)) && entry.exit_epoch = None ->
            if Wallet_duty.offer owner {height = epoch; bond = entry.bonded_epoch; root; proposal = head_proposal_id; message}
            then Lwt.return_ok ()
            else Lwt.return_error (Set_actor.Control, "wallet duty stopped")
          | _ -> Lwt.return_error (Set_actor.Receipt, "timed enrollment unavailable")
        else
        let sign () =
          let ( let* ) = Result.bind in
          let* message = message in
          let* _ = Set_actor.plan ~epoch (fold_point ())
            |> Result.map_error Set_actor.reason in
          Rest.expire_duty ~sender:wallet.address rest_runtime ();
          match state_root, Ledger.find_opt ledger wallet.address with
          | None, _ -> Error "validator set fold head root is unavailable"
          | _, None -> Error "validator set fold account is unavailable"
          | Some _, Some account ->
            match Staging.duty_nonce wallet.address account.Ledger.nonce with
            | None -> Error "validator duty nonce is pending"
            | Some nonce -> sign_ready ~timed:false ~epoch nonce message
        in
        if Set_post.pending fold_post then Lwt.return_ok ()
        else match snd !enrollment_ref with
        | Ok { entry = Some entry; head_epoch = recorded; _ }
          when Int64.of_int recorded = head_epoch && entry.exit_epoch = None ->
          let guard action = Octra_core.Validator_control.guard validator_control (exit_identity entry) action in
          begin match guard (fun () -> Ok (sign ())) with
          | Error error -> Lwt.return_error (Set_actor.Control, error)
          | Ok signed ->
            let+ staged = match signed with
              | Error _ as error -> Lwt.return error
              | Ok tx -> Octra_node_runtime.Set_delivery.stage ~guard ?frame:(opening_frame ()) ?opening:(opening_fees ())
                ?fees ~bft_mode:consensus_mode rest_runtime ledger tx in
            Result.map_error (fun error -> Set_actor.Send, error) staged
            |> Result.map (fun staged ->
              let retry = Set_post.{
                eligible = fold_eligibility ~bonded_epoch:entry.bonded_epoch;
                post = retry_fold ~bonded_epoch:entry.bonded_epoch;
                retain = Option.is_some head_proposal_id;
              } in
              Octra_node_runtime.Set_delivery.put ~retry fold_post staged)
          end
        | _ -> Lwt.return_error (Set_actor.Receipt, "validator duty enrollment changed")
      in
      if Set_post.pending fold_post then begin
        Set_post.tick fold_post;
        Lwt.return_ok ()
      end else if not (fold_enabled !current_epoch) then
        Lwt.return_error (Set_actor.Send, "validator set fold rule is not active")
      else
        match Set_actor.plan ~epoch (fold_point ()) with
        | Error reason -> Lwt.return_error (Set_actor.Send, Set_actor.reason reason)
        | Ok head_epoch ->
          let open Lwt.Syntax in
          match Rule_graph.ready_exec rules ~epoch:(Int64.to_int epoch) with
          | Error reason -> Lwt.return_error (Set_actor.Send, Rule_graph.fault_message reason)
          | Ok Rule_graph.Active ->
            begin match refresh_enrollment () with
            | Ok snapshot when Int64.of_int snapshot.head_epoch = head_epoch
                               && Option.is_some snapshot.head_proposal_id ->
              begin match Set_actor.plan ~epoch (fold_point ()) with
              | Error reason -> Lwt.return_error (Set_actor.Send, Set_actor.reason reason)
              | Ok _ -> send ~head_epoch ~head_proposal_id:snapshot.head_proposal_id
                (Some snapshot.state_root)
              end
            | _ -> Lwt.return_error (Set_actor.Receipt, "validator duty head certificate is unavailable")
            end
          | Ok Rule_graph.Prior ->
            let* state_root = ready_state_root_at (Int64.to_int head_epoch) in
            match Set_actor.plan ~epoch (fold_point ()) with
            | Error reason -> Lwt.return_error (Set_actor.Send, Set_actor.reason reason)
            | Ok _ -> send ~head_epoch ~head_proposal_id:None state_root
    in
    let fold_actor =
      Set_actor.create
        ~first_ready:(fun epoch -> match snd !enrollment_ref with
          | Ok snapshot when Int64.of_int snapshot.head_epoch = Int64.pred epoch ->
            timed_duty (snapshot.head_epoch + 1) && snapshot.sets = (None, None) && Option.is_some snapshot.duty
          | _ -> false)
        ~batch:(Octra_node_runtime.Duty_rules.for_epoch rules ~head:duty_height)
        ~cfg:(fun epoch -> Octra_core.Set_terms.duty (Some rules) ~epoch:(Int64.to_int epoch))
        ~observe:(fun (entry : Set_actor.observation) ->
        let vote = entry.proof.vote in
        Log.info "validator"
          "event = set_proof stage = %s proof = %s chain = %s validator = %s vote_epoch = %Ld round = %d epoch = %Ld"
          (Set_actor.stage_name entry.stage) (Set_actor.proof_key entry.proof)
          vote.chain_id vote.validator vote.epoch_id vote.round entry.epoch)
        Set_actor.{
        read = Octra_node_runtime.Set_delivery.receipt_at ~store ~head:Octra_core.Head_manifest.get_cached
          ~address:wallet.address;
        sample = (fun () ->
          let epoch = !current_epoch in
          {
            epoch = Int64.of_int epoch;
            active = Octra_consensus.C_types.is_validator !consensus_validator_set_ref wallet.address;
            bonded = if fold_enabled epoch then fold_bonded epoch else Ok false;
          });
        peers = (fun () ->
          match !swarm_ref with
          | Some swarm -> Octra_net.P2p_swarm.connected_count swarm
          | None -> 0);
        send = send_fold;
        warn = (fun fault reason ->
          Log.warn "validator"
            "event = %s reason = %s"
            (Set_actor.event fault) reason);
      }
    in
    fold_wake := (fun ~head ->
      Option.iter (fun sender -> ignore (Wallet_duty.wake sender)) reward_sender;
      Rest.expire_duty rest_runtime ();
      Set_post.tick fold_post;
      match Set_actor.wake fold_actor ~head with
      | Set_actor.Accepted -> ()
      | Set_actor.Busy ->
        Log.warn "validator"
          "event = set_actor_overload head = %d"
          head
      | Set_actor.Stopped ->
        Log.warn "validator"
          "event = set_actor_stopped head = %d"
          head);
    let bind_fold driver =
      Octra_consensus.C_driver.set_fold_handler
        ~collect:(fun epoch -> epoch >= 0L && epoch < Int64.of_int max_int
          && let at = Int64.to_int epoch + 1 in
             timed_duty at && Rule_graph.duty_marks rules ~epoch:at = Ok Rule_graph.Active)
        driver
        (fun ~next_epoch proof ->
          match Set_actor.notify fold_actor ~epoch:next_epoch proof with
          | Set_actor.Accepted -> ()
          | Set_actor.Busy ->
            Log.warn "validator"
              "event = set_actor_overload epoch = %Ld"
              next_epoch
          | Set_actor.Stopped ->
            Log.warn "validator"
              "event = set_actor_stopped epoch = %Ld"
              next_epoch)
    in
    let run_preverify prepared root txs =
      let open Lwt.Syntax in
      let epoch = !current_epoch in
      let private_work = match Rule_graph.private_work ~rules ~chain_id (Int64.of_int epoch) with
        | Ok work -> work | Error reason -> failwith reason in
      let math =
        match Rule_graph.math rules ~epoch with
        | Ok mode -> mode = Rule_graph.Active
        | Error fault -> failwith (Rule_graph.fault_message fault)
      in
      let lookup tx =
        if !current_epoch <> epoch then
          Lwt.return Octra_core.Preverify_availability.Unmanaged
        else
          let* result = prepared tx in
          Lwt.return
            (if !current_epoch = epoch then result
             else Octra_core.Preverify_availability.Unmanaged)
      in
      let* result =
        Octra_core.State_preview.for_checks ~base_store:store ~base_ledger:ledger
          ~epoch_id:epoch ~root txs (fun ledger ->
            let* batch =
              Octra_core.Preverify_worker.run_many
                ~at:(rules, epoch)
                ?private_work
                ~registered:(registered_at epoch)
                ~keyed:(proof_key_at epoch) ~math
                ~cipher_mode:(cipher_at epoch)
                ~field_policy:(private_field_policy epoch)
                ~strict:(private_proof_strict epoch)
                ?ledger
                ~result_policy:(private_result_policy epoch)
                ~circle_preverify:
                  (Consensus_circle_preverify.run circle_preverify)
                ~circle_cell_preverify:
                  (Consensus_circle_cell_preverify.run circle_cell_preverify)
                ~legacy_replay:(fun ~address ~cipher ->
                  legacy_replay
                    ~epoch
                    ~address
                    ~cipher)
                ~prepared:lookup
                txs
            in
            Lwt.return_ok batch)
      in
      match result with
      | Ok batch -> Lwt.return batch
      | Error reason ->
        Log.info "consensus"
          "event = preverify_deferred reason = %s"
          reason;
        Lwt.return
          (Octra_core.Preverify_worker.defer
             "preverify_state_changed"
             txs)
    in
    let build_preverify, validate_preverify = Consensus_preverify_role.for_pools
      ~private_pool:private_preverify ~key_pool:key_switch_preverify run_preverify in
    Consensus_driver_boot_shell.run ?genesis ?local
      Consensus_driver_boot_shell.{
        env = env_opt;
        env_int;
        data_dir;
        chain_id;
        snapshot = Snapshot_authority.certificate snapshot;
        opening_voters;
        opening_parent;
        opening_signer;
        store;
        chaindata;
        consensus_mode;
        voting = voting_consensus_mode;
        observer = observer_mode;
        consensus_port;
        consensus_peers;
        role_label = Octra_consensus.C_role.label consensus_role;
        wallet = {
          address = wallet.address;
          pub = wallet.pub;
          priv = wallet.Wallet.priv;
        };
        p2p_refs = {
          consensus_config_hash = consensus_config_hash_ref;
          consensus_validator_set = consensus_validator_set_ref;
          scheduled_validator_set = scheduled_validator_set_ref;
          set_swarm = (fun swarm ->
            swarm_opt := Some swarm;
            swarm_ref := Some swarm;
            Octra_net.P2p_swarm.set_peer_hook swarm (fun _ ->
              if Octra_net.P2p_swarm.connected_count swarm = 1 then begin
                match Octra_core.Head_manifest.get_cached () with
                | Some head -> (!fold_wake) ~head:head.epoch_id
                | None -> Set_post.tick fold_post
              end));
        };
        current_epoch;
        consensus_finalized;
        catchup_active = catchup_in_progress;
        catchup_queue;
        runtime_state = consensus_state;
        liveness_state = consensus_liveness;
        driver_ref;
        on_driver = bind_fold;
        proposal_state;
        proposal_bundles;
        bundle_runtime = proposal_bundle_runtime;
        proposal_limits = bft_proposal_limits;
        current_round = current_consensus_round;
        finality = finality_callbacks;
        catchup_queue_node = catchup_node_queue;
        read_active_validator_meta = (fun () ->
          irmin_get_meta store Octra_core.Validator_set_update.active_meta_key);
        read_pending_validator_meta = (fun () ->
          irmin_get_meta store Octra_core.Validator_set_update.pending_meta_key);
        read_head_hash = (fun () -> irmin_get_head_hash store);
        get_meta = irmin_get_meta store;
        duty_state = (fun head -> Rest.run_s (Status_read_rpc.duty_state ~store ~head));
        read_persistent_pending = (fun () ->
          Store_irmin.get_meta store
            Octra_core.Validator_set_update.pending_meta_key);
        root_of_head_hash = hex_to_raw32_lossy;
        root_to_raw32;
        raw_to_hex;
        read_prev_ledger_root = (fun () -> Store_irmin.get_head_hash store);
        find_account = Ledger.find_opt ledger;
        build_preverify;
        validate_preverify;
        proposal_preview;
        rules;
        method_preview = Consensus_proposal_preview_shell.members preview_runtime ~capture:true ~catch_exn:true;
        prepare_at;
        proposal_fees;
        apply_catchup_record;
        catchup_base_eic = catchup_base_eic_root;
        next_txid = (fun () -> Store_chaindata.next_txid chaindata);
        cached_head = Octra_core.Head_manifest.get_cached;
        committed_epoch_root_raw = driver_roots.committed_epoch_root_raw;
        committed_head_epoch = driver_roots.committed_head_epoch;
        read_local_root_raw = driver_roots.read_local_root_raw;
        read_local_ledger_root_raw = driver_roots.read_local_ledger_root_raw;
        cached_root = driver_roots.cached_root;
        clear_state_attested;
        set_state_attested;
        clear_quarantine;
        mark_quarantine;
        validator_pubkeys_for_epoch;
        proposal_capacity = Staging.max_ou_per_epoch;
        save_drops;
        quarantine_mismatch_threshold;
        soft_catchup_max_lag;
        quarantine_ahead_streak_threshold;
        quarantine_ahead_grace_epochs;
        quarantine_ahead_drift_tolerance;
        quarantine_poll_sec;
        liveness_stall_sec = consensus_liveness_stall_sec;
        state_readable = (fun () ->
          not (Epoch_visibility.is_applying epoch_visibility));
        sleep = Lwt_unix.sleep;
        now = Unix.gettimeofday;
        require_sync;
        exit_error;
        exit_refused;
      };

    let sync_task () =
      Sync_publish.run
        Sync_publish.{
          rules = Some rules;
          migration = Pvac_migration_check.root migration_checks;
          data_dir;
          chain_id;
          store;
          chaindata;
          wallet;
          force_publish = publisher_mode;
          config_hash = (fun () -> Snapshot_authority.config snapshot);
          trusted_validator_set = (fun () -> Snapshot_authority.validators snapshot);
          head = Octra_core.Head_manifest.get_cached;
          read_finality = (fun epoch ->
            Consensus_finality_journal.read_committed_epoch ~rules
              ~chain_id
              ~epoch
              data_dir);
          read_root = (fun epoch ->
            Consensus_finality_journal.read_committed_epoch ~rules
              ~chain_id
              ~epoch
              data_dir);
          exporter_set = (fun () -> Snapshot_authority.exporters snapshot);
          certificate_path = (fun () ->
            State_sync_http.certificate_path ~data_dir);
          now = Unix.gettimeofday;
          sleep = Lwt_unix.sleep;
          info = Log.info "state_sync" "%s";
          warn = Log.warn "state_sync" "%s";
        }
    in
    let compute_identity =
      Octra_node_runtime.P2p_config.identity
        ~priv_b64:wallet.Wallet.priv
        ~pub_b64:wallet.pub in
    let compute_raw_root value =
      if Octra_node_runtime.Text.is_hex_len 64 value then
        Some (Octra_node_runtime.Text.hex_to_string value)
      else
        None in
    let compute_state_root_at epoch_id =
      if epoch_id < 0L || epoch_id > Int64.of_int max_int then None
      else
        match Store_chaindata.get_epoch_header chaindata (Int64.to_int epoch_id) with
        | None -> None
        | Some header -> compute_raw_root header.Octra_core.Epochlog.state_root in
    let compute_index_root_at epoch_id =
      if epoch_id < 0L || epoch_id > Int64.of_int max_int then None
      else
        snd (Store_chaindata.get_epoch_index_commitment chaindata (Int64.to_int epoch_id)) in
    let compute_history = try Ok (Octra_core.Compute_history.open_db
      ~chain_id ~node_id:wallet.address data_dir) with error ->
      let reason = Printexc.to_string error in
      Log.warn "compute" "event = history status = unavailable reason = %s" reason;
      Error reason in
    let compute_provider =
      match
        Resource_compute_config.of_inputs
          ~cli_enabled:(cli_has_flag "--compute-provider")
          ~getenv:env_opt
      with
      | Error reason ->
        Log.fatal "compute"
          "event = provider_config status = rejected reason = %s"
          reason;
        exit_error ()
      | Ok Resource_compute_config.Disabled ->
        Log.info "compute" "event = provider status = disabled";
        None
      | Ok (Resource_compute_config.Enabled limits) ->
        Option.map (fun history ->
        let deps =
          Resource_compute_engine.native_deps
            ~chain_id
            ~limits
            ~store
            ~state_root_at:compute_state_root_at
            ~index_root_at:compute_index_root_at in
        let engine = try Resource_compute_engine.create ~limits ~deps with error ->
          Octra_core.Compute_history.close history;
          raise error in
        (match Resource_compute_engine.native_accelerator limits.accelerator with
         | Error reason ->
           Log.warn "compute"
             "event = provider status = unavailable accelerator = %s reason = %s"
             (Resource_compute_config.accelerator_name limits.accelerator)
             reason
         | Ok () ->
           Log.info "compute"
             "event = provider status = enabled accelerator = %s lanes = %d memory_bytes = %Ld"
             (Resource_compute_config.accelerator_name limits.accelerator)
             limits.lanes
             limits.memory_bytes);
        Resource_compute_service.{ limits; engine }) (Result.to_option compute_history)
    in
    let compute_head () =
      match Octra_core.Head_manifest.get_cached () with
      | None -> None
      | Some head ->
        Option.map
          (fun state_root -> Resource_compute_service.{
             epoch_id = Int64.of_int head.Octra_core.Head_manifest.epoch_id;
             state_root;
           })
          (compute_raw_root head.state_root) in
    let compute_frame payload =
      Octra_net.P2p_frame.{ msg_type = msg_resource_compute; payload } in
    let resource_compute =
      Resource_compute_service.create
        ~deps:Resource_compute_service.{
          chain_id;
          node_id = wallet.address;
          sign = compute_identity.sign_fn;
          validator_set = (fun () -> !consensus_validator_set_ref);
          head = compute_head;
          state_root_at = compute_state_root_at;
          funding = (fun head header ->
            Octra_core.Compute_funding.observe
              ?index_root:(compute_index_root_at head.epoch_id)
              ~chain_id ~epoch:head.epoch_id
              ~state_root:(Octra_node_runtime.Text.raw_to_hex head.state_root)
              ~header store);
          self_test = (match compute_provider with
            | None -> fun () -> Resource_compute_engine.native_self_test ()
            | Some provider ->
              fun () -> Resource_compute_engine.self_test provider.engine);
          nonce = (fun () -> Mirage_crypto_rng.generate 32);
          now = (fun () -> Int64.of_float (Unix.gettimeofday () *. 1000.));
          cancel_rounds = (fun () -> match compute_head () with
            | Some head when head.epoch_id >= 0L && head.epoch_id < Int64.of_int max_int ->
              Rule_graph.vm_bytes rules ~epoch:(Int64.to_int head.epoch_id) = Ok Rule_graph.Active
            | _ -> false);
          send = (fun ~peer payload -> match !swarm_opt with
            | Some swarm -> Octra_net.P2p_swarm.send_to swarm ~peer_id:peer (compute_frame payload)
            | None -> Lwt.return_unit);
          broadcast = (fun payload ->
            let required = match Octra_consensus.Resource_compute_protocol.decode payload with
              | Reveal _ -> true | _ -> false in
            match !swarm_opt with
            | Some swarm -> Octra_net.P2p_swarm.broadcast ~required swarm (compute_frame payload)
            | None when required -> Lwt.fail_with "compute network unavailable"
            | None -> Lwt.return_unit);
          relay = (fun ~source payload ->
            match !swarm_opt with
            | Some swarm ->
              Octra_net.P2p_swarm.broadcast_except
                swarm
                ~except:source
                (compute_frame payload)
            | None -> Lwt.return_unit);
          sleep = Lwt_unix.sleep;
        }
        ~provider:compute_provider ~history:compute_history in

    let orders ~rpc = Rest.program_pool ~rpc ~route rest_runtime ~opening:opening_fees ~rules ~fees ~ledger store in
    let relay_task () = Relay.run ~available:route.available
      ~confirmed
      ~now:Unix.gettimeofday ~sleep:Lwt_unix.sleep ~drift:Rest.max_timestamp_drift
      ~duty:(fun now -> match rest_runtime.duty (), rest_runtime.check_ingress [] with
        | Ok state, Ok at ->
          let timed = Octra_node_runtime.Reward_pool.timed (rest_runtime.reward_state ()) in
          Octra_node_runtime.Tx_view.duty_retry ?at ~timed ~now ~duty:state.point ~bft_mode:consensus_mode
        | _ -> fun _ -> false)
      ~send:(fun hashes -> match !swarm_ref with None -> Lwt.return_false
        | Some swarm -> Octra_net.P2p_swarm.announce_to_voters swarm hashes) in
    let rpc_task =
      Rest.start_task rest_runtime ~route ~orders:(orders ~rpc:true) ~snapshot ~opening_frame
        ~port:api_port ~grpc ~data_dir ~store ~ledger ~tree_ref:tree ~wallet
        ~chain_id ~consensus_config_hash_ref ~consensus_validator_set_ref
        ~scheduled_validator_set_ref ~current_epoch ~total_tx_count
        ~validator_view_sk ~validator_view_pub ~program_trust ~chaindata
        ~migration_checks
        ~rules
        ~consensus_driver_ref:driver_ref
        ~epoch_visibility
        ~resource_compute
        ~wallet_duty:(Wallet_duty.activity reward_sender)
        ~validator_enrollment:(fun () -> fst !enrollment_ref)
    in
    let relay = if observer_mode && not recovery_mode then Some (Relay.reply_budget (), orders ~rpc:true) else None in
    Startup_node_launch_shell.run ?relay ?orders:(orders ~rpc:false)
      ~exit_refused
      ~shutdown:(fun () ->
        duty_running := false;
        fold_wake := (fun ~head:_ -> ());
        Set_post.stop fold_post;
        let prices_done = price_event Stop in
        let relay_done = Enroll_delivery.shutdown fold_delivery in
        Lwt.finalize
          (fun () -> Lwt.finalize
            (fun () -> Lwt.join [prices_done; relay_done;
              Option.fold ~none:Lwt.return_unit ~some:Wallet_duty.shutdown reward_sender;
              Set_actor.shutdown fold_actor])
            (fun () -> Resource_compute_service.shutdown resource_compute))
          (fun () -> Lwt.finalize State_sync_http.shutdown (fun () ->
            Octra_node_runtime.Drop_sink.finish
              ~close:(fun () -> Tx_drop.close drop_db) drop_sink)))
      ~duty_head:(fun () -> match rest_runtime.duty () with Ok duty -> duty.point | Error _ -> None)
      ~ingress:rest_runtime.check_ingress
      ~bft_mode:consensus_mode
      Startup_node_launch_shell.{
        p2p_port;
        rpc = rpc_task;
        services = (fun () -> Lwt.bind (term ()) (fun () ->
          Option.fold ~none:Lwt.return_unit ~some:Octra_consensus.C_driver.stop !driver_ref))
          :: (if observer_mode && not recovery_mode then [relay_task] else [])
          @ (if recovery_mode then [] else [sync_task;
          Octra_node_runtime.Staging_expiry.run
            ~confirmed_nonce:(fun address -> Option.map (fun (account : Ledger.account) -> account.nonce)
              (Ledger.find_opt ledger address))
            ~save:save_drops ~notify:Rest.notify_staging_update]);
        observer = observer_mode;
        follow = consensus_mode;
        tick_loop;
        swarm = !swarm_opt;
        guard = tx_gossip_guard;
        find_tx = (fun hash ->
          match Staging.find_by_hash hash with
          | Some _ as tx -> tx
          | None -> Consensus_bundle_cache.find_shared proposal_bundles hash);
        find_account = Ledger.find_opt ledger;
        add_tx = (fun tx ->
          let frame = opening_frame () in
          Rest.stage_tx ?frame ?fees ?opening:(Option.bind frame Octra_node_runtime.Opening_frame.prices)
            ~relay:false
            ~bft_mode:consensus_mode
            rest_runtime
            ledger
            tx);
        now = Unix.gettimeofday;
        max_drift = Rest.max_timestamp_drift;
        timed = (fun () -> Octra_node_runtime.Reward_pool.timed (rest_runtime.reward_state ()));
        signing = rest_runtime.signing;
        driver_ref;
        resource_compute = Some resource_compute;
        exit_fatal = exit_error;
      };
    if Epoch_visibility.stopped epoch_visibility then begin
      try
        if Octra_core.Wal.read_pending data_dir <> [] then failwith "epoch journal is still pending";
        if Option.is_some (Octra_core.Epoch_commit_marker.read_marker data_dir) then
          failwith "epoch commit is still pending";
        Store_chaindata.fsync chaindata;
        if not borrowed then begin
          Lwt_main.run (Store_irmin.close store);
          Store_chaindata.close chaindata
        end;
        true
      with error ->
        Log.fatal "init" "event = node_stop status = refused reason = %S" (Printexc.to_string error);
        exit_refused ()
    end else false in
    let closed = if cli_has_flag "--open-archive" then begin
      (match Array.to_list Sys.argv with
       | [_; "--open-archive"] | [_; "--open-archive"; "--observer"] | [_; "--observer"; "--open-archive"] -> ()
       | _ -> refuse_inputs "unexpected archive startup arguments");
      let source = match Octra_node_runtime.Opening_release.archive () with
        | Ok value -> value | Error reason -> refuse_inputs reason in
      require_wal (Wal_start.recover ~data_dir (fun () ->
        Octra_node_runtime.Opening_start.with_node ~env:env_opt ~dir:data_dir source (fun first -> start (Some first) None)))
    end else
      let wait = float_of_int lock_wait in
      let resumed = require_wal (Wal_start.recover ~data_dir (fun () ->
        Octra_node_runtime.Opening_start.restart ~env:env_opt ~dir:data_dir ~wait opening (fun first -> start (Some first) None))) in
      match resumed with
      | Some closed -> closed
      | None ->
        let grant = require_wal (Wal_start.recover ~data_dir (fun () ->
          Startup_store_shell.reserve_restart ~trust:opening ~env:env_opt ~lock_wait:wait data_dir)) in
        start None (Some grant) in
    if closed then Log.info "init" "event = node_stop status = closed")