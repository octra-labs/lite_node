(* SPDX-License-Identifier: BSD-3-Clause *)
(* Copyright (c) 2023-2026 Octra Labs <dev@octra.org> *)

open Lwt.Infix

type gc_config = {
  max_overhead : int;
  space_overhead : int;
  minor_heap_size : int;
}

type network_config = {
  api_port : int;
  p2p_port : int;
  consensus_port : int;
  consensus_peers : string list;
  chain_id : string;
}

type local_wallet_check =
  | Wallet_admitted
  | Missing_voting_validator
  | Missing_non_voting_validator
  | Pubkey_mismatch_voting
  | Pubkey_mismatch_non_voting

let parse_int ~default raw =
  match int_of_string_opt raw with
  | Some value -> value
  | None -> default

let parse_int64 ~default raw =
  match Int64.of_string_opt raw with
  | Some value -> value
  | None -> default

let parse_float ~default raw =
  match float_of_string_opt raw with
  | Some value -> value
  | None -> default

let int_env env name fallback =
  match env name with
  | Some raw -> parse_int ~default:fallback raw
  | None -> fallback

let string_env env name fallback =
  match env name with
  | Some raw -> raw
  | None -> fallback

let csv_env env name =
  match env name with
  | Some raw -> String.split_on_char ',' raw
  | None -> []

let gc_config ~env =
  {
    max_overhead = 1_000_000;
    space_overhead = int_env env "OCTRA_GC_SPACE_OVERHEAD" 80;
    minor_heap_size = int_env env "OCTRA_GC_MINOR_HEAP" 2_097_152;
  }

let network_config ~env =
  {
    api_port = int_env env "OCTRA_API_PORT" 8080;
    p2p_port = int_env env "OCTRA_P2P_PORT" 9000;
    consensus_port = int_env env "OCTRA_CONSENSUS_PORT" 0;
    consensus_peers = csv_env env "OCTRA_PEERS";
    chain_id = (match env "OCTRA_CHAIN_ID" with
      | Some id when String.trim id <> "" -> id
      | _ -> invalid_arg "chain id is required");
  }

let epoch_duration =
  Epoch_cadence.minimum_seconds

let operator_rpc ~env config =
  let configured = env "OCTRA_OPERATOR_RPC_URL" in
  if config.chain_id <> "octra-mainnet" then Ok configured
  else if config.api_port < 1 || config.api_port > 65535 ||
    (match env "OCTRA_API_PORT" with None -> false | Some raw -> raw <> string_of_int config.api_port) then
    Error "invalid mainnet RPC port"
  else
    let local = Uri.make ~scheme:"http" ~host:"127.0.0.1" ~port:config.api_port ~path:"/rpc" ()
      |> Uri.to_string in
    match configured with
    | Some url when url <> local -> Error "mainnet operator RPC must use the local API port"
    | _ -> Ok (Some local)

let node_start_messages ~version ~validator ~storage ~store_path config =
  [
    Printf.sprintf
      "node version = %s validator = %s storage = %s"
      version
      validator
      storage;
    Printf.sprintf
      "api = http://localhost:%d p2p = localhost:%d consensus = %d"
      config.api_port
      config.p2p_port
      config.consensus_port;
    Printf.sprintf
      "path = %s epoch_duration = %.0fs"
      store_path
      epoch_duration;
  ]

let log_node_start ~info ~version ~validator ~storage ~store_path
    config =
  node_start_messages
    ~version
    ~validator
    ~storage
    ~store_path
    config
  |> List.iter info

let data_dir ~env =
  string_env env "OCTRA_DATA_DIR" "data"

let restricted_input row =
  let key = match String.index_opt row '=' with
    | None -> row
    | Some stop -> String.sub row 0 stop in
  let groups = ["OCTRA_REPLAY_"; "OCTRA_CHAOS_"; "OCTRA_SKIP_"; "OCTRA_P2P_UPGRADE_"; "OCTRA_P2P_ROLLBACK_"] in
  let names = ["OCTRA_BFT_RELEASE_PROFILE"; "OCTRA_BFT_CRYPTO_PROFILE"; "OCTRA_BFT_ADMIT_OPS";
    "OCTRA_BFT_PROPOSAL_MAX_BYTES"; "OCTRA_BFT_PROPOSAL_MAX_TXS"; "OCTRA_BFT_PROPOSAL_MAX_OU";
    "OCTRA_BFT_TIMEOUT_BASE_MS"; "OCTRA_BFT_TIMEOUT_ROUND_MS"; "OCTRA_BFT_PROPOSE_TIMEOUT_MS";
    "OCTRA_BFT_PROPOSAL_BUILD_GRACE_MS"; "OCTRA_BFT_PROPOSAL_VERIFY_GRACE_MS"; "OCTRA_BFT_LIVENESS_STALL_SEC";
    "OCTRA_VALIDATOR_READY_MAX_LAG_EPOCHS"; "OCTRA_CATCHUP_SOFT_MAX_LAG"; "OCTRA_QUARANTINE_POLL_SEC";
    "OCTRA_QUARANTINE_MISMATCH_THRESHOLD"; "OCTRA_QUARANTINE_AHEAD_STREAK_THRESHOLD";
    "OCTRA_QUARANTINE_AHEAD_GRACE_EPOCHS"; "OCTRA_QUARANTINE_AHEAD_DRIFT_TOLERANCE";
    "OCTRA_EXIT_AFTER_REPLAY"; "OCTRA_ALLOW_UNSAFE_QUORUM"; "OCTRA_CONSENSUS_ALLOW_DYNAMIC_PEERS";
    "OCTRA_EMISSION_GUARD"; "OCTRA_LEGACY_TOTAL_SUPPLY_RAW"; "OCTRA_P2P_REQUIRE_BINARY_HASH";
    "OCTRA_VALIDATORS_NEXT"; "OCTRA_VALIDATORS_NEXT_EPOCH"; "OCTRA_VALIDATORS_ACTIVATE_EPOCH";
    "OCTRA_STEALTH_MIN_OU"; "OCTRA_STEALTH_FEE_JITTER_MIN"; "OCTRA_STEALTH_FEE_JITTER_MAX";
    "OCTRA_STEALTH_MAX_PER_EPOCH"; "OCTRA_STEALTH_MAX_DEFER"; "OCTRA_STEALTH_INLINE_VERIFY";
    "OCTRA_FHE_MAX_PER_EPOCH"; "OCTRA_MULTI_EXEC_MAX_CALLS"; "OCTRA_FEE_RECIPIENT";
    "OCTRA_PREVERIFY_RECEIPT_ACTIVATION_EPOCH"; "OCTRA_PROPOSAL_PROTOCOL_ACTIVATION_EPOCH";
    "OCTRA_PVAC_MIGRATION_ROOT";
    Octra_core.Validator_policy.env_name] in
  if List.mem key names || List.exists (fun prefix -> String.starts_with ~prefix key) groups
  then Some key else None

let start_members local =
  let ( let* ) = Result.bind in
  let* assigned = Opening_release.funded_members () in
  match local, assigned with
  | None, Some _ -> Ok ()
  | None, None -> Error "mainnet requires an explicit validator set"
  | Some raw, _ when String.trim raw = "" -> Error "mainnet requires an explicit validator set"
  | Some raw, assigned ->
    let rows = String.split_on_char ',' raw in
    let matches row = match Validators.parsed_entry row with
      | Some (addr, key) -> Octra_core.Crypto.Address.verify_address_pubkey addr (Base64.encode_exn key)
      | None -> false in
    if Validators.entry_errors ~label:"current" rows <> [] || not (List.for_all matches rows) then
      Error "mainnet validator set is invalid"
    else Option.fold ~none:(Ok ()) ~some:(Snapshot_inputs.members rows) assigned

let check_mainnet ~role ~init_mode data_dir =
  let env = Sys.getenv_opt in
  let ( let* ) = Result.bind in
  let* _ = Octra_core.Emission_schedule.of_env ~chain_id:"octra-mainnet" env in
  let* () =
    match Array.find_map restricted_input (Unix.environment ()) with
    | Some key -> Error ("mainnet rejects " ^ key)
    | None -> Ok () in
  if init_mode then Error "mainnet cannot initialize a new chain"
  else if role = Octra_consensus.C_role.Single then Error "mainnet requires a BFT role"
  else
    let* () = start_members (env "OCTRA_VALIDATORS") in
    match Octra_core.Head_manifest.load_result data_dir with
    | Missing -> Error "mainnet requires a committed HEAD"
    | Corrupt reason -> Error ("mainnet HEAD is invalid: " ^ reason)
    | Present _ ->
      let listen_port = (network_config ~env).consensus_port in
      Lwt_main.run (Octra_net.P2p_advertise.read ~env ~listen_port)

let ensure_data_dir ~init_mode ~data_dir ~exit_fatal =
  if not (Sys.file_exists data_dir) then begin
    if not init_mode then begin
      Octra_log.fatal "init" "%s/ not found - run with --init cwd = %s"
        data_dir
        (Sys.getcwd ());
      exit_fatal ()
    end;
    Unix.mkdir data_dir 0o755
  end

let load_wallet ~path ~ensure ~address ~exit_fatal =
  try
    let wallet = ensure path in
    Octra_log.info "init" "wallet loaded addr = %s" (address wallet);
    wallet
  with e ->
    Octra_log.fatal "init" "wallet_load = failed reason = %s"
      (Printexc.to_string e);
    exit_fatal ();
    raise e

let validator_pubkeys_boot ~current ~next ~fallback =
  match current @ next with
  | [] -> fallback
  | validators -> validators

let local_wallet_check ~permissionless ~validator_env_present
    ~validators ~wallet_addr ~wallet_pub ~voting_consensus_mode
    ~consensus_mode =
  if not validator_env_present then
    Wallet_admitted
  else
    match List.assoc_opt wallet_addr validators with
  | None ->
      if voting_consensus_mode && not permissionless then
        Missing_voting_validator
      else if consensus_mode then Missing_non_voting_validator
      else Wallet_admitted
    | Some expected_pub when expected_pub <> wallet_pub ->
      if voting_consensus_mode then Pubkey_mismatch_voting
      else Pubkey_mismatch_non_voting
    | Some _ -> Wallet_admitted

let admit_local_wallet ~permissionless ~validator_env_present
    ~validators ~wallet_addr ~wallet_pub ~voting_consensus_mode
    ~consensus_mode ~role_label ~exit_fatal =
  match
    local_wallet_check
      ~permissionless
      ~validator_env_present
      ~validators
      ~wallet_addr
      ~wallet_pub
      ~voting_consensus_mode
      ~consensus_mode
  with
  | Wallet_admitted -> ()
  | Missing_voting_validator ->
    Octra_log.fatal "init"
      "local wallet addr = %s missing_from = OCTRA_VALIDATORS/OCTRA_VALIDATORS_NEXT action = refuse_consensus_start"
      wallet_addr;
    exit_fatal ()
  | Missing_non_voting_validator ->
    Octra_log.info "init"
      "local wallet addr = %s validator_set = missing role = %s"
      wallet_addr
      role_label
  | Pubkey_mismatch_voting ->
    Octra_log.fatal "init"
      "local wallet addr = %s pubkey = mismatch action = refuse_consensus_start"
      wallet_addr;
    exit_fatal ()
  | Pubkey_mismatch_non_voting ->
    Octra_log.warn "init"
      "local wallet addr = %s validator_set_pubkey = mismatch role = %s"
      wallet_addr
      role_label

let admit_wallet_validators ~permissionless ~validator_env_present
    ~current ~next ~fallback ~wallet_addr ~wallet_pub
    ~voting_consensus_mode ~consensus_mode ~role_label ~exit_fatal =
  let validators = validator_pubkeys_boot ~current ~next ~fallback in
  admit_local_wallet
    ~permissionless
    ~validator_env_present
    ~validators
    ~wallet_addr
    ~wallet_pub
    ~voting_consensus_mode
    ~consensus_mode
    ~role_label
    ~exit_fatal;
  validators

let configure_lwt_engine () =
  try
    Lwt_engine.set ~transfer:true ~destroy:true (new Lwt_engine.libev ());
    Octra_log.info "init" "lwt_engine = libev limit = no_fd_limit"
  with e ->
    Octra_log.warn "init" "lwt_engine = select limit = 1024_fd reason = %s"
      (Printexc.to_string e)

let initialize_crypto exit_fatal =
  try
    Mirage_crypto_rng_unix.use_default ();
    Zk_ffi.initialize ();
    Octra_log.info "init" "crypto = initialized"
  with e ->
    Octra_log.fatal "init" "crypto = failed error = %s" (Printexc.to_string e);
    exit_fatal ()

let set_async_exception_hook report =
  Lwt.async_exception_hook := report

let configure_lwt ~exit_fatal ~exit_refused =
  Lwt.Exception_filter.set Lwt.Exception_filter.handle_all;
  set_async_exception_hook (fun error ->
    match error with
    | Consensus_pending_commit_recovery.Store_fault reason ->
        Fun.protect ~finally:exit_refused (fun () ->
          Octra_log.fatal "runtime"
            "event = startup_store_fault reason = %s action = exit code = 78" reason)
    | Octra_core.Private_ledger.Worker_stopped _ ->
        Fun.protect ~finally:exit_refused (fun () ->
          Octra_log.fatal "runtime"
            "event = proof_worker_stopped error = %s" (Printexc.to_string error))
    | Stack_overflow | Out_of_memory ->
        Fun.protect ~finally:exit_fatal (fun () ->
          Octra_log.fatal "runtime"
            "event = async_exception status = fatal error = %s"
            (Printexc.to_string error))
    | _ ->
        Octra_log.error "runtime"
          "event = async_exception status = contained error = %s"
          (Printexc.to_string error))

let configure_process ~exit_fatal =
  configure_lwt ~exit_fatal ~exit_refused:(fun () -> Unix._exit 78);
  Octra_log.init_from_env ();
  Octra_log.info "init" "starting_node backend = irmin-pack";
  configure_lwt_engine ();
  (try Lwt_preemptive.init 4 4 (fun _ -> ()) with error ->
    Octra_log.error "init" "event = worker_start_failed error = %s" (Printexc.to_string error);
    exit_fatal ());
  initialize_crypto exit_fatal;
  Random.self_init ()

let apply_gc_config config =
  let current = Gc.get () in
  Gc.set {
    current with
    max_overhead = config.max_overhead;
    space_overhead = config.space_overhead;
    minor_heap_size = config.minor_heap_size;
  };
  Octra_log.info "init"
    "gc_config max_overhead = %d space_overhead = %d minor_heap_words = %d"
    config.max_overhead
    config.space_overhead
    config.minor_heap_size

let log_gc_snapshot () =
  let s = Gc.quick_stat () in
  let heap_mb = (s.heap_words * (Sys.word_size / 8)) / 1_048_576 in
  Octra_log.info "gc"
    "live_mb = unavailable heap_mb = %d minor_collections = %d major_collections = %d compactions = %d"
    heap_mb
    s.minor_collections
    s.major_collections
    s.compactions

let start_gc_reporter ~prune =
  Lwt.async (fun () ->
    let rec loop () =
      Lwt_unix.sleep 60.0 >>= fun () ->
      log_gc_snapshot ();
      prune ();
      loop ()
    in
    loop ())