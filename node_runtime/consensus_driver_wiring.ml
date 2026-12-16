(* SPDX-License-Identifier: BSD-3-Clause *)
(* Copyright (c) 2023-2026 Octra Labs <dev@octra.org> *)

module Transaction = Octra_core.Transaction
module Address = Octra_core.Crypto.Address
module Staging = Octra_core.Tx_staging

type prepare_at = int64 -> (Consensus_proposal.prepare option, string) result

type market = {
  read : Octra_core.Head_record.t -> (Octra_core.Fee_state.block, string) result Lwt.t;
  queue : Octra_core.Fee_state.block -> ?circles:bool -> unit -> Transaction.t list;
  members : Octra_core.Fee_state.block -> ?circles:bool -> unit -> Transaction.request list;
}

type gates = {
  consensus_mode : unit -> bool;
  voting : unit -> bool;
  state_attested : unit -> bool;
  p2p_upgrade_ready : unit -> bool;
  catchup_active : unit -> bool;
  catchup_gap_active : unit -> bool;
  pending_finalized : unit -> bool;
  quarantine_active : unit -> bool;
  quarantine_reason : unit -> string;
  mark_quarantine : string -> unit;
  clear_quarantine : string -> unit;
  prev_root_streak : unit -> int;
  set_prev_root_streak : int -> unit;
  state_root_streak : unit -> int;
  set_state_root_streak : int -> unit;
}

type node_gates_input = {
  consensus_mode : bool;
  voting : bool;
  p2p_upgrade_ready : unit -> bool;
  catchup_active : bool ref;
  catchup_queue : Consensus_catchup_queue.t;
  pending_finalized : unit -> bool;
  runtime_state : Consensus_runtime_state.t;
  mark_quarantine : string -> unit;
  clear_quarantine : string -> unit;
}

type node_gates_runtime = {
  consensus_mode : bool;
  voting : bool;
  consensus_config_hash : string ref;
  p2p_config : P2p_config.t;
  current_epoch : unit -> int;
  log_blocked : string -> int -> unit;
  catchup_active : bool ref;
  catchup_queue : Consensus_catchup_queue.t;
  pending_finalized : unit -> bool;
  runtime_state : Consensus_runtime_state.t;
  mark_quarantine : string -> unit;
  clear_quarantine : string -> unit;
}

type epoch_normalizer_runtime = {
  current_epoch : int ref;
  committed_head_epoch : unit -> int;
  warn :
    source:string ->
    current:int ->
    committed_head:int ->
    expected_next:int ->
    unit;
}

type node_standard_adapter_runtime = {
  chain_id : string;
  duty_state : Octra_core.Head_manifest.t -> (Octra_core.Set_fold.t, string) result;
  getenv : string -> string option;
  get_meta : string -> string option;
  wallet_addr : string;
  wallet_pub : string;
  find_account : string -> Octra_core.Ledger.account option;
  cached_head : unit -> Octra_core.Head_manifest.t option;
  read_prev_ledger_root : unit -> string option Lwt.t;
  next_txid : unit -> int64;
  proposal_state : Consensus_proposal_state.t;
  catchup_active : bool ref;
  staging_epoch_capacity : Z.t;
  save_drops : Staging.drop_record list -> unit;
  write_pending : Octra_core.Wal.pending_commit -> unit;
  validator_pubkeys_for_epoch :
    wallet_addr:string ->
    wallet_pub:string ->
    epoch:int ->
    (string * string) list;
}

type standard_adapters = {
  layera_diag_live : unit -> bool;
  layera_env : unit -> string option;
  layera_local_addr : string;
  layera_meta : string -> string;
  public_key_for_tx : Transaction.t -> string option;
  verify_address_pubkey : addr:string -> pubkey:string -> bool;
  verify_tx_signature : signing:Octra_core.Tx_signature.t -> Transaction.t -> pubkey:string -> bool;
  validator_default : int64 -> (string * string) list;
  prev_eic_root : unit -> string;
  next_txid : unit -> int64;
  read_prev_ledger_root : unit -> string option Lwt.t;
  staging_txs : unit -> Transaction.t list;
  staging_epoch_txs : ?circles:bool -> unit -> Transaction.t list;
  proposal_members : ?circles:bool -> unit -> Transaction.request list;
  staging_total : unit -> int;
  proposer : unit -> string;
  evict_preview : ?epoch:int64 -> Transaction.t -> unit;
  hold_preview : epoch:int64 -> Transaction.t -> unit;
  head_txid_hi : unit -> int64 option;
  set_proposal : Transaction.request list -> string list -> unit;
  current_tx_hashes : unit -> string list;
  mark_unsynced : unit -> unit;
  write_pending : Octra_core.Wal.pending_commit -> unit;
}

type ('tx, 'a) preview_runtime = {
  chain_id : string;
  rules : Octra_core.Rule_graph.t;
  ready_state_root_at : int -> string option Lwt.t;
  ready_max_lag : int;
  warn : string -> unit;
  run_preview :
    'tx Consensus_proposal.preview_request ->
    reward:Consensus_reward_attribution.t ->
    env:Octra_core.Epoch_exec.env ->
    ('a, string) result Lwt.t;
}

type 'a proposal_preview_runtime = (Transaction.t, 'a) preview_runtime

type deps = {
  chain_id : string;
  my_addr : string;
  sign_fn : string -> string;
  validator_set : Octra_consensus.C_types.validator_set;
  gates : gates;
  proposal_limits : Consensus_proposal.limits;
  layera_diag_live : unit -> bool;
  layera_env : unit -> string option;
  layera_local_addr : string;
  layera_meta : string -> string;
  read_local_root_raw : unit -> string Lwt.t;
  read_local_ledger_root_raw : unit -> string Lwt.t;
  sleep : float -> unit Lwt.t;
  quarantine_mismatch_threshold : int;
  staging_txs : unit -> Transaction.t list;
  staging_epoch_txs : ?circles:bool -> unit -> Transaction.t list;
  staging_total : unit -> int;
  build_preverify : Consensus_preverify_role.build;
  evict_preview : ?epoch:int64 -> Transaction.t -> unit;
  hold_preview : epoch:int64 -> Transaction.t -> unit;
  validate_preverify : Consensus_preverify_role.validate;
  proposal_bundles : Consensus_bundle_cache.t;
  store_bundle :
    proposal_id:string ->
    tx_hashes:string list ->
    txs:Transaction.t list ->
    receipts_json:string list ->
    unit;
  driver_ref : Octra_consensus.C_driver.t option ref;
  public_key_for_tx : Transaction.t -> string option;
  verify_address_pubkey : addr:string -> pubkey:string -> bool;
  verify_tx_signature : signing:Octra_core.Tx_signature.t -> Transaction.t -> pubkey:string -> bool;
  validator_default : int64 -> (string * string) list;
  proposal_preview :
    ?catch_exn:bool ->
    Consensus_proposal.build_preview_request ->
    (Octra_core.Epoch_exec.exec_result, string) result Lwt.t;
  prev_eic_root : unit -> string;
  next_txid : unit -> int64;
  root_to_raw32 : string -> string;
  current_epoch : unit -> int;
  current_round : unit -> int;
  committed_head_epoch : unit -> int;
  load_parent_commit :
    epoch_id:int64 ->
    (Octra_consensus.C_types.parent_commit option, string) result;
  verify_parent_commit :
    epoch_id:int64 ->
    Octra_consensus.C_types.parent_commit option ->
    (unit, string) result;
  finality : Consensus_finality_state.callbacks;
  read_prev_ledger_root : unit -> string option Lwt.t;
  cached_head : unit -> Octra_core.Head_manifest.t option;
  proposer : unit -> string;
  head_txid_hi : unit -> int64 option;
  set_proposal : Transaction.request list -> string list -> unit;
  current_tx_hashes : unit -> string list;
  mark_unsynced : unit -> unit;
  write_pending : Octra_core.Wal.pending_commit -> unit;
  now : unit -> float;
  observer_mode : bool;
  queue_catchup_target : target_epoch:int64 -> reason:string -> unit;
  run_catchup_to_target :
    Octra_consensus.C_driver.t ->
    target_epoch:int64 ->
    reason:string ->
    unit Lwt.t;
  apply_finalized :
    validator_set:Octra_consensus.C_types.validator_set ->
    Octra_consensus.C_types.finalize ->
    unit Lwt.t;
  replay_stashed_while_safe : source:string -> unit Lwt.t;
  driver_read_deps : Consensus_driver_read.deps;
  scheduled_validator_set_config :
    Octra_consensus.C_driver.scheduled_validator_set_config option;
  load_scheduled_validator_set_config :
    unit ->
    Octra_consensus.C_driver.scheduled_validator_set_config option Lwt.t;
}

type config_with_standard_input = {
  standard : standard_adapters;
  chain_id : string;
  my_addr : string;
  sign_fn : string -> string;
  validator_set : Octra_consensus.C_types.validator_set;
  gates : gates;
  proposal_limits : Consensus_proposal.limits;
  read_local_root_raw : unit -> string Lwt.t;
  read_local_ledger_root_raw : unit -> string Lwt.t;
  sleep : float -> unit Lwt.t;
  quarantine_mismatch_threshold : int;
  build_preverify : Consensus_preverify_role.build;
  validate_preverify : Consensus_preverify_role.validate;
  proposal_bundles : Consensus_bundle_cache.t;
  store_bundle :
    proposal_id:string ->
    tx_hashes:string list ->
    txs:Transaction.t list ->
    receipts_json:string list ->
    unit;
  driver_ref : Octra_consensus.C_driver.t option ref;
  proposal_preview :
    ?catch_exn:bool ->
    Consensus_proposal.build_preview_request ->
    (Octra_core.Epoch_exec.exec_result, string) result Lwt.t;
  root_to_raw32 : string -> string;
  current_epoch : unit -> int;
  current_round : unit -> int;
  committed_head_epoch : unit -> int;
  load_parent_commit :
    epoch_id:int64 ->
    (Octra_consensus.C_types.parent_commit option, string) result;
  verify_parent_commit :
    epoch_id:int64 ->
    Octra_consensus.C_types.parent_commit option ->
    (unit, string) result;
  finality : Consensus_finality_state.callbacks;
  cached_head : unit -> Octra_core.Head_manifest.t option;
  now : unit -> float;
  observer_mode : bool;
  queue_catchup_target : target_epoch:int64 -> reason:string -> unit;
  run_catchup_to_target :
    Octra_consensus.C_driver.t ->
    target_epoch:int64 ->
    reason:string ->
    unit Lwt.t;
  apply_finalized :
    validator_set:Octra_consensus.C_types.validator_set ->
    Octra_consensus.C_types.finalize ->
    unit Lwt.t;
  replay_stashed_while_safe : source:string -> unit Lwt.t;
  driver_read_deps : Consensus_driver_read.deps;
  scheduled_validator_set_config :
    Octra_consensus.C_driver.scheduled_validator_set_config option;
  load_scheduled_validator_set_config :
    unit ->
    Octra_consensus.C_driver.scheduled_validator_set_config option Lwt.t;
}

type node_driver_config_runtime = {
  proposal_fees : Octra_core.Fee_opening.t -> parent:Octra_core.Head_record.t ->
    (Octra_core.Fee_state.block, string) result Lwt.t;
  rules : Octra_core.Rule_graph.t option;
  method_preview : Consensus_proposal.method_preview;
  prepare_at : prepare_at;
  standard : node_standard_adapter_runtime;
  chain_id : string;
  my_addr : string;
  sign_fn : string -> string;
  validator_set : Octra_consensus.C_types.validator_set;
  gates : gates;
  proposal_limits : Consensus_proposal.limits;
  read_local_root_raw : unit -> string Lwt.t;
  read_local_ledger_root_raw : unit -> string Lwt.t;
  sleep : float -> unit Lwt.t;
  quarantine_mismatch_threshold : int;
  build_preverify : Consensus_preverify_role.build;
  validate_preverify : Consensus_preverify_role.validate;
  proposal_bundles : Consensus_bundle_cache.t;
  store_bundle :
    proposal_id:string ->
    tx_hashes:string list ->
    txs:Transaction.t list ->
    receipts_json:string list ->
    unit;
  driver_ref : Octra_consensus.C_driver.t option ref;
  proposal_preview :
    ?catch_exn:bool ->
    Consensus_proposal.build_preview_request ->
    (Octra_core.Epoch_exec.exec_result, string) result Lwt.t;
  root_to_raw32 : string -> string;
  current_epoch : unit -> int;
  current_round : unit -> int;
  committed_head_epoch : unit -> int;
  load_parent_commit :
    epoch_id:int64 ->
    (Octra_consensus.C_types.parent_commit option, string) result;
  verify_parent_commit :
    epoch_id:int64 ->
    Octra_consensus.C_types.parent_commit option ->
    (unit, string) result;
  finality : Consensus_finality_state.callbacks;
  cached_head : unit -> Octra_core.Head_manifest.t option;
  now : unit -> float;
  observer_mode : bool;
  queue_catchup_target : target_epoch:int64 -> reason:string -> unit;
  run_catchup_to_target :
    Octra_consensus.C_driver.t ->
    target_epoch:int64 ->
    reason:string ->
    unit Lwt.t;
  apply_finalized :
    validator_set:Octra_consensus.C_types.validator_set ->
    Octra_consensus.C_types.finalize ->
    unit Lwt.t;
  replay_stashed_while_safe : source:string -> unit Lwt.t;
  driver_read_deps : Consensus_driver_read.deps;
  scheduled_validator_set_config :
    Octra_consensus.C_driver.scheduled_validator_set_config option;
  load_scheduled_validator_set_config :
    unit ->
    Octra_consensus.C_driver.scheduled_validator_set_config option Lwt.t;
}

let can_vote (deps : deps) =
  deps.gates.voting ()
  && deps.gates.state_attested ()
  && deps.gates.p2p_upgrade_ready ()
  && not (deps.gates.catchup_active ())
  && not (deps.gates.catchup_gap_active ())
  && not (deps.gates.pending_finalized ())
  && not (deps.gates.quarantine_active ())

let node_gates (input : node_gates_input) =
  {
    consensus_mode = (fun () -> input.consensus_mode);
    voting = (fun () -> input.voting);
    state_attested = (fun () ->
      Consensus_runtime_state.state_attested input.runtime_state);
    p2p_upgrade_ready = input.p2p_upgrade_ready;
    catchup_active = (fun () -> !(input.catchup_active));
    catchup_gap_active = (fun () ->
      Consensus_catchup_queue.gap_active input.catchup_queue);
    pending_finalized = input.pending_finalized;
    quarantine_active = (fun () ->
      Consensus_runtime_state.quarantine_active input.runtime_state);
    quarantine_reason = (fun () ->
      Consensus_runtime_state.quarantine_reason input.runtime_state);
    mark_quarantine = input.mark_quarantine;
    clear_quarantine = input.clear_quarantine;
    prev_root_streak = (fun () ->
      Consensus_runtime_state.prev_root_streak input.runtime_state);
    set_prev_root_streak = (fun n ->
      Consensus_runtime_state.set_prev_root_streak input.runtime_state n);
    state_root_streak = (fun () ->
      Consensus_runtime_state.state_root_streak input.runtime_state);
    set_state_root_streak = (fun n ->
      Consensus_runtime_state.set_state_root_streak input.runtime_state n);
  }

let p2p_upgrade_ready_of_runtime runtime =
  P2p_config.upgrade_ready_checker
    ~log_blocked:(fun reason ->
      runtime.log_blocked reason (runtime.current_epoch ()))
    ~epoch:(fun () -> Int64.of_int (runtime.current_epoch ()))
    ~consensus_config_hash:(fun () -> !(runtime.consensus_config_hash))
    runtime.p2p_config

let node_gates_of_runtime runtime =
  node_gates
    {
      consensus_mode = runtime.consensus_mode;
      voting = runtime.voting;
      p2p_upgrade_ready = p2p_upgrade_ready_of_runtime runtime;
      catchup_active = runtime.catchup_active;
      catchup_queue = runtime.catchup_queue;
      pending_finalized = runtime.pending_finalized;
      runtime_state = runtime.runtime_state;
      mark_quarantine = runtime.mark_quarantine;
      clear_quarantine = runtime.clear_quarantine;
    }

let normalize_next_epoch_for_head (runtime : epoch_normalizer_runtime) ~source =
  let committed_head = runtime.committed_head_epoch () in
  let expected_next = committed_head + 1 in
  let current = !(runtime.current_epoch) in
  if current <> expected_next then begin
    runtime.warn ~source ~current ~committed_head ~expected_next;
    if current < expected_next then
      runtime.current_epoch := expected_next
  end

type _ selection = Exact_queue : Transaction.t selection | Request_queue : Transaction.request selection

let node_standard_adapters ?rules ?fees
    ?(parent = fun ~epoch_id:_ -> Error "parent reference unavailable") (runtime : node_standard_adapter_runtime) =
  let staging : type a. a selection -> ?circles:bool -> unit -> a list = fun selection ?(circles = true) () ->
    let head = runtime.cached_head () in
    let timed = match head with
      | Some head when head.epoch_id < max_int ->
        Octra_core.Reward_profile.active rules ~chain_id:runtime.chain_id ~epoch:(head.epoch_id + 1)
      | _ -> Ok false in
    let point = Option.map (fun h -> Int64.of_int h.Octra_core.Head_manifest.epoch_id) head in
    let next = Option.fold ~none:0L ~some:Int64.succ point in
    match Octra_core.Resource_lanes.queue_after rules ~chain_id:runtime.chain_id point,
      Octra_core.Rule_graph.ready_modes rules ~chain_id:runtime.chain_id next,
      Octra_core.Rule_graph.private_work ?rules ~chain_id:runtime.chain_id next,
      Octra_core.Fee_opening.call_rate ?rules ~chain_id:runtime.chain_id next,
      (match rules with
      | Some graph -> Octra_core.Rule_graph.circle_update graph ~epoch:(Int64.to_int next)
      | None -> Ok false) with
    | Error _, _, _, _, _ | _, Error _, _, _, _ | _, _, Error _, _, _
    | _, _, _, Error _, _ | _, _, _, _, Error _ -> []
    | Ok mode, Ok (ready, marks), Ok private_work, Ok rate, Ok enhanced_update ->
    let accept = match head with
      | Some head when head.epoch_id < max_int && ready = Octra_core.Rule_graph.Active ->
        let epoch = Int64.of_int (head.epoch_id + 1) in
        let reference = lazy (
          Result.bind (runtime.duty_state head) (fun state ->
            Result.bind (parent ~epoch_id:epoch) (function
              | Some parent when parent.Octra_consensus.C_types.certificate.epoch_id = Int64.pred epoch
                  && parent.certificate.chain_id = runtime.chain_id
                  && parent.certificate.header.proposed_state_root
                     = Consensus_epoch_apply_guard.raw32_of_pre_root head.state_root ->
                Ok (state, Some parent)
              | _ -> Error "parent reference does not match head")))
        in
        (fun tx ->
          tx.Transaction.op_type <> Transaction.ValidatorReady
          || timed = Ok true && Octra_core.Tx_payload.timed_message tx
          || (not (Staging.duty_expired ~mode:Octra_core.Rule_graph.Active
                  ~cfg:(Octra_core.Set_terms.duty rules ~epoch:(Int64.to_int epoch))
                  ~marks:(marks = Octra_core.Rule_graph.Active)
                  ~head:(Some (Int64.pred epoch)) tx)
              && match Octra_core.Validator_registry.ready_payload_of_message tx.message with
                 | Ok ready ->
                   Result.is_ok (Result.bind (Lazy.force reference) (fun (state, parent) ->
                     Octra_core.Validator_ready_policy.reference ~epoch
                       ~head:ready.head_epoch ~proposal:ready.head_proposal_id ~parent ~state))
                 | Error _ -> false))
      | _ -> (fun _ -> true)
    in
    let module F = Octra_core.Fee_state in
    let matches = F.matches rules ~chain_id:runtime.chain_id ~epoch:next fees
      && Option.fold ~none:true ~some:(fun block -> Some (F.parent block) = head) fees in
    let priced tx = Option.fold ~none:true ~some:(fun block ->
      Result.fold ~error:(fun _ -> false) ~ok:(Z.geq tx.Transaction.ou) (F.required block tx)) fees in
    let ready_hash hash = Staging.Preview.send (Ready (point, hash)) = Ok () in
    let paid = Octra_core.Rule_graph.paid_marks (Option.map (fun graph -> graph, next) rules) in
    let accept tx = matches && priced tx && Result.is_ok (Result.bind timed (fun timed -> Octra_core.Tx_payload.admit ~timed
      ~cfg:(Octra_core.Set_terms.duty rules ~epoch:(Int64.to_int next)) ~marks:paid tx))
      && accept tx
      && (mode <> Octra_core.Rule_graph.Active || ready_hash (Transaction.hash tx))
      && (circles || not (Octra_core.Preverify_worker.snapshot_transition tx))
      && Result.is_ok (Octra_core.Resource_lanes.queue_check ~enhanced_update ~mode ~rate tx)
      && match head with
      | Some head when head.epoch_id < max_int ->
        let epoch = Int64.succ (Int64.of_int head.epoch_id) in
        Result.is_ok (Octra_core.Tx_envelope.check_epoch ?rules ~chain_id:runtime.chain_id ~epoch [tx])
      | Some _ -> false
      | None -> runtime.chain_id <> "octra-mainnet" ||
        (match tx.Transaction.op_type with EncryptOp | DecryptOp -> false | _ -> true) in
    let capacity = runtime.staging_epoch_capacity in
    let confirmed_nonce sender = Option.map (fun a -> a.Octra_core.Ledger.nonce) (runtime.find_account sender) in
    let pick (request : Transaction.request) : a option = match selection, request with
      | Exact_queue, Exact tx -> if accept tx then Some tx else None
      | Exact_queue, Budgeted _ -> None
      | Request_queue, Exact tx -> if accept tx then Some request else None
      | Request_queue, Budgeted tx ->
        match rules, fees with
        | Some graph, Some block when matches && Result.is_ok timed && ready_hash (Transaction.request_id request) ->
          let quote = F.program_offer ~target:tx.to_ block ~rules:graph tx.op_type ~work:tx.ou.vm_budget in
          if Result.is_ok (Result.bind quote (fun offer -> Octra_core.Fee_policy.cover offer ~cap:tx.ou.max_fee))
          then Some request else None
        | _ -> None in
    let selected = Staging.pick_members ~parent:head ~pick private_work ~capacity ~confirmed_nonce in
    if runtime.cached_head () = head then selected else [] in
  {
    layera_diag_live = (fun () ->
      runtime.getenv "OCTRA_LAYERA_DIAG" = Some "1");
    layera_env = (fun () ->
      runtime.getenv "OCTRA_VALIDATORS");
    layera_local_addr = runtime.wallet_addr;
    layera_meta = (fun key ->
      match runtime.get_meta key with
      | Some s when s <> "" -> s
      | _ -> "-");
    public_key_for_tx = (fun tx ->
      Tx_sender_key.resolve ~find_account:runtime.find_account tx);
    verify_address_pubkey = (fun ~addr ~pubkey ->
      Address.verify_address_pubkey addr pubkey);
    verify_tx_signature = (fun ~signing tx ~pubkey ->
      Octra_core.Tx_signature.verify signing tx pubkey);
    validator_default = (fun epoch_id ->
      runtime.validator_pubkeys_for_epoch
        ~wallet_addr:runtime.wallet_addr
        ~wallet_pub:runtime.wallet_pub
        ~epoch:(Int64.to_int epoch_id));
    prev_eic_root = (fun () ->
      Consensus_proposal.prev_eic_root_from_head (runtime.cached_head ()));
    next_txid = runtime.next_txid;
    read_prev_ledger_root = runtime.read_prev_ledger_root;
    staging_txs = Staging.all;
    evict_preview = (fun ?epoch tx ->
      let permitted = match epoch, runtime.cached_head () with
        | None, _ -> true
        | Some epoch, Some head ->
          Staging.Preview.send (Refuse {
            head = Int64.of_int head.epoch_id; epoch; hash = Transaction.hash tx }) = Ok ()
        | Some _, None -> false in
      if not permitted then raise (Octra_core.Exec_resource.Unavailable Host);
      match Staging.drop_preview tx with
      | None -> ()
      | Some row ->
        runtime.save_drops [row];
        Preverify_cache.remove row.d_hash;
        Octra_log.info "staging"
          "event = proposal_drop hash = %s reason = preview_rejected" row.d_hash;
        Node_rest_facade.notify_staging_update ());
    hold_preview = (fun ~epoch tx ->
      let result = match runtime.cached_head () with
        | None -> Error "preview head unavailable"
        | Some head -> Staging.Preview.send (Hold {
            head = Int64.of_int head.epoch_id; epoch; hash = Transaction.hash tx }) in
      if Result.is_error result then raise (Octra_core.Exec_resource.Unavailable Host));
    staging_epoch_txs = staging Exact_queue;
    proposal_members = staging Request_queue;
    staging_total = Staging.staging_size;
    proposer = (fun () -> runtime.wallet_addr);
    head_txid_hi = (fun () ->
      match runtime.cached_head () with
      | Some h -> Some h.Octra_core.Head_manifest.txid_hi
      | None -> None);
    set_proposal = Consensus_proposal_state.set_members runtime.proposal_state;
    current_tx_hashes = (fun () ->
      Consensus_proposal_state.tx_hashes runtime.proposal_state);
    mark_unsynced = (fun () ->
      Consensus_proposal_state.mark_unsynced runtime.proposal_state);
    write_pending = runtime.write_pending;
  }

let preview_with_optional_catch ~catch_exn ~warn run =
  if catch_exn then
    Lwt.catch
      run
      (function
      | (Octra_core.Exec_resource.Exhausted _ | Octra_core.Exec_resource.Window_expired _) as exn -> Lwt.fail exn
      | exn ->
        let reason = Printexc.to_string exn in
        warn reason;
        Lwt.return (Stdlib.Error reason))
  else
    run ()

let preview_inputs (type tx) (form : tx Octra_core.Epoch_exec.input_form)
    (runtime : (tx, _) preview_runtime)
    ?(catch_exn = false)
    (request : tx Consensus_proposal.preview_request) =
  let run () =
    let reward =
      match
        Consensus_reward_attribution.resolve_for_epoch ~rules:runtime.rules
          ~chain_id:runtime.chain_id
          ~epoch_id:request.epoch_id
          ~proposer_addr:request.proposer
          ~validator_pubkeys:request.validator_pubkeys
          request.parent_commit
      with
      | Ok reward -> reward
      | Error error -> failwith ("reward attribution rejected: " ^ error)
    in
    let env =
      Consensus_proposal.epoch_exec_env
        ~chain_id:runtime.chain_id
        ~epoch_id:request.epoch_id
        ~epoch_ts:request.epoch_ts
        ~proposer:request.proposer
        ~validator_pubkeys:request.validator_pubkeys
        ~prev_state_root:request.prev_state_root
        ~ready_state_root_at:runtime.ready_state_root_at
        ~ready_max_lag:runtime.ready_max_lag
    in
    runtime.run_preview request ~reward ~env
  in
  let preview () = preview_with_optional_catch ~catch_exn ~warn:runtime.warn run in
  let admitted table bodies =
    match Option.bind table (fun rules -> Consensus_proposal.first_disabled_bft_tx ~rules
        ~chain_id:runtime.chain_id ~epoch:request.epoch_id bodies) with
    | Some tx -> Lwt.return_error (Transaction.bft_reject_reason tx.op_type)
    | None -> preview () in
  match Octra_core.Rule_graph.table_at ~rules:runtime.rules ~chain_id:runtime.chain_id request.epoch_id with
  | Error reason -> Lwt.return_error reason
  | Ok table ->
    match form with
    | Bodies -> admitted table request.txs
    | Requests when not (Octra_core.Fee_state.active table request.epoch_id) ->
      Lwt.return_error "priced preview requires an active fee table"
    | Requests ->
      match Octra_core.Tx_envelope.check_requests runtime.rules ~epoch:request.epoch_id request.txs with
      | Error reason -> Lwt.return_error reason
      | Ok () -> admitted table (List.filter_map (function Transaction.Exact tx -> Some tx | Budgeted _ -> None) request.txs)

let node_proposal_preview runtime = preview_inputs Bodies runtime

let layera_hash_validators =
  Octra_net.Hash_domain.hash "octra:validators:v1"

let make_layera_diag_context (deps : deps) ~validator_addrs =
  Consensus_proposal.layera_diag_context
    ~validator_addrs
    ~hash_validators:layera_hash_validators
    ~meta:deps.layera_meta

let make_layera_env_diag_context (deps : deps) () =
  Consensus_proposal.layera_env_diag_context
    ~env:(deps.layera_env ())
    ~local_addr:deps.layera_local_addr
    ~hash_validators:layera_hash_validators
    ~meta:deps.layera_meta

let proposal_validator_pubkeys (deps : deps) epoch_id =
  Consensus_proposal.validator_pubkeys
    ~driver:!(deps.driver_ref)
    ~default:(fun () -> deps.validator_default epoch_id)

let driver_available (deps : deps) () =
  match !(deps.driver_ref) with
  | Some _ -> true
  | None -> false

let query_bundle (deps : deps) ~epoch_id ~proposal_id ~validate =
  match !(deps.driver_ref) with
  | None ->
    Lwt.return_none
  | Some driver ->
    Octra_consensus.C_driver.query_bundle
      driver
      ~epoch_id
      ~proposal_id
      ~timeout_seconds:3.0
      ~validate

let validate_bundle ?rules ~header ~expected_hashes response =
  match
    Consensus_bundle_validation.proposal ?rules
      ~header
      ~expected_hashes
      response
  with
  | Error _ -> None
  | Ok bundle -> Some bundle

let cached_proposal_bundle ?rules (deps : deps) ~header =
  match Consensus_bundle_cache.cached_header ?rules deps.proposal_bundles header with
  | Some bundle ->
    Some Consensus_bundle_fetch.{
      txs = bundle.txs;
      receipts_json = bundle.receipts_json;
      rejections = bundle.rejections;
    }
  | None ->
    None

let current_validator_set (deps : deps) =
  match !(deps.driver_ref) with
  | Some driver -> Octra_consensus.C_driver.active_validator_set driver
  | None -> deps.validator_set

let previous_epoch_ts (deps : deps) epoch =
  match deps.finality.find_finalized (Int64.to_int epoch) with
  | Some finalize ->
    Some finalize.Octra_consensus.C_types.header.ts
  | None ->
    Consensus_driver_read.epoch_time deps.driver_read_deps epoch

let share_txs (deps : deps) txs =
  let hashes = Consensus_bundle_cache.share deps.proposal_bundles txs in
  match !(deps.driver_ref), hashes with
  | Some driver, _ :: _ ->
    Lwt.async (fun () ->
      Lwt.catch
        (fun () -> Octra_consensus.C_driver.relay_txs driver hashes)
        (fun exn ->
          Octra_log.warn "consensus"
            "event = tx_relay_failed reason = %s"
            (Printexc.to_string exn);
          Lwt.return_unit))
  | Some _, []
  | None, _ -> ()

let proposal_current (deps : deps) =
  let epoch = deps.current_epoch () in
  let round = deps.current_round () in
  let driver = Option.map
    (fun driver -> driver, driver.Octra_consensus.C_driver.engine.generation)
    !(deps.driver_ref)
  in
  fun () ->
    deps.current_epoch () = epoch && deps.current_round () = round
    && match driver, !(deps.driver_ref) with
       | Some (saved, generation), Some live ->
         saved == live && live.running && live.engine.generation = generation
       | None, _ | Some _, None -> false

let verify_proposal_deps ?rules (deps : deps) =
  let validate_runner =
    Consensus_preverify_role.run_validate deps.validate_preverify
  in
  Consensus_proposal.{
    current = proposal_current deps;
    now = deps.now;
    previous_epoch_ts = previous_epoch_ts deps;
    quarantine_active = deps.gates.quarantine_active;
    quarantine_reason = deps.gates.quarantine_reason;
    mark_quarantine = deps.gates.mark_quarantine;
    prev_root_streak = deps.gates.prev_root_streak;
    set_prev_root_streak = deps.gates.set_prev_root_streak;
    state_root_streak = deps.gates.state_root_streak;
    set_state_root_streak = deps.gates.set_state_root_streak;
    limits = deps.proposal_limits;
    layera_diag_live = deps.layera_diag_live;
    layera_env_diag_context = make_layera_env_diag_context deps;
    layera_diag_context = make_layera_diag_context deps;
    wait_prev_root = {
      read_root = deps.read_local_root_raw;
      replay_stashed = (fun () ->
        deps.replay_stashed_while_safe ~source:"proposal_prev_root");
      sleep = deps.sleep;
    };
    max_prev_root_wait_tries = 60;
    prev_root_wait_delay_seconds = 0.05;
    quarantine_mismatch_threshold = deps.quarantine_mismatch_threshold;
    staging_txs = deps.staging_txs;
    cached_bundle = cached_proposal_bundle ?rules deps;
    validate_preverify_once = (fun ~state_root ~tx_hashes txs ->
      Consensus_bundle_cache.run_preverify_once
        ~epoch:(deps.current_epoch ())
        deps.proposal_bundles
        ~purpose:Consensus_bundle_cache.Validate_proposal
        ~state_root
        ~tx_hashes
        ~txs
        validate_runner);
    driver_available = driver_available deps;
    validate_bundle = validate_bundle ?rules;
    query_bundle = query_bundle deps;
    store_bundle = deps.store_bundle;
    public_key_for_tx = deps.public_key_for_tx;
    verify_address_pubkey = deps.verify_address_pubkey;
    verify_tx_signature = deps.verify_tx_signature;
    validator_pubkeys = proposal_validator_pubkeys deps;
    read_local_ledger_root = deps.read_local_ledger_root_raw;
    read_opening_ledger_root = deps.read_prev_ledger_root;
    preview = deps.proposal_preview;
    prev_eic_root = deps.prev_eic_root;
    next_txid = deps.next_txid;
    head_txid_hi = deps.head_txid_hi;
    root_to_raw32 = deps.root_to_raw32;
    set_proposal = (fun txs -> deps.set_proposal (List.map (fun tx -> Transaction.Exact tx) txs));
    share_txs = share_txs deps;
    verify_parent_commit = deps.verify_parent_commit;
  }

let make_proposal_deps ?rules ~epoch (deps : deps) =
  let build_runner =
    Consensus_preverify_role.run_build deps.build_preverify
  in
  Consensus_proposal.{
    current = proposal_current deps;
    start_height = (fun target_epoch ->
      match !(deps.driver_ref) with
      | Some driver ->
        Octra_consensus.C_driver.start_height driver target_epoch
      | None ->
        Lwt.return_unit);
    current_epoch = deps.current_epoch;
    state_attested = deps.gates.state_attested;
    quarantine_active = deps.gates.quarantine_active;
    quarantine_reason = deps.gates.quarantine_reason;
    read_prev_ledger_root = deps.read_prev_ledger_root;
    cached_head = deps.cached_head;
    current_round = deps.current_round;
    parent_commit = (fun ~epoch_id ->
      match deps.load_parent_commit ~epoch_id, !(deps.driver_ref) with
      | Ok (Some parent), Some driver ->
        Result.map Option.some (Octra_consensus.C_driver.proposal_parent driver ~epoch_id parent)
      | result, _ -> result);
    parent_txs = (fun header ->
      Consensus_bundle_cache.cached_header ?rules deps.proposal_bundles header
      |> Option.map (fun (bundle : Consensus_bundle_validation.accepted) -> bundle.txs));
    frozen_bundle = Consensus_bundle_cache.find_frozen deps.proposal_bundles;
    publish_bundle = Consensus_bundle_cache.publish_block deps.proposal_bundles ~member:Fun.id;
    staging_txs = deps.staging_epoch_txs;
    evict_preview = deps.evict_preview;
    hold_preview = deps.hold_preview;
    admits_tx = (fun tx ->
      (not (deps.gates.consensus_mode ()))
      || Octra_core.Tx_envelope.permits_tx ?rules ~chain_id:deps.chain_id ~epoch tx);
    build_preverify_once = (fun ~state_root ~tx_hashes txs ->
      Consensus_bundle_cache.run_preverify_once
        ~epoch:(deps.current_epoch ())
        deps.proposal_bundles
        ~purpose:Consensus_bundle_cache.Build_proposal
        ~state_root
        ~tx_hashes
        ~txs
        build_runner);
    staging_total = deps.staging_total;
    proposer = deps.proposer;
    validator_pubkeys = proposal_validator_pubkeys deps;
    preview = deps.proposal_preview ~catch_exn:true;
    prev_eic_root = deps.prev_eic_root;
    next_txid = deps.next_txid;
    set_proposal = deps.set_proposal;
    head_txid_hi = deps.head_txid_hi;
    freeze = Consensus_bundle_cache.freeze deps.proposal_bundles;
    now = deps.now;
    previous_epoch_ts = previous_epoch_ts deps;
  }

let finalized_deps (deps : deps) =
  Consensus_finalized_shell.{
    prune_frozen = (fun ~finalized_epoch ->
      Consensus_bundle_cache.prune_frozen
        deps.proposal_bundles
        ~finalized_epoch);
    store_expected_root = deps.finality.store_expected_root;
    store_finalized = deps.finality.store_finalized_with_set;
    remove_finalized = deps.finality.remove_finalized;
    remove_proposer = deps.finality.remove_proposer;
    committed_head_epoch = deps.committed_head_epoch;
    driver = (fun () -> !(deps.driver_ref));
    observer_mode = deps.observer_mode;
    catchup_active = deps.gates.catchup_active;
    quarantine_active = deps.gates.quarantine_active;
    state_attested = deps.gates.state_attested;
    current_epoch = deps.current_epoch;
    read_local_root_raw = deps.read_local_root_raw;
    queue_catchup_target = deps.queue_catchup_target;
    run_catchup_to_target = deps.run_catchup_to_target;
    mark_quarantine = deps.gates.mark_quarantine;
    clear_quarantine = deps.gates.clear_quarantine;
    apply_finalized = deps.apply_finalized;
    replay_stashed_while_safe = deps.replay_stashed_while_safe;
  }

let before_precommit ?rules (deps : deps) ~epoch_id ~round ~proposal_id ~proposed_state_root
    ~txid_hi ~proposal_wire ~vote_wire =
  Lwt.return
    (Consensus_proposal.handle_before_precommit ?rules
      {
        chain_id = deps.chain_id;
        validator_set = (fun () -> current_validator_set deps);
        current_tx_hashes = deps.current_tx_hashes;
        cached_bundle = Consensus_bundle_cache.peek_raw deps.proposal_bundles;
        sync_bundle = (fun ~tx_hashes ~txs ~receipts_json:_ ->
          deps.set_proposal txs tx_hashes);
        mark_unsynced = deps.mark_unsynced;
        write_pending = deps.write_pending;
        now = deps.now;
      }
      ~epoch_id
      ~round
      ~proposal_id
      ~proposed_state_root
      ~txid_hi
      ~validator_addr:deps.my_addr
      ~proposal_wire
      ~vote_wire)

let config ?methods ?rules ?market ?private_slots ?(prepare_at = fun _ -> Ok None) (deps : deps) =
  let prices epoch =
    let module F = Octra_core.Fee_state in
    if not (F.active rules epoch) then Lwt.return_ok (None, deps.staging_epoch_txs) else
    match market, deps.cached_head () with
    | Some market, Some head when Int64.succ (Int64.of_int head.epoch_id) = epoch ->
      let open Lwt_result.Syntax in
      let* block = market.read head in
      if deps.cached_head () = Some head && F.matches rules ~chain_id:deps.chain_id ~epoch (Some block)
      then Lwt.return_ok (Some block, market.queue block) else Lwt.return_error "verification fee parent changed"
    | _ -> Lwt.return_error "verification fee parent unavailable" in
  let prepare_for epoch =
    let result = prepare_at epoch in
    Result.iter_error (fun reason ->
      Octra_log.warn "consensus"
        "event = proposal_rule_wait epoch = %Ld reason = %s" epoch reason) result;
    result
  in
  Octra_consensus.C_driver.{
    chain_id = deps.chain_id;
    my_addr = deps.my_addr;
    sign_fn = deps.sign_fn;
    verify_fn = (fun addr msg sig_bytes ->
      match
        Octra_consensus.C_types.pubkey_of_addr
          (current_validator_set deps)
          addr
      with
      | Some pk ->
        Octra_consensus.C_hash.verify_ed25519
          ~pubkey_raw:pk
          ~msg
          ~signature:sig_bytes
      | None ->
        false);
    role_can_vote = deps.gates.voting;
    can_vote = (fun () -> can_vote deps);
    execute_fn = (fun _propose -> true);
    verify_proposal = (fun propose ->
      match prepare_for propose.epoch_id with
      | Error _ -> Lwt.return Octra_consensus.C_driver.Proposal_wait
      | Ok prepare ->
        let open Lwt.Syntax in
        let* price = prices propose.epoch_id in
        match price with
        | Error _ -> Lwt.return Octra_consensus.C_driver.Proposal_wait
        | Ok (fees, _) ->
          let verify = verify_proposal_deps ?rules deps in
          let current () = verify.current () && Option.fold ~none:true ~some:(fun block ->
            deps.cached_head () = Some (Octra_core.Fee_state.parent block)) fees in
          Consensus_proposal.verify_proposal ?methods ?rules ?fees ?prepare {verify with current} ~chain_id:deps.chain_id propose);
    verify_parent_commit = deps.verify_parent_commit;
    on_finalized = (fun ~validator_set finalize ->
      Consensus_finalized_shell.handle
        (finalized_deps deps)
        ~validator_set
        finalize);
    make_proposal = (fun epoch_id ->
      match prepare_for epoch_id with
      | Error _ -> Lwt.return_none
      | Ok prepare ->
        let open Lwt.Syntax in
        let* price = prices epoch_id in
        match price with
        | Error _ -> Lwt.return_none
        | Ok (fees, staging_txs) ->
          let make = make_proposal_deps ?rules ~epoch:epoch_id deps in
          let orders = match market, methods, fees with
            | Some prices, Some source, Some block -> Some Consensus_proposal.{queue = prices.members block; execute = source.capture}
            | _ -> None in
          Consensus_proposal.make_member_proposal ?orders ?rules ?fees ?prepare ?private_slots {make with staging_txs}
            ~chain_id:deps.chain_id ~root_to_raw32:deps.root_to_raw32 ~limits:deps.proposal_limits ~epoch_id);
    before_precommit_broadcast = before_precommit ?rules deps;
    lookup_epoch_root = Consensus_driver_read.epoch_root deps.driver_read_deps;
    local_head_epoch = (fun () ->
      Consensus_driver_read.local_head_epoch deps.driver_read_deps);
    lookup_bundle = Consensus_driver_read.bundle deps.driver_read_deps;
    lookup_catchup_range =
      Consensus_driver_read.catchup_range ?rules deps.driver_read_deps;
    on_resource_attestation = Consensus_resource_attestation.log_seen;
    scheduled_validator_set_config = deps.scheduled_validator_set_config;
    load_scheduled_validator_set_config =
      deps.load_scheduled_validator_set_config;
    resource_committee_config = None;
  }

let config_with_standard ?methods ?rules ?market ?private_slots ?prepare_at (input : config_with_standard_input) =
  let standard = input.standard in
  config ?methods ?rules ?market ?private_slots ?prepare_at
    {
      chain_id = input.chain_id;
      my_addr = input.my_addr;
      sign_fn = input.sign_fn;
      validator_set = input.validator_set;
      gates = input.gates;
      proposal_limits = input.proposal_limits;
      layera_diag_live = standard.layera_diag_live;
      layera_env = standard.layera_env;
      layera_local_addr = standard.layera_local_addr;
      layera_meta = standard.layera_meta;
      read_local_root_raw = input.read_local_root_raw;
      read_local_ledger_root_raw = input.read_local_ledger_root_raw;
      sleep = input.sleep;
      quarantine_mismatch_threshold = input.quarantine_mismatch_threshold;
      staging_txs = standard.staging_txs;
      staging_epoch_txs = standard.staging_epoch_txs;
      staging_total = standard.staging_total;
      evict_preview = standard.evict_preview;
      hold_preview = standard.hold_preview;
      build_preverify = input.build_preverify;
      validate_preverify = input.validate_preverify;
      proposal_bundles = input.proposal_bundles;
      store_bundle = input.store_bundle;
      driver_ref = input.driver_ref;
      public_key_for_tx = standard.public_key_for_tx;
      verify_address_pubkey = standard.verify_address_pubkey;
      verify_tx_signature = standard.verify_tx_signature;
      validator_default = standard.validator_default;
      proposal_preview = input.proposal_preview;
      prev_eic_root = standard.prev_eic_root;
      next_txid = standard.next_txid;
      root_to_raw32 = input.root_to_raw32;
      current_epoch = input.current_epoch;
      current_round = input.current_round;
      committed_head_epoch = input.committed_head_epoch;
      load_parent_commit = input.load_parent_commit;
      verify_parent_commit = input.verify_parent_commit;
      finality = input.finality;
      read_prev_ledger_root = standard.read_prev_ledger_root;
      cached_head = input.cached_head;
      proposer = standard.proposer;
      head_txid_hi = standard.head_txid_hi;
      set_proposal = standard.set_proposal;
      current_tx_hashes = standard.current_tx_hashes;
      mark_unsynced = standard.mark_unsynced;
      write_pending = standard.write_pending;
      now = input.now;
      observer_mode = input.observer_mode;
      queue_catchup_target = input.queue_catchup_target;
      run_catchup_to_target = input.run_catchup_to_target;
      apply_finalized = input.apply_finalized;
      replay_stashed_while_safe = input.replay_stashed_while_safe;
      driver_read_deps = input.driver_read_deps;
      scheduled_validator_set_config = input.scheduled_validator_set_config;
      load_scheduled_validator_set_config =
        input.load_scheduled_validator_set_config;
    }

let node_driver_config (runtime : node_driver_config_runtime) =
  let getenv = runtime.standard.getenv in
  let private_limits = Startup_runtime_limits.private_limits {
    opt = getenv;
    int_value = (fun name default ->
      Option.value ~default (Option.bind (getenv name) int_of_string_opt));
  } in
  let standard ?fees () = node_standard_adapters ?rules:runtime.rules ?fees ~parent:(fun ~epoch_id ->
    Result.bind (runtime.load_parent_commit ~epoch_id) (fun parent ->
      Result.map (fun () -> parent) (runtime.verify_parent_commit ~epoch_id parent))) runtime.standard in
  let held = Option.fold ~none:(Ok None) ~some:Octra_core.Fee_opening.hold runtime.rules in
  let read parent =
    let book = Result.bind held (fun book -> Option.fold ~none:(Error "verification fee table unavailable")
      ~some:(fun rules -> Octra_core.Fee_opening.child ?book rules parent) runtime.rules) in
    match book with
    | Ok book -> runtime.proposal_fees book ~parent
    | Error reason -> Lwt.return_error reason in
  let market = {read; queue = (fun fees -> (standard ~fees ()).staging_epoch_txs);
    members = (fun fees ?(circles = true) () ->
      if Staging.has_orders () then (standard ~fees ()).proposal_members ~circles () else [])} in
  let bundle = Consensus_bundle_cache.node_runtime ?rules:runtime.rules runtime.proposal_bundles in
  let methods = Consensus_proposal.{lookup = Consensus_bundle_cache.peek_raw runtime.proposal_bundles; capture = runtime.method_preview;
    remember = (fun ~proposal_id ~tx_hashes ~txs ~receipts_json ->
      bundle.restore_members ~proposal_id ~tx_hashes ~txs ~receipts_json;
      Consensus_proposal_state.set_members runtime.standard.proposal_state txs tx_hashes)} in
  config_with_standard ~methods ?rules:runtime.rules ~market
    ~prepare_at:runtime.prepare_at
    ~private_slots:Octra_core.Private_slots.{
      fhe = private_limits.max_fhe_per_epoch;
      stealth = private_limits.max_stealth_per_epoch;
    }
    {
      standard = standard ();
      chain_id = runtime.chain_id;
      my_addr = runtime.my_addr;
      sign_fn = runtime.sign_fn;
      validator_set = runtime.validator_set;
      gates = runtime.gates;
      proposal_limits = runtime.proposal_limits;
      read_local_root_raw = runtime.read_local_root_raw;
      read_local_ledger_root_raw = runtime.read_local_ledger_root_raw;
      sleep = runtime.sleep;
      quarantine_mismatch_threshold =
        runtime.quarantine_mismatch_threshold;
      build_preverify = runtime.build_preverify;
      validate_preverify = runtime.validate_preverify;
      proposal_bundles = runtime.proposal_bundles;
      store_bundle = runtime.store_bundle;
      driver_ref = runtime.driver_ref;
      proposal_preview = runtime.proposal_preview;
      root_to_raw32 = runtime.root_to_raw32;
      current_epoch = runtime.current_epoch;
      current_round = runtime.current_round;
      committed_head_epoch = runtime.committed_head_epoch;
      load_parent_commit = runtime.load_parent_commit;
      verify_parent_commit = runtime.verify_parent_commit;
      finality = runtime.finality;
      cached_head = runtime.cached_head;
      now = runtime.now;
      observer_mode = runtime.observer_mode;
      queue_catchup_target = runtime.queue_catchup_target;
      run_catchup_to_target = runtime.run_catchup_to_target;
      apply_finalized = runtime.apply_finalized;
      replay_stashed_while_safe = runtime.replay_stashed_while_safe;
      driver_read_deps = runtime.driver_read_deps;
      scheduled_validator_set_config =
        runtime.scheduled_validator_set_config;
      load_scheduled_validator_set_config =
        runtime.load_scheduled_validator_set_config;
    }