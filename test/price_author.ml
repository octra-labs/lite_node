(* SPDX-License-Identifier: BSD-3-Clause *)
(* Copyright (c) 2023-2026 Octra Labs <dev@octra.org> *)

module K = Octra_core
module T = K.Transaction
module N = Octra_node_runtime
module W = N.Consensus_driver_wiring
module Cache = N.Consensus_bundle_cache
module C = Octra_consensus
module A = Opening_payment

let build ?(with_transfer = true) ~owners ~rules ~fees ~store ~members ~parent ~head ~stamp ~capture ~preview ~run_many ~limits order tx =
  let module D = C.C_driver in
  let module Pool = K.Tx_staging in
  let run = Lwt_main.run and chain = A.chain in
  let epoch = head.K.Head_record.epoch_id + 1 in
  let at = Int64.of_int epoch in
  let proposer = C.C_types.leader_of members ~epoch_id:at ~round:0 in
  let sign_fn = Mirage_crypto_ec.Ed25519.sign ~key:(List.assoc proposer.address owners) in
  let visible = ref true and move = ref false in
  let get () = if !visible then Some head else None in
  let ledger = K.Ledger.create store in
  let account = Option.get (run (K.Store_irmin.get_account store tx.T.from)) in
  let lookup s = if s = tx.from then Some (account.balance, account.nonce) else None in
  let expected = if with_transfer then [order; T.Exact tx] else [order] in
  let full = K.Head_record.ledger_state_root head in
  let root () = Lwt.return_some full in
  let cache = Cache.create ~cap:4 and driver_ref = ref None in
  let unexpected () = failwith "unexpected author service" in
  let standard = W.{chain_id = chain; duty_state = (fun _ -> unexpected ()); getenv = (fun _ -> None);
    get_meta = (fun _ -> None); wallet_addr = proposer.address; wallet_pub = proposer.pubkey;
    find_account = K.Ledger.find_opt ledger; cached_head = get; read_prev_ledger_root = root;
    next_txid = (fun () -> Int64.succ head.txid_hi); proposal_state = N.Consensus_proposal_state.create ();
    catchup_active = ref false; staging_epoch_capacity = limits.N.Proposal_budget.max_ou;
    save_drops = (fun _ -> unexpected ()); write_pending = (fun _ -> unexpected ());
    validator_pubkeys_for_epoch = (fun ~wallet_addr:_ ~wallet_pub:_ ~epoch:_ -> unexpected ())} in
  let yes () = true and no () = false in
  let gates = W.{consensus_mode = yes; voting = yes; state_attested = yes; p2p_upgrade_ready = yes;
    catchup_active = no; catchup_gap_active = no; pending_finalized = no; quarantine_active = no;
    quarantine_reason = (fun () -> ""); mark_quarantine = failwith; clear_quarantine = ignore;
    prev_root_streak = (fun () -> 0); set_prev_root_streak = ignore; state_root_streak = (fun () -> 0); set_state_root_streak = ignore} in
  let driver_read_deps = N.Consensus_driver_read.{chain_id = chain; get_epoch_json = (fun _ -> None); root_at = (fun _ -> None);
    epoch_time = (fun _ -> Some head.ts); get_tx_by_txid = (fun _ -> None); read_receipts = (fun _ -> []);
    root_to_raw32 = A.raw; reward_source = (fun _ _ -> unexpected ()); read_finality = (fun _ -> None);
    head_epoch = (fun () -> Some head.epoch_id); lookup_bundle = Cache.peek_raw cache} in
  let runner _ = run_many in
  let execute request =
    let open Lwt.Syntax in
    let+ result = capture request in
    if !move then visible := false;
    result in
  let config = W.node_driver_config {method_preview = execute; proposal_fees = K.Fee_state.block store; rules = Some rules;
    prepare_at = (fun _ -> Ok None); standard; chain_id = chain; my_addr = proposer.address; sign_fn; validator_set = members;
    gates; proposal_limits = limits; read_local_root_raw = (fun () -> Lwt.return (A.raw head.state_root));
    read_local_ledger_root_raw = (fun () -> Lwt.return (A.raw full)); sleep = Lwt_unix.sleep; quarantine_mismatch_threshold = 1;
    build_preverify = N.Consensus_preverify_role.build runner; validate_preverify = N.Consensus_preverify_role.validate runner;
    proposal_bundles = cache; store_bundle = (fun ~proposal_id -> Cache.store_with_log cache ~pid:proposal_id); driver_ref; proposal_preview = preview; root_to_raw32 = A.raw;
    current_epoch = (fun () -> epoch); current_round = (fun () -> 0); committed_head_epoch = (fun () -> head.epoch_id);
    load_parent_commit = (fun ~epoch_id:_ -> Ok (Some parent)); verify_parent_commit = (fun ~epoch_id:_ p -> if p = Some parent then Ok () else Error "other parent");
    finality = N.Consensus_finality_state.callbacks (N.Consensus_finality_state.create ()); cached_head = get; now = (fun () -> stamp);
    observer_mode = false; queue_catchup_target = (fun ~target_epoch:_ ~reason:_ -> unexpected ());
    run_catchup_to_target = (fun _ ~target_epoch:_ ~reason:_ -> unexpected ()); apply_finalized = (fun ~validator_set:_ _ -> unexpected ());
    replay_stashed_while_safe = (fun ~source:_ -> Lwt.return_unit); driver_read_deps; scheduled_validator_set_config = None;
    load_scheduled_validator_set_config = (fun () -> Lwt.return_none)} in
  let env = function "OCTRA_ADVERTISE_HOST" -> Some "127.0.0.1" | "OCTRA_PEERS" -> Some "127.0.0.1:2" | _ -> None in
  let local = run (Octra_net.P2p_advertise.read ~env ~listen_port:1) |> A.ok in
  let swarm = Octra_net.P2p_swarm.create ~local {listen_port = 1; chain_id = chain; node_id = Octra_net.P2p_handshake.node_id_of_pubkey proposer.pubkey;
    node_addr = proposer.address; pubkey_raw = proposer.pubkey; consensus_config_hash = A.raw full; binary_hash = A.raw full;
    require_binary_hash = false; upgrade_plan = None; profile_plan = []; allowed_pubkeys = []; bootstrap_peers = []; max_peers = 1;
    sign_fn; best_epoch_fn = (fun () -> Int64.pred at); best_root_fn = (fun () -> A.raw head.state_root)} in
  let driver = D.create ~config ~validator_set:members ~swarm ~start_height:at ~sync_log:(C.C_sync_log.memory ())
    ~relief_log:(C.C_relief_log.memory ()) ~vote_log:(C.C_vote_log.memory ()) in
  A.require "author pool already in use" (Pool.staging_size () = 0);
  driver_ref := Some driver;
  driver.running <- true;
  Fun.protect ~finally:(fun () -> driver.running <- false; Pool.clear ()) (fun () ->
    let hash, _ = run (Pool.stage_program ~store ~rules ~block:fees ~head:get (T.request_wire order)) |> A.ok in
    A.require "staged another Program" (hash = T.request_id order);
    if with_transfer then ignore (A.ok (Pool.add_smart ~lookup tx));
    let view = W.node_standard_adapters ~rules ~fees standard in
    A.require "signed Program and successor not ready" (view.proposal_members () = expected);
    move := true;
    let changed = run (config.make_proposal at) in
    A.require "old head published a fresh Program" (not !visible && changed = None && (Cache.stats cache).stores = 0
      && Cache.find_frozen cache (Cache.freeze_key ~epoch_id:at ~round:0) = None && Pool.staging_size () = List.length expected);
    visible := true;
    move := false;
    let plan = match run (config.make_proposal at) with Some p -> p | None -> failwith "stock author returned no proposal" in
    let id = C.C_hash.proposal_id plan.header in
    let bytes = Option.get (Cache.peek_raw cache id) in
    let body = N.Consensus_bundle_validation.read_requests ~header:plan.header bytes |> A.ok in
    A.require "stock author omitted ready Program" (body.inputs = T.request_order expected);
    Pool.clear ();
    A.require "second request did not reuse the first proposal" (run (config.make_proposal at) = Some plan && Cache.peek_raw cache id = Some bytes);
    Printf.printf "event = stock_program epoch = %Ld inputs = %d confirmed = %d receipts = %d head_change = refused\n%!"
      at (List.length body.inputs) (List.length body.confirmed) (List.length body.notes.rejections);
    plan, bytes)