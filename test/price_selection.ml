(* SPDX-License-Identifier: BSD-3-Clause *)
(* Copyright (c) 2023-2026 Octra Labs <dev@octra.org> *)

module K = Octra_core
module N = Octra_node_runtime
module C = Octra_consensus.C_types
module P = N.Consensus_proposal
module D = N.Consensus_driver_wiring
module T = K.Transaction
module F = K.Fee_state
module B = Fee_store_case

let checks = P.{public_key_for_tx = (fun tx -> tx.T.public_key);
  verify_address_pubkey = (fun ~addr ~pubkey -> K.Crypto.Address.verify_address_pubkey addr pubkey);
  verify_tx_signature = (fun ~signing tx ~pubkey -> K.Tx_signature.verify signing tx pubkey)}

let bundle graph (parent : K.Head_record.t) tx ~declined =
  let epoch_id = Int64.succ (Int64.of_int parent.epoch_id) and chain_id = K.Rule_graph.chain_id graph in
  let confirmed, wire = if declined then
    let rows = K.Tx_outcome.build ~inputs:[tx] [tx, "declined", "unpaid"] |> B.ok in
    [], K.Tx_outcome.encode [] rows
    else
      let private_work = K.Rule_graph.private_work ~rules:graph ~chain_id epoch_id |> B.ok in
      [tx], K.Preverify_worker.json_of_receipts [Fee_input.receipt ?private_work tx] in
  let raw = N.Consensus_epoch_apply_guard.raw32_of_pre_root in
  let header = C.{proto_version = Octra_consensus.C_protocol.version_for_epoch epoch_id; chain_id; epoch_id;
    creator_addr = tx.from; prev_state_root = raw parent.state_root; proposed_state_root = String.make 32 's';
    tx_list_hash = Octra_consensus.C_engine.tx_list_hash_for_header (List.map (fun item -> raw (T.hash item)) confirmed);
    parent_commit_hash = Octra_consensus.C_hash.parent_commit_hash_opt None;
    receipt_root = Octra_consensus.C_hash.receipt_root wire; txid_hi = Int64.succ parent.txid_hi; ts = parent.ts} in
  N.Consensus_bundle_cache.{header; tx_hashes = List.map T.hash confirmed; txs = confirmed; receipts_json = wire}

let limits = P.limits ~max_txs:5 ~max_bytes:2000000 ~max_ou:(Z.of_int 1000000)

let verify graph fees parent tx ~declined =
  let b = bundle graph parent tx ~declined in
  P.verify_bundle ~rules:graph ?fees checks ~limits ~header:b.header ~expected_tx_count:(List.length b.txs) b.txs b.receipts_json

let round_deps ?parent_commit (head : K.Head_record.t) (header : C.epoch_header) frozen_bundle publish_bundle =
  let epoch_id = header.epoch_id in
  let unexpected () = failwith "saved proposal requested new work" in
  P.{current = (fun () -> true); start_height = (fun _ -> unexpected ()); current_epoch = (fun () -> Int64.to_int epoch_id);
    state_attested = (fun () -> true); quarantine_active = (fun () -> false); quarantine_reason = (fun () -> "");
    read_prev_ledger_root = (fun () -> Lwt.return_some head.state_root); cached_head = (fun () -> Some head); current_round = (fun () -> 0);
    parent_commit = (fun ~epoch_id:_ -> Ok parent_commit); parent_txs = (fun _ -> unexpected ()); frozen_bundle; publish_bundle;
    staging_txs = (fun ?circles:_ () -> unexpected ()); evict_preview = (fun ?epoch:_ _ -> unexpected ());
    hold_preview = (fun ~epoch:_ _ -> unexpected ()); admits_tx = (fun _ -> unexpected ());
    build_preverify_once = (fun ~state_root:_ ~tx_hashes:_ _ -> unexpected ()); staging_total = (fun () -> 0);
    proposer = (fun () -> header.creator_addr); validator_pubkeys = (fun _ -> []); preview = (fun _ -> unexpected ());
    prev_eic_root = (fun () -> ""); next_txid = (fun () -> Int64.succ head.txid_hi); head_txid_hi = (fun () -> Some head.txid_hi);
    set_proposal = (fun _ _ -> unexpected ()); freeze = (fun _ _ -> unexpected ()); now = (fun () -> head.ts +. 20.);
    previous_epoch_ts = (fun _ -> Some head.ts)}

let reuse ?parent_commit graph fees head (b : N.Consensus_bundle_cache.frozen) =
  let stored = ref false in
  let deps = round_deps ?parent_commit head b.header (fun _ -> Some b) (fun _ -> stored := true; Ok ()) in
  let plan = B.run (P.make_proposal ~rules:graph ~fees deps ~chain_id:b.header.chain_id ~epoch_id:b.header.epoch_id
    ~root_to_raw32:N.Consensus_epoch_apply_guard.raw32_of_pre_root ~limits) in
  B.need "saved proposal written on refusal" (Option.is_some plan = !stored);
  Option.is_some plan

let check graph book store first hot quiet deposit secret =
  let chain_id = K.Rule_graph.chain_id graph in
  let block parent = B.run (F.block store book ~parent) |> B.ok in
  let old = block first and high = block hot and low = block quiet in
  let sign nonce ou = K.Tx_signature.sign (Network chain_id) {deposit with T.nonce; ou = Z.of_int ou} secret in
  let exact = sign 1 1301 and next = sign 2 1301 and other = Fee_input.offer Standard 5000 in
  let account = {K.Ledger.empty_account with balance = Z.of_int 900000} in
  let lookup _ = Some (account.balance, account.nonce) in
  let select fees (head : K.Head_record.t) =
    let view = D.node_standard_adapters ~rules:graph ~fees D.{chain_id; getenv = (fun _ -> None);
      get_meta = (fun _ -> None); duty_state = (fun _ -> failwith "unexpected duty read");
      wallet_addr = deposit.from; wallet_pub = Option.get deposit.public_key; find_account = (fun _ -> Some account);
      cached_head = (fun () -> Some head); read_prev_ledger_root = (fun () -> Lwt.return_some head.state_root);
      next_txid = (fun () -> Int64.succ head.txid_hi); proposal_state = N.Consensus_proposal_state.create ();
      catchup_active = ref false; staging_epoch_capacity = Z.of_int 900000; save_drops = ignore;
      write_pending = (fun _ -> failwith "unexpected pending vote"); validator_pubkeys_for_epoch = (fun ~wallet_addr:_ ~wallet_pub:_ ~epoch:_ -> [])} in
    view.staging_epoch_txs () |> T.consensus_order in
  let queue = [deposit; next; other] in
  Fun.protect ~finally:K.Tx_staging.clear (fun () ->
    List.iter (fun tx -> ignore (K.Tx_staging.add_smart ~lookup tx |> B.ok)) queue;
    B.need "opening prices changed the ready queue" (select old first = T.consensus_order queue);
    B.need "underpriced nonce displaced another sender" (select high hot = [other]);
    B.need "proposal selection removed pending offers" (K.Tx_staging.staging_size () = 3);
    B.need "lower price did not release the nonce chain" (select low quiet = T.consensus_order queue);
    B.need "selection used another parent" (select old hot = []));
  List.iter (fun declined ->
    let saved = bundle graph hot exact ~declined in
    B.need "saved paid proposal refused" (reuse graph high hot saved);
    B.need "saved proposal skipped pricing" (not (reuse graph high hot (bundle graph hot deposit ~declined)));
    let other_root = N.Consensus_epoch_apply_guard.raw32_of_pre_root quiet.state_root in
    B.need "saved proposal used another root" (not (reuse graph high hot {saved with header = {saved.header with prev_state_root = other_root}}));
    let read fees parent tx = verify graph fees parent tx ~declined in
    let valid fees parent tx = match read (Some fees) parent tx with
      | Ok row -> B.need "verified inputs differ" (row.inputs = [tx])
      | Error _ -> failwith "exact proposal price refused" in
    valid old first deposit; valid high hot exact; valid low quiet deposit;
    B.need "validator admitted old fee" (match read (Some high) hot deposit with
      | Error (P.Underpriced_transaction {provided; required; _}) -> provided = Z.of_int 1300 && required = Z.of_int 1301
      | _ -> false);
    let mismatch fees parent = read fees parent exact = Error (P.Invalid_tx_envelope "verification fee parent differs") in
    B.need "validator used another fee parent" (mismatch (Some old) hot && mismatch None hot
      && mismatch (Some high) {hot with state_root = quiet.state_root})) [false; true];
  print_endline "event = proposal_price pending = 3 high_ready = 1 low_ready = 3"