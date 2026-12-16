(* SPDX-License-Identifier: BSD-3-Clause *)
(* Copyright (c) 2023-2026 Octra Labs <dev@octra.org> *)

module C = Octra_core
module N = Octra_node_runtime
module Pay = Cipher_payment
module F = C.Crypto.FheBalance
module P = Pvac_ffi
let run = Lwt_main.run
let ok = function Ok value -> value | Error reason -> failwith reason
let require reason value = if not value then failwith reason
let owners = lazy (Pay.wallet 'A' 'a', Pay.wallet 'B' 'k')

let seed store ledger =
  let left, right = Lazy.force owners in
  List.iter (fun (w : Pay.wallet) ->
    require "payment wallet is not funded" ((C.Ledger.find ledger w.address).balance = Z.of_int 2000000);
    run (C.Store_irmin.set_pvac_pubkey store w.address (Bytes.to_string (P.serialize_pubkey w.pk)))) [left; right];
  let opening = P.enc_value_seeded right.pk right.sk 600000L (Pay.seed 'o') in
  C.Ledger.update_enc_balance ledger right.address (F.encode_cipher opening) |> ok

let work rules ledger epoch txs (bundle : N.Consensus_proposal.local_preverify_bundle) =
  let module Q = N.Consensus_proposal in
  let module B = C.Resource_lanes in
  let module Gate = C.Preverify_commit in
  let chain_id = C.Rule_graph.chain_id rules in
  let receipts = Gate.receipts_of_strings bundle.receipts_json |> ok in
  List.iter (fun count ->
    let prior = C.Private_slots.{fhe = count; stealth = count} in
    let slots = Q.payment_slots ~rules ~chain_id ~epoch:(Int64.of_int epoch) (Some prior) |> ok in
    let limits = Q.{max_txs = 2; max_bytes = 16777216; max_ou = Z.of_int 20000000} in
    let selected = run (Q.build_preverify ?private_slots:slots ~run_many:(fun _ -> Lwt.return bundle.batch) ~limits txs) in
    require "wallet selection lost paid work" (selected.txs = txs
      && selected.receipts = receipts)) [0; 128];
  let root = run (C.Ledger.hash ledger) in
  let check budgets = run (Gate.check_inputs ~capture:false ~payment:(fun _ -> true) ledger
    (Some (Gate.create ~budgets receipts)) txs) in
  require "wallet receipts exceed signed work" (check B.default_budget = Ok ());
  let one lane =
    let limit = B.default_budget lane in
    if lane = B.Pvac then {limit with max_proof = 1} else limit in
  require "wallet proof budget ignored" (check one = Error "lane_budget:pvac:proof" && run (C.Ledger.hash ledger) = root)

let inputs ~allowed rules store ledger epoch stamp =
  let a, b = Lazy.force owners in
  let opening = run (C.Store_irmin.get_encrypted_balance store b.address) |> F.decode_cipher ~strict:true |> ok in
  require "wallet opening differs" (P.dec_value b.pk b.sk opening = 600000L);
  let signing = C.Tx_signature.assigned (Some rules) ~chain_id:(C.Rule_graph.chain_id rules)
    ~epoch:(Int64.of_int epoch) |> ok in
  let txs = Pay.pair a b ~opening ~amount:600000L ~timestamp:stamp |> List.map (fun (tx : C.Transaction.t) ->
    let w = if tx.from = a.address then a else b in
    require "unexpected wallet nonce" ((C.Ledger.find ledger w.address).nonce = 1);
    C.Tx_signature.sign signing {tx with nonce = 2; signature = ""} w.signing) |> C.Transaction.consensus_order in
  let policy = N.Set_rule.policy rules epoch |> ok in
  let mode select = select rules ~epoch |> Result.map_error C.Rule_graph.fault_message |> ok in
  let run_many = C.Preverify_worker.run_many ~ledger ~registered:policy.registered
    ~keyed:(policy.proof_key = C.Rule_graph.Active) ~math:policy.math ~cipher_mode:(mode C.Rule_graph.cipher_migration)
    ~field_policy:(C.Private_ledger.field_policy_of_mode (mode C.Rule_graph.private_payload))
    ~strict:(policy.standard_mode = C.Rule_graph.Active) in
  let hashes = List.map C.Transaction.hash txs in
  let bundle = run (N.Consensus_proposal.local_preverify_bundle ~rules ~chain_id:(C.Rule_graph.chain_id rules)
    ~epoch:(Int64.of_int epoch) ~tx_hashes:hashes ~run_many:(fun rows ->
      require "disabled payment reached proof verification" allowed; run_many rows) txs) in
  if allowed then begin
    require ("payment receipts differ: " ^ bundle.skipped_sample)
      (bundle.ready_txs = txs && List.length bundle.receipts_json = 2);
    work rules ledger epoch txs bundle;
    txs, bundle.receipts_json
  end else begin
    require "disabled payment reached proposal" (bundle.ready_txs = [] && bundle.receipts_json = []
      && bundle.skipped_sample = C.Transaction.bft_reject_reason (List.hd txs).op_type);
    let batch = run (run_many txs) in
    require "disabled case has invalid proofs" (C.Preverify_worker.txs batch = txs && batch.skipped = []);
    txs, C.Preverify_worker.receipt_json_for_hashes batch.ready hashes
  end

let amounts ~paid store prior author =
  let a, b = Lazy.force owners in
  let account (wallet : Pay.wallet) public hidden =
    let row = run (C.Store_irmin.get_account store wallet.address) |> Option.get in
    let tip address = if wallet.address = address then 480 else 0 in
    let amount = public + tip prior + (if paid then tip author else 0) in
    let value = Option.fold ~none:0L ~some:(fun raw ->
      F.decode_cipher ~strict:true raw |> ok |> P.dec_value wallet.pk wallet.sk) row.encrypted_balance in
    require "payment account differs" (row.balance = Z.of_int amount && row.nonce = (if paid then 2 else 1)
      && value = hidden) in
  account a (2029000 - (if paid then 3010 else 0)) (if paid then 10L else 0L);
  account b (1999000 - (if paid then 2995 else 0)) (if paid then 599995L else 600000L);
  let supply = Z.of_int (9073800 - (if paid then 1200 else 0)) in
  let meta key = run (C.Store_irmin.get_meta store key) |> Option.get |> Z.of_string in
  require "payment supply differs" (meta "total_supply" = supply
    && meta "emission_remaining" = Z.sub C.Denomination.max_supply supply
    && Z.add (run (C.Store_irmin.sum_balances store)) (Z.of_int (if paid then 600005 else 600000)) = supply)

let refused ~sign ~stamp ~(head : C.Head_manifest.t) ~parent ~set ~reward txs receipts =
  let module I = C.Epoch_index_commitment in
  let module J = N.Consensus_join_rpc in
  let epoch = head.epoch_id + 1 and start = Int64.succ head.txid_hi in
  let hashes = List.map C.Transaction.hash txs in
  let _, index = I.next_root_from_hashes ~prev:(Option.get head.epoch_index_root) ~epoch_id:epoch ~start_txid:start hashes in
  let root = I.folded_state_root ~ledger_state_root:(C.Head_manifest.ledger_state_root head) ~epoch_index_root:index in
  let signed : Octra_consensus.C_types.parent_commit = sign ~receipts ~stamp (Some parent) epoch set head.state_root root txs in
  let c = signed.certificate in
  let final = Octra_consensus.C_types.{chain_id = c.chain_id; epoch_id = c.epoch_id; commit_round = c.commit_round;
    header = c.header; proposal_id = c.proposal_id; precommits = c.precommits; parent_commit = Some parent} in
  let row = J.{epoch_id = c.epoch_id; prev_state_root = head.state_root; state_root = root;
    tx_list_hash = I.raw_hex c.header.tx_list_hash; tx_hashes = hashes;
    txs_json = List.map (fun tx -> Yojson.Safe.to_string (C.Transaction.to_yojson tx)) txs;
    receipts_json = receipts; receipt_root = I.raw_hex c.header.receipt_root; epoch_ts = stamp;
    creator_addr = c.header.creator_addr; commit_round = c.commit_round;
    reward_source = N.Consensus_reward_attribution.to_source reward |> ok;
    finality = {validator_set = set; finalize = final}} in
  {head with epoch_id = epoch; state_root = root; epoch_index_root = Some index; txid_hi = c.header.txid_hi}, row