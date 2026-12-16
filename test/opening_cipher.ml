(* SPDX-License-Identifier: BSD-3-Clause *)
(* Copyright (c) 2023-2026 Octra Labs <dev@octra.org> *)

module L = Octra_core.Ledger
module S = Octra_core.Store_irmin
module G = Octra_core.Rule_graph
module F = Octra_core.Crypto.FheBalance
module W = Octra_core.Preverify_worker
module P = Pvac_ffi
module Tx = Octra_core.Transaction
module Pay = Cipher_payment

let run = Lwt_main.run
let require = Opening_payment.require
let ok = Opening_payment.ok
let signed_root = "7afa1dd4113aa9dd71f7fd42a87525a47220def4325d07450a79c77a874368fb650e09fcbc872e554595e4274bcc156baec6c9782e2f588f70c5a007e484d685"
let assigned_roster_root = "0ed1d9e643b1f5ba2a101efb2223551b18fdc21abb6d079d30a88122aa81b669f275d79a467df4578159730d8a87584130a3ead0fd6bbc011860df5a8b76648e"
let signed_marker = {|{"epoch":12,"profile":"e4f9a08368eca0cdf8a81b7e57a98f3554e488f7cd45111fdcfc53d45acc87db"}|}

let payment_marker graph =
  let module X = Octra_core.Epoch_exec in
  let read = Octra_node_runtime.Consensus_profile.execution_reader (Some graph) (fun _ -> None) |> ok in
  match read ~chain_id:Opening_payment.chain ~epoch:12 with
  | None -> failwith "payment profile is missing"
  | Some profile -> X.execution_marker_to_string {epoch = 12; profile} |> ok

let marker_root view record =
  let module T = S.Store.Tree in
  let tree = run (T.add view.S.tree ["meta"; Octra_core.Epoch_exec.execution_meta_key] record) in
  Irmin.Type.to_string S.Store.Hash.t (T.hash tree)

let check_payment_root graph store root =
  let view = run (S.capture_read_snapshot store) |> ok in
  let active = payment_marker graph in
  require "payment profile differs" (view.epoch_id = 12L && view.state_root = root && active <> signed_marker
    && run (S.Store.Tree.find view.tree ["meta"; Octra_core.Epoch_exec.execution_meta_key]) = Some active);
  let matches state = marker_root state signed_marker = assigned_roster_root in
  require "signed payment history differs" (matches view);
  let module T = S.Store.Tree in
  let path = ["meta"; "total_supply"] in
  let amount = run (T.find view.tree path) |> Option.get |> Z.of_string in
  let tree = run (T.add view.tree path (Z.to_string (Z.succ amount))) in
  require "payment check accepted extra supply" (not (matches {view with tree}))

let owners () = Pay.wallet 'A' 'a', Pay.wallet 'B' 'k'
let limits () = Octra_node_runtime.Startup_runtime_limits.private_limits
  {int_value = Octra_node_runtime.Env.int_value; opt = Sys.getenv_opt}

let register store =
  let a, b = owners () in
  List.iter (fun (w : Pay.wallet) ->
    run (S.set_pvac_pubkey store w.address (Bytes.to_string (P.serialize_pubkey w.pk)))) [a; b]

let copy_keys wallets source target =
  let store = run (S.open_store target) in
  Fun.protect ~finally:(fun () -> run (S.close store)) (fun () ->
    let root = run (S.state_hash store) in
    List.iter (fun (w : Pay.wallet) ->
      let bytes = Option.get (run (S.get_pvac_pubkey ~registered:true source w.address)) in
      let hash = Option.get (run (S.get_pvac_hash store w.address)) in
      require "opening copied key differs" (Opening_chain.digest bytes = hash);
      S.write_blob store hash bytes) wallets;
    require "key copy changed ledger" (run (S.state_hash store) = root))

let copy source target =
  let a, b = owners () in
  copy_keys [a; b] source target

let rules ?(renew = false) ?(public_debit = false) dir =
  let bytes name = In_channel.with_open_bin (Filename.concat dir name) In_channel.input_all in
  let head = bytes "old/HEAD.json" and profile = bytes "terms" in
  let read table continuation_hash = Octra_core.Opening_rules.read ~chain_id:Opening_payment.chain ~head ~profile
    ~table ~ready_config_hash:Opening_pair.ready ~encrypt:true ~decrypt:true ~renew ~continuation_hash |> ok in
  let original = read (bytes "rules") (if renew then "3efbff323b1dfa2b1b3abdff46523d42e6689db0443164fd0a923c898c03063a"
    else "1921fd702ee3c80a09a91fc73c775c2ed59148c59d39d09a0dc7254612a7b111") in
  if not public_debit then original else
  let prior = Octra_core.Head_manifest.of_json head in
  let wire = Opening_pair.table ~public_debit:true ~extra:["private_payload"] in
  let pin = Opening_pair.payment_record prior ~wire ~ready:Opening_pair.ready ~profile ~payments:true in
  read (bytes "debit-rules") (if renew then Octra_net.Hash_domain.hash_hex "octra:wallet_renewal" pin else pin)

let commit_block ?worker ?keys ~charges dir graph store members height parent cert txs wire =
  let module A = Opening_payment in
  let module N = Octra_node_runtime in
  let module D = Octra_core.Store_chaindata in
  let path = Filename.concat dir in
  let gate = Octra_core.Preverify_commit.create (Octra_core.Preverify_commit.receipts_of_strings wire |> ok) in
  let ledger = L.create store and root = run (S.state_hash store) in
  let epoch = Int64.of_int height in
  require "cipher parent differs from disk" (parent.Octra_consensus.C_types.certificate.header.proposed_state_root = A.raw root
    && run (S.get_meta store "last_epoch") = Some (string_of_int (height - 1)));
  A.verify ~receipts:wire graph members (Some parent) height root cert txs;
  Octra_core.Tx_envelope.check_outcome ~rules:graph ~chain_id:A.chain ~epoch ~receipts:wire txs |> ok;
  let gate = match worker with
    | None -> gate
    | Some pool -> Octra_core.Preverify_commit.with_artifacts (run (N.Consensus_private_preverify.collect pool txs)) gate in
  let gate = match keys with
    | None -> gate
    | Some pool -> Octra_core.Preverify_commit.with_keys (run (N.Consensus_key_switch_preverify.collect pool txs)) gate in
  let total_fee, burn = charges txs in
  let stamp = cert.certificate.header.ts in
  let backend, env = A.context graph store members (Some parent) height stamp root store ledger in
  let env = {env with ready_state_root_at = Some (fun _ -> Lwt.fail_with "unexpected ready mark")} in
  let reward = N.Consensus_reward_attribution.resolve_for_epoch ~rules:graph ~chain_id:A.chain ~epoch_id:epoch
    ~proposer_addr:env.proposer_addr ~validator_pubkeys:env.validator_pubkeys (Some parent) |> ok in
  let data = D.open_chaindata ~rules:graph (path (Filename.basename store.S.store_path ^ "-journal")) in
  Fun.protect ~finally:(fun () -> D.close data) (fun () ->
    let confirmed, fees, footer = run (Reward_journal.apply_body ~rules:graph ~store ~ledger ~data ~reward
      ~parent:(Some parent) ~closing_source:(Option.get backend.closing_source) ~gate ~max_fhe:(limits ()).max_fhe_per_epoch ~ledger_root:root
      ~parent_root:root ~env ~set:members txs) in
    require "cipher block fee accounting differs" (confirmed = txs && fees = Z.of_int total_fee
      && footer.plan.base_reward = Z.zero && footer.plan.reward_burned = Z.of_int burn);
    run (L.flush_dirty_lwt ledger);
    run (S.commit_epoch_batch store "cipher payment");
    L.commit_journal ledger |> ok;
    D.commit_batch data;
    List.iter (fun tx -> match D.get_tx_by_hash data (Tx.hash tx) with
      | Some (recorded, _) when recorded = height -> ()
      | _ -> failwith "cipher transaction missing from journal") txs);
  let result = run (S.state_hash store) in
  require "cipher result differs from signed root" (A.raw result = cert.certificate.header.proposed_state_root);
  result, total_fee, burn

let commit ?worker ~charges dir graph store members origin =
  let path = Filename.concat dir in
  let parent, first = Opening_chain.read (path "cipher-parent") in
  Opening_payment.verify graph members None 11 origin parent first;
  require "cipher opening has payments" (first = []);
  let cert, txs = Opening_chain.read (path "cipher-block") in
  let wire = Yojson.Safe.from_file (path "cipher-receipts") |> Yojson.Safe.Util.to_list
    |> List.map Yojson.Safe.Util.to_string in
  commit_block ?worker ~charges dir graph store members 12 parent cert txs wire

let amounts store members fee burn =
  let module C = Octra_consensus.C_types in
  let a, b = owners () in
  let owner wallet expected hidden =
    let row = run (S.get_account store wallet.Pay.address) |> Option.get in
    let tip = if wallet.address = (C.leader_of members ~epoch_id:12L ~round:0).address then (2 * fee - burn) / 10 else 0 in
    let cipher = F.decode_cipher ~strict:true (Option.get row.encrypted_balance) |> ok in
    require "cipher owner amounts differ" (row.nonce = 1 && row.balance = Z.of_int (expected + tip)
      && P.dec_value wallet.pk wallet.sk cipher = hidden) in
  owner a (2000000 - 10 - fee) 10L;
  owner b (2000000 + 5 - fee) 599995L;
  let total = Z.of_int (9000000 - burn) in
  require "cipher footer changed principal" (run (S.get_meta store "total_supply") = Some (Z.to_string total)
    && run (S.get_meta store "emission_remaining") = Some (Z.to_string (Z.sub Octra_core.Denomination.max_supply total))
    && Z.add (run (S.sum_balances store)) (Z.of_int 600005) = total)

let apply dir graph store members origin =
  let charges = function
    | [left; right] when left.Tx.ou = right.Tx.ou && List.mem left.ou [Z.of_int 3000; Z.of_int 5000] ->
      let fee = Z.to_int left.ou in 2 * fee, 2 * (fee / 5)
    | _ -> failwith "unexpected signed payment fees" in
  let result, total_fee, burn = commit ~charges dir graph store members origin in
  amounts store members (total_fee / 2) burn;
  result

let cold ?(public_debit = false) dir origin =
  let module A = Opening_payment in
  let path = Filename.concat dir "cipher-cold" in
  let store = run (S.open_store (Filename.concat path "irmin_store")) in
  Fun.protect ~finally:(fun () -> run (S.close store)) (fun () ->
    run (Octra_bootstrap.State_sync_verify.verify_keys store path) |> ok;
    require "cipher replay opening differs" (run (S.state_hash store) = origin);
    let profile = run (S.get_meta store Octra_core.Reward_profile.key) |> Option.get
      |> Octra_core.Reward_profile.decode ~chain_id:Opening_payment.chain |> ok in
    let graph = rules ~public_debit dir and members = profile.context.validators in
    let parent, first = Opening_chain.read (Filename.concat dir "cipher-parent") in
    A.verify graph members None 11 origin parent first;
    require "cipher replay first body differs" (first = []);
    match (if public_debit then None else Payment_archive.select graph store members parent origin) with
    | Some history -> Payment_archive.recover ~inspect:amounts ~expected:signed_root graph dir store members parent origin history
    | None ->
      let header = parent.certificate.header in
      let result = A.execute graph store members None 11 header.ts origin store (L.create store) first in
      require "cipher replay first root differs" (A.raw (A.applied first (run result)) = header.proposed_state_root);
      run (S.tag_epoch store 11);
      ignore (apply dir graph store members origin))

let signed ~public_debit ~ingress ~fee dir graph store ledger members certify prepare previous txs =
  let module A = Opening_payment in
  let module X = Octra_core.Epoch_exec in
  let module C = Octra_consensus.C_types in
  let module H = Octra_consensus.C_hash in
  let origin = run (S.state_hash store) in
  let path = Filename.concat dir in
  Unix.mkdir (path "cipher-cold") 0o700;
  let target = path "cipher-cold/irmin_store" in
  let expected_commit = run (S.get_commit_hash store) |> Option.get in
  ignore (run (S.create_compact_store store ~expected_commit ~target) |> ok);
  copy store target;
  let empty view book = A.execute graph store members None 11 0.001 origin view book [] in
  let first () = run (Octra_core.State_preview.with_state ~base_store:store ~base_ledger:ledger
    ~expected_prev_root:origin ~epoch_id:11 ~proposal_id:"cipher-parent" empty) |> A.applied [] in
  let root = first () in
  let parent = certify [] (fun (p : C.propose) -> p.header.proposed_state_root = A.raw (first ()))
    0.001 None 11 origin root [] in
  A.verify graph members None 11 origin parent [];
  require "cipher parent application differs" (A.applied [] (run (empty store ledger)) = root);
  run (S.tag_epoch store 11);
  if ingress then Opening_ingress.check_parent dir graph store members parent;
  let bundle : Octra_node_runtime.Consensus_proposal.local_preverify_bundle = prepare 12 txs in
  require "cipher block lost a payment" (bundle.ready_txs = txs && bundle.skipped_count = 0);
  let receipts = Octra_core.Preverify_commit.receipts_of_strings bundle.receipts_json |> ok in
  let propose ?budgets ?(count = (limits ()).max_fhe_per_epoch) receipts = run (A.proposed ?budgets ~receipts ~max_fhe:count graph store ledger members
    (Some parent) 12 0.25 root txs) in
  let refuse receipts why = match propose receipts with
    | Error reason when String.starts_with ~prefix:("preverify_commit_gate:" ^ why) reason -> ()
    | Error reason -> failwith ("cipher receipt refusal differs: " ^ reason)
    | Ok _ -> failwith "cipher payment accepted other receipts" in
  refuse [] "missing_receipt:";
  refuse previous "receipt_state_mismatch:";
  let earlier tx = Octra_core.Preverify_receipt.for_tx ~input_hash:(W.input_hash tx)
    ~output_hash:(W.output_hash tx "ok") ~ok:true ~reason:"" tx |> ok in
  refuse (List.map earlier txs) "payment_receipt_transition_missing:";
  let preview () = propose receipts in
  let checked = preview () |> ok in
  require "cipher preview fees differ" (checked.X.artifacts.confirmed_fees = Z.of_int (2 * fee));
  let next = A.applied txs (Ok checked) in
  List.iter (fun count ->
    let result = propose ~count receipts |> ok in
    require "wallet proof work depends on local count" (result.X.artifacts.confirmed_fees = checked.artifacts.confirmed_fees
      && A.applied txs (Ok result) = next)) [0; 128];
  let budgets lane =
    let limit = Octra_core.Resource_lanes.default_budget lane in
    if lane = Octra_core.Resource_lanes.Pvac then {limit with max_proof = 1} else limit in
  require "wallet proposal escaped proof budget" (propose ~budgets receipts = Error "preverify_commit_gate:lane_budget:pvac:proof");
  require "cipher preview changed parent" (root <> next && run (S.state_hash store) = root);
  let cert = certify bundle.receipts_json (fun (p : C.propose) ->
    p.header.receipt_root = H.receipt_root bundle.receipts_json
    && p.header.proposed_state_root = A.raw (A.applied txs (preview ())))
    0.25 (Some parent) 12 root next txs in
  A.verify ~receipts:bundle.receipts_json graph members (Some parent) 12 root cert txs;
  (match A.verify ~receipts:(List.tl bundle.receipts_json) graph members (Some parent) 12 root cert txs with
  | () -> failwith "cipher certificate lost a receipt"
  | exception Failure reason -> require "cipher signature refusal differs" (reason = "opening payment body differs"));
  require "cipher vote changed parent" (run (S.state_hash store) = root);
  Opening_chain.save (path "cipher-parent") parent [];
  Opening_chain.save (path "cipher-block") cert txs;
  Yojson.Safe.to_file (path "cipher-receipts") (`List (List.map (fun r -> `String r) bundle.receipts_json));
  let hot = apply dir graph store members origin in
  if not public_debit && not ingress && fee = 3000 then check_payment_root graph store next;
  let image = Unix.realpath Sys.executable_name in
  let command = if public_debit then "--read-debit-parent" else "--read-cipher" in
  let status = run (Lwt_process.exec (image, [|image; command; dir; origin|])) in
  require "cipher replay process failed" (status = Unix.WEXITED 0);
  let restored = run (S.open_store ~readonly:true target) in
  Fun.protect ~finally:(fun () -> run (S.close restored)) (fun () ->
    require "cipher replay differs from preview" (hot = next && run (S.state_hash restored) = next);
    Printf.printf "event = cipher_replay root = %s confirmed = %d fees = %d burn = %d issued = 0\n%!"
      hot (List.length txs) (2 * fee) (2 * (fee / 5)))

let check ~public_debit ~ingress dir source store profile members certify =
  let ledger = L.create store and chain_id = Opening_payment.chain in
  run (Octra_bootstrap.State_sync_verify.verify_keys source (Filename.concat dir "old")) |> ok;
  let graph = rules ~public_debit dir in
  let a, b = owners () in
  let raw = run (S.get_encrypted_balance store b.address) in
  let opening = ok (F.decode_cipher ~strict:true raw) in
  require "opening private principal differs" (P.dec_value b.pk b.sk opening = 600000L);
  let fee = if ingress then 5000 else 3000 in
  let sign (owner : Pay.wallet) tx = Octra_core.Tx_signature.sign (Network chain_id) tx owner.signing in
  let txs = Pay.pair ~fee a b ~opening ~amount:600000L ~timestamp:0.001
    |> List.map (fun tx -> sign (if tx.Tx.from = a.address then a else b) tx) |> Tx.consensus_order in
  let result = run (Octra_core.Reward_profile.load ~rules:(Some graph) ~read:(S.get_meta store)
    ~chain_id ~epoch:11) |> ok |> Option.get in
  require "opening money terms differ" (Octra_core.Reward_profile.encode result = profile);
  require "laboratory release profile enabled" (not (Tx.bft_crypto_active ()));
  List.iter (fun tx -> Octra_core.Tx_signature.check (Network Opening_payment.chain) tx |> ok) txs;
  let root = run (S.state_hash store) in
  let funds () =
    let accounts = List.map (fun (owner : Pay.wallet) ->
      let row = Option.get (run (S.get_account store owner.address)) in
      require "opening account cache differs" (L.find ledger owner.address = row);
      row) [a; b] in
    accounts, run (S.sum_balances store), run (S.get_meta store "total_supply"),
      run (S.get_meta store "emission_remaining") in
  let before = funds () in
  let accounts, visible, supply, reserve = before in
  require "opening principal differs" (List.for_all (fun (row : L.account) ->
    row.balance = Z.of_int 2000000 && row.nonce = 0) accounts && visible = Z.of_int 8400000
    && supply = Some "9000000" && reserve = Some (Z.to_string (Z.sub Octra_core.Denomination.max_supply (Z.of_int 9000000))));
  let prepare epoch inputs =
    let policy = Octra_node_runtime.Set_rule.policy graph epoch |> ok in
    let fields = Octra_core.Private_ledger.fields_at graph ~epoch |> Result.map_error G.fault_message |> ok in
    let run_many items = W.run_many ~ledger ~registered:policy.registered ~keyed:(policy.proof_key = G.Active)
      ~math:policy.math ~cipher_mode:(G.cipher_migration graph ~epoch |> Result.map_error G.fault_message |> ok)
      ~field_policy:fields ~strict:(policy.standard_mode = G.Active) items in
    run (Octra_node_runtime.Consensus_proposal.local_preverify_bundle ~rules:graph ~chain_id
      ~epoch:(Int64.of_int epoch) ~run_many ~tx_hashes:(List.map Tx.hash inputs) inputs) in
  let txs = if not ingress then txs else
    let low = List.map (fun tx ->
      let wallet = if tx.Tx.from = a.address then a else b in
      sign wallet {tx with ou = Z.of_int 3000; signature = ""}) txs in
    Opening_ingress.select dir graph store ledger ~low txs in
  let good = prepare 11 txs in
  require ("opening payment refused: " ^ good.skipped_sample) (good.ready_txs = txs && good.skipped_count = 0);
  let receipts = Octra_core.Preverify_commit.receipts_of_strings good.receipts_json |> ok in
  List.iter2 (fun tx (r : Octra_core.Preverify_receipt.t) ->
    let state = Option.get r.state in
    require "opening receipt lost its source" (r.tx_hash = Tx.hash tx && state.pre_state_hash = W.state_hash root
      && state.pvac_key_hash = Option.get (run (S.get_pvac_hash store tx.from))
      && state.source_cipher_hash = Opening_chain.digest (run (S.get_encrypted_balance store tx.from))
      && Option.is_some state.transition_hash)) txs receipts;
  let deposit = List.find (fun tx -> tx.Tx.op_type = Tx.EncryptOp) txs in
  let withdrawal = List.find (fun tx -> tx.Tx.op_type = Tx.DecryptOp) txs in
  let payload tx = Yojson.Safe.from_string (Option.get tx.Tx.encrypted_data) |> Yojson.Safe.Util.to_assoc in
  let fields = List.map (fun (k,v) -> k, if k = "zero_proof" then List.assoc k (payload withdrawal) else v)
    (payload deposit) in
  let other = sign a {deposit with signature = "";
    encrypted_data = Some (Yojson.Safe.to_string (`Assoc fields))} in
  Octra_core.Tx_signature.check (Network Opening_payment.chain) other |> ok;
  let denied = prepare 11 (Tx.consensus_order [other; withdrawal]) in
  let kept = Octra_core.Preverify_commit.receipts_of_strings denied.receipts_json |> ok in
  require ("opening proof refusal differs: " ^ denied.skipped_sample) (match denied.batch.skipped with
    | [{tx; kind = W.Invalid; reason}] -> tx = other && String.starts_with ~prefix:"encrypt:" reason
    | _ -> false);
  require "opening proof changed other payment" (denied.ready_txs = [withdrawal] && denied.skipped_count = 1
    && kept = List.filter (fun (r : Octra_core.Preverify_receipt.t) -> r.tx_hash = Tx.hash withdrawal) receipts);
  require "opening precheck changed ledger" (run (S.state_hash store) = root && funds () = before);
  signed ~public_debit ~ingress ~fee dir graph store ledger members certify prepare receipts txs;
  print_endline "event = opening_cipher status = checked"