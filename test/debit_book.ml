(* SPDX-License-Identifier: BSD-3-Clause *)
(* Copyright (c) 2023-2026 Octra Labs <dev@octra.org> *)

module C = Octra_core
module S = C.Store_irmin
module T = C.Transaction
module W = C.Preverify_worker
module N = Octra_node_runtime
module A = Opening_payment
module G = C.Rule_graph

let run = Lwt_main.run
let ok = A.ok
let require = A.require
let root store = run (S.state_hash store)

let public_amount () =
  let module P = Pvac_ffi in
  let module F = C.Crypto.FheBalance in
  let b = Cipher_payment.wallet 'B' 'k' in
  let enc amount salt = P.enc_value_seeded b.pk b.sk amount (Cipher_payment.seed salt) in
  let parent = P.ct_sub b.pk (enc 600000L 'o') (enc 5L 'd') in
  let shifted value = P.ct_sub_const ~math:true b.pk parent value in
  let normal = P.ct_sub b.pk parent (enc 7L 's') and next = shifted 7L in
  require "wallet debit shape differs" (P.cipher_base_layers parent = 4 && P.cipher_base_layers normal = 6
    && P.cipher_base_layers next = 4 && P.dec_value b.pk b.sk normal = 599988L && P.dec_value b.pk b.sk next = 599988L);
  let proof = Cipher_payment.range b next 599988L 'w' in
  let verify input = F.verify_range ~math:true ~strict:true ~keyed:true b.pk (F.encode_cipher input) proof in
  require "public debit proof refused" (verify next);
  require "public debit proof changed its amount" (not (verify parent) && not (verify (shifted 6L)));
  print_endline "event = public_debit amount = 7 remaining = 599988 base_layers = 4"

let check_assignment dir graph old =
  require "withdrawal assignment differs" (G.public_debit old ~epoch:13 = Ok G.Prior
    && G.public_debit graph ~epoch:10 = Ok G.Prior && G.public_debit graph ~epoch:11 = Ok G.Active
    && G.balance_record old <> G.balance_record graph && G.table_hash old <> G.table_hash graph);
  let read name = In_channel.with_open_bin (Filename.concat dir name) In_channel.input_all in
  let head = read "old/HEAD.json" and profile = read "terms" in
  let open_rules table decrypt pin = C.Opening_rules.read ~chain_id:A.chain ~head ~profile ~table
    ~ready_config_hash:Opening_pair.ready ~encrypt:true ~decrypt ~renew:false ~continuation_hash:pin in
  let raw = read "debit-rules" and pin = Option.get (G.balance_record graph) in
  let unchecked = Opening_pair.table ~public_debit:true (C.Head_manifest.of_json head) in
  require "withdrawal accepted other record" (open_rules raw true (Option.get (G.balance_record old))
    = Error "balance continuation hash differs");
  require "withdrawal accepted disabled route" (open_rules raw false pin = Error "public debit requires withdrawals");
  require "withdrawal accepted unchecked fields" (open_rules unchecked true pin = Error "public debit requires checked fields")

let check_fields dir graph store (owner : Cipher_payment.wallet) tx =
  let module P = C.Private_ledger in
  let old = Opening_cipher.rules dir and book = C.Ledger.create store in
  check_assignment dir graph old;
  let fields chain = P.fields_at chain ~epoch:13 |> Result.map_error G.fault_message |> ok in
  let refuse tag result = match run result with
    | Error (e : P.failure) when e.tag = tag -> ()
    | Error e -> failwith ("withdrawal refusal differs: " ^ e.reason)
    | Ok _ -> failwith "withdrawal proof form accepted" in
  let verify chain = P.decrypt_plan ~registered:true ~keyed:true ~math:true ~strict:true ~field_policy:(fields chain) book in
  refuse "bad_range_proof_balance" (verify old tx);
  refuse "bad_range_proof_balance" (P.prepare_decrypt_plan ~registered:true ~field_policy:(fields graph) book tx);
  let entries = Yojson.Safe.from_string (Option.get tx.T.encrypted_data) |> Yojson.Safe.Util.to_assoc in
  let proof = List.assoc "public_range_proof" entries in
  let signed data =
    let mode = C.Tx_signature.of_graph graph in
    let item = C.Tx_signature.sign mode {tx with encrypted_data = Some (Yojson.Safe.to_string (`Assoc data)); signature = ""} owner.signing in
    require "withdrawal signature differs" (C.Tx_signature.verify mode item owner.public);
    item in
  List.iter (fun data -> refuse "malformed_transaction" (verify graph (signed data)))
    [("range_proof_balance", `Null) :: entries; ("public_range_proof", proof) :: entries;
      ("public_range_proof", `Int 7) :: List.remove_assoc "public_range_proof" entries];
  let _, previous = Opening_chain.read (Filename.concat dir "cipher-block") in
  let first = List.find (fun item -> item.T.from = owner.address && item.op_type = T.DecryptOp) previous in
  let earlier = Yojson.Safe.from_string (Option.get first.encrypted_data) |> Yojson.Safe.Util.to_assoc in
  let other name source = signed ((name, List.assoc source earlier) :: List.remove_assoc name entries) in
  refuse "bad_zero_proof" (verify graph (other "zero_proof" "zero_proof"));
  refuse "bad_range_proof_balance" (verify graph (other "public_range_proof" "range_proof_balance"))

let stage graph store members parent tx =
  let module Q = C.Tx_staging in
  let ledger = C.Ledger.create store and head = Opening_ingress.point store 12 in
  let resolve current clock = A.authority graph store members (Some parent) 13 current.C.Head_manifest.state_root clock in
  let runtime, owner = Opening_ingress.pool graph ledger 12 (Opening_ingress.profile graph store head resolve) in
  require "withdrawal queue not empty" (Q.staging_size () = 0);
  Fun.protect ~finally:Q.clear (fun () ->
    Opening_ingress.with_head head (fun () -> Opening_ingress.submit runtime ledger (fun () -> tx.T.timestamp) tx);
    let selected = Q.ready_epoch_txs ~capacity:Q.max_ou ~accept:(fun item ->
      C.Tx_envelope.permits ~rules:graph ~chain_id:A.chain ~epoch:13L item.T.op_type)
      ~confirmed_nonce:(fun addr -> Option.map (fun row -> row.C.Ledger.nonce) (C.Ledger.find_opt ledger addr)) in
    require "withdrawal queue differs" (Q.find_by_hash (T.hash tx) = Some tx && selected = [tx]);
    let plans = run (N.Consensus_private_preverify.collect owner selected) in
    require "queued withdrawal proof differs" (List.map fst plans = [T.hash tx] && root store = head.state_root);
    owner)

let receipt ?worker graph store tx =
  let ledger = C.Ledger.create store in
  let owner = match worker with Some pool -> pool | None -> Opening_reply.for_height graph (ref 13) ledger in
  let policy = N.Set_rule.policy graph 13 |> ok in
  let mode f = f graph ~epoch:13 |> Result.map_error G.fault_message |> ok in
  let field_policy = C.Private_ledger.fields_at graph ~epoch:13 |> Result.map_error G.fault_message |> ok in
  let run_many items = W.run_many ~ledger ~registered:policy.registered ~math:policy.math
    ~keyed:(policy.proof_key = G.Active) ~strict:(policy.standard_mode = G.Active)
    ~cipher_mode:(mode G.cipher_migration) ~field_policy ~prepared:(N.Consensus_private_preverify.await owner) items in
  let result = run (N.Consensus_proposal.local_preverify_bundle ~rules:graph ~chain_id:A.chain
    ~epoch:13L ~run_many ~tx_hashes:[T.hash tx] [tx]) in
  require ("second debit not ready: " ^ result.skipped_sample) (result.ready_txs = [tx] && result.skipped_count = 0);
  let records = C.Preverify_commit.receipts_of_strings result.receipts_json |> ok in
  let current = run (S.get_encrypted_balance store tx.from) in
  require "second debit receipt source differs" (match records with
    | [r] -> r.tx_hash = T.hash tx && (match r.state with
      | Some state -> state.pre_state_hash = W.state_hash (root store) && state.source_cipher_hash = Opening_chain.digest current
        && Option.is_some state.transition_hash
      | None -> false)
    | _ -> false);
  records, result.receipts_json

let apply ?worker dir graph store members parent cert tx wires =
  let a, b = Opening_cipher.owners () in
  require "signed second withdrawal differs" (tx.T.op_type = T.DecryptOp && tx.from = b.address
    && tx.to_ = b.address && tx.nonce = 2 && tx.amount = Z.of_int 7 && tx.ou = Z.of_int 5000);
  let tip height reward =
    if (Octra_consensus.C_types.leader_of members ~epoch_id:height ~round:0).address = b.address then reward else 0 in
  let charges = function [item] when item = tx -> 5000, 1000 | _ -> failwith "second withdrawal fees differ" in
  let result, _, _ = Opening_cipher.commit_block ?worker ~charges dir graph store members 13 parent cert [tx] wires in
  let row, hidden = Opening_pending.account store b in
  let cipher = C.Crypto.FheBalance.decode_cipher ~strict:true (Option.get row.encrypted_balance) |> ok in
  require "second withdrawal balance differs" (row.nonce = 2 && hidden = 599988L && Pvac_ffi.cipher_base_layers cipher = 4
    && row.balance = Z.of_int (2000000 + 5 + 7 - 3000 - 5000 + tip 12L 480 + tip 13L 400));
  let _, deposit = Opening_pending.account store a in
  let supply = Z.of_int 8997800 in
  require "second withdrawal supply differs" (deposit = 10L && Z.add (run (S.sum_balances store)) (Z.of_int64 (Int64.add hidden deposit)) = supply
    && run (S.get_meta store "total_supply") = Some (Z.to_string supply)
    && run (S.get_meta store "emission_remaining") = Some (Z.to_string (Z.sub C.Denomination.max_supply supply)));
  result

let cold dir =
  let path = Filename.concat dir in
  let store = run (S.open_store (path "cipher-cold/irmin_store")) in
  Fun.protect ~finally:(fun () -> run (S.close store)) (fun () ->
    let graph = Opening_cipher.rules ~public_debit:true dir in
    let profile = run (S.get_meta store C.Reward_profile.key) |> Option.get |> C.Reward_profile.decode ~chain_id:A.chain |> ok in
    let parent, _ = Opening_chain.read (path "cipher-block") and cert, txs = Opening_chain.read (path "withdrawal") in
    let tx = match txs with [item] -> item | _ -> failwith "second withdrawal body differs" in
    run (S.tag_epoch store 12);
    let _, wires = receipt graph store tx in
    ignore (apply dir graph store profile.context.validators parent cert tx wires))

let check dir store members certify =
  let path = Filename.concat dir in
  let graph = Opening_cipher.rules ~public_debit:true dir and _, owner = Opening_cipher.owners () in
  let parent, _ = Opening_chain.read (path "cipher-block") in
  let row, balance = Opening_pending.account store owner in
  let opening = C.Crypto.FheBalance.decode_cipher ~strict:true (Option.get row.encrypted_balance) |> ok in
  require "first withdrawal balance differs" (row.nonce = 1 && balance = 599995L && Pvac_ffi.cipher_base_layers opening = 4);
  run (S.tag_epoch store 12);
  let before = root store and stamp = 0.5 in
  let tx = Cipher_payment.withdraw ~public:true ~fee:5000 ~timestamp:stamp ~nonce:2 owner ~opening ~balance 7L 's' 'u' 'w' in
  let tx = C.Tx_signature.sign (C.Tx_signature.of_graph graph) tx owner.signing in
  check_fields dir graph store owner tx;
  let worker = stage graph store members parent tx in
  let records, wires = receipt ~worker graph store tx in
  let preview receipts = run (A.proposed ~receipts ~max_fhe:(Opening_cipher.limits ()).max_fhe_per_epoch graph
    store (C.Ledger.create store) members (Some parent) 13 stamp before [tx]) in
  require "second withdrawal accepted without receipt" (preview [] = Error ("preverify_commit_gate:missing_receipt:" ^ T.hash tx)
    && root store = before);
  Opening_ingress.other dir store "debit-parent" (fun other ->
    let key = run (S.get_pvac_pubkey ~registered:true store owner.address) |> Option.get in
    S.write_blob other (Opening_chain.digest key) key;
    run (S.set_meta other "payment_read" "other parent");
    require "withdrawal parents did not differ" (root other <> before);
    let prior, _ = receipt graph other tx in
    match preview prior with
    | Error reason when reason = "preverify_commit_gate:receipt_state_mismatch:" ^ T.hash tx ->
      require "refused withdrawal changed parent" (root store = before)
    | Error reason -> failwith ("withdrawal parent refusal differs: " ^ reason)
    | Ok _ -> failwith "second withdrawal accepted another parent");
  let after = A.applied [tx] (preview records) in
  let cert = certify wires (fun (p : Octra_consensus.C_types.propose) ->
    p.header.receipt_root = Octra_consensus.C_hash.receipt_root wires
    && p.header.proposed_state_root = A.raw (A.applied [tx] (preview records))) stamp (Some parent) 13 before after [tx] in
  require "second withdrawal preview changed parent" (before <> after && root store = before);
  Opening_chain.save (path "withdrawal") cert [tx];
  require "second withdrawal live root differs" (apply ~worker dir graph store members parent cert tx wires = after);
  let exe = Unix.realpath Sys.executable_name in
  require "second withdrawal replay failed" (run (Lwt_process.exec (exe, [|exe; "--read-withdrawal"; dir|])) = Unix.WEXITED 0);
  let copy = run (S.open_store ~readonly:true (path "cipher-cold/irmin_store")) in
  Fun.protect ~finally:(fun () -> run (S.close copy)) (fun () ->
    require "second withdrawal replay root differs" (root copy = after);
    Printf.printf "event = wallet_debits height = 13 hidden = 599988 fees = 11000 burn = 2200 root = %s\n%!" after)