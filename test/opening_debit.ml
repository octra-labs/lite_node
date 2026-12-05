(* SPDX-License-Identifier: BSD-3-Clause *)
(* Copyright (c) 2023-2026 Octra Labs <dev@octra.org> *)

module C = Octra_core
module F = C.Crypto.FheBalance
module N = Octra_node_runtime
module T = C.Transaction
module Pool = N.Consensus_private_preverify

let ok = Opening_payment.ok
let require = Opening_payment.require
let run = Lwt_main.run

let renew ledger (owner : Cipher_payment.wallet) =
  let module P = Pvac_ffi in
  let module K = C.Pvac_registry in
  let field name value = name, `String value in
  let bytes = Cipher_payment.b64 and seed = Cipher_payment.seed in
  let row = C.Ledger.find ledger owner.address in
  let encoded = Option.get row.encrypted_balance in
  let old = F.decode_cipher ~strict:true encoded |> ok in
  let amount = P.dec_value owner.pk owner.sk old in
  let cipher value salt = P.enc_value_seeded owner.pk owner.sk value (seed salt) in
  let next = cipher amount 'm' and identity = cipher 0L 'y' and blind = seed 'n' in
  require "renewal opening differs" (row.nonce = 2 && amount = 600005L && P.cipher_base_layers old = 6
    && P.cipher_base_layers next = 2 && F.encode_cipher next <> encoded);
  let proof make point value blind =
    make owner.pk owner.sk point value blind |> F.encode_zero_proof in
  let standard = P.make_zero_proof_bound ~keyed:true ~math:true in
  let fields = [field "new_pubkey" (bytes (P.serialize_pubkey owner.pk)); field "aes_kat" (K.expected_kat ());
    field "owner_cipher" (F.encode_cipher identity); field "owner_proof" (proof standard identity 0L (K.owner_blinding owner.address));
    field "source_cipher_hash" (Digestif.SHA256.(digest_string encoded |> to_hex)); field "new_cipher" (F.encode_cipher next);
    field "old_zero_proof" (proof (P.make_key_balance ~keyed:true ~math:true) old amount blind);
    field "new_zero_proof" (proof standard next amount blind); field "amount_commitment" (bytes (P.pedersen_commit_amount amount blind))] in
  T.sign_with_privkey T.{from = owner.address; to_ = owner.address; public_key = Some owner.public;
    amount = Z.zero; nonce = 3; ou = Z.of_int 5000; timestamp = 0.375; signature = ""; op_type = KeySwitch;
    message = Some "wallet_renewal"; encrypted_data = Some (Yojson.Safe.to_string (`Assoc fields))} owner.signing

let stored_terms dir graph store (owner : Cipher_payment.wallet) (pub, secret) =
  let module S = C.Store_irmin in
  let module P = Pvac_ffi in
  let read path = In_channel.with_open_bin path In_channel.input_all |> Bytes.of_string in
  let bytes = read pub in
  let pk = P.deserialize_pubkey bytes and sk = P.deserialize_seckey (read secret) in
  let address = owner.address and before = run (S.state_hash store) in
  require "stored control key not distinct" (P.pubkey_supports_alias_rejection pk && not (P.balance_key pk));
  Opening_ingress.other dir store "renewal-terms" (fun view ->
    let enc value salt = P.enc_value_seeded pk sk value (Cipher_payment.seed salt) in
    let source = P.ct_add pk (enc 600000L 's') (P.ct_add pk (enc 4L 't') (enc 1L 'u')) in
    let row = Option.get (run (S.get_account view address)) in
    let held = F.encode_cipher source in
    run (S.set_account view address {row with nonce = 2; encrypted_balance = Some held});
    run (S.set_pvac_pubkey view address (Bytes.to_string bytes));
    let book = C.Ledger.create view in
    let snapshot () = run (S.state_hash view), C.Ledger.find book address,
      run (S.get_pvac_hash view address), run (S.get_meta view "total_supply") in
    let initial = snapshot () and tx = renew book {owner with pk; sk} in
    require "stored renewal signature differs" (T.verify tx owner.public);
    let result = run (C.Wallet_renewal.apply ~ledger:book ~expected:(String.make 64 '0') ~rules:graph ~epoch:15 ~fee:tx.ou tx) in
    require "stored renewal profile not checked" (result = Error ("wallet_renewal_refused", "wallet public key profile differs"));
    require "refused renewal changed stored funds" (snapshot () = initial));
  require "stored renewal changed parent" (run (S.state_hash store) = before)

let check_scope dir graph store ledger (owner : Cipher_payment.wallet) tx =
  let prior = Opening_cipher.rules dir in
  let admit rules item = C.Tx_envelope.permits_tx ~rules ~chain_id:Opening_payment.chain ~epoch:15L item in
  let resign tx = T.sign_with_privkey tx owner.signing in
  let ordinary = resign {tx with T.message = None} in
  require "wallet scope widened" (admit graph tx && not (admit prior tx) && not (admit graph ordinary)
    && Result.is_error (C.Tx_envelope.check_balance ~rules:prior ~chain_id:Opening_payment.chain ~epoch:15 [tx])
    && Result.is_error (N.Tx_view.bft_op_check ~at:(graph, 15L) ~bft_mode:true ordinary));
  let key () = run (C.Ledger.get_pvac_key_hash ledger owner.address) in
  let state () = run (C.Store_irmin.state_hash store), C.Ledger.find ledger owner.address, key () in
  let before = state () in
  let apply (changed : T.t) = run (C.Wallet_renewal.apply ~ledger ~expected:(String.make 64 '0') ~rules:graph ~epoch:15
    ~fee:changed.ou changed) in
  let deny changed why =
    require ("wallet refusal differs: " ^ why) (apply changed = Error ("wallet_renewal_refused", why));
    require "refused renewal changed wallet" (before = state ()) in
  let raw = Yojson.Safe.from_string (Option.get tx.encrypted_data) |> Yojson.Safe.Util.to_assoc in
  let with_fields fields = resign {tx with encrypted_data = Some (Yojson.Safe.to_string (`Assoc fields))} in
  deny {tx with timestamp = 0.1} "transaction network signature is invalid";
  deny (with_fields (("migration_mode", `String "standard") :: raw)) "wallet renewal fields differ";
  let other, _ = Opening_cipher.owners () in
  require "expected two wallet addresses" (other.address <> owner.address);
  let zero = F.decode_cipher ~strict:true (Yojson.Safe.Util.to_string (List.assoc "owner_cipher" raw)) |> ok in
  let proof = Cipher_payment.amount_proof owner zero 0L (C.Pvac_registry.owner_blinding other.address) in
  let different = with_fields (("owner_proof", `String proof) :: List.remove_assoc "owner_proof" raw) in
  require "stored renewal did not check this owner" (match apply different with
    | Error ("key_switch_rejected", why) -> String.starts_with ~prefix:"key ownership proof failed:" why && before = state ()
    | _ -> false);
  let pub = Cipher_payment.b64 (Pvac_ffi.serialize_pubkey other.pk) in
  deny (with_fields (("new_pubkey", `String pub) :: List.remove_assoc "new_pubkey" raw)) "registered wallet key differs";
  deny (with_fields (("source_cipher_hash", `String (String.make 64 '0')) :: List.remove_assoc "source_cipher_hash" raw)) "wallet source differs";
  deny tx "verified wallet state differs"

let payment ledger (owner : Cipher_payment.wallet) =
  let row = C.Ledger.find ledger owner.address in
  let opening = F.decode_cipher ~strict:true (Option.get row.encrypted_balance) |> ok in
  let amount = Pvac_ffi.dec_value owner.pk owner.sk opening in
  require "next debit wallet differs" (row.nonce = 3 && amount = 600005L && Pvac_ffi.cipher_base_layers opening = 2);
  let pair = Cipher_payment.pair ~fee:5000 owner owner ~opening ~amount ~timestamp:0.375 in
  let tx = List.find (fun tx -> tx.T.op_type = T.DecryptOp) pair in
  T.sign_with_privkey {tx with nonce = 4; timestamp = 0.5} owner.signing

let query term ledger (owner : Cipher_payment.wallet) (tx : T.t) =
  let data = Yojson.Safe.from_string (Option.get tx.encrypted_data) in
  let field name = Yojson.Safe.Util.member name data |> Yojson.Safe.Util.to_string in
  let current = Option.get (C.Ledger.find ledger owner.address).encrypted_balance in
  let delta = F.decode_cipher ~strict:true (field "cipher") |> ok in
  let next = Pvac_ffi.ct_sub owner.pk (F.decode_cipher ~strict:true current |> ok) delta in
  let pubkey = run (C.Ledger.get_pvac_pubkey ~registered:term.N.Set_rule.registered ledger tx.from) |> Option.get in
  let request = C.Pvac_verify_protocol.Range {pubkey; cipher = F.encode_cipher next; proof = field "range_proof_balance";
    strict = term.standard_mode = C.Rule_graph.Active} in
  C.Pvac_verify_worker.with_rules ~keyed:(term.proof_key = C.Rule_graph.Active) ~math:term.math request
  |> C.Pvac_verify_protocol.request_hash

let across_renewal ~dir ~helper ~graph ~store ~ledger ~height ~owner tx ~credit ~renew =
  C.Tx_signature.check Historical tx |> ok;
  require "next debit differs" (tx.T.op_type = T.DecryptOp && tx.from = owner.Cipher_payment.address && tx.nonce = 4);
  let pool = Opening_reply.for_height graph height ledger and path = Filename.concat dir in
  let policy () = N.Set_rule.policy graph !height |> ok in
  let old = query (policy ()) ledger owner tx and native = Sys.getenv "OCTRA_PVAC_VERIFY_WORKER" in
  Unix.mkdir dir 0o700;
  Unix.symlink (Unix.realpath native) (path "native");
  Unix.symlink (Unix.realpath helper) (path "relay");
  Out_channel.with_open_bin (path "awaited") (fun out -> output_string out old);
  let release () = Out_channel.with_open_bin (path "release") (fun _ -> ()) in
  Fun.protect ~finally:(fun () -> release (); Unix.putenv "OCTRA_PVAC_VERIFY_WORKER" native) (fun () ->
    Unix.putenv "OCTRA_PVAC_VERIFY_WORKER" (path "relay");
    require "next debit not admitted" (Pool.admit pool tx = C.Preverify_availability.Pending);
    Opening_reply.wait_hash ~reason:"range proof verification failed" (path "waiting") old;
    Unix.putenv "OCTRA_PVAC_VERIFY_WORKER" native;
    let gathered = Pool.collect pool [tx] in
    credit ();
    height := 15;
    require "range result not held across credit" (Lwt.is_sleeping gathered && (Pool.stats pool).running = 1
      && (C.Ledger.find ledger tx.from).nonce = 2 && query (policy ()) ledger owner tx <> old);
    release ();
    let rows = run (Lwt_unix.with_timeout 45. (fun () -> gathered)) in
    let after = Pool.stats pool in
    require "previous refusal retained after credit" (rows = [] && after.invalid = 0 && after.pending = 0 && after.ready = 0);
    let parent = renew () in
    height := 16;
    let root = run (C.Store_irmin.state_hash store) and cipher = Option.get (C.Ledger.find ledger tx.from).encrypted_balance in
    let next_hash = query (policy ()) ledger owner tx in
    require "renewed range request unchanged" (next_hash <> old);
    let result = Opening_reply.observe ~dir:(path "checked") ~helper next_hash (fun () ->
      run (Lwt_unix.with_timeout 45. (fun () -> Pool.await pool tx))) in
    let next = match result with
      | C.Preverify_availability.Ready (C.Private_ledger.Prepared_decrypt plan) when plan.current_cipher = cipher -> plan.next_cipher
      | _ -> failwith "next debit not prepared after credit" in
    let stats = Pool.stats pool in
    require "earlier range refusal survived credit" (rows = [] && stats.ready = 1 && stats.pending = 0 && stats.invalid = 0);
    require "next debit verification changed funds" (Pvac_ffi.dec_value owner.pk owner.sk (F.decode_cipher ~strict:true next |> ok) = 600000L
      && (C.Ledger.find ledger tx.from).nonce = 3 && run (C.Store_irmin.state_hash store) = root);
    let rows = run (Pool.collect pool [tx]) in
    require "next debit result absent" (List.map fst rows = [T.hash tx]);
    rows, parent)