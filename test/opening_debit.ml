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
  let standard = P.make_zero_proof_amount ~keyed:true ~math:true in
  let fields = [field "new_pubkey" (bytes (P.serialize_pubkey owner.pk)); field "aes_kat" (K.expected_kat ());
    field "owner_cipher" (F.encode_cipher identity); field "owner_proof" (proof standard identity 0L (K.owner_blinding owner.address));
    field "source_cipher_hash" (Digestif.SHA256.(digest_string encoded |> to_hex)); field "new_cipher" (F.encode_cipher next);
    field "old_zero_proof" (proof (P.make_key_balance ~keyed:true ~math:true) old amount blind);
    field "new_zero_proof" (proof standard next amount blind); field "amount_commitment" (bytes (P.pedersen_commit_amount amount blind))] in
  C.Tx_signature.sign (Network Opening_payment.chain) T.{from = owner.address; to_ = owner.address; public_key = Some owner.public;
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
    require "stored renewal signature differs" (C.Tx_signature.verify (Network Opening_payment.chain) tx owner.public);
    let result = run (C.Wallet_renewal.apply ~ledger:book ~expected:(String.make 64 '0') ~rules:graph ~epoch:15 ~fee:tx.ou tx) in
    require "stored renewal profile not checked" (result = Error ("wallet_renewal_refused", "wallet public key profile differs"));
    require "refused renewal changed stored funds" (snapshot () = initial));
  require "stored renewal changed parent" (run (S.state_hash store) = before);
  let blob = Bytes.to_string bytes in
  let digest = C.Pvac_registry.full_key_hash blob in
  run (C.Wallet_renewal.keep_wire ~address ~digest blob);
  require "refused key profile kept a key shape" (not (C.Key_checks.known (C.Key_checks.slot C.Key_checks.Wire ~address ~digest)))

let check_scope dir graph store ledger (owner : Cipher_payment.wallet) tx =
  let prior = Opening_cipher.rules dir in
  let admit rules item = C.Tx_envelope.permits_tx ~rules ~chain_id:Opening_payment.chain ~epoch:15L item in
  let resign tx = C.Tx_signature.sign (Network Opening_payment.chain) tx owner.signing in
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
  let blank = with_fields (("owner_proof", `String "") :: List.remove_assoc "owner_proof" raw) in
  require "renewal intake differs" (N.Tx_view.encrypted_payload_ok tx
    && not (N.Tx_view.encrypted_payload_ok (with_fields (("migration_mode", `String "standard") :: raw)))
    && not (N.Tx_view.encrypted_payload_ok blank)
    && not (N.Tx_view.encrypted_payload_ok {tx with encrypted_data = Some "[]"}));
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

let view store =
  let module S = C.Store_irmin in
  C.State_preview.view store (run (S.Store.of_commit (run (S.Store.Head.get store.S.store))))

let transition wires (tx : T.t) =
  let receipts = C.Preverify_commit.receipts_of_strings wires |> ok in
  let row = List.find (fun (receipt : C.Preverify_receipt.t) -> receipt.tx_hash = T.hash tx) receipts in
  Option.get (Option.bind row.state (fun state -> state.transition_hash))

let pooled_wire dir graph store pool (tx : T.t) =
  let module PL = C.Private_ledger in
  let module KC = C.Key_checks in
  let book = C.Ledger.create store in
  let key = Option.get (run (C.Ledger.get_pvac_pubkey ~registered:true book tx.from)) in
  let digest = Option.get (run (C.Ledger.get_pvac_key_hash book tx.from)) in
  let held address digest = KC.known (KC.slot KC.Wire ~address ~digest) in
  require "refused renewal kept the key shape" (not (held tx.from digest));
  require "balance renewal not ready" (match run (N.Consensus_key_switch_preverify.await pool tx) with
    | C.Preverify_availability.Ready (PL.Prepared_key_switch _) -> true
    | _ -> false);
  require "renewal pool did not keep the key shape" (held tx.from digest);
  let prepared = run (PL.preverify_key_switch_artifact ~registered:true ~keyed:true ~math:true ~cipher_mode:C.Rule_graph.Active
    ~field_policy:PL.Unique_fields ~strict:true book tx) |> Result.map_error (fun (failure : PL.failure) -> failure.reason) |> ok in
  let _, wire_ms = Apply_batch.elapsed (fun () -> require "registered key shape refused" (C.Pvac_registry.wallet_wire key)) in
  let result, apply_ms = Apply_batch.elapsed (fun () -> Apply_batch.no_worker dir (fun () ->
    run (C.Wallet_renewal.apply ~prepared ~rules:graph ~epoch:15 ~ledger:(C.Ledger.create (view store))
      ~expected:(String.make 64 '0') ~fee:tx.ou tx))) in
  require "prepared renewal refusal differs" (result = Error ("wallet_renewal_refused", "verified wallet state differs"));
  require "prepared renewal checked the key shape again" (apply_ms < wire_ms);
  let probe = "renewal-wire-probe" and other = Digestif.SHA256.(to_hex (digest_string "renewal-wire-other")) in
  run (C.Wallet_renewal.keep_wire ~address:probe ~digest:other key);
  require "key shape kept for another digest" (not (held probe other || held probe digest));
  run (C.Wallet_renewal.keep_wire ~address:probe ~digest key);
  require "checked key shape not kept" (held probe digest);
  Printf.printf "event = renewal_wire wire_ms = %.1f apply_ms = %.1f\n%!" wire_ms apply_ms

let debit_rules dir =
  let path = Filename.concat dir "debit-rules" in
  if not (Sys.file_exists path) then begin
    let head = In_channel.with_open_bin (Filename.concat dir "old/HEAD.json") In_channel.input_all |> C.Head_manifest.of_json in
    Out_channel.with_open_bin path (fun out -> output_string out (Opening_pair.table ~public_debit:true ~extra:["private_payload"] head))
  end;
  Opening_cipher.rules ~renew:true ~public_debit:true dir

let reuse dir graph store members parent (owner : Cipher_payment.wallet) (tx : T.t) wires =
  let module PL = C.Private_ledger in
  let module G = C.Rule_graph in
  let module KC = C.Key_checks in
  let debit = debit_rules dir and expected = transition wires tx in
  let fixed fields = true, true, true, true, fields, G.Active in
  let shown (registered, keyed, math, strict, fields, mode) =
    let field = match fields with PL.First_field -> "first" | PL.Unique_fields -> "unique" | PL.Public_debit_fields -> "public_debit" in
    Printf.sprintf "registered = %b keyed = %b math = %b strict = %b fields = %s cipher = %b" registered keyed math strict field (mode = G.Active) in
  require ("renewal terms differ | test " ^ shown (Apply_batch.terms graph 15) ^ " | launch " ^ shown (Apply_batch.terms debit 15))
    (Apply_batch.terms graph 15 = fixed PL.First_field && Apply_batch.terms debit 15 = fixed PL.Public_debit_fields);
  let made (item : T.t) fields = run (PL.preverify_key_switch_artifact ~registered:true ~keyed:true ~math:true ~cipher_mode:G.Active
    ~field_policy:fields ~strict:true (C.Ledger.create store) item) |> Result.map_error (fun (failure : PL.failure) -> failure.reason) |> ok in
  let unique = made tx PL.Unique_fields and public = made tx PL.Public_debit_fields and first = made tx PL.First_field in
  let other = C.Tx_signature.sign (Network Opening_payment.chain) {tx with timestamp = tx.timestamp +. 1.; signature = ""} owner.signing in
  let foreign = made other PL.Public_debit_fields in
  let settle rules prepared =
    let book = C.Ledger.create (view store) in
    let result = run (C.Wallet_renewal.apply ?prepared ~rules ~epoch:15 ~ledger:book ~expected ~fee:tx.ou tx) in
    result, C.Ledger.find book tx.from, run (C.Ledger.hash book) in
  let offline rules prepared = Apply_batch.no_worker dir (fun () ->
    match settle rules (Some prepared) with
    | outcome -> Ok outcome
    | exception PL.Worker_retry reason -> Error reason) in
  let missing reason = String.ends_with ~suffix:"worker_missing" reason in
  let fresh = function Error reason -> missing reason | Ok _ -> false in
  let digest = Option.get (run (C.Ledger.get_pvac_key_hash (C.Ledger.create store) tx.from)) in
  let shape = KC.slot KC.Wire ~address:tx.from ~digest in
  require "renewal reused a result made under another field policy" (fresh (offline debit unique) && fresh (offline debit first));
  require "renewal reused a result of another transaction" (fresh (offline debit foreign));
  let book = C.Ledger.create (view store) in
  C.Ledger.update_enc_balance book tx.from (F.encode_cipher (Pvac_ffi.enc_value_seeded owner.pk owner.sk 1L (Cipher_payment.seed 'w'))) |> ok;
  require "renewal reused a result at a changed balance" (Apply_batch.no_worker dir (fun () ->
    match run (C.Wallet_entry.plan ~prepared:public PL.Public_debit_fields book tx) with
    | Error (failure : PL.failure) -> missing failure.reason
    | Ok _ -> false
    | exception PL.Worker_retry reason -> missing reason));
  let registered, keyed, math, strict, fields, cipher_mode = Apply_batch.terms debit 15 in
  let pool = N.Consensus_key_switch_preverify.create ~registered:(fun () -> registered) ~keyed:(fun () -> keyed)
    ~math:(fun () -> math) ~cipher_mode:(fun () -> cipher_mode) ~field_policy:(fun () -> fields) ~strict:(fun () -> strict)
    (C.Ledger.create store) in
  ignore (N.Consensus_key_switch_preverify.admit pool tx);
  require "launch pool did not prepare the renewal" (match run (N.Consensus_key_switch_preverify.await pool tx) with
    | C.Preverify_availability.Ready (PL.Prepared_key_switch _) -> true
    | _ -> false);
  let run_many = C.Preverify_worker.run_many ~ledger:(C.Ledger.create store) ~registered ~keyed ~math ~strict ~field_policy:fields
    ~cipher_mode ~prepared:(N.Consensus_key_switch_preverify.await pool) in
  let bundle = Apply_batch.no_worker dir (fun () -> run (N.Consensus_proposal.local_preverify_bundle ~rules:debit
    ~chain_id:Opening_payment.chain ~epoch:15L ~run_many:(fun items -> run_many items) ~tx_hashes:[T.hash tx] [tx])) in
  require ("launch receipt verified the renewal again | sample = " ^ bundle.skipped_sample) (bundle.ready_txs = [tx]);
  let receipts = C.Preverify_commit.receipts_of_strings bundle.receipts_json |> ok in
  let limits = N.Startup_runtime_limits.private_limits {int_value = N.Env.int_value; opt = Sys.getenv_opt} in
  let owner_mode = G.owner_migration debit ~epoch:15 |> Result.map_error G.fault_message |> ok in
  let through_node keys =
    let state = view store in
    let book = C.Ledger.create state in
    let gate = C.Preverify_commit.create receipts in
    let gate = if keys then C.Preverify_commit.with_keys (N.Consensus_key_switch_preverify.artifacts pool [tx]) gate else gate in
    let transition = C.Private_transition.create ~rules:(Some debit) ~preverify:(Some gate) ~ledger:book ~epoch_id:15
      ~registered ~keyed ~math ~proof_mode:(if strict then G.Active else G.Prior) ~owner_migration_mode:owner_mode ~cipher_mode
      ~field_policy:fields ~result_policy:C.Private_result_policy.Recoverable
      ~limits:{max_fhe = limits.max_fhe_per_epoch; max_stealth = limits.max_stealth_per_epoch}
      ~legacy_replay:(fun ~epoch:_ ~address:_ ~cipher:_ -> failwith "unexpected historical cipher") in
    let backend, env = Opening_payment.context debit store members (Some parent) 15 0.5 (run (C.Store_irmin.state_hash store)) state book in
    let result = run (C.Private_transition.process transition ~backend ~env tx) in
    result, C.Ledger.find book tx.from, run (C.Ledger.hash book) in
  let node keys = Apply_batch.no_worker dir (fun () ->
    match through_node keys with
    | outcome -> Ok outcome
    | exception PL.Worker_retry reason -> Error reason) in
  require "node path passed the renewal without the pool result" (fresh (node false));
  let carried = node true in
  require "node path did not carry the pool result to the renewal" (match carried with
    | Ok (Ok fee, _, _) -> Z.equal fee tx.ou
    | _ -> false);
  let reused = offline debit public in
  require "renewal did not keep the checked key shape" (KC.known shape);
  let full = settle debit None in
  let paid, _, _ = full in
  require "renewal on the launch table did not reuse the pool result" (paid = Ok tx.ou && reused = Ok full);
  require "node path with the pool result differs from full verification" (carried = Ok (through_node false));
  let verified = C.Preverify_worker.run_many ~ledger:(C.Ledger.create store) ~registered ~keyed ~math ~strict ~field_policy:fields ~cipher_mode in
  let rebuilt = run (N.Consensus_proposal.local_preverify_bundle ~rules:debit ~chain_id:Opening_payment.chain ~epoch:15L
    ~run_many:(fun items -> verified items) ~tx_hashes:[T.hash tx] [tx]) in
  require "reused launch receipt differs from a verified one" (rebuilt.ready_txs = [tx] && rebuilt.receipts_json = bundle.receipts_json);
  require "renewal on the test table differs" (match offline graph unique with
    | Ok outcome -> outcome = settle graph None
    | Error _ -> false);
  Printf.printf "event = renewal_reuse launch_fields = public_debit node_path = reused direct = reused foreign_terms = verified foreign_tx = verified changed_balance = verified root = %s\n%!"
    (match carried with Ok (_, _, root) -> root | Error _ -> "")

let payment ledger (owner : Cipher_payment.wallet) =
  let row = C.Ledger.find ledger owner.address in
  let opening = F.decode_cipher ~strict:true (Option.get row.encrypted_balance) |> ok in
  let amount = Pvac_ffi.dec_value owner.pk owner.sk opening in
  require "next debit wallet differs" (row.nonce = 3 && amount = 600005L && Pvac_ffi.cipher_base_layers opening = 2);
  let pair = Cipher_payment.pair ~fee:5000 owner owner ~opening ~amount ~timestamp:0.375 in
  let tx = List.find (fun tx -> tx.T.op_type = T.DecryptOp) pair in
  C.Tx_signature.sign (Network Opening_payment.chain) {tx with nonce = 4; timestamp = 0.5} owner.signing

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
  C.Tx_signature.check (Network Opening_payment.chain) tx |> ok;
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