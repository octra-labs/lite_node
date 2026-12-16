(* SPDX-License-Identifier: BSD-3-Clause *)
(* Copyright (c) 2023-2026 Octra Labs <dev@octra.org> *)

module C = Octra_core
module N = Octra_node_runtime
module G = C.Rule_graph
module F = C.Crypto.FheBalance
module L = C.Ledger
module S = C.Store_irmin
module P = Pvac_ffi
module T = C.Transaction
module E = Mirage_crypto_ec.Ed25519

let get = function Ok x -> x | Error why -> failwith why
let need name pass = if not pass then failwith ("owner migration: " ^ name)
let seed = Bytes.make 32
let b64 b = Base64.encode_exn (Bytes.to_string b)
let hash raw = Digestif.SHA256.(digest_string raw |> to_hex)
let raw_key pk = Bytes.to_string (P.serialize_pubkey pk)
let rule value = Result.map_error G.fault_message value |> get
let run = Lwt_main.run

let packet path sha256 =
  let raw = In_channel.with_open_bin path In_channel.input_all in
  let head = Yojson.Safe.Util.(member "head" (Yojson.Safe.from_string raw) |> to_string) in
  N.Opening_release.stopped ~head ~sha256 raw |> get

let fields ~keyed ~math address old sk source pk owner amount =
  let blind = seed 'b' in
  let old_ct = F.decode_cipher ~strict:true source |> get in
  let next = P.enc_value_seeded pk owner amount (seed 'n') in
  let zero = P.enc_value_seeded pk owner 0L (seed 'z') in
  let src = P.make_zero_proof_amount_historical_migration ~keyed ~math old sk old_ct amount blind in
  let dst = P.make_zero_proof_amount_range ~keyed ~math pk owner next amount blind in
  let owns = P.make_zero_proof_amount ~keyed ~math pk owner zero 0L (C.Pvac_registry.owner_blinding address) in
  ["migration_mode", "cipher_proof"; "new_pubkey", b64 (P.serialize_pubkey pk);
    "aes_kat", C.Pvac_registry.expected_kat (); "source_cipher_hash", hash source;
    "owner_cipher", F.encode_cipher zero; "owner_proof", F.encode_zero_proof owns;
    "new_cipher", F.encode_cipher next; "amount_commitment", b64 (P.pedersen_commit_amount amount blind);
    "old_zero_proof", F.encode_zero_proof src; "new_range_proof", F.encode_keyed_range_proof dst]

let read_store dir address root cipher balance nonce amount =
  let store = run (S.open_store ~readonly:true (Filename.concat dir "store")) in
  Fun.protect ~finally:(fun () -> run (S.close store)) (fun () ->
    let ledger = L.create store in
    let row = Option.get (L.find_opt ledger address) in
    let wire = Option.get (run (L.get_pvac_pubkey ~registered:true ledger address)) in
    let pk, owner = P.keygen_from_seed (P.default_params ()) (seed 'w') in
    need "cold root differs" (run (S.state_hash store) = root);
    need "cold key or ciphertext differs" (wire = raw_key pk && hash (Option.get row.encrypted_balance) = cipher);
    let clear = F.get_balance (P.deserialize_pubkey (Bytes.of_string wire)) owner (Option.get row.encrypted_balance) |> get in
    need "cold private amount differs" (Z.equal clear (Z.of_string amount));
    need "cold public debit differs" (Z.equal row.balance (Z.of_string balance));
    need "cold nonce differs" (row.nonce = int_of_string nonce))

let installed () =
  let release = get (N.Opening_release.archive ()) in
  let trust = get (Lazy.force N.Opening_release.assigned) in
  let graph = Option.to_result ~none:"opening rules are not assigned" trust.rules |> get in
  need "installed opening has no stopped parent" (Option.is_some (G.stopped_parent graph));
  Printf.printf "event = owner_opening sha256 = %s\n%!" release.sha256;
  graph

let check ?(write = false) historical graph =
  let chain_id = G.chain_id graph and height = G.successor_height (Option.get (G.stopped_parent graph)) in
  let epoch = Int64.to_int height in
  let policy = N.Set_rule.policy graph epoch |> get in
  let mode = C.Tx_signature.assigned (Some graph) ~chain_id ~epoch:height |> get in
  let keyed = policy.proof_key = G.Active and math = policy.math in
  let cipher_mode = rule (G.cipher_migration graph ~epoch) and field_policy = rule (C.Private_ledger.fields_at graph ~epoch) in
  need "opening lacks the owner proof profile" (policy.registered && keyed && math && cipher_mode = G.Active);
  let secret = Bytes.to_string (seed 's') in
  let public = E.priv_of_octets secret |> Result.get_ok |> E.pub_of_priv |> E.pub_to_octets |> Base64.encode_exn in
  let address = C.Crypto.Address.address_from_pubkey public in
  let old, sk = P.keygen_from_seed (P.default_params ()) (seed 'o') in
  historical old sk;
  let pk, owner = P.keygen_from_seed (P.default_params ()) (seed 'w') in
  need "target profile differs" (C.Pvac_registry.wallet_wire (raw_key pk));
  let amount = 17L in
  let source = F.encode_cipher (P.enc_value_seeded old sk amount (seed 'c')) in
  let input = fields ~keyed ~math address old sk source pk owner amount in
  let sign ?(nonce = 1) fields =
    let body = Yojson.Safe.to_string (`Assoc (List.map (fun (k, v) -> k, `String v) fields)) in
    let tx = T.{from = address; to_ = address; public_key = Some public; nonce; timestamp = 1.;
      ou = Z.of_int 6000; amount = Z.zero; signature = ""; message = None; op_type = KeySwitch; encrypted_data = Some body} in
    let signed = C.Tx_signature.sign mode tx (Base64.encode_exn secret) in
    let wire = T.of_yojson (T.to_yojson signed) |> get in
    get (C.Tx_signature.check mode wire);
    need "signature is not scoped to rehearsal" (Result.is_error (C.Tx_signature.check (Network chain_id) wire));
    wire in
  let tx = sign input in
  need "payload exceeds budget" (Result.is_ok (C.Tx_payload.admit tx));
  Test_workspace.with_dir "owner-migration" (fun dir ->
    let use readonly f =
      let store = run (S.open_store ~readonly (Filename.concat dir "store")) in
      Fun.protect ~finally:(fun () -> run (S.close store)) (fun () -> f store (L.create store)) in
    let root = use false (fun store ledger ->
      get (L.add_account_with_pubkey ledger address (Z.of_int 1000000) public);
      get (L.update_enc_balance ledger address source);
      run (L.set_pvac_pubkey ledger address (raw_key old));
      run (L.flush_dirty_lwt ledger);
      run (S.state_hash store)) in
    let proved = use true (fun store ledger ->
      let row = Option.get (L.find_opt ledger address) in
      let old_wire = Option.get (run (L.get_pvac_pubkey ~registered:true ledger address)) in
      let stored = Option.get row.encrypted_balance in
      let opened = F.get_balance (P.deserialize_pubkey (Bytes.of_string old_wire)) sk stored |> get in
      need "historical source amount differs" (Z.equal opened (Z.of_int64 amount));
      let plan tx = run (C.Private_ledger.key_switch_plan ~registered:policy.registered ~keyed ~math
        ~strict:(policy.standard_mode = G.Active) ~field_policy ~cipher_mode ledger tx) in
      let proved = Result.map_error (fun e -> e.C.Private_ledger.reason) (plan tx) |> get in
      let clear = F.get_balance (P.deserialize_pubkey (Bytes.of_string proved.new_pubkey)) owner (Option.get proved.new_cipher) |> get in
      need "migration does not preserve the stored value" (proved.old_pubkey = Some old_wire && proved.source_cipher = stored
        && proved.new_pubkey = raw_key pk && Option.get proved.new_cipher <> stored && Z.equal clear opened);
      let no_owner = sign (List.remove_assoc "owner_proof" input) in
      need "missing ownership was not refused" (match plan no_owner with
        | Error e -> e.reason = "key ownership proof is required" | Ok _ -> false);
      let other = P.enc_value_seeded pk owner (Int64.succ amount) (seed 'n') |> F.encode_cipher in
      let changed = sign (List.map (function "new_cipher", _ -> "new_cipher", other | field -> field) input) in
      need "different target value was not refused by the proof check" (match plan changed with
        | Error e -> e.tag = "key_switch_rejected" &&
          String.starts_with ~prefix:"new encrypted balance range proof failed:" e.reason
        | Ok _ -> false);
      let ingress = Result.is_ok (N.Tx_view.bft_op_check ~at:(graph, height) ~bft_mode:true tx) in
      let block = Result.is_ok (C.Tx_envelope.check_payment_rules ~rules:graph ~chain_id ~epoch [tx]) in
      need "pool and block disagree" (ingress = block);
      need "verification wrote to the original account" (run (S.state_hash store) = root &&
        L.find_opt ledger address = Some row && run (L.get_pvac_pubkey ~registered:true ledger address) = Some old_wire);
      Printf.printf "event = owner_migration epoch = %d known_raw = %s proof = valid changed_raw = refused ingress = %b block = %b applied = false\n%!"
        epoch (Z.to_string clear) ingress block;
      proved) in
    if write then begin
      let module W = C.Preverify_worker in
      let module R = C.Preverify_receipt in
      let module V = C.Preverify_commit in
      let private_work = get (G.private_work ~rules:graph ~chain_id height) in
      let prepared = C.Private_ledger.Prepared_key_switch proved in
      let wires = use true (fun _ ledger ->
        let result = run (W.run ?private_work ~registered:policy.registered ~keyed ~math
          ~cipher_mode ~field_policy ~strict:(policy.standard_mode = G.Active) ~ledger tx) in
        let receipt = match result with
          | W.Ready receipt -> receipt
          | W.Defer reason | W.Skip reason -> failwith reason in
        let state = Option.get receipt.R.state in
        need "worker receipt source differs" (state.source_cipher_hash = hash source &&
          state.pvac_key_hash = hash (raw_key old) &&
          state.transition_hash = Some (C.Private_ledger.hash_prepared prepared));
        W.json_of_receipts [receipt]) in
      let gate = V.create ?private_work (get (V.receipts_of_strings wires)) in
      use true (fun _ ledger -> get (run (V.check_unpaid ledger gate [tx])));
      use false (fun store ledger ->
        let row = L.find_opt ledger address in
        let deferred () =
          let root = W.state_hash (run (L.hash ledger)) in
          let binding = get (run (W.source_binding ledger root tx)) in
          need "receipt issued for a changed source" (match W.receipt ~registered:policy.registered
            ?private_work tx binding prepared with W.Defer "key_switch_source_changed" -> true | _ -> false);
          need "old receipt accepted after source change" (Result.is_error (run (V.check_unpaid ledger gate [tx]))) in
        let key_changed change =
          run change;
          deferred ();
          let before = run (S.state_hash store) in
          let key = run (L.get_pvac_key_hash ledger address) in
          need "test key change did not change the root" (before <> root);
          begin match run (C.Private_ledger.apply_key_switch_plan ~registered:policy.registered ~fee:tx.T.ou ledger tx proved) with
          | Key_switch_rejected r ->
            need "changed key refusal differs" (not r.consume_nonce && r.failure.tag = "key_switch_rejected"
              && r.failure.reason = "source key changed during key switch verification")
          | Key_switch_applied _ -> failwith "prepared change used a different source key"
          end;
          run (L.flush_dirty_lwt ledger);
          need "changed key refusal wrote account state" (run (S.state_hash store) = before
            && L.find_opt ledger address = row && run (L.get_pvac_key_hash ledger address) = key) in
        key_changed (L.set_pvac_pubkey ledger address (raw_key pk));
        key_changed (L.delete_pvac_pubkey ledger address);
        run (L.set_pvac_pubkey ledger address (raw_key old));
        get (L.update_enc_balance ledger address (List.assoc "new_cipher" input));
        deferred ();
        get (L.update_enc_balance ledger address source);
        run (L.flush_dirty_lwt ledger);
        need "test source was not restored" (run (S.state_hash store) = root));
      Printf.printf "event = owner_receipt reopened = true changed_sources = 3 block_applied = false\n%!";
      let apply ledger tx = run (C.Private_ledger.apply_key_switch ~registered:policy.registered
        ~keyed ~math ~cipher_mode ~field_policy ~strict:(policy.standard_mode = G.Active) ledger tx) in
      let next = List.assoc "new_cipher" input in
      let before, after = use false (fun store ledger ->
        let before = Option.get (L.find_opt ledger address) in
        need "source account changed before write" (run (S.state_hash store) = root && before.encrypted_balance = Some source);
        begin match apply ledger tx with
        | C.Private_ledger.Key_switch_applied receipt ->
          need "key replacement receipt differs" (receipt.migrated_cipher &&
            receipt.old_key_hash = C.Pvac_registry.key_hash (raw_key old) &&
            receipt.new_key_hash = C.Pvac_registry.key_hash (raw_key pk))
        | Key_switch_rejected r -> failwith r.failure.reason
        end;
        run (L.flush_dirty_lwt ledger);
        before, run (S.state_hash store)) in
      need "unchanged migration result" (after <> root && next <> source);
      need "starting nonce differs" (tx.nonce = before.nonce + 1);
      let cold () =
        let exe = Unix.realpath Sys.executable_name in
        let args = [|exe; "--owner-read"; dir; address; after; hash next;
          Z.to_string Z.(sub before.balance tx.ou); string_of_int tx.nonce; Int64.to_string amount|] in
        let pid = Unix.create_process exe args Unix.stdin Unix.stdout Unix.stderr in
        need "fresh ledger reader failed" (Test_workspace.wait pid = Unix.WEXITED 0) in
      cold ();
      use false (fun store ledger ->
        List.iter (fun again ->
          begin match apply ledger again with
          | C.Private_ledger.Key_switch_rejected r -> need "repeat consumed nonce" (not r.consume_nonce)
          | Key_switch_applied _ -> failwith "repeated source was applied"
          end;
          run (L.flush_dirty_lwt ledger);
          need "repeat changed the root" (run (S.state_hash store) = after)) [tx; sign ~nonce:(tx.nonce + 1) input]);
      cold ();
      Printf.printf "event = owner_ledger known_raw = %Ld public_fee_raw = %s nonce = %d repeat_refused = 2 cold_reads = 2 block_applied = false\n%!"
        amount (Z.to_string tx.ou) tx.nonce
    end)

let wallet_keys () =
  let key = Bytes.make 32 '\000' in
  Bytes.set key 0 (Char.chr 41);
  let public = E.priv_of_octets (Bytes.to_string key) |> Result.get_ok
    |> E.pub_of_priv |> E.pub_to_octets |> Base64.encode_exn in
  public, snd (P.keygen_from_seed (P.default_params ()) key)

let wallet_state ?(project = false) dir root balance nonce amount =
  let public, sk = wallet_keys () in
  let address = C.Crypto.Address.address_from_pubkey public in
  let store = run (S.open_store ~readonly:true (Filename.concat dir "store")) in
  Fun.protect ~finally:(fun () -> run (S.close store)) (fun () ->
    let ledger = L.create store in
    need "reopened root differs" (run (S.state_hash store) = root);
    let row = Option.get (L.find_opt ledger address) in
    let stored = Option.get (run (L.get_pvac_pubkey ~registered:true ledger address)) in
    let pk = P.deserialize_pubkey (Bytes.of_string stored) in
    let value = get (F.get_balance pk sk (Option.get row.encrypted_balance)) in
    need "cold amount or nonce differs"
      (row.nonce = int_of_string nonce && Z.equal row.balance (Z.of_string balance) && Z.equal value (Z.of_string amount));
    if project then
      let module R = N.Rpc_view in
      let result = `Assoc [
        "octra_balance", R.balance ~addr:address ~account:row ~pending_nonce:row.nonce;
        "octra_pvacPubkey", R.pvac_pubkey ~addr:address (Some stored);
        "octra_encryptedBalance", R.encrypted_balance ~addr:address
          ~cipher:(Option.get row.encrypted_balance) ~has_pvac_pubkey:true] in
      Printf.printf "wallet_view = %s\n%!" (Yojson.Safe.to_string result))

let wallet_tx file =
  let tx = Yojson.Safe.from_file file |> T.of_yojson |> get in
  get (C.Tx_signature.check (Scoped ("crypto-test-chain", "copy")) tx);
  need "accepted outside test domain" (Result.is_error (C.Tx_signature.check (Network "crypto-test-chain") tx));
  get (C.Tx_payload.admit tx);
  tx

let wallet_store dir f =
  let store = run (S.open_store (Filename.concat dir "store")) in
  Fun.protect ~finally:(fun () -> run (S.close store)) (fun () -> f store (L.create store))

let wallet_flush store ledger = run (L.flush_dirty_lwt ledger); run (S.state_hash store)

let entry_scope graph =
  let height = G.successor_height (Option.get (G.stopped_parent graph)) in
  let signing = get (C.Tx_signature.assigned (Some graph) ~chain_id:(G.chain_id graph) ~epoch:height) in
  match signing with
  | Scoped (chain, domain) -> height, signing, `Assoc ["chain_id", `String chain; "domain", `String domain]
  | _ -> failwith "expected isolated rehearsal domain"

let first_key graph file =
  let height, signing, _ = entry_scope graph in
  let epoch = Int64.to_int height and chain_id = G.chain_id graph in
  let tx = T.of_yojson (Yojson.Safe.from_file file) |> get in
  let public = fst (wallet_keys ()) in
  need "unexpected first key owner or fields" (tx.public_key = Some public && T.enters_wallet tx
    && tx.from = C.Crypto.Address.address_from_pubkey public && tx.to_ = tx.from && tx.nonce = 1 && Z.equal tx.amount Z.zero);
  get (C.Tx_signature.check signing tx);
  need "first key not isolated" (Result.is_error (C.Tx_signature.check (Network chain_id) tx));
  get (C.Tx_payload.admit tx);
  get (Result.map_error snd (N.Tx_view.bft_op_check ~at:(graph, height) ~bft_mode:true tx));
  get (C.Tx_envelope.check_payment_rules ~rules:graph ~chain_id ~epoch [tx]);
  get (run (C.Wallet_entry.admit ~signing tx));
  let policy = get (N.Set_rule.policy graph epoch) in
  let cipher_mode = rule (G.cipher_migration graph ~epoch) and field_policy = rule (C.Private_ledger.fields_at graph ~epoch) in
  let private_work = get (G.private_work ~rules:graph ~chain_id height) in
  let original = Z.of_int 1000000 in
  Test_workspace.with_dir "wallet_first_read" (fun dir ->
    let after, key = wallet_store dir (fun store ledger ->
      get (L.add_account_with_pubkey ledger tx.from original public);
      let before = wallet_flush store ledger in
      let receipt = match run (C.Preverify_worker.run ?private_work ~registered:policy.registered ~keyed:(policy.proof_key = G.Active)
        ~math:policy.math ~cipher_mode ~field_policy ~strict:(policy.standard_mode = G.Active) ~ledger tx) with
        | Ready row -> row
        | Defer why | Skip why -> failwith why in
      let expected = Option.get (Option.get receipt.state).transition_hash in
      let apply () = run (C.Wallet_entry.apply ~rules:graph ~epoch ~ledger ~expected ~least:(get (C.Fee_state.threshold None tx)) ~due:(get (C.Fee_state.due None tx)) tx) in
      let fee = get (Result.map_error snd (apply ())) in
      need "first registration fee differs" (Z.equal fee tx.ou);
      let after = wallet_flush store ledger in
      need "repeat changed registration" (apply () = Error ("wallet_entry_refused", "wallet entry already occupied")
        && wallet_flush store ledger = after && before <> after);
      let key = Yojson.Safe.Util.(Yojson.Safe.from_string (Option.get tx.encrypted_data) |> member "new_pubkey" |> to_string) in
      after, Base64.decode_exn key) in
    let store = run (S.open_store ~readonly:true (Filename.concat dir "store")) in
    Fun.protect ~finally:(fun () -> run (S.close store)) (fun () ->
      let row = Option.get (run (S.get_account store tx.from)) in
      need "first registration cold read differs" (run (S.state_hash store) = after && row.nonce = 1
        && row.encrypted_balance = None && row.balance = Z.sub original tx.ou && run (S.get_pvac_pubkey ~registered:true store tx.from) = Some key);
      Printf.printf "event = first_registration fee_raw = %s nonce = 1 cold = true repeat = refused\n%!" (Z.to_string tx.ou)))

let wallet_apply ?history ledger switch = run (C.Private_ledger.apply_key_switch ~registered:true ~keyed:true ~math:true
  ~cipher_mode:G.Active ~field_policy:C.Private_ledger.Public_debit_fields ~strict:true ?history ledger switch)

let wallet_refusal = function
  | C.Private_ledger.Key_switch_applied _ -> failwith "unexpected switch applied"
  | Key_switch_rejected r ->
    need "technical refusal" (not r.consume_nonce && C.Private_ledger.failure_action r.failure = C.Private_ledger.Reject);
    r.failure.reason

let wallet_replace dir source_file view_file switch_file =
  let switch = wallet_tx switch_file in
  let address = switch.from and public = Option.get switch.public_key in
  need "signed owner differs" (public = fst (wallet_keys ()));
  need "unexpected test switch" (switch.op_type = KeySwitch && switch.to_ = address
    && switch.nonce = 1 && Z.equal switch.ou (Z.of_int 5000));
  let bytes = In_channel.with_open_bin source_file In_channel.input_all in
  let view = P.deserialize_cipher ~strict:false ~cap:true (Bytes.of_string bytes) |> P.serialize_cipher_public in
  need "wallet view differs from stored source" (Bytes.to_string view = In_channel.with_open_bin view_file In_channel.input_all);
  let source = "hfhe_v1|" ^ Base64.encode_exn bytes in
  let lookup raw ~address:target ~cipher =
    need "history source differs" (address = target && source = cipher);
    C.Pvac_legacy_public_replay.replay_history ~addr:target
      [`Assoc ["op_type", `String "encrypt"; "from", `String target; "amount", `String raw]] in
  Unix.mkdir dir 0o700;
  let initial = wallet_store dir (fun store ledger ->
    get (L.add_account_with_pubkey ledger address (Z.of_int 1000000) public);
    get (L.update_enc_balance ledger address source);
    wallet_flush store ledger) in
  wallet_store dir (fun store ledger ->
    need "source has a registered key" (run (L.get_pvac_pubkey ~registered:true ledger address) = None);
    need "missing amount proof was accepted"
      (wallet_refusal (wallet_apply ledger switch) = "legacy public migration requires node public-history replay");
    need "unproved switch wrote state" (wallet_flush store ledger = initial);
    let different = wallet_refusal (wallet_apply ~history:(lookup "36") ledger switch) in
    need "different amount not checked by worker" (String.starts_with ~prefix:"legacy public migration failed" different);
    need "different amount wrote state" (wallet_flush store ledger = initial);
    (match wallet_apply ~history:(lookup "37") ledger switch with
     | Key_switch_applied r -> need "receipt differs" (r.migrated_cipher && r.old_key_hash = "none")
     | Key_switch_rejected r -> failwith r.failure.reason);
    wallet_flush store ledger)

let wallet_debit dir switched switch_file debit_file =
  let switch = wallet_tx switch_file and debit = wallet_tx debit_file in
  need "unexpected test debit" (switch.op_type = KeySwitch && debit.op_type = DecryptOp
    && switch.public_key = Some (fst (wallet_keys ())) && debit.from = switch.from
    && debit.nonce = 2 && Z.equal debit.amount (Z.of_int 4) && Z.equal debit.ou (Z.of_int 5000));
  wallet_state dir switched "995000" "1" "37";
  wallet_store dir (fun store ledger ->
    need "debit parent changed" (run (S.state_hash store) = switched);
    ignore (wallet_refusal (wallet_apply ledger switch));
    need "second switch wrote state" (wallet_flush store ledger = switched);
    (match run (C.Private_ledger.apply_decrypt ~registered:true ~keyed:true ~math:true
       ~field_policy:C.Private_ledger.Public_debit_fields ~strict:true ledger debit) with
     | Ok _ -> () | Error r -> failwith r.reason);
    wallet_flush store ledger)

let wallet_cycle source_file view_file switch_file debit_file =
  Test_workspace.with_dir "wallet-history" (fun parent ->
    let dir = Filename.concat parent "ledger" in
    let switched = wallet_replace dir source_file view_file switch_file in
    let cold root balance nonce amount =
      let exe = Unix.realpath Sys.executable_name in
      let args = [|exe; "--wallet-state"; dir; root; balance; nonce; amount|] in
      let pid = Unix.create_process exe args Unix.stdin Unix.stdout Unix.stderr in
      need "fresh wallet ledger reader failed" (Test_workspace.wait pid = Unix.WEXITED 0) in
    cold switched "995000" "1" "37";
    let final = wallet_debit dir switched switch_file debit_file in
    cold final "990004" "2" "33";
    Printf.printf "event = wallet_cycle switch_raw = 37 decrypt_raw = 4 remaining_raw = 33 fees_raw = 10000 nonce = 2 store_reopened = true history_comparison = true\n%!")