(* SPDX-License-Identifier: BSD-3-Clause *)
(* Copyright (c) 2023-2026 Octra Labs <dev@octra.org> *)

module P = Pvac_ffi
module C = Octra_core
module F = C.Crypto.FheBalance
module K = C.Pvac_registry
module L = C.Ledger
module S = C.Store_irmin
module T = C.Transaction
module PL = C.Private_ledger
module W = C.Pvac_verify_worker
module V = C.Pvac_verify_protocol
module D = C.Pvac_verify_direct
module H = C.Circle_wasm_hfhe_backend
module X = Octra_vm.Fhe_task
module KP = C.Key_profile
module Serve = C.Proof_serve
module Frame = C.Proof_frame

external historical : P.pubkey -> P.seckey -> unit
  = "caml_pvac_test_set_historical_profile"

let run = Lwt_main.run
let check reason value = if not value then failwith reason
let b64 = Base64.encode_exn
let seed value = Bytes.make 32 (Char.chr value)
let raw value = Bytes.to_string value
let json fields = Yojson.Safe.to_string (`Assoc fields)
let key value = P.serialize_pubkey value |> raw
let fail error = failwith error.PL.reason
let get = function Ok value -> value | Error error -> fail error
let profile = "wallet public key profile differs"
let alias = "pvac pubkey proof circuit lacks alias rejection"
let refusals = [alias; "pvac public key powers are not cyclic"; profile]
let refused = function Error reason -> List.mem reason refusals | Ok _ -> false
let failed = function Error error -> List.mem error.PL.reason refusals | Ok _ -> false
let current blob = match F.load_pubkey_result blob with
  | Ok pk -> F.pubkey_supports_alias_rejection pk
  | Error _ -> false
let prior_key blob = if current blob then Ok (key (P.deserialize_pubkey (Bytes.of_string blob))) else Error alias

let verdicts name cases =
  List.map (fun (case, value) ->
    let held = value () in
    Printf.printf "test = %s case = %s held = %b\n%!" name case held;
    held) cases
  |> List.for_all Fun.id

let signing = seed 91 |> raw
let public_key =
  let value = Mirage_crypto_ec.Ed25519.priv_of_octets signing |> Result.get_ok in
  Mirage_crypto_ec.Ed25519.pub_of_priv value
  |> Mirage_crypto_ec.Ed25519.pub_to_octets |> b64
let address = C.Crypto.Address.address_from_pubkey public_key

let tx ?(nonce = 1) ?(amount = Z.zero) op_type fields =
  T.sign_with_privkey T.{from = address; to_ = address; amount; nonce;
    ou = Z.one; timestamp = 1.; signature = ""; public_key = Some public_key;
    message = None; op_type; encrypted_data = Some (json fields)} (b64 signing)

let read path =
  let input = open_in_bin path in
  Fun.protect ~finally:(fun () -> close_in input) (fun () ->
    let values = Array.init 21 (fun _ -> really_input_string input (input_binary_int input)) in
    check "extra key bytes" (pos_in input = in_channel_length input);
    values)

let with_ledger name f =
  Test_workspace.with_dir name (fun path ->
    let store = run (S.open_store (Filename.concat path "store")) in
    Fun.protect ~finally:(fun () -> run (S.close store)) (fun () ->
      let ledger = L.create store in
      L.add_account_with_pubkey ledger address (Z.of_int 1000) public_key |> Result.get_ok;
      f ledger))

let state ledger =
  let account = L.find ledger address in
  account.balance, account.nonce, account.encrypted_balance,
  run (L.get_pvac_pubkey ledger address), L.get_pvac_kat ledger address

let fields blob = ["new_pubkey", `String (b64 blob);
  "aes_kat", `String (K.expected_kat ())]

let owner_fields pk sk =
  let blind = K.owner_blinding address in
  let cipher = P.enc_value_seeded pk sk 0L (seed 109) in
  let proof =
    P.make_zero_proof_amount ~keyed:true ~math:true pk sk cipher 0L blind
    |> F.encode_zero_proof in
  ["owner_cipher", `String (F.encode_cipher cipher);
   "owner_proof", `String proof]

let owner_checks blob =
  with_ledger "owner_checks" (fun ledger ->
    let module PW = C.Preverify_worker in
    let module PC = C.Preverify_commit in
    let module PT = C.Private_transition in
    let module E = C.Epoch_exec in
    let operation = tx T.KeySwitch (fields blob) in
    let before = state ledger in
    let old = run (PL.prepare_key_switch_plan ~registered:false ~keyed:false ~math:true
      ~field_policy:PL.Unique_fields ledger operation) |> get in
    let prepared = run (PL.prepare_key_switch_plan ~registered:false ~keyed:true ~math:true
      ~field_policy:PL.Unique_fields ledger operation) in
    let root = run (L.hash ledger) |> PW.state_hash in
    let source = run (PW.source_binding ledger root operation) |> Result.get_ok in
    let receipt = match PW.receipt ~registered:false operation source (PL.Prepared_key_switch old) with
      | PW.Ready receipt -> receipt
      | _ -> failwith "receipt construction failed" in
    let gate = PC.create [receipt] in
    check "receipt validation failed"
      (run (PC.check_unpaid ledger gate [operation]) = Ok ());
    let transition = PT.create ~rules:None ~registered:false ~preverify:(Some gate)
      ~legacy_replay:(fun ~epoch:_ ~address:_ ~cipher:_ ->
        failwith "unexpected history read")
      ~ledger ~epoch_id:1 ~owner_migration_mode:C.Rule_graph.Active
      ~cipher_mode:C.Rule_graph.Prior ~proof_mode:C.Rule_graph.Prior
      ~keyed:true ~math:true ~field_policy:PL.Unique_fields
      ~result_policy:C.Private_result_policy.Recoverable
      ~limits:PT.{max_fhe = 1; max_stealth = 1} in
    let env = E.{chain_id = "octra-owner-check"; epoch_id = 1;
      proposer_addr = address; validator_addrs = []; validator_pubkeys = [];
      epoch_ts = 1.; prev_state_root = String.make 64 '0';
      ready_state_root_at = None; ready_max_lag = 0} in
    let applied = run (PT.process transition
      ~backend:(E.make_live_backend ~math:true ledger.L.store ledger) ~env operation) in
    let missing = "key ownership proof is required" in
    let prepared_ok = match prepared with
      | Error error -> error.PL.reason = missing
      | Ok _ -> false in
    let receipt_ok = applied = Error ("key_switch_rejected", missing) in
    Printf.printf "test = owner_prepare refused = %b\n%!" prepared_ok;
    Printf.printf "test = owner_receipt refused = %b\n%!" receipt_ok;
    check "owner preparation accepted missing proof" prepared_ok;
    check "receipt accepted missing owner proof" receipt_ok;
    check "owner checks changed state" (state ledger = before))

let entry blob =
  let domain = C.Tx_signature.Network "octra-key-series" in
  let tx = C.Tx_signature.sign domain T.{from = address; to_ = address; amount = Z.zero; nonce = 1;
    ou = Z.of_int 5000; timestamp = 1.; signature = ""; public_key = Some public_key;
    message = Some "wallet_entry"; op_type = KeySwitch;
    encrypted_data = Some (json (fields blob @ ["owner_cipher", `String "c"; "owner_proof", `String "p"]))}
    (b64 signing) in
  run (C.Wallet_entry.admit ~signing:domain tx)

let unread_reason = "unexpected history read"
let unread ~address:_ ~cipher:_ = failwith unread_reason

let registration wallet blobs =
  check "wallet key refused" (K.wallet_wire wallet
    && K.key_blob ~keyed:true wallet = Ok wallet && K.key_blob ~keyed:false wallet = Ok wallet
    && entry wallet = Ok ());
  List.mapi (fun index blob ->
    let operation = tx T.KeySwitch (fields blob) in
    check "registration signature" (T.verify operation public_key);
    let field_policy = PL.Unique_fields and prior = current blob in
    with_ledger "key_series_entry" (fun ledger ->
      let before = state ledger in
      let prepare keyed = run (PL.prepare_key_switch_plan ~registered:false ~keyed
        ~math:true ~field_policy ledger operation) in
      let plan keyed = run (PL.key_switch_plan ~registered:false ~keyed ~math:true
        ~field_policy ~strict:true ledger operation) in
      let artifact keyed = run (PL.preverify_key_switch_artifact ~registered:false
        ~keyed ~math:true ~field_policy ~strict:true ledger operation) in
      let bind keyed value = run (PL.bind_key_switch_artifact ~registered:false ~keyed ~math:true
        ~field_policy ~strict:true ledger operation value) in
      let invalid reasons = function
        | PL.Key_switch_artifact_invalid failure -> List.mem failure.reason reasons
        | _ -> false in
      let opened = function
        | Ok _ -> prior
        | Error error -> not prior && error.PL.reason = alias in
      verdicts (Printf.sprintf "key_entry_%d" index) [
        "wallet_wire", (fun () -> not (K.wallet_wire blob));
        "wallet_material", (fun () -> not (P.wallet_key_material blob));
        "wallet_read", (fun () -> K.read_wallet_key blob = None
          && Result.is_error (X.eval (X.Read_wallet blob)));
        "entry_intake", (fun () -> entry blob = Error profile);
        "prior_blob", (fun () -> K.key_blob ~keyed:false blob = prior_key blob);
        "prior_prepare", (fun () -> opened (prepare false));
        "prior_plan", (fun () -> opened (plan false));
        "prior_artifact", (fun () -> match artifact false with
          | Ok value when prior -> bind true value = PL.Key_switch_source_changed
          | Ok value -> invalid [alias] (bind false value)
          | Error _ -> false);
        "keyed_blob", (fun () -> refused (K.key_blob ~keyed:true blob));
        "keyed_prepare", (fun () -> failed (prepare true));
        "keyed_plan", (fun () -> failed (plan true));
        "keyed_artifact", (fun () -> match artifact true with
          | Ok value -> invalid refusals (bind true value)
          | Error _ -> false);
        "keyed_history", (fun () -> try failed (run (PL.record_switch ~registered:false ~keyed:true
          ~math:true ~field_policy ~history:unread ~fee:Z.one ledger operation))
          with Failure reason when reason = unread_reason -> false);
        "keyed_apply", (fun () -> match run (PL.apply_key_switch ~registered:false ~keyed:true ~math:true
          ~field_policy ~strict:true ledger operation) with
          | PL.Key_switch_rejected {failure; consume_nonce = false} -> List.mem failure.reason refusals
          | _ -> false);
        "state", (fun () -> state ledger = before)]))
    blobs
  |> List.for_all Fun.id

let worker request =
  run (W.classified_result ~keyed:true ~math:true ~priority:W.Required request)

let rejected request = match worker request with
  | Error (W.Proof_rejected reason) -> List.mem reason refusals
  | _ -> false

let stored_key samples blobs =
  let pk = P.deserialize_pubkey (Bytes.of_string samples.(0)) in
  let sk = P.deserialize_seckey (Bytes.of_string samples.(1)) in
  let cipher = P.enc_value_seeded pk sk 20L (seed 93) |> F.encode_cipher in
  let point = F.decode_cipher cipher |> Result.get_ok in
  let commitment = P.commit_ct pk point |> raw |> b64 in
  List.mapi (fun index pubkey ->
    let cell = V.{pubkey; cipher; ciphertext_commitment = commitment;
      proof_kind = Circle_none; proof = ""; amount_commitment = "";
      strict = true} in
    let unproved = Error "bad zero proof: not a zero proof" in
    let requests = [
      "encrypt", V.Encrypt {pubkey; cipher; amount = Z.of_int 20; proof = "";
        commitment = ""; blinding = ""; strict = true}, Error "blinding must be 32 bytes";
      "claim", V.Claim {pubkey; cipher; proof = ""; commitment = ""; strict = true}, unproved;
      "switch_claim", V.Key_switch_claim {pubkey; cipher; proof = ""; commitment = "";
        strict = true}, unproved;
      "range", V.Range {pubkey; cipher; proof = ""; strict = true}, Error "range proof verification failed";
      "zero", V.Zero {pubkey; cipher; proof = ""}, Error "zero proof verification failed";
      "range_keyed", V.Range_keyed {pubkey; cipher; proof = ""; commitment = "";
        strict = true}, Error "invalid range proof";
      "circle_cell", V.Circle_cell cell,
      if pubkey = samples.(0) then Ok () else Error "ciphertext commitment mismatch"] in
    let prior = current pubkey in
    verdicts (Printf.sprintf "key_stored_%d" index) (List.concat_map (fun (name, request, opened) ->
      [name ^ "_prior", (fun () -> D.execute ~keyed:false ~math:true request = if prior then opened else Error alias);
       name ^ "_keyed", (fun () -> refused (D.execute ~keyed:true ~math:true request))]) requests))
    blobs
  |> List.for_all Fun.id

let historical_keys samples wallet chosen =
  let pk = P.deserialize_pubkey (Bytes.of_string samples.(0)) in
  let sk = P.deserialize_seckey (Bytes.of_string samples.(1)) in
  historical pk sk;
  let point = P.enc_value_seeded pk sk 20L (seed 111) in
  let blind = seed 112 in
  let opening = P.pedersen_commit_amount 20L blind in
  let native = P.make_zero_proof_amount_historical_migration ~keyed:true ~math:true pk sk point 20L blind in
  check "chosen historical proof differs"
    (P.verify_zero_amount_historical_migration ~keyed:true ~math:true pk point native opening);
  let cipher = F.encode_cipher point and commitment = raw opening |> b64 in
  let proof = F.encode_zero_proof native in
  let unkeyed = P.make_zero_proof_amount_historical_migration ~keyed:false ~math:true pk sk point 20L blind
    |> F.encode_zero_proof in
  let claim pubkey = V.Historical_migration_claim {pubkey; cipher; proof; commitment; strict = true} in
  let differs = Error "historical public key profile differs" in
  let current_profile = Error "historical migration requires a historical proof profile" in
  let listed = verdicts "key_historical" ([
    "chosen_terms", (fun () -> D.execute ~keyed:true ~math:true (claim (key pk)) = differs);
    "prior_terms", (fun () -> D.execute ~keyed:false ~math:true (claim (key pk))
      = Error "historical migration proof verification failed");
    "prior_proof", (fun () -> D.execute ~keyed:false ~math:true (V.Historical_migration_claim {pubkey = key pk;
      cipher; proof = unkeyed; commitment; strict = true}) = Ok ());
    "listed_series", (fun () -> D.execute ~keyed:true ~math:true (claim samples.(14)) = differs)]
    @ List.mapi (fun index blob -> Printf.sprintf "chosen_%d" index, (fun () ->
      List.mem (D.execute ~keyed:true ~math:true (claim blob)) [differs; current_profile])) chosen) in
  let current, secret = P.keygen_from_seed (P.default_params ()) (seed 113) in
  historical current secret;
  List.iter (fun (name, blob) ->
    let accepted = P.historical_key (P.deserialize_pubkey (Bytes.of_string blob))
      && D.execute ~keyed:true ~math:true (claim blob) = Error "historical migration proof verification failed" in
    Printf.printf "test = key_historical case = %s accepted = %b\n%!" name accepted;
    check "historical key refused" accepted)
    ["commitment", key current; "old_profile", samples.(16);
     "archived", P.serialize_pubkey_historical wallet |> raw;
     "old_profile_order", samples.(18); "commitment_order", samples.(19)];
  let older = P.deserialize_pubkey (Bytes.of_string samples.(19)) in
  let older_secret = P.deserialize_seckey (Bytes.of_string samples.(20)) in
  let older_point = P.enc_value_seeded older older_secret 20L (seed 114) in
  let older_proof = P.make_zero_proof_amount_historical_migration ~keyed:true ~math:true
    older older_secret older_point 20L blind in
  let migrated = D.execute ~keyed:true ~math:true (V.Historical_migration_claim {pubkey = samples.(19);
    cipher = F.encode_cipher older_point; proof = F.encode_zero_proof older_proof; commitment;
    strict = true}) = Ok () in
  Printf.printf "test = key_historical case = commitment_order_proof accepted = %b\n%!" migrated;
  check "historical key proof refused" migrated;
  check "current key read as historical" (not (P.historical_key wallet));
  listed

let stored_flow samples =
  let load index = P.deserialize_pubkey (Bytes.of_string samples.(index)),
    P.deserialize_seckey (Bytes.of_string samples.(index + 1)) in
  let old_key, old_secret = load 0 and new_key, new_secret = load 2 in
  let stored = samples.(0) in
  let blind = seed 95 in
  let commitment = P.pedersen_commit_amount 20L blind |> raw |> b64 in
  let old_cipher = P.enc_value_seeded old_key old_secret 20L (seed 93) in
  let new_cipher = P.enc_value_seeded new_key new_secret 20L (seed 94) in
  let encoded = F.encode_cipher old_cipher in
  let zero = P.enc_value_seeded old_key old_secret 0L (seed 99) |> F.encode_cipher in
  let claim_native = P.make_zero_proof_amount ~keyed:true ~math:true
    old_key old_secret old_cipher 20L blind in
  let range = P.make_zero_proof_amount_range ~keyed:true ~math:true
    old_key old_secret old_cipher 20L blind |> F.encode_keyed_range_proof in
  let zero_native = F.decode_cipher zero |> Result.get_ok in
  let empty_native = P.make_zero_proof ~keyed:true ~math:true old_key old_secret zero_native in
  check "chosen key proofs differ"
    (P.verify_zero_amount ~keyed:true ~math:true old_key old_cipher claim_native
       (P.pedersen_commit_amount 20L blind)
     && P.verify_zero ~keyed:true ~math:true old_key zero_native empty_native);
  let claim = F.encode_zero_proof claim_native and empty = F.encode_zero_proof empty_native in
  let new_proof = P.make_zero_proof_amount ~keyed:true ~math:true
    new_key new_secret new_cipher 20L blind |> F.encode_zero_proof in
  let series = P.deserialize_pubkey (Bytes.of_string samples.(4)) in
  let series_cipher = P.enc_value_seeded series new_secret 20L (seed 102) in
  let series_proof = P.make_zero_proof_amount ~keyed:true ~math:true
    series new_secret series_cipher 20L blind |> F.encode_zero_proof in
  let circle action cipher extra =
    H.run_action (["action", `String action; "cap", `Bool true; "proof_key", `Bool true;
      "math", `Bool true; "pubkey_b64", `String (b64 stored); "ciphertext", `String cipher] @ extra)
    = H.value_json (`Bool false) in
  let amount = ["amount_commitment", `String commitment; "strict", `Bool true] in
  let task request = X.eval (X.Verify (true, V.Proof_key request)) = Ok (X.Verified false) in
  let claim_request = V.Claim {pubkey = stored; cipher = encoded; proof = claim; commitment; strict = true} in
  let proofs = verdicts "key_proofs" [
    "claim", (fun () -> rejected claim_request);
    "range_keyed", (fun () -> rejected (V.Range_keyed {pubkey = stored; cipher = encoded;
      proof = range; commitment; strict = true}));
    "zero", (fun () -> rejected (V.Zero {pubkey = stored; cipher = zero; proof = empty}));
    "encrypt", (fun () -> rejected (V.Encrypt {pubkey = stored; cipher = encoded;
      amount = Z.of_int 20; proof = claim; commitment; blinding = b64 (raw blind); strict = true}));
    "stored_claim", (fun () -> rejected (V.Stored_key_claim {pubkey = stored;
      cipher = encoded; proof = claim; commitment; strict = true}));
    "stored_series", (fun () -> rejected (V.Stored_key_claim {pubkey = samples.(4);
      cipher = F.encode_cipher series_cipher; proof = series_proof; commitment; strict = true}));
    "circle_keyed", (fun () -> circle "verify_keyed" encoded (("proof", `String claim) :: amount));
    "circle_range", (fun () -> circle "verify_range" encoded (("proof", `String range) :: amount));
    "circle_zero", (fun () -> circle "verify_zero" zero ["proof", `String empty]);
    "program_claim", (fun () -> task claim_request);
    "program_zero", (fun () -> task (V.Zero {pubkey = stored; cipher = zero; proof = empty}))] in
  let ledger = with_ledger "key_series_flow" (fun ledger ->
    run (L.set_pvac_pubkey ledger address stored);
    L.set_pvac_kat ledger address (K.expected_kat ());
    L.update_enc_balance ledger address encoded |> Result.get_ok;
    let before = state ledger in
    let delta = P.enc_value_seeded old_key old_secret 5L (seed 96) in
    let remainder = P.ct_sub old_key old_cipher delta in
    let delta_blind = seed 97 in
    let delta_proof = P.make_zero_proof_amount ~keyed:true ~math:true
      old_key old_secret delta 5L delta_blind |> F.encode_zero_proof in
    let rest_proof = P.make_zero_proof_amount_range ~keyed:true ~math:true
      old_key old_secret remainder 15L (seed 98) |> F.encode_keyed_range_proof in
    let decrypt = tx ~amount:(Z.of_int 5) T.DecryptOp [
      "cipher", `String (F.encode_cipher delta);
      "zero_proof", `String delta_proof; "range_proof_balance", `String rest_proof;
      "amount_commitment", `String (P.pedersen_commit_amount 5L delta_blind |> raw |> b64);
      "blinding", `String (raw delta_blind |> b64)] in
    let deposit = P.enc_value_seeded old_key old_secret 10L (seed 100) in
    let deposit_blind = seed 101 in
    let encrypt = tx ~amount:(Z.of_int 10) T.EncryptOp [
      "cipher", `String (F.encode_cipher deposit);
      "amount_commitment", `String (P.pedersen_commit_amount 10L deposit_blind |> raw |> b64);
      "zero_proof", `String (P.make_zero_proof_amount ~keyed:true ~math:true
        old_key old_secret deposit 10L deposit_blind |> F.encode_zero_proof);
      "blinding", `String (raw deposit_blind |> b64)] in
    let switch = tx T.KeySwitch (fields samples.(2) @ owner_fields new_key new_secret @ [
      "new_cipher", `String (F.encode_cipher new_cipher);
      "source_cipher_hash", `String Digestif.SHA256.(digest_string encoded |> to_hex);
      "old_zero_proof", `String claim; "new_zero_proof", `String new_proof;
      "amount_commitment", `String commitment]) in
    let balance op = function
      | Error error -> String.ends_with ~suffix:(op ^ ": " ^ profile) error.PL.reason
      | Ok _ -> false in
    let field_policy = PL.Unique_fields in
    verdicts "key_ledger" [
      "decrypt", (fun () -> balance "decrypt" (run (PL.apply_decrypt ~registered:false ~keyed:true
        ~math:true ~field_policy ~strict:true ledger decrypt)));
      "encrypt", (fun () -> balance "encrypt" (run (PL.apply_encrypt ~registered:false ~keyed:true
        ~math:true ~field_policy ~strict:true ledger encrypt)));
      "switch", (fun () -> match run (PL.apply_key_switch ~registered:false ~keyed:true ~math:true
        ~cipher_mode:C.Rule_graph.Active ~field_policy ~strict:true ledger switch) with
        | PL.Key_switch_rejected {failure; consume_nonce = false} -> failure.reason = profile
        | _ -> false);
      "state", (fun () -> state ledger = before)]) in
  proofs && ledger

let session_case request ?child expected =
  let raw = V.request_bytes request in
  let keys = D.profile_digests request in
  Test_workspace.with_dir "session_memo" (fun path ->
    let file = Filename.concat path "request" in
    Out_channel.with_open_bin file (fun channel -> output_string channel raw);
    flush stdout;
    match Unix.fork () with
    | 0 ->
      let held = try
          let input = Unix.openfile file [Unix.O_RDONLY; Unix.O_CLOEXEC] 0 in
          let commands, _ = Unix.pipe ~cloexec:true () in
          Unix.dup2 commands Unix.stdin;
          Unix.dup2 (Unix.openfile "/dev/null" [Unix.O_WRONLY; Unix.O_CLOEXEC] 0) Unix.stdout;
          let unseen = List.for_all (fun (digest, _) -> KP.find digest = None) expected in
          ignore (KP.learned ());
          let phase, _ = Serve.delta (Serve.Idle 0) (Serve.Begin 1) in
          ignore (Serve.run_child ?child input phase 1 (String.length raw) 1_000_000 keys);
          unseen && List.for_all (fun (digest, verdict) -> KP.find digest = verdict) expected
        with _ -> false in
      Unix._exit (if held then 0 else 1)
    | pid -> snd (Unix.waitpid [] pid) = Unix.WEXITED 0)

let planted request digests ~answered code ~parent:_ ~input:_ ~output ~id ~length:_ =
  Frame.send output (Frame.Loaded id);
  List.iter (fun digest -> Frame.send output (Frame.Known (id, true, digest))) digests;
  if answered then Frame.send output (Frame.Answer (id, 0, 0,
    V.response_bytes V.{request_hash = V.request_hash request; accepted = true; reason = ""}));
  Frame.close output;
  Unix._exit code

let profile_memo samples =
  let calls = ref 0 in
  let count verdict () = incr calls; verdict in
  let ask name verdict = KP.verdict ~profile:"memo_case" name (count verdict) in
  let unavailable () = incr calls; raise (C.Exec_resource.Unavailable C.Exec_resource.Host) in
  let reused = verdicts "key_memo" [
    "repeat", (fun () -> ask "held" true && ask "held" false && !calls = 1);
    "refusal", (fun () -> not (ask "differs" false) && not (ask "differs" true) && !calls = 2);
    "profile", (fun () -> not (KP.verdict ~profile:"other_case" "held" (count false)) && !calls = 3);
    "learned", (fun () -> List.map snd (KP.learned ()) = [true; false; false] && KP.learned () = []);
    "raised", (fun () ->
      let raised = match KP.verdict ~profile:"memo_case" "raised" unavailable with
        | _ -> false
        | exception C.Exec_resource.Unavailable _ -> true in
      let before = !calls in
      raised && !calls = 4 && KP.find (KP.digest ~profile:"memo_case" "raised") = None
      && KP.learned () = [] && ask "raised" true && !calls = before + 1);
    "evicted", (fun () ->
      List.iter (fun index -> ignore (ask (string_of_int index) true)) (List.init (2 * KP.room) Fun.id);
      let before = !calls in
      ask "held" true && !calls = before + 1);
    "learned_room", (fun () -> List.length (KP.learned ()) = KP.learned_room)] in
  let wallet, _ = P.keygen_from_seed (P.default_params ()) (seed 120) in
  let blob = key wallet in
  let digest = KP.digest ~profile:KP.wallet blob in
  let small = KP.digest ~profile:KP.wallet samples.(0) in
  let session, _ = P.keygen_from_seed (P.default_params ()) (seed 121) in
  let pubkey = key session in
  let own = KP.digest ~profile:KP.wallet pubkey in
  let zero = V.Zero {pubkey; cipher = ""; proof = ""} in
  let request = W.with_rules ~keyed:true ~math:true zero in
  let migration = V.Historical_migration_claim {pubkey = samples.(16); cipher = ""; proof = "";
    commitment = ""; strict = true} in
  let history = V.Proof_key migration in
  let owner = V.Owner_switch {signer = ""; stored = ""; public = ""; receipt = ""; pubkey; cipher = ""; range = ""} in
  let stored strict = V.Stored_key_claim {pubkey; cipher = ""; proof = ""; commitment = ""; strict} in
  let digests requests = List.map D.profile_digests requests in
  let plant digests ~answered code = planted request digests ~answered code in
  let checked = verdicts "key_memo" [
    "digests", (fun () -> digests [request; V.Proof_key zero; V.Math (V.Proof_key zero);
      V.Proof_key (V.Math owner); V.Proof_key (stored true)] = List.init 5 (fun _ -> [own])
      && D.profile_digests history = [KP.digest ~profile:KP.historical samples.(16)]
      && D.profile_digests (V.Proof_key V.Ping) = []);
    "unkeyed", (fun () -> List.for_all (( = ) []) (digests [zero; V.Math zero; migration; V.Math migration;
      V.Math owner; stored true; V.Proof_key owner; V.Proof_key (stored false);
      V.Proof_key (V.Proof_key zero); V.Math (V.Math (V.Proof_key zero))]));
    "session", (fun () -> session_case request [own, Some true]);
    "known_exit", (fun () -> session_case request ~child:(plant [own] ~answered:true 3) [own, None]);
    "known_fault", (fun () -> session_case request ~child:(plant [own] ~answered:false 2) [own, None]);
    "foreign_key", (fun () -> session_case request ~child:(plant [small; own] ~answered:true 0)
      [small, None; own, Some true]);
    "prior_skip", (fun () -> K.key_blob ~keyed:false blob = Ok blob && KP.find digest = None);
    "keyed_kept", (fun () -> K.key_blob ~keyed:true blob = Ok blob && KP.find digest = Some true);
    "keyed_refusal", (fun () -> K.key_blob ~keyed:true samples.(0) = Error profile
      && KP.find small = Some false)] in
  reused && checked

let expect accepted request = match worker request with
  | Ok () -> accepted
  | Error (W.Proof_rejected _) -> not accepted
  | Error _ -> failwith "proof worker failed technically"

let key_flow samples =
  let old_key, old_secret = P.keygen_from_seed (P.default_params ()) (seed 117) in
  let new_key, new_secret = P.keygen_from_seed (P.default_params ()) (seed 118) in
  let old_blob = key old_key and new_blob = key new_key in
  let owner = owner_fields new_key new_secret in
  let other_owner = owner_fields old_key old_secret in
  let old_cipher = P.enc_value_seeded old_key old_secret 20L (seed 93) in
  let new_cipher = P.enc_value_seeded new_key new_secret 20L (seed 94) in
  let blind = seed 95 in
  let commitment = P.pedersen_commit_amount 20L blind |> raw |> b64 in
  let proof keyed pk sk cipher =
    P.make_zero_proof_amount ~keyed ~math:true pk sk cipher 20L blind |> F.encode_zero_proof in
  let old_proof = proof true old_key old_secret old_cipher in
  let new_proof = proof true new_key new_secret new_cipher in
  let prior_old = proof false old_key old_secret old_cipher in
  let prior_new = proof false new_key new_secret new_cipher in
  let declined = function
    | PL.Key_switch_rejected {failure; consume_nonce = false} -> failure.tag = "key_switch_rejected"
    | _ -> false in
  let cache = with_ledger "key_owner_cache" (fun ledger ->
    let operation = tx T.KeySwitch (fields new_blob @ other_owner) in
    let before = state ledger in
    ignore (get (run (PL.prepare_key_switch_plan ~registered:false ~keyed:true ~math:true
      ~field_policy:PL.Unique_fields ~cap:false ledger operation)));
    verdicts "key_flow" [
      "owner_cache", (fun () -> declined (run (PL.apply_key_switch ~registered:false ~keyed:true
        ~math:true ~field_policy:PL.Unique_fields ~strict:false ledger operation)));
      "owner_cache_state", (fun () -> state ledger = before)]) in
  let flow = with_ledger "key_series_flow" (fun ledger ->
    run (L.set_pvac_pubkey ledger address old_blob);
    L.set_pvac_kat ledger address (K.expected_kat ());
    L.update_enc_balance ledger address (F.encode_cipher old_cipher) |> Result.get_ok;
    let before = state ledger in
    let source = Digestif.SHA256.(digest_string (F.encode_cipher old_cipher) |> to_hex) in
    let migration owner first second = fields new_blob @ owner @ [
      "new_cipher", `String (F.encode_cipher new_cipher);
      "source_cipher_hash", `String source;
      "old_zero_proof", `String first; "new_zero_proof", `String second;
      "amount_commitment", `String commitment] in
    let switch payload =
      let operation = tx T.KeySwitch payload in
      check "switch signature" (T.verify operation public_key);
      run (PL.apply_key_switch ~registered:false ~keyed:true ~math:true ~cipher_mode:C.Rule_graph.Active
        ~field_policy:PL.Unique_fields ~strict:true ledger operation) in
    let unchanged payload = declined (switch payload) && state ledger = before in
    let foreign = try Some (owner_fields new_key old_secret)
      with (Out_of_memory | Stack_overflow) as failure -> raise failure | Failure _ -> None in
    let switched = verdicts "key_flow" [
      "wrong_owner", (fun () -> unchanged (migration other_owner old_proof new_proof));
      "foreign_owner", (fun () -> Option.fold ~none:true
        ~some:(fun foreign -> unchanged (fields new_blob @ foreign)) foreign);
      "missing_owner", (fun () -> match switch (fields new_blob) with
        | PL.Key_switch_rejected {failure; consume_nonce = false} ->
          failure.reason = "key ownership proof is required" && state ledger = before
        | _ -> false);
      "prior_old_switch", (fun () -> unchanged (migration owner prior_old new_proof));
      "prior_new_switch", (fun () -> unchanged (migration owner old_proof prior_new));
      "switch", (fun () -> match switch (migration owner old_proof new_proof) with
        | PL.Key_switch_applied {migrated_cipher = true; _} -> true
        | _ -> false)] in
    let stored = run (L.get_pvac_pubkey ledger address) |> Option.get in
    let account = L.find ledger address in
    let moved = verdicts "key_flow" [
      "switch_key", (fun () -> stored = new_blob);
      "switch_debit", (fun () -> account.nonce = 1 && account.balance = Z.of_int 999);
      "switch_cipher", (fun () -> account.encrypted_balance = Some (F.encode_cipher new_cipher));
      "switch_value", (fun () -> P.dec_value new_key new_secret new_cipher = 20L)] in
    let range keyed = P.make_zero_proof_amount_range ~keyed ~math:true
      new_key new_secret new_cipher 20L blind |> F.encode_keyed_range_proof in
    let current_range = range true and prior_range = range false in
    let encoded = F.encode_cipher new_cipher in
    let proofs = verdicts "key_flow" (List.concat_map (fun (name, pubkey, accepted) -> [
      name ^ "_claim", (fun () -> expect accepted (V.Claim {pubkey; cipher = encoded;
        proof = new_proof; commitment; strict = true}));
      name ^ "_range", (fun () -> expect accepted (V.Range_keyed {pubkey; cipher = encoded;
        proof = current_range; commitment; strict = true}))])
      ["stored", stored, true; "series", samples.(4), false; "other", samples.(6), false]
      @ ["prior_range", (fun () -> expect false (V.Range_keyed {pubkey = stored; cipher = encoded;
        proof = prior_range; commitment; strict = true}))]) in
    let delta = P.enc_value_seeded new_key new_secret 5L (seed 96) in
    let remainder = P.ct_sub new_key new_cipher delta in
    let delta_blind = seed 97 and rest_blind = seed 98 in
    let delta_proof keyed = P.make_zero_proof_amount ~keyed ~math:true
      new_key new_secret delta 5L delta_blind |> F.encode_zero_proof in
    let rest_proof keyed = P.make_zero_proof_amount_range ~keyed ~math:true
      new_key new_secret remainder 15L rest_blind |> F.encode_keyed_range_proof in
    let current_delta = delta_proof true and prior_delta = delta_proof false in
    let current_rest = rest_proof true and prior_rest = rest_proof false in
    let decrypt first second =
      let fields = ["cipher", `String (F.encode_cipher delta);
        "zero_proof", `String first; "range_proof_balance", `String second;
        "amount_commitment", `String (P.pedersen_commit_amount 5L delta_blind |> raw |> b64);
        "blinding", `String (raw delta_blind |> b64)] in
      let operation = tx ~nonce:2 ~amount:(Z.of_int 5) T.DecryptOp fields in
      check "decrypt signature" (T.verify operation public_key);
      run (PL.apply_decrypt ~registered:false ~keyed:true ~math:true ~field_policy:PL.Unique_fields
        ~strict:true ledger operation) in
    run (L.set_pvac_pubkey ledger address samples.(4));
    let series_before = state ledger in
    let series = verdicts "key_flow" ["series_decrypt", (fun () ->
      (match decrypt current_delta current_rest with
      | Error error -> error.PL.reason = "decrypt: pvac public key powers are not cyclic"
      | Ok _ -> false) && state ledger = series_before)] in
    run (L.set_pvac_pubkey ledger address stored);
    let decrypt_before = state ledger in
    let mixed tag first second = match decrypt first second with
      | Error error -> error.PL.tag = tag && state ledger = decrypt_before
      | Ok _ -> false in
    let decrypted = verdicts "key_flow" [
      "prior_delta", (fun () -> mixed "bad_zero_proof" prior_delta current_rest);
      "prior_rest", (fun () -> mixed "bad_range_proof_balance" current_delta prior_rest);
      "decrypt", (fun () -> Result.is_ok (decrypt current_delta current_rest));
      "decrypt_debit", (fun () -> let account = L.find ledger address in
        account.nonce = 2 && account.balance = Z.of_int 1003
        && F.get_balance new_key new_secret (Option.get account.encrypted_balance) = Ok (Z.of_int 15));
      "decrypt_key", (fun () -> run (L.get_pvac_pubkey ledger address) = Some stored)] in
    switched && moved && proofs && series && decrypted) in
  let cipher = F.encode_cipher old_cipher in
  let claim proof commitment = V.Stored_key_claim {pubkey = old_blob; cipher; proof; commitment; strict = true} in
  let stored = verdicts "key_flow" [
    "stored_claim", (fun () -> expect true (claim old_proof commitment));
    "stored_prior_proof", (fun () -> expect false (claim prior_old commitment));
    "stored_commitment", (fun () -> expect false
      (claim old_proof (P.pedersen_commit_amount 10_000L blind |> raw |> b64)));
    "stored_prior_mode", (fun () -> D.execute ~keyed:false ~math:true (claim old_proof commitment)
      = Error "stored key claim requires full key proof")] in
  cache && flow && stored

let () =
  match List.tl (Array.to_list Sys.argv) with
  | [] -> failwith "sample path missing"
  | path :: rest ->
    let samples = read path in
    let entry = List.mem "--entry" rest in
    let extra = List.filter (( <> ) "--entry") rest
      |> List.map (fun file -> In_channel.with_open_bin file In_channel.input_all) in
    let memo = profile_memo samples in
    let wallet, _ = P.keygen_from_seed (P.default_params ()) (seed 77) in
    let indexes = [0; 2; 4; 5; 6; 7; 8; 9; 10; 11; 12; 13; 14; 15; 17] in
    check "sample circuit differs" (List.for_all (fun index -> current samples.(index) = (index <> 14)) indexes);
    let chosen = List.map (Array.get samples) indexes @ extra in
    owner_checks (key wallet);
    let entries = registration (key wallet) chosen in
    let stored = stored_key samples chosen in
    let history = historical_keys samples wallet chosen in
    let flow = entry || (let held = stored_flow samples in key_flow samples && held) in
    check "chosen key accepted" (memo && entries && stored && history && flow);
    Printf.printf "status = pass test = key_series\n%!"