(* SPDX-License-Identifier: BSD-3-Clause *)
(* Copyright (c) 2023-2026 Octra Labs <dev@octra.org> *)

module A = Opening_payment
module B = Apply_batch
module K = Octra_core
module S = K.Store_irmin
module L = K.Ledger
module T = K.Transaction
module G = K.Rule_graph
module PL = K.Private_ledger
module FB = K.Crypto.FheBalance
module SA = K.Crypto.StealthAddress
module PT = K.Crypto.PrivateTransferV4
module M = K.Wallet_material
module KC = K.Key_checks
module P = Octra_node_runtime.Consensus_private_preverify
module KP = Octra_node_runtime.Consensus_key_switch_preverify
module W = K.Preverify_worker
module Pay = Cipher_payment

let run = Lwt_main.run
let ok = A.ok
let need = A.require
let stamp = Output_spend.stamp
let root = Output_spend.root

let signed (w : Pay.wallet) height nonce tx =
  T.sign_with_privkey {tx with T.nonce; timestamp = stamp height; signature = ""} w.signing

let note shared amount blind =
  let nonce = String.make 12 'n' and plain = Bytes.create 40 in
  Bytes.set_int64_le plain 0 amount;
  Bytes.blit blind 0 plain 8 32;
  let key = Mirage_crypto.AES.GCM.of_secret shared in
  Base64.encode_exn (nonce ^ Mirage_crypto.AES.GCM.authenticate_encrypt ~key ~nonce (Bytes.to_string plain))

let send (w : Pay.wallet) (target : Pay.wallet) ~height ~nonce ~opening ~amount ~left mark =
  let view = SA.ed25519_pub_to_view_pubkey target.public |> Option.get |> Base64.decode_exn in
  let shared = ok (SA.ecdh_shared_secret (Bytes.to_string (Pay.seed 'E')) view) in
  let delta = Pvac_ffi.enc_value_seeded w.pk w.sk amount (Pay.seed mark) in
  let next = Pvac_ffi.ct_sub w.pk opening delta and blind = Pay.seed 'c' in
  let hex = SA.stealth_tag_to_hex in
  let fields = PT.{version = 5; delta_cipher = FB.encode_cipher delta; commitment = Pay.b64 (Pvac_ffi.commit_ct w.pk delta);
    range_proof_delta = Pay.range w delta amount 'p'; range_proof_balance = Pay.range w next left 'q';
    eph_pub = Wallet_opening.ephemeral; stealth_tag = hex (SA.compute_stealth_tag shared); enc_amount = note shared amount blind;
    claim_pub = hex (SA.compute_claim_pub (SA.compute_claim_secret shared) target.address);
    amount_commitment = Wallet_opening.point amount blind; send_zero_proof = Pay.amount_proof w delta amount blind} in
  signed w height nonce (Wallet_opening.signed w T.StealthOp "stealth" nonce (PT.to_json fields))

let owners () =
  let a, b = Opening_cipher.owners () in
  a, b, Pay.wallet 'C' 'r', Pay.wallet 'D' 't', Pay.wallet 'E' 'q'

let view store = K.State_preview.view store (run (S.Store.of_commit (run (S.Store.Head.get store.S.store))))

let transition wire tx =
  let receipts = K.Preverify_commit.receipts_of_strings wire |> ok in
  let row = List.find (fun (r : K.Preverify_receipt.t) -> r.tx_hash = T.hash tx) receipts in
  Option.get (Option.bind row.state (fun state -> state.transition_hash))

let copy (w : Pay.wallet) (tx : T.t) = T.sign_with_privkey {tx with timestamp = tx.timestamp +. 1.; signature = ""} w.signing

let entry_phases case dir graph store keys height w (tx : T.t) wire =
  let raw = Option.get tx.encrypted_data in
  let signing = K.Tx_signature.assigned (Some graph) ~chain_id:A.chain ~epoch:(Int64.of_int height) |> ok in
  let _, _, _, _, fields, _ = B.terms graph height in
  let once name action = B.phase case name 1 action in
  once "tx_hash" (fun () -> ignore (T.hash tx));
  once "signature" (fun () -> K.Tx_signature.check signing tx |> ok);
  let json = once "payload_json" (fun () -> Yojson.Safe.from_string raw) in
  once "payload_tree" (fun () -> ignore (K.Json_tree.read raw));
  once "asks_cipher_proof" (fun () -> ignore (PL.key_switch_requests_cipher_proof ~field_policy:fields tx));
  once "asks_history" (fun () -> ignore (PL.key_switch_requests_legacy_audit ~cipher_mode:G.Active ~field_policy:fields tx));
  let encoded = Yojson.Safe.Util.(json |> member "new_pubkey" |> to_string) in
  let key = once "base64_decode" (fun () -> Base64.decode_exn encoded) in
  once "base64_encode" (fun () -> need "entry key text differs" (Base64.encode_exn key = encoded));
  once "key_wire" (fun () -> need "entry key wire refused" (K.Pvac_registry.wallet_wire key));
  once "key_material" (fun () -> need "entry key material refused" (Pvac_ffi.wallet_key_material key));
  once "key_class" (fun () -> need "entry key class differs" (K.Pvac_migration.classify_key (Some key) = K.Pvac_migration.Current));
  once "key_blob" (fun () -> ignore (K.Pvac_registry.key_blob ~keyed:true key |> ok));
  once "key_sha256" (fun () -> ignore (K.Pvac_registry.full_key_hash key));
  let artifact = List.assoc (T.hash tx) (KP.artifacts keys [tx]) in
  let prepared = once "plan_prepared" (fun () ->
    match run (PL.bind_key_switch_artifact ~registered:true ~keyed:true ~math:true ~cipher_mode:G.Active ~field_policy:fields
      ~strict:true (L.create store) tx artifact) with
    | PL.Key_switch_prepared (PL.Prepared_key_switch plan) -> plan
    | _ -> failwith "entry plan not reused") in
  let probe = copy w tx in
  let plan name = once name (fun () ->
    run (PL.key_switch_plan ~registered:true ~keyed:true ~math:true ~cipher_mode:G.Active ~field_policy:fields ~strict:true
      (L.create store) probe) |> Result.map_error (fun (failure : PL.failure) -> failure.reason) |> ok) in
  let kept = plan "plan_verify" in
  need "entry plan differs" (plan "plan_again" = kept && prepared = kept);
  once "prepared_hash" (fun () -> ignore (PL.hash_prepared (PL.Prepared_key_switch kept)));
  let book = L.create (view store) and expected = transition wire tx in
  let due = ok (K.Fee_state.due None tx) and least = ok (K.Fee_state.threshold None tx) in
  once "entry_apply" (fun () -> need "entry on a view refused" (B.no_worker dir (fun () ->
    run (K.Wallet_entry.apply ~prepared:artifact ~rules:graph ~epoch:height ~ledger:book ~expected ~least ~due tx)) = Ok due.charge))

let sources graph store worker (b : Pay.wallet) txs =
  let registered, keyed, math, strict, field_policy, _ = B.terms graph 15 in
  let find op = List.find (fun (tx : T.t) -> tx.op_type = op) txs in
  let withdrawal = find T.DecryptOp and transfer = find T.StealthOp and claim = find T.ClaimOp in
  let plans = P.artifacts worker [withdrawal; transfer; claim] in
  let bind ?(policy = K.Private_result_policy.Recoverable) ledger tx =
    run (PL.bind_private_artifact ~registered ~keyed ~math ~field_policy ~strict ~result_policy:policy ledger tx
      (List.assoc (T.hash tx) plans)) in
  let reused = function PL.Private_prepared _ -> true | _ -> false in
  need "prepared plans not reused" (List.for_all (fun tx -> reused (bind (L.create (view store)) tx)) [withdrawal; transfer; claim]);
  let book = L.create (view store) in
  L.update_enc_balance book withdrawal.from (FB.encode_cipher (Pvac_ffi.enc_value_seeded b.pk b.sk 1L (Pay.seed 'x'))) |> ok;
  need "changed cipher reused a plan" (bind book withdrawal = PL.Private_source_changed);
  let other = view store in
  run (S.set_pvac_pubkey other transfer.from (Option.get (run (S.get_pvac_pubkey ~registered:true store b.address))));
  need "replaced key reused a plan" (bind (L.create other) transfer = PL.Private_source_changed);
  let spent = view store in
  run (S.mark_stealth_claimed spent 8 (String.make 64 'c')) |> ok;
  need "claimed output reused a plan" (bind (L.create spent) claim = PL.Private_source_changed);
  need "other result policy reused a plan"
    (bind ~policy:K.Private_result_policy.Legacy (L.create (view store)) withdrawal = PL.Private_source_changed)

let keys key_path graph store (a : Pay.wallet) =
  let other = In_channel.with_open_bin key_path In_channel.input_all in
  let state = view store in
  let reader () = Option.get (M.reader (Some graph) ~epoch:15 state) in
  let check reader = run (M.check reader a.address) in
  let first = reader () and refused = Error ("wallet_key_refused", "wallet public key profile differs") in
  let original = Option.get (run (S.get_pvac_pubkey ~registered:true state a.address)) in
  need "registered key refused" (check first = Ok () && check (reader ()) = Ok ());
  run (S.set_pvac_pubkey state a.address other);
  need "replaced key accepted by a new reader" (check (reader ()) = refused);
  need "replaced key accepted by the same reader" (check first = refused);
  run (S.set_pvac_pubkey state a.address original);
  need "restored key refused" (check (reader ()) = Ok () && check first = Ok ())

let prepared_plan graph store keys (b : Pay.wallet) (tx : T.t) =
  let _, _, _, _, fields, _ = B.terms graph 15 in
  let artifact = List.assoc (T.hash tx) (KP.artifacts keys [tx]) in
  let bind ledger = run (PL.bind_key_switch_artifact ~registered:true ~keyed:true ~math:true ~cipher_mode:G.Active
    ~field_policy:fields ~strict:true ledger tx artifact) in
  need "prepared registration not reused" (match bind (L.create (view store)) with PL.Key_switch_prepared _ -> true | _ -> false);
  let book = L.create (view store) in
  L.update_enc_balance book tx.from (FB.encode_cipher (Pvac_ffi.enc_value_seeded b.pk b.sk 1L (Pay.seed 'z'))) |> ok;
  need "prepared registration reused at a changed cipher" (bind book = PL.Key_switch_source_changed);
  let other = view store in
  run (S.set_pvac_pubkey other tx.from (Option.get (run (S.get_pvac_pubkey ~registered:true store b.address))));
  need "prepared registration reused at a changed key" (bind (L.create other) = PL.Key_switch_source_changed)

let plan_terms dir graph store other (tx : T.t) wire =
  let _, _, _, _, fields, _ = B.terms graph 15 in
  let made (registered, keyed, math, strict, fields, mode) tx =
    run (PL.preverify_key_switch_artifact ~registered ~keyed ~math ~cipher_mode:mode ~field_policy:fields ~strict
      (L.create store) tx) |> Result.map_error (fun (failure : PL.failure) -> failure.reason) |> ok in
  let reused (registered, keyed, math, strict, fields, mode) tx artifact =
    match run (PL.bind_key_switch_artifact ~registered ~keyed ~math ~cipher_mode:mode ~field_policy:fields ~strict
      (L.create (view store)) tx artifact) with
    | PL.Key_switch_prepared _ -> true
    | _ -> false in
  let fixed = true, true, true, true, fields, G.Active in
  need "registration terms differ" (B.terms graph 15 = fixed && fields <> PL.First_field);
  let others = ["registered", (false, true, true, true, fields, G.Active); "keyed", (true, false, true, true, fields, G.Active);
    "math", (true, true, false, true, fields, G.Active); "strict", (true, true, true, false, fields, G.Active);
    "fields", (true, true, true, true, PL.First_field, G.Active); "cipher", (true, true, true, true, fields, G.Prior)] in
  let foreign = made fixed other in
  need "registration plan of another transaction missing" (reused fixed other foreign);
  let plans = List.map (fun (name, terms) ->
    let plan = made terms tx in
    need ("registration plan missing for other term " ^ name) (reused terms tx plan);
    name, plan) others in
  let expected = transition wire tx and due = ok (K.Fee_state.due None tx) and least = ok (K.Fee_state.threshold None tx) in
  let verified prepared = B.no_worker dir (fun () ->
    match run (K.Wallet_entry.apply ~prepared ~rules:graph ~epoch:15 ~ledger:(L.create (view store)) ~expected ~least ~due tx) with
    | exception PL.Worker_retry reason -> reason = "key ownership proof failed: proof worker unavailable: worker_missing"
    | _ -> false) in
  need "registration took a plan of another transaction" (verified foreign);
  List.iter (fun (name, plan) -> need ("registration took a plan made under other terms: " ^ name) (verified plan)) plans

let other_key key_path graph store (d : Pay.wallet) (tx : T.t) wire =
  let other = In_channel.with_open_bin key_path In_channel.input_all |> Bytes.of_string |> Pvac_ffi.deserialize_pubkey
    |> Pvac_ffi.serialize_pubkey |> Bytes.to_string in
  let fields = Yojson.Safe.from_string (Option.get tx.encrypted_data) |> Yojson.Safe.Util.to_assoc in
  let data = `Assoc (List.map (fun (name, value) ->
    name, if name = "new_pubkey" then `String (Base64.encode_exn other) else value) fields) in
  let changed = T.sign_with_privkey {tx with encrypted_data = Some (Yojson.Safe.to_string data); signature = ""} d.signing in
  let signing = K.Tx_signature.assigned (Some graph) ~chain_id:A.chain ~epoch:15L |> ok in
  let refused = "wallet public key profile differs" and expected = transition wire tx in
  let due = ok (K.Fee_state.due None changed) and least = ok (K.Fee_state.threshold None changed) in
  need "checked registration refused" (run (K.Wallet_entry.admit ~signing tx) = Ok ());
  need "another profile admitted after a checked key" (run (K.Wallet_entry.admit ~signing changed) = Error refused);
  need "another profile applied after a checked key" (run (K.Wallet_entry.apply ~rules:graph ~epoch:15
    ~ledger:(L.create (view store)) ~expected ~least ~due changed) = Error ("wallet_entry_refused", refused))

let memo () =
  let slot fact name i = KC.slot fact ~address:name ~digest:(string_of_int i) in
  let fill fact name = List.iter (fun i -> KC.keep (slot fact name i)) (List.init KC.room Fun.id) in
  let used = slot KC.Material "used" 0 and shape = slot KC.Wire "shape" 0 and kind = slot KC.Current "kind" 0 in
  List.iter KC.keep [used; shape; kind];
  fill KC.Material "first";
  need "key memo lost a slot of the earlier turn" (KC.known used);
  KC.keep used;
  fill KC.Material "second";
  need "key memo lost a slot used again" (KC.known used);
  List.iter (fill KC.Material) ["third"; "fourth"];
  need "key memo exceeded its room" (KC.count KC.Material <= 2 * KC.room && not (KC.known used)
    && not (KC.known (slot KC.Material "first" 0)));
  List.iter (fill KC.Offered) ["fifth"; "sixth"; "seventh"; "eighth"];
  need "key memo lost a slot of another fact" (KC.count KC.Offered <= 2 * KC.room && KC.known shape && KC.known kind
    && KC.known (slot KC.Material "fourth" 0));
  print_endline "event = key_memo status = passed"

let launch package =
  if package = "" then failwith "line opening package missing";
  let raw = In_channel.with_open_bin package In_channel.input_all in
  let head = Yojson.Safe.(Util.to_string (Util.member "head" (from_string raw))) in
  let rules = ok (Octra_node_runtime.Opening_release.stopped ~sha256:(Opening_chain.digest raw) ~head raw) in
  let height = Int64.to_int (Table_cover.first rules) in
  let active read = (read rules ~epoch:height |> Result.map_error G.fault_message |> ok) = G.Active in
  let entry = active G.wallet_entry and registered = active G.program_inputs and keyed = active G.proof_key in
  let math = active G.math and strict = active G.standard and cipher = active G.cipher_migration in
  let fields = (PL.fields_at rules ~epoch:height |> Result.map_error G.fault_message |> ok) <> PL.First_field in
  let reused = entry && registered && keyed && math && strict && cipher && fields in
  Printf.printf "event = entry_terms height = %d wallet_entry = %b registered = %b keyed = %b math = %b strict = %b cipher = %b unique_fields = %b reused = %b\n%!"
    height entry registered keyed math strict cipher fields reused;
  need "launch terms differ from the registration terms" reused

let kept_plan graph store (tx : T.t) =
  let _, _, _, _, fields, _ = B.terms graph 15 in
  let plan ledger = run (PL.key_switch_plan ~registered:true ~keyed:true ~math:true ~cipher_mode:G.Active
    ~field_policy:fields ~strict:true ledger tx) in
  let kept = plan (L.create store) |> Result.map_error (fun (failure : PL.failure) -> failure.reason) |> ok in
  need "registration plan source differs" (kept.source_cipher = "0" && kept.old_pubkey = None);
  let book = L.create (view store) in
  let a, _, _, _, _ = owners () in
  L.update_enc_balance book tx.from (FB.encode_cipher (Pvac_ffi.enc_value_seeded a.pk a.sk 1L (Pay.seed 'y'))) |> ok;
  need "kept plan ignored a changed cipher" (match plan book with
    | Ok next -> next.source_cipher <> "0"
    | Error _ -> true)

let refusal graph store members parent (e : Pay.wallet) (worker, keys) wire txs =
  let _, _, _, _, fields, _ = B.terms graph 15 in
  let repeat = B.pinned "repeat" (fun () -> [signed e 15 3 (First_wallet.entry e)]) in
  let batch = run (W.run_many ~ledger:(L.create store) ~registered:true ~keyed:true ~math:true ~strict:true
    ~field_policy:fields ~cipher_mode:G.Active repeat) in
  let extra = W.receipts_for_hashes batch.ready (List.map T.hash repeat) in
  need "repeat registration proof missing" (List.length extra = 1 && batch.skipped = []);
  let receipts = (K.Preverify_commit.receipts_of_strings wire |> ok) @ extra in
  let inputs = T.consensus_order (txs @ repeat) in
  let result = run (A.proposed ~private_artifacts:(P.artifacts worker) ~key_artifacts:(KP.artifacts keys) ~receipts graph store
    (L.create store) members (Some parent) 15 (stamp 15) (root store) inputs) |> ok in
  need "repeat registration verdict differs" (List.map fst result.artifacts.confirmed = txs
    && match result.artifacts.rejected with
    | [row] -> [row.tx] = repeat && not row.charged && row.error_type = "wallet_entry_refused"
      && row.reason = "wallet entry already occupied"
    | _ -> false);
  B.line "refused" 15 inputs result.post_state_root (wire @ W.json_of_receipts extra) (B.rows result.artifacts.rejected)
    result.artifacts.confirmed_fees

let steps = ["entry", 12; "deposit", 13; "send", 14; "mixed", 15]

let cold dir =
  let path = Filename.concat dir and graph, members = Output_spend.rules ~entry:true dir in
  Output_block.with_store (path "reuse-cold") (fun store ->
    let parent, empty = Opening_chain.read (path "reuse-opening") in
    let prior = root store in
    A.verify graph members None 11 prior parent empty;
    let first = A.applied [] (run (A.execute graph store members None 11 parent.certificate.header.ts prior store (L.create store) empty)) in
    need "reuse opening differs" (empty = [] && A.raw first = parent.certificate.header.proposed_state_root);
    run (S.tag_epoch store 11);
    ignore (List.fold_left (fun parent (case, height) -> B.replay case dir graph store members parent height) parent steps))

let check key_path dir opening certify =
  let path = Filename.concat dir and graph, members = Output_spend.rules ~entry:true dir in
  let a, b, c, d, e = owners () in
  let expected_commit = Option.get (run (S.get_commit_hash opening)) and origin = root opening in
  List.iter (fun name -> ignore (ok (run (S.create_compact_store opening ~expected_commit ~target:(path name))));
    Opening_cipher.copy opening (path name)) ["reuse-live"; "reuse-cold"];
  Output_block.with_store (path "reuse-live") (fun store ->
    let first = Opening_pending.first_block graph store (L.create store) members origin certify in
    Opening_chain.save (path "reuse-opening") first [];
    let cipher (w : Pay.wallet) = run (S.get_encrypted_balance store w.address) |> FB.decode_cipher ~strict:true |> ok in
    let block ?inspect case parent height txs = B.block ?inspect case dir graph store members certify parent height (stamp height) txs in
    let deposit (w : Pay.wallet) height nonce mark =
      signed w height nonce (Pay.deposit ~fee:5000 ~timestamp:(stamp height) w (Pay.seed mark) (Pay.seed 'i')) in
    let entry = B.pinned "entry" (fun () -> [First_wallet.entry e]) in
    let cert = block ~inspect:(fun ((_, keys), wire) -> entry_phases "entry" dir graph store keys 12 e (List.hd entry) wire) "entry" first 12 entry in
    let funded = B.pinned "deposit" (fun () -> T.consensus_order [deposit a 13 1 'e'; signed c 13 1 (First_wallet.entry c)]) in
    let cert = block "deposit" cert 13 funded in
    let sent = B.pinned "send" (fun () -> T.consensus_order [
      send a e ~height:14 ~nonce:2 ~opening:(cipher a) ~amount:7L ~left:3L 'd'; deposit c 14 2 'u']) in
    let cert = block "send" cert 14 sent in
    let mixed = B.pinned "mixed" (fun () -> T.consensus_order [
      Pay.withdraw ~fee:5000 ~timestamp:(stamp 15) ~nonce:1 b ~opening:(cipher b) ~balance:599993L 5L 'f' 'g' 'h';
      send c b ~height:15 ~nonce:3 ~opening:(cipher c) ~amount:7L ~left:3L 's';
      signed e 15 2 (Wallet_opening.claim e (Output_spend.row store 8));
      signed d 15 1 (First_wallet.entry d)]) in
    need "mixed block kinds differ" (List.sort compare (List.map (fun (tx : T.t) -> T.op_type_to_string tx.op_type) mixed)
      = ["claim"; "decrypt"; "key_switch"; "stealth"]);
    let inspect ((worker, pool), wire) =
      let switch = List.find (fun (tx : T.t) -> tx.op_type = T.KeySwitch) mixed in
      let other = copy d switch in
      sources graph store worker b mixed;
      keys key_path graph store a;
      prepared_plan graph store pool b switch;
      plan_terms dir graph store other switch wire;
      other_key key_path graph store d switch wire;
      kept_plan graph store other;
      refusal graph store members cert e (worker, pool) wire mixed in
    ignore (block ~inspect "mixed" cert 15 mixed));
  let image = Unix.realpath Sys.executable_name in
  need "apply reuse replay refused" (run (Lwt_process.exec (image, [|image; "--read-apply-reuse"; dir|])) = Unix.WEXITED 0
    && root opening = origin);
  print_endline "event = apply_reuse status = passed"