(* SPDX-License-Identifier: BSD-3-Clause *)
(* Copyright (c) 2023-2026 Octra Labs <dev@octra.org> *)

module A = Octra_core.Pvac_migration_check
module M = Octra_core.Pvac_migration
module R = Octra_core.Pvac_legacy_public_replay
module V = Octra_node_runtime.Rpc_view

let check name value =
  if not value then failwith ("migration_status: " ^ name)

let unwrap = function
  | Ok value -> value
  | Error reason -> failwith reason

let field name = function
  | `Assoc fields -> List.assoc name fields
  | _ -> failwith "migration_status: object required"

let address =
  let key = String.make 32 '\042' |> Base64.encode_exn in
  Octra_core.Crypto.Address.address_from_pubkey key

let chain_id = "migration-status-test"
let cipher = "encrypted history"
let clean = R.{
  audit_class = Public_clean;
  can_public_migrate = true;
  public_net = Some (Z.of_int 17);
  commitment_net = None;
  blockers = [];
  effects = [];
  reason = "legacy history is public";
}

let entry verdict = A.{
  address;
  source_cipher_hash = source_cipher_hash cipher;
  total = 3;
  decision = verdict;
}

let records entries =
  A.create ~chain_id ~snapshot_epoch:10 ~state_root:(String.make 64 'a')
    ~activation_epoch:20 entries |> unwrap

let view ?bft_rules ?(epoch = 20) ?(cipher = cipher) ?(mode = Octra_core.Rule_graph.Active)
    ?(math = true)
    ?(cipher_mode = Octra_core.Rule_graph.Prior)
    ?(proof_mode = Octra_core.Rule_graph.Active)
    ?(status = M.status_of_classes M.Proven_cipher M.Historical) checks =
  V.pvac_migration_status ~bft_rules ~keyed:false ~addr:address ~cipher ~epoch
    ~math ~owner_migration_mode:mode ~cipher_mode ~proof_mode status checks

let check_missing name reason response =
  let replay = field "legacy_public_replay" response in
  check "missing history is not poisoned"
    (field "audit_class" replay = `String "unavailable");
  check "missing admission status" (field "admission_status" replay = `String name);
  check "missing reason" (field "reason" replay = `String reason);
  check "incomplete history" (field "complete" replay = `Bool false);
  check "no public migration" (field "can_public_migrate" replay = `Bool false);
  check "no owner migration" (field "can_owner_proof_migrate" response = `Bool false);
  check "no public amount" (field "public_net" replay = `Null);
  check "no commitment" (field "commitment_net" replay = `Null)

let check_errors () =
  let enabled = records [entry clean] in
  check "wide arithmetic visible" (field "proof_math" (view enabled) = `String "wide");
  check "prior arithmetic visible" (field "proof_math" (view ~math:false enabled) = `String "prior");
  let cases = [
    "unavailable", "migration records unavailable", A.disabled ~chain_id, 20, cipher,
      "migration entitlement artifact unavailable";
    "not_active", "migration records not active", enabled, 19, cipher,
      "migration entitlement is not active";
    "not_found", "migration record not found", records [], 20, cipher,
      "migration entitlement not found";
    "cipher_mismatch", "migration record ciphertext mismatch", enabled, 20, cipher ^ "changed",
      "migration entitlement source ciphertext mismatch";
  ] in
  List.iter (fun (name, note, checks, epoch, cipher, reason) ->
    let response = view ~epoch ~cipher checks in
    check_missing name note response;
    let record = field "migration_record" response in
    check "record status" (field "status" record = `String name);
    check "record count" (field "count" record = `Int (A.entry_count checks));
    check "record root compatibility" (field "root" record = field "entitlement_root" response);
    check "find compatibility"
      (A.find checks ~epoch ~address ~cipher = Error reason);
    let denied = A.decision checks ~epoch ~address ~cipher in
    check "execution remains refused"
      (denied.audit_class = R.Poisoned && not denied.can_public_migrate
       && denied.commitment_net = None && denied.reason = reason)
  ) cases

let check_entries () =
  let poisoned = {clean with
    audit_class = R.Poisoned;
    can_public_migrate = false;
    public_net = None;
    blockers = ["history is incomplete"];
    reason = "history is incomplete";
  } in
  List.iter (fun decision ->
    let response = view (records [entry decision]) in
    let replay = field "legacy_public_replay" response in
    check "admission found" (field "admission_status" replay = `String "ready");
    check "complete decision" (field "complete" replay = `Bool true);
    check "recorded class preserved"
      (field "audit_class" replay = `String (R.string_of_audit_class decision.audit_class));
    check "public permission preserved"
      (field "can_public_migrate" replay = `Bool decision.can_public_migrate);
    check "no owner proof without commitment"
      (field "can_owner_proof_migrate" response = `Bool false)
  ) [clean; poisoned];
  let graph = Octra_core.Rule_graph.create ~chain_id ~root_at:(fun _ -> Missing) in
  let answer = view ~bft_rules:graph (records [entry clean]) in
  let replay = field "legacy_public_replay" answer in
  check "BFT permission differs from public history action"
    (field "can_public_migrate" replay = field "key_switch_admitted" answer);
  let status = M.status_of_classes M.Empty M.Current in
  check "empty balance needs no history"
    (view ~status (A.disabled ~chain_id) |> field "legacy_public_replay" = `Null)

let check_owner () =
  let commitment = Pvac_ffi.pedersen_identity () |> Bytes.to_string |> Base64.encode_exn in
  let hidden = {clean with
    audit_class = R.Hidden_witness;
    can_public_migrate = false;
    public_net = None;
    commitment_net = Some commitment;
    reason = "legacy history needs hidden witness migration";
  } in
  List.iter (fun mode ->
    List.iter (fun verdict ->
      let response = view ~mode (records [entry verdict]) in
      let expected = mode = Octra_core.Rule_graph.Active
        && verdict.R.audit_class <> R.Poisoned in
      check "owner admission rule preserved"
        (field "can_owner_proof_migrate" response = `Bool expected);
      let replay = field "legacy_public_replay" response in
      check "public migration remains forbidden"
        (field "can_public_migrate" replay = `Bool false);
      check "recorded commitment preserved"
        (field "commitment_net" replay = `String commitment)
    ) [hidden; {hidden with audit_class = R.Poisoned}]
  ) [Octra_core.Rule_graph.Prior; Octra_core.Rule_graph.Active]

external historical : Pvac_ffi.pubkey -> Pvac_ffi.seckey -> unit
  = "caml_pvac_test_set_historical_profile"

let small_source = lazy (
  let module P = Pvac_ffi in
  let key, owner = P.keygen_from_seed (P.default_params ()) (Bytes.make 32 'q') in
  historical key owner;
  let ct = P.enc_value_seeded key owner 17L (Bytes.make 32 'w') in
  Octra_core.Crypto.FheBalance.encode_cipher ct, Bytes.to_string (P.serialize_pubkey key))

let check_cipher () =
  let records = A.disabled ~chain_id in
  let source, _ = Lazy.force small_source in
  let open Octra_core.Rule_graph in
  List.iter (fun (cipher_mode, proof_mode) ->
    List.iter (fun (cipher_class, key_class) ->
      let material = if key_class = M.Historical then M.Historical_commitment else M.Without_source key_class in
      let status = if cipher_class = M.Proven_cipher then M.inspect_cipher ~cap:true source material
        else M.status_of_material cipher_class material in
      let response = view ~cipher:source ~cipher_mode ~proof_mode ~status records in
      let expected = proof_mode = Active && cipher_mode = Active && cipher_class = M.Proven_cipher
        && key_class = M.Historical in
      check "cipher proof requires no record"
        (field "can_cipher_proof_migrate" response = `Bool expected);
      check "history authority remains separate"
        (field "can_owner_proof_migrate" response = `Bool false)
    ) [M.Proven_cipher, M.Historical; M.Proven_cipher, M.Current; M.Proven_cipher, M.Missing;
       M.Legacy_hfhe, M.Historical; M.Empty, M.Historical]
  ) [Prior, Prior; Prior, Active; Active, Prior; Active, Active]

external archived_key : Pvac_ffi.pubkey -> bytes = "caml_pvac_serialize_pubkey_legacy_v2"

let check_stored_keys files =
  let module P = Pvac_ffi in
  let key, owner = P.keygen_from_seed (P.default_params ()) (Bytes.make 32 'o') in
  historical key owner;
  let module F = Octra_core.Crypto.FheBalance in
  let first = P.enc_value_seeded key owner 17L (Bytes.make 32 's') in
  let cipher = F.encode_cipher first in
  let extend ct c = P.ct_add key ct (P.enc_value_seeded key owner 0L (Bytes.make 32 c)) in
  let eight = List.fold_left extend first ['a'; 'b'; 'c'] in
  let ten = extend eight 'd' in
  List.iter (fun (ct, layers) ->
    check "source layer count differs" (P.cipher_base_layers ct = layers);
    check "source amount changed" (P.dec_value key owner ct = 17L)) [eight, 8; ten, 10];
  check "native prover accepted the long source"
    (match P.make_zero_proof_bound_historical_migration ~keyed:false ~math:true key owner ten 17L (Bytes.make 32 'h') with
    | _ -> false
    | exception Failure reason -> reason = "pvac: key-bound proof shape rejected");
  let examine blob expected =
    let module Actor = Octra_node_runtime.Pvac_status_actor in
    let digest = Octra_core.Store_irmin.pvac_hash blob in
    let reads = ref 0 in
    let actor = Actor.create {
      load_pubkey = (fun ~registered ~addr ->
        check "source lookup differs" (registered && addr = address);
        incr reads; Lwt.return_some blob);
      hash_pubkey = Octra_core.Store_irmin.pvac_hash;
      inspect_key = M.inspect_key} in
    let query cipher = Lwt_main.run (Actor.query actor ~registered:true ~addr:address ~key_hash:(Some digest) ~cipher)
      |> function Ok status -> status | Error _ -> failwith "stored key read failed" in
    let status = Fun.protect ~finally:(fun () -> Lwt_main.run (Actor.shutdown actor)) (fun () ->
      List.iter (fun (ct, offered) ->
        let source = F.encode_cipher ct in
        let response = view ~status:(query source) ~cipher:source ~cipher_mode:Active (A.disabled ~chain_id) in
        check "ledger shape control differs" (Result.is_ok (F.check_refresh_source source) = offered);
        check "historical proof offer differs from execution shape"
          (field "can_cipher_proof_migrate" response = `Bool (expected && offered)))
        [ten, false; eight, true; ten, false];
      let result = query cipher in
      check "cached status differs" (query cipher = result && !reads = 1);
      result) in
    check "stored key classification differs" (status.key_class = M.Historical && status.cipher_class = M.Proven_cipher);
    let ledger = M.status_of_state ~cap:true ~cipher ~pubkey:(Some blob) in
    check "ledger source commitment differs from stored wire" (ledger.source_commitment = expected);
    check "ledger and cached registry status differ" (ledger = status);
    let reply = view ~status ~cipher ~cipher_mode:Active (A.disabled ~chain_id) in
    check "source commitment differs from stored wire" (field "historical_source_commitment" reply = `Bool expected);
    check "historical key commitment and offered proof differ"
      (field "can_cipher_proof_migrate" reply = `Bool expected) in
  examine (Bytes.to_string (P.serialize_pubkey key)) true;
  examine (Bytes.to_string (archived_key key)) false;
  List.iter (fun file -> examine (In_channel.with_open_bin file In_channel.input_all) false) files

let check_recovery () =
  let open Octra_core.Rule_graph in
  let records = records [entry clean] in
  List.iter (fun mode ->
    let status = M.status_of_classes M.Proven_cipher M.Missing in
    let result = view ~cipher_mode:mode ~status records in
    check "semantic format" (field "cipher_format" result = `String "proven");
    check "missing key history gate" (field "history_recovery" result = `Bool (mode = Active));
    check "missing key record gate" (if mode = Active then
        field "status" (field "migration_record" result) = `String "ready"
      else field "legacy_public_replay" result = `Null);
    check "missing key cannot use cipher proof"
      (field "can_cipher_proof_migrate" result = `Bool false)
  ) [Prior; Active];
  List.iter (fun cipher_class ->
    let status = M.status_of_classes cipher_class M.Missing in
    let result = view ~cipher_mode:Active ~status records in
    check "invalid source cannot recover" (field "history_recovery" result = `Bool false)
  ) [M.Empty; M.Foreign; M.Malformed "invalid"]

let check_key_policy () =
  let module G = Octra_core.Rule_graph in
  let module Rpc = Octra_node_runtime.Node_rpc_server in
  let chain_id = "octra-devnet-9871-cluster" in
  let plan = G.proof_key_activation_for_chain chain_id |> Option.get in
  let read bad epoch =
    if epoch = plan.anchor_epoch then bad
    else match G.root_after_floor ~chain_id ~floor_epoch:max_int ~epoch with
      | Some root -> G.Root root
      | None -> G.Missing in
  List.iter (fun epoch ->
    let current = epoch >= plan.activation_epoch in
    let good = G.create ~chain_id ~root_at:(read (G.Root plan.anchor_state_root)) in
    check "RPC key policy differs" (match Rpc.migration_policy good ~epoch with
      | Ok (_, _, _, _, key) -> key = if current then G.Active else G.Prior
      | Error _ -> false);
    List.iter (fun bad ->
      let graph = G.create ~chain_id ~root_at:(read bad) in
      check "RPC ignored key anchor"
        (Result.is_error (Rpc.migration_policy graph ~epoch) = current))
      [G.Missing; G.Unreadable "test"; G.Root (String.make 64 '0')])
    [plan.activation_epoch - 1; plan.activation_epoch; plan.activation_epoch + 1]

let check_opening path sha256 =
  let module C = Octra_core in
  let module N = Octra_node_runtime in
  let module G = C.Rule_graph in
  let raw = In_channel.with_open_bin path In_channel.input_all in
  let head = Yojson.Safe.Util.(member "head" (Yojson.Safe.from_string raw) |> to_string) in
  let rules = N.Opening_release.stopped ~sha256 ~head raw |> unwrap in
  let height = G.successor_height (Option.get (G.stopped_parent rules)) in
  let epoch = Int64.to_int height and chain_id = G.chain_id rules in
  let signing = C.Tx_signature.assigned (Some rules) ~chain_id ~epoch:height |> unwrap in
  let secret = String.make 32 'R' in
  let public = Mirage_crypto_ec.Ed25519.(priv_of_octets secret |> Result.get_ok |> pub_of_priv |> pub_to_octets)
    |> Base64.encode_exn in
  let addr = C.Crypto.Address.address_from_pubkey public in
  let tx = C.Transaction.{from = addr; to_ = addr; public_key = Some public; nonce = 1; timestamp = 1.;
    ou = Z.of_int 6000; amount = Z.zero; signature = ""; message = None; op_type = KeySwitch;
    encrypted_data = Some "{\"migration_mode\":\"cipher_proof\"}"} in
  let tx = C.Tx_signature.sign signing tx (Base64.encode_exn secret) in
  unwrap (C.Tx_signature.check signing tx);
  check "opening test signature crossed domains" (Result.is_error (C.Tx_signature.check (Network chain_id) tx));
  let owner_migration_mode, cipher_mode, proof_mode, math, key = match N.Node_rpc_server.migration_policy rules ~epoch with
    | Ok policy -> policy | Error fault -> failwith (G.fault_message fault) in
  let source, blob = Lazy.force small_source in
  let status = M.status_of_state ~cap:true ~cipher:source ~pubkey:(Some blob) in
  let reply = V.pvac_migration_status ~bft_rules:(Some rules) ~keyed:(key = G.Active) ~addr ~cipher:source ~epoch ~math:(math = G.Active)
    ~owner_migration_mode ~cipher_mode ~proof_mode status (A.disabled ~chain_id) in
  let ingress = Result.is_ok (N.Tx_view.bft_op_check ~at:(rules, height) ~bft_mode:true tx) in
  let block = Result.is_ok (C.Tx_envelope.check_balance ~rules ~chain_id ~epoch [tx]) in
  let advertised = Yojson.Safe.Util.to_bool (field "can_cipher_proof_migrate" reply) in
  Printf.printf "event = migration_route epoch = %d advertised = %b ingress = %b block = %b\n%!" epoch advertised ingress block;
  check "opening status differs from ordinary key switch acceptance" (advertised = ingress && ingress = block);
  let check_public amount flag =
    let decision = {clean with R.public_net = Some (Z.of_int amount)} in
    let item = {(entry decision) with A.address = addr} in
    let history = A.create ~chain_id ~snapshot_epoch:(epoch - 1) ~state_root:(String.make 64 'a')
      ~activation_epoch:epoch [item] |> unwrap in
    let request = {tx with encrypted_data = Some (Yojson.Safe.to_string (`Assoc [flag, `Bool true]))} in
    let signed = C.Tx_signature.sign signing request (Base64.encode_exn secret) in
    unwrap (C.Tx_signature.check signing signed);
    let ingress = N.Tx_view.bft_op_check ~at:(rules, height) ~bft_mode:true signed in
    let block = C.Tx_envelope.check_block_payments ~rules ~chain_id ~epoch [signed] in
    check "historical public operation unexpectedly admitted" (Result.is_error ingress && block = Error "private transfers not active");
    let result = V.pvac_migration_status ~bft_rules:(Some rules) ~keyed:(key = G.Active) ~addr ~cipher ~epoch
      ~math:(math = G.Active) ~owner_migration_mode ~cipher_mode ~proof_mode
      (M.status_of_classes M.Legacy_hfhe M.Missing) history in
    let record = field "migration_record" result and replay = field "legacy_public_replay" result in
    check "public history evidence was lost" (field "status" record = `String "ready"
      && field "audit_class" replay = `String "public_clean" && field "complete" replay = `Bool true
      && field "public_net" replay = `String (string_of_int amount));
    check "closed table advertised public history migration" (field "can_public_migrate" replay = `Bool false);
    Printf.printf "event = public_history_route epoch = %d recorded_raw = %d admitted = false advertised = false\n%!" epoch amount in
  check_public 17 "legacy_public_migration";
  check_public 0 "legacy_zero_reset"

let () =
  check_key_policy ();
  check_errors ();
  check_owner ();
  check_cipher ();
  check_recovery ();
  (match Array.to_list Sys.argv with
   | [_] -> check_stored_keys []
   | _ :: "--archived-keys" :: (_ :: _ as files) -> check_stored_keys files
   | [_; "--opening"; path; sha256] -> check_opening path sha256
   | _ -> invalid_arg "expected --opening packet sha256");
  check_entries ();
  Printf.printf "status = pass test = migration_status\n%!"