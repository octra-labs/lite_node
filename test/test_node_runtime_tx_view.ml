(* SPDX-License-Identifier: BSD-3-Clause *)
(* Copyright (c) 2023-2026 Octra Labs <dev@octra.org> *)

module Tx_view = Octra_node_runtime.Tx_view
module Preverify_cache = Octra_node_runtime.Preverify_cache
module Preverify_submit = Octra_node_runtime.Preverify_submit
module Peer_auth = Octra_core.Peer_auth
module Transaction = Octra_core.Transaction
module FheBalance = Octra_core.Crypto.FheBalance

let fail msg =
  failwith ("test_node_runtime_tx_view: " ^ msg)

let member name = function
  | `Assoc fields ->
    (match List.assoc_opt name fields with
     | Some value -> value
     | None -> fail ("missing field " ^ name))
  | _ -> fail "expected object"

let string_field name json =
  match member name json with
  | `String value -> value
  | _ -> fail ("expected string field " ^ name)

let int_field name json =
  match member name json with
  | `Int value -> value
  | _ -> fail ("expected int field " ^ name)

let bool_field name json =
  match member name json with
  | `Bool value -> value
  | _ -> fail ("expected bool field " ^ name)

let list_field name json =
  match member name json with
  | `List value -> value
  | _ -> fail ("expected list field " ^ name)

let sample_tx ?(amount = Z.of_int 1_000_000) ?(nonce = 7) ?(ou = Z.of_int 9) ?encrypted_data op_type =
  {
    Transaction.from = "octfrom";
    to_ = "octto";
    amount;
    nonce;
    ou;
    timestamp = 12.5;
    signature = "sig";
    public_key = None;
    message = Some "6869";
    encrypted_data;
    op_type;
  }

let test_keys () =
  let priv =
    match Mirage_crypto_ec.Ed25519.priv_of_octets (String.make 32 '\042') with
    | Ok value -> value
    | Error _ -> fail "invalid test key"
  in
  let pub = Mirage_crypto_ec.Ed25519.pub_of_priv priv in
  let priv_b64 = Base64.encode_exn (Mirage_crypto_ec.Ed25519.priv_to_octets priv) in
  let pub_b64 = Base64.encode_exn (Mirage_crypto_ec.Ed25519.pub_to_octets pub) in
  let addr = Octra_core.Crypto.Address.address_from_pubkey pub_b64 in
  (addr, priv_b64, pub_b64)

let signing = Octra_core.Tx_signature.Network "tx-view"

let signed_sample_tx ?(op = Transaction.Standard) () =
  let addr, priv_b64, pub_b64 = test_keys () in
  let unsigned =
    { (sample_tx op) with
      Transaction.from = addr;
      signature = "";
      public_key = Some pub_b64;
    }
  in
  (Octra_core.Tx_signature.sign signing unsigned priv_b64, pub_b64)

let test_public_burn () =
  let module S = Octra_core.Tx_signature in
  let module E = Octra_core.Epochlog in
  let from, key, pub = test_keys () in
  let tx = {(sample_tx ~ou:(Z.of_int 2000) Transaction.Burn) with from; to_ = from;
    message = None; public_key = Some pub} in
  let signed = S.sign signing tx key in
  if S.check signing signed <> Ok () || Result.is_ok (Tx_view.semantic_check signed) then
    fail "unassigned wallet burn";
  if Result.is_ok (S.check signing {signed with op_type = Transaction.Standard}) then
    fail "burn signature reused for transfer";
  let owner = Octra_core.Ledger.op01_burn_authority in
  let request = {signed with from = owner; to_ = owner} in
  if Tx_view.semantic_check request <> Ok () || Result.is_ok (S.check signing request) then
    fail "burn signer differs";
  let receipt = Octra_node_runtime.Consensus_epoch_apply_sender.fee_receipt ~epoch_id:12 request
    ~fee:(Z.of_int 1000) |> Yojson.Safe.from_string in
  if string_field "burned_raw" receipt <> "1000000" || string_field "fee_charged_raw" receipt <> "1000" then
    fail "burn receipt differs";
  let header = E.{empty_epoch_header with coins_burned = "1000000"; fees_burned = "200"} in
  if E.epoch_of_json (E.epoch_to_json header) <> Some header then fail "burn header differs";
  let old = E.epoch_to_json E.empty_epoch_header in
  if Yojson.Safe.Util.member "coins_burned" (Yojson.Safe.from_string old) <> `Null
    || E.epoch_of_json old <> Some E.empty_epoch_header then fail "old header changed"

let test_masking () =
  test_public_burn ();
  let stealth = sample_tx Transaction.StealthOp in
  let claim = sample_tx Transaction.ClaimOp in
  if Tx_view.display_from stealth <> "-" then fail "stealth from not masked";
  if Tx_view.display_to stealth <> "octto" then fail "stealth to should remain visible";
  if Tx_view.display_from claim <> "-" then fail "claim from not masked";
  if Tx_view.display_to claim <> "-" then fail "claim to not masked";
  let row =
    `Assoc [
      "op_type", `String "claim";
      "from", `String "alice";
      "to", `String "bob";
      "to_", `String "bob";
      "hash", `String "h";
    ]
  in
  let masked = Tx_view.mask_stealth_row row in
  if string_field "from" masked <> "-" then fail "row from not masked";
  if string_field "to" masked <> "-" then fail "row to not masked";
  if string_field "to_" masked <> "-" then fail "row to_ not masked";
  if string_field "hash" masked <> "h" then fail "row hash changed"

let test_tx_fields () =
  let tx = sample_tx Transaction.Standard in
  let fields = Tx_view.tx_fields ~decode_message:(fun s -> if s = "6869" then "hi" else s) tx in
  let json = `Assoc fields in
  if string_field "from" json <> "octfrom" then fail "from mismatch";
  if string_field "to" json <> "octto" then fail "to mismatch";
  if string_field "amount" json = "" then fail "amount empty";
  if string_field "amount_raw" json <> "1000000" then fail "amount raw mismatch";
  if string_field "message" json <> "hi" then fail "message mismatch"

let test_staging_error () =
  let cases = [
    "duplicate transaction", ("duplicate_transaction", "tx already in staging");
    "duplicate nonce", ("duplicate_transaction", "duplicate nonce");
    "duplicate nonce (fee rate bump < 10%)", ("duplicate_transaction", "duplicate nonce (fee rate bump < 10%)");
    "Duplicate Nonce (fee rate bump < 10%)", ("duplicate_transaction", "Duplicate Nonce (fee rate bump < 10%)");
    "duplicate non", ("internal_error", "duplicate non");
    "nonce too low (already used)", ("invalid_nonce", "nonce already used");
    "nonce too far ahead", ("nonce_too_far", "nonce too far ahead");
    "fee too low", ("fee_too_low", "fee too low");
    "staging full hard cap", ("staging_full", "staging full hard cap");
    "transaction too large", ("tx_too_large", "transaction too large");
    "unknown", ("internal_error", "unknown");
  ] in
  List.iter
    (fun (msg, expected) ->
      if Tx_view.staging_error msg <> expected then fail ("staging error mismatch: " ^ msg))
    cases

let test_status_json () =
  let fields = Tx_view.tx_fields ~decode_message:(fun s -> s) (sample_tx Transaction.Standard) in
  let pending = Tx_view.rpc_pending ~hash:"h1" ~fields in
  if string_field "status" pending <> "pending" then fail "rpc pending status mismatch";
  if string_field "tx_hash" pending <> "h1" then fail "rpc pending hash mismatch";
  let confirmed = Tx_view.rest_confirmed ~hash:"h2" ~epoch:9 ~tx_json:"{}" ~fields in
  if string_field "status" confirmed <> "confirmed" then fail "rest confirmed status mismatch";
  if int_field "epoch" confirmed <> 9 then fail "rest confirmed epoch mismatch";
  let rejected =
    Tx_view.rest_rejected
      ~hash:"h3"
      ~from_addr:"a"
      ~to_addr:"b"
      ~amount:"1"
      ~nonce:3
      ~err_type:"bad"
      ~reason:"reason"
      ~epoch:4
      ~rejected_at:5.0
  in
  if string_field "status" rejected <> "rejected" then fail "rejected status mismatch";
  if string_field "source" rejected <> "rejected_txs" then fail "rejected source mismatch";
  let dropped =
    Tx_view.rpc_dropped
      ~hash:"h4"
      ~reason:"drop"
      ~detail:"detail"
      ~dropped_at:1.0
      ~from_addr:"a"
      ~to_addr:"b"
      ~nonce:2
      ~ou:(Z.of_int 8)
      ~op_type:Transaction.Standard
  in
  if string_field "status" dropped <> "dropped" then fail "dropped status mismatch";
  if string_field "ou" dropped <> "8" then fail "dropped ou mismatch";
  let private_drop =
    Tx_view.rpc_dropped
      ~hash:"h5"
      ~reason:"drop"
      ~detail:"detail"
      ~dropped_at:1.0
      ~from_addr:"alice"
      ~to_addr:"bob"
      ~nonce:3
      ~ou:(Z.of_int 9)
      ~op_type:Transaction.ClaimOp
  in
  if string_field "from" private_drop <> "-" then fail "dropped claim from not masked";
  if string_field "to_" private_drop <> "-" then fail "dropped claim to not masked"

let test_submit_rpc_helpers () =
  let tx = sample_tx Transaction.Standard in
  let tx_json = Transaction.to_yojson tx in
  let decoded =
    match Tx_view.submit_params (`List [tx_json]) with
    | Ok value -> value
    | Error e -> fail ("submit params error " ^ e.Octra_core.Rpc.message)
  in
  if decoded.Transaction.nonce <> tx.Transaction.nonce then fail "submit decoded nonce";
  begin
    match Tx_view.submit_params (`List []) with
    | Error e when e.Octra_core.Rpc.code = -32602 -> ()
    | Error e -> fail (Printf.sprintf "submit missing code %d" e.Octra_core.Rpc.code)
    | Ok _ -> fail "submit accepted missing tx"
  end;
  let accepted = Tx_view.submit_accepted ~tx_hash:"h1" tx in
  if string_field "status" accepted <> "accepted" then fail "submit helper status";
  let actual_ou = string_field "ou_cost" accepted in
  let expected_ou = Z.to_string (Transaction.ou_cost tx) in
  if actual_ou <> expected_ou then
    fail (Printf.sprintf "submit helper ou actual %s expected %s" actual_ou expected_ou);
  let unsupported = Tx_view.submit_rpc_error "unsupported_operation" "blocked" in
  if unsupported.Octra_core.Rpc.code <> 116 then fail "submit unsupported code";
  let observer = Tx_view.submit_rpc_error "read_only_observer" "observer node is read-only" in
  if observer.Octra_core.Rpc.code <> 117 then fail "submit observer code";
  List.iter (fun reason ->
    let kind, detail = Tx_view.staging_error reason in
    let error = Tx_view.submit_rpc_error kind detail in
    let response = Octra_core.Rpc.response_json (Error_ (error, `Int 1)) in
    match response with
    | `Assoc fields ->
      begin match List.assoc "error" fields with
      | `Assoc fields when List.assoc "code" fields = `Int 106
                           && List.assoc "data" fields = `String detail -> ()
      | _ -> fail "duplicate RPC lost staging reason"
      end
    | _ -> fail "duplicate RPC response shape")
    ["duplicate transaction"; "duplicate nonce (fee rate bump < 10%)"];
  List.iter (fun kind ->
    let error = Tx_view.submit_rpc_error kind "capacity unavailable" in
    if error.Octra_core.Rpc.code <> 110 then fail "temporary verifier RPC code";
    match Octra_core.Rpc.response_json (Error_ (error, `Int 1)) with
    | `Assoc fields ->
      begin match Octra_node_runtime.Set_post.rpc_failure (List.assoc "error" fields) with
      | Retry _ -> ()
      | _ -> fail "temporary verifier RPC retry classification"
      end
    | _ -> fail "RPC error response shape")
    ["pre_verify_busy"; "pre_verify_unavailable"];
  let batch_params =
    match Tx_view.submit_batch_params (`List [`List [tx_json]]) with
    | Ok value -> value
    | Error e -> fail ("submit batch params error " ^ e.Octra_core.Rpc.message)
  in
  if List.length batch_params <> 1 then fail "submit batch params count";
  let batch_tx =
    match Tx_view.decode_submit_batch_tx tx_json with
    | Ok value -> value
    | Error e -> fail ("submit batch decode error " ^ e)
  in
  let batch_ok = Tx_view.submit_batch_row batch_tx (Ok "h2") in
  if string_field "status" batch_ok <> "accepted" then fail "submit batch row ok";
  let batch_bad = Tx_view.submit_batch_row batch_tx (Error ("bad", "rejected")) in
  if string_field "status" batch_bad <> "rejected" then fail "submit batch row reject";
  let batch_decode_bad = Tx_view.submit_batch_decode_error "invalid tx" in
  if string_field "status" batch_decode_bad <> "error" then fail "submit batch decode row"

let lookup_response hash lookup =
  match Tx_view.transaction_lookup_response ~decode_message:(fun s -> s) ~hash lookup with
  | Ok json -> json
  | Error e -> fail ("transaction lookup error " ^ e.Octra_core.Rpc.message)

let test_circle_tx_code () =
  let module Text = Octra_node_runtime.Text in
  let module Rest = Octra_node_runtime.Rest_view in
  let decode_message = Text.decode_message_if_hex in
  let code = Base64.encode_exn "private circle program bytes" in
  let payload privacy = Yojson.Safe.to_string (`Assoc [
    "privacy_class", `String privacy;
    "code_b64", `String code;
  ]) in
  let cases = List.concat_map (fun privacy ->
    let message = payload privacy in
    [message, privacy = "public";
     Text.raw_to_hex message, privacy = "public"])
    ["public"; "scoped"; "sealed"; "circle"; "unknown"]
    @ [
      {|{"code_b64":"private"}|}, false;
      {|{"privacy_class":null,"code_b64":"private"}|}, false;
      {|{"privacy_class":"public","privacy_class":"sealed","code_b64":"private"}|}, false;
      {|{"privacy_class":"sealed","privacy_class":"public","code_b64":"private"}|}, false;
      {|{"privacy_class":"public","privacy_class":"public","code_b64":"private"}|}, false;
      {|{"privacy_class":"sealed","code_b64":"private"|}, false;
      {|[{"privacy_class":"public","code_b64":"private"}]|}, false;
      {|{"privacy_class":"public","unused":(1,2),"code_b64":"public"}|}, false;
      String.make 20_000 '[' ^ "0" ^ String.make 20_000 ']', false;
    ] in
  List.iter (fun (message, visible) ->
    let tx = {(sample_tx Transaction.CircleDeploy) with message = Some message} in
    let original = Transaction.to_yojson tx |> Yojson.Safe.to_string in
    let hash = Transaction.hash tx in
    let expected = if visible then `String (decode_message message) else `Null in
    let fields = Tx_view.tx_fields ~decode_message tx in
    let check label json =
      if member "message" json <> expected then
        fail (label ^ " exposed circle code input = "
          ^ String.sub message 0 (min 96 (String.length message))) in
    check "fields" (`Assoc fields);
    List.iter (fun lookup ->
      let result = Result.get_ok (Tx_view.transaction_lookup_response
        ~decode_message ~hash lookup) in
      check "lookup" result)
      [Tx_view.Lookup_pending (Exact tx); Tx_view.Lookup_confirmed (19, original)];
    check "staging" (Tx_view.staging_row ~decode_message tx);
    let pending = Tx_view.rest_pending ~hash ~fields in
    check "REST pending" pending;
    check "REST pending parsed" (member "parsed_tx" pending);
    let confirmed = Tx_view.rest_confirmed ~hash ~epoch:19 ~tx_json:original ~fields in
    check "REST confirmed" confirmed;
    check "REST confirmed parsed" (member "parsed_tx" confirmed);
    let raw = if visible then `String original else `Null in
    if member "data" confirmed <> raw then fail "REST data exposed circle code";
    let listed = Rest.txs_response [19, hash, original] in
    let row = List.hd (list_field "transactions" listed) in
    if member "data" row <> raw then fail "REST list exposed circle code";
    let module Epoch = Octra_consensus.C_light_epoch in
    let epoch = Epoch.{chain_id = "circle-read-test"; epoch_id = 19L;
      tx_hashes = [hash]; start_txid = 0L; tx_count = 1;
      prev_epoch_index_root = String.make 64 '0'; epoch_index_root = String.make 64 '0'} in
    let epoch = {epoch with epoch_index_root = Epoch.computed_epoch_index_root epoch} in
    let proof = Epoch.{epoch; tx_hash = hash; index = 0} in
    if not (Epoch.tx_position_ok proof) then fail "circle inclusion proof control failed";
    let proof_view = Octra_node_runtime.Rpc_view.tx_inclusion_proof proof ~tx_json:original in
    let body = if visible then Transaction.to_yojson tx else `Null in
    if member "tx" proof_view <> body then fail "inclusion proof exposed circle code";
    if member "tx_hash" proof_view <> `String hash || member "index" proof_view <> `Int 0
      || member "epoch" proof_view <> Octra_node_runtime.Rpc_view.light_epoch epoch
      || member "proof_kind" proof_view <> `String "tx_inclusion" then
      fail "circle projection changed inclusion proof";
    if Transaction.hash tx <> hash || Transaction.to_yojson tx |> Yojson.Safe.to_string <> original then
      fail "circle read changed signed transaction") cases;
  let tx = {(sample_tx Transaction.CircleProgramUpdate) with
    message = Some (Yojson.Safe.to_string (`Assoc ["code_b64", `String code]))} in
  let fields = Tx_view.tx_fields ~decode_message tx in
  if member "message" (`Assoc fields) <> `Null then fail "circle update exposed code";
  let original = Transaction.to_yojson tx |> Yojson.Safe.to_string in
  let result = Tx_view.rest_confirmed ~hash:(Transaction.hash tx) ~epoch:20
    ~tx_json:original ~fields in
  if member "data" result <> `Null then fail "circle update REST data exposed code";
  if Octra_node_runtime.Rpc_view.tx_json_value original <> `Null then
    fail "circle update proof exposed code";
  let standard = sample_tx Transaction.Standard in
  let original = Transaction.to_yojson standard |> Yojson.Safe.to_string in
  let fields = Tx_view.tx_fields ~decode_message standard in
  let result = Tx_view.rest_confirmed ~hash:(Transaction.hash standard) ~epoch:21
    ~tx_json:original ~fields in
  if member "data" result <> `String original then fail "ordinary REST data changed";
  List.iter (fun fields ->
    let raw = Yojson.Safe.to_string (`Assoc fields) in
    if Octra_node_runtime.Rpc_view.public_tx_data raw <> `Null then
      fail "raw copy exposed circle code") [
    ["op_type", `String "deploy_circle"; "message", `String (payload "public");
     "message", `String (payload "sealed")];
    ["op_type", `String "standard"; "op_type", `String "deploy_circle";
     "message", `String (payload "public")];
    ["op_type", `String "deploy_circle"; "op_type", `String "standard";
     "message", `String (payload "sealed")];
    ["op_type", `String "deploy_circle"; "message", `Assoc ["code_b64", `String code]];
    ["op_type", `String "circle_program_update"; "message", `String (payload "public")];
  ]

let test_public_calls () =
  let module R = Octra_node_runtime.Rpc_view in
  let module Rest = Octra_node_runtime.Rest_view in
  let address, private_key, public_key = test_keys () in
  let message = {|{"method":"transfer","params":["octrecipient",123]}|} in
  List.iter (fun op ->
    List.iter (fun encoded ->
      let tx = {(sample_tx op) with from = address;
        public_key = Some public_key; message = Some encoded}
        |> fun tx -> Octra_core.Tx_signature.sign signing tx private_key in
      let raw = Yojson.Safe.to_string (Transaction.to_yojson tx) in
      let hash = Transaction.hash tx in
      let fields = Tx_view.tx_fields ~decode_message:Octra_node_runtime.Text.decode_message_if_hex tx in
      let check row =
        if member "message" row <> `String message then
          fail "public call message was hidden" in
      check (`Assoc fields);
      check (Tx_view.staging_row ~decode_message:Octra_node_runtime.Text.decode_message_if_hex tx);
      List.iter (fun lookup ->
        let row = Result.get_ok (Tx_view.transaction_lookup_response
          ~decode_message:Octra_node_runtime.Text.decode_message_if_hex ~hash lookup) in
        check row)
        [Tx_view.Lookup_pending (Exact tx); Tx_view.Lookup_confirmed (19, raw)];
      let confirmed = Tx_view.rest_confirmed ~hash ~epoch:19 ~tx_json:raw ~fields in
      check confirmed;
      check (member "parsed_tx" confirmed);
      if member "data" confirmed <> `String raw then
        fail "public signed transaction was hidden";
      let listed = Rest.txs_response [19, hash, raw] in
      let row = List.hd (list_field "transactions" listed) in
      if member "data" row <> `String raw then
        fail "public transaction list lost signed bytes";
      if R.public_tx_data raw <> `String raw
         || R.tx_json_value raw <> Transaction.to_yojson tx then
        fail "public proof body was hidden";
      match Transaction.parse_raw_json raw with
      | Some parsed when Transaction.hash parsed = hash
        && Octra_core.Tx_signature.verify signing parsed public_key -> ()
      | _ -> fail "public transaction hash could not be checked")
      [message; Octra_node_runtime.Text.raw_to_hex message])
    [Transaction.LegacyCall; Transaction.ProgramExec; Transaction.MultiExec;
     Transaction.LegacyDeploy; Transaction.ProgramDeploy]

let test_private_views () =
  let module R = Octra_node_runtime.Rpc_view in
  let secret = "private-payload-marker" in
  List.iter (fun op ->
    let tx = {(sample_tx op) with message = Some secret} in
    let raw = Yojson.Safe.to_string (Transaction.to_yojson tx) in
    let hash = Transaction.hash tx in
    let fields = Tx_view.tx_fields ~decode_message:Fun.id tx |> fun fields -> `Assoc fields in
    if member "message" fields <> `Null then fail "private fields exposed payload";
    if (op = Transaction.StealthOp || op = Transaction.ClaimOp)
       && member "nonce" fields <> `Null then fail "private fields exposed nonce";
    if R.public_tx_data raw <> `Null || R.tx_json_value raw <> `Null then
      fail "private raw transaction exposed payload";
    List.iter (fun lookup ->
      let row = Result.get_ok (Tx_view.transaction_lookup_response
        ~decode_message:Fun.id ~hash lookup) in
      if member "message" row <> `Null then fail "private lookup exposed payload")
      [Tx_view.Lookup_pending (Exact tx); Tx_view.Lookup_confirmed (19, raw)];
    if Transaction.hash tx <> hash
       || Yojson.Safe.to_string (Transaction.to_yojson tx) <> raw then
      fail "private projection changed signed bytes") [
    Transaction.CircleAssetPutEncrypted;
    Transaction.CircleSealedSlotPut;
    Transaction.CircleBalanceCellPut;
    Transaction.CircleRegisterCellPut;
    Transaction.CircleCall;
    Transaction.StealthOp;
    Transaction.ClaimOp;
  ];
  let module S = Octra_core.Tx_staging in
  let standard = sample_tx Transaction.Standard in
  let rows = [standard; sample_tx Transaction.StealthOp; sample_tx Transaction.ClaimOp] in
  let stats = S.stats_of ~sender:Tx_view.display_from rows in
  if fst (Hashtbl.find stats "-") <> 2
     || fst (Hashtbl.find stats "octfrom") <> 1
     || Hashtbl.length stats <> 2 then fail "public statistics exposed private senders";
  let old = S.stats_of [standard; standard] in
  let visible = S.stats_of ~sender:Tx_view.display_from [standard; standard] in
  if Hashtbl.find old "octfrom" <> Hashtbl.find visible "octfrom" then
    fail "ordinary statistics changed"

let test_transaction_lookup_response () =
  let tx = sample_tx Transaction.Standard in
  let selected =
    Tx_view.transaction_lookup
      ~pending:(Some (Exact tx))
      ~confirmed:(Some (9, "{}"))
      ~rejected:None
      ~dropped:None
  in
  begin
    match selected with
    | Tx_view.Lookup_pending (Exact selected_tx) when selected_tx.Transaction.nonce = tx.Transaction.nonce -> ()
    | _ -> fail "lookup precedence pending"
  end;
  let pending = lookup_response "h1" (Tx_view.Lookup_pending (Exact tx)) in
  if string_field "status" pending <> "pending" then fail "lookup pending status";
  if string_field "tx_hash" pending <> "h1" then fail "lookup pending hash";
  let tx_json = Yojson.Safe.to_string (Transaction.to_yojson tx) in
  let confirmed = lookup_response "h2" (Tx_view.Lookup_confirmed (9, tx_json)) in
  if string_field "status" confirmed <> "confirmed" then fail "lookup confirmed status";
  if int_field "epoch" confirmed <> 9 then fail "lookup confirmed epoch";
  let rejected =
    lookup_response "h3" (Tx_view.Lookup_rejected Tx_view.{
      rejected_from = "octfrom";
      rejected_to = "octto";
      rejected_amount = "1";
      rejected_nonce = 4;
      rejected_type = "bad";
      rejected_reason = "reason";
      rejected_epoch = 5;
      rejected_at = 6.0;
    })
  in
  if string_field "status" rejected <> "rejected" then fail "lookup rejected status";
  if string_field "source" rejected <> "rejected_txs" then fail "lookup rejected source";
  let dropped =
    lookup_response "h4" (Tx_view.Lookup_dropped Tx_view.{
      dropped_reason = "drop";
      dropped_detail = "detail";
      dropped_at = 1.0;
      dropped_from = "octfrom";
      dropped_to = "octto";
      dropped_nonce = 7;
      dropped_ou = Z.of_int 8;
      dropped_op = Transaction.Standard;
    })
  in
  if string_field "status" dropped <> "dropped" then fail "lookup dropped status";
  if string_field "ou" dropped <> "8" then fail "lookup dropped ou";
  begin
    match Tx_view.transaction_lookup_response ~decode_message:(fun s -> s) ~hash:"h5" Tx_view.Lookup_missing with
    | Error e when e.Octra_core.Rpc.code = 112 -> ()
    | Error e -> fail (Printf.sprintf "lookup missing code %d" e.Octra_core.Rpc.code)
    | Ok _ -> fail "lookup missing accepted"
  end

let test_staging_json () =
  let tx = sample_tx Transaction.EncryptOp in
  let row = Tx_view.staging_row ~decode_message:(fun s -> if s = "6869" then "hi" else s) tx in
  if string_field "stage_status" row <> "awaiting_epoch" then fail "staging status mismatch";
  if string_field "priority" row = "" then fail "priority empty";
  if string_field "message" row <> "hi" then fail "staging message mismatch";
  if bool_field "has_encrypted_data" row then fail "unexpected encrypted data marker";
  let response = Tx_view.staging_response ~decode_message:(fun s -> s) [tx] in
  if int_field "count" response <> 1 then fail "staging response count mismatch";
  if List.length (list_field "staged_transactions" response) <> 1 then fail "staging list mismatch"

let test_staging_submit_effects () =
  let tx_hash = String.make 64 'a' in
  let effects =
    Tx_view.staging_submit_effects
      ~relay:true
      ~peer_count:2
      ~total_txs:3
      ~total_ou:(Z.of_int 10)
      ~max_ou:(Z.of_int 7)
      ~tx_hash
  in
  if effects.Tx_view.total_txs <> 3 then fail "staging effects total";
  if not (Z.equal effects.total_ou (Z.of_int 10)) then fail "staging effects ou";
  if not (Z.equal effects.max_ou (Z.of_int 7)) then fail "staging effects max ou";
  begin
    match effects.relay_payload with
    | Some payload when String.length payload > 0 -> ()
    | _ -> fail "staging effects relay payload missing"
  end;
  let no_peer =
    Tx_view.staging_submit_effects
      ~relay:true
      ~peer_count:0
      ~total_txs:0
      ~total_ou:Z.zero
      ~max_ou:Z.zero
      ~tx_hash
  in
  if no_peer.Tx_view.relay_payload <> None then fail "staging effects no-peer relay";
  let no_relay =
    Tx_view.staging_submit_effects
      ~relay:false
      ~peer_count:2
      ~total_txs:0
      ~total_ou:Z.zero
      ~max_ou:Z.zero
      ~tx_hash
  in
  if no_relay.Tx_view.relay_payload <> None then fail "staging effects relay disabled"

let expect_ok name = function
  | Ok () -> ()
  | Error e -> fail (name ^ " rejected: " ^ e)

let expect_error name expected = function
  | Error e when e = expected -> ()
  | Error e -> fail (name ^ " error mismatch: " ^ e)
  | Ok () -> fail (name ^ " accepted")

let expect_payload_ok name = function
  | Ok () -> ()
  | Error (kind, reason) -> fail (name ^ " rejected: " ^ kind ^ " " ^ reason)

let expect_payload_error name expected = function
  | Error e when e = expected -> ()
  | Error (kind, reason) -> fail (name ^ " error mismatch: " ^ kind ^ " " ^ reason)
  | Ok () -> fail (name ^ " accepted")

let route_from = "octBnxVM2DQxLH93H3xBxAVRjHpyrTcM87FMnEFZ5t8RaXr"
let route_to = "oct7xCozDD9JEsbeVpo5C7HXp2BJbKqfmNUHmDDCCTtWcGb"

let route_tx ?(from_addr = route_from) ?(to_addr = route_to) op_type =
  { (sample_tx op_type) with
    Transaction.from = from_addr;
    to_ = to_addr;
  }

let test_route_check () =
  expect_payload_ok "standard route address"
    (Tx_view.address_route_check (route_tx Transaction.Standard));
  expect_payload_ok "stealth sentinel route"
    (Tx_view.address_route_check (route_tx ~to_addr:"stealth" Transaction.StealthOp));
  expect_payload_ok "multi exec sentinel route"
    (Tx_view.address_route_check (route_tx ~to_addr:"multi_exec" Transaction.MultiExec));
  expect_payload_error "invalid route address"
    ("invalid_address", "malformed sender or recipient address")
    (Tx_view.address_route_check (route_tx ~to_addr:"bad" Transaction.Standard));
  expect_payload_error "truncated route address"
    ("invalid_address", "malformed sender or recipient address")
    (Tx_view.address_route_check
       (route_tx
          ~to_addr:(String.sub route_to 0 (String.length route_to - 1))
          Transaction.Standard));
  expect_payload_error "extended route address"
    ("invalid_address", "malformed sender or recipient address")
    (Tx_view.address_route_check
       (route_tx ~to_addr:(route_to ^ "1") Transaction.Standard));
  expect_payload_error "bad stealth recipient"
    ("invalid_address", "malformed sender or recipient address")
    (Tx_view.address_route_check (route_tx Transaction.StealthOp));
  expect_payload_ok "standard non-self"
    (Tx_view.self_route_check (route_tx Transaction.Standard));
  expect_payload_error "standard self"
    ("self_transfer", "sender and recipient are the same")
    (Tx_view.self_route_check (route_tx ~to_addr:route_from Transaction.Standard));
  expect_payload_error "encrypt non-self"
    ("self_only_operation", "encrypt operation must target sender")
    (Tx_view.self_route_check (route_tx Transaction.EncryptOp));
  expect_payload_ok "encrypt self"
    (Tx_view.self_route_check (route_tx ~to_addr:route_from Transaction.EncryptOp));
  expect_payload_error "private self"
    ("self_transfer", "private transfer must target different address")
    (Tx_view.self_route_check (route_tx ~to_addr:route_from Transaction.PrivateOp));
  expect_payload_error "claim non-self"
    ("self_only_operation", "claim operation must target sender")
    (Tx_view.self_route_check (route_tx Transaction.ClaimOp));
  expect_payload_error "op01 burn non-self"
    ("self_only_operation", "op01_burn must target sender (self-tx)")
    (Tx_view.self_route_check (route_tx Transaction.Op01Burn))

let test_check_semantics () =
  if not (Tx_view.requires_heavy_preverify (sample_tx Transaction.StealthOp)) then
    fail "stealth not classified heavy";
  if not (Tx_view.requires_heavy_preverify (sample_tx Transaction.EncryptOp)) then
    fail "encrypt not classified heavy";
  if Tx_view.requires_heavy_preverify (sample_tx Transaction.Standard) then
    fail "standard classified heavy";
  let low_stealth = sample_tx Transaction.StealthOp in
  let high_encrypt = sample_tx ~ou:(Z.of_int 100) Transaction.EncryptOp in
  let low_standard = sample_tx Transaction.Standard in
  let victims =
    Tx_view.low_fee_heavy_hashes
      ~min_ou:(Z.of_int 100)
      [low_stealth; high_encrypt; low_standard]
  in
  if victims <> [Transaction.hash low_stealth] then
    fail "low fee heavy sweep mismatch";
  expect_error "heavy low fee"
    "fee too low: stealth requires ou >= 100, got 9"
    (Tx_view.intake_fee_check ~min_ou:(Z.of_int 100) (sample_tx Transaction.StealthOp));
  expect_ok "heavy sufficient fee"
    (Tx_view.intake_fee_check ~min_ou:(Z.of_int 9) (sample_tx Transaction.StealthOp));
  expect_ok "standard fee bypass"
    (Tx_view.intake_fee_check ~min_ou:(Z.of_int 100) (sample_tx Transaction.Standard));
  expect_error "negative amount"
    "amount must not be negative"
    (Tx_view.semantic_check (sample_tx ~amount:(Z.of_int (-1)) Transaction.ProgramExec));
  expect_error "negative ou"
    "ou must not be negative"
    (Tx_view.semantic_check (sample_tx ~ou:(Z.of_int (-1)) Transaction.Standard));
  expect_error "standard zero"
    "amount must be positive"
    (Tx_view.semantic_check (sample_tx ~amount:Z.zero Transaction.Standard));
  expect_error "zero-only op amount"
    "amount must be zero for this operation"
    (Tx_view.semantic_check (sample_tx Transaction.LegacyDeploy));
  expect_ok "program exec payable"
    (Tx_view.semantic_check (sample_tx Transaction.ProgramExec));
  expect_error "multi exec amount"
    "amount must be zero for multi_exec"
    (Tx_view.semantic_check (sample_tx Transaction.MultiExec));
  expect_error "encrypt zero"
    "amount must be positive"
    (Tx_view.semantic_check (sample_tx ~amount:Z.zero Transaction.EncryptOp));
  expect_error "stealth amount"
    "amount must be zero for stealth transfer"
    (Tx_view.semantic_check (sample_tx Transaction.StealthOp));
  expect_error "key switch amount"
    "amount must be zero for key_switch"
    (Tx_view.semantic_check (sample_tx Transaction.KeySwitch));
  expect_error "op01 burn zero"
    "amount must be positive for op01_burn"
    (Tx_view.semantic_check (sample_tx ~amount:Z.zero Transaction.Op01Burn));
  expect_ok "staging submit ok"
    (Tx_view.staging_submit_check
       ~min_ou:(Z.of_int 100)
       ~min_relay_fee:(Z.of_int 9)
       (sample_tx ~ou:(Z.of_int 1_000) Transaction.Standard));
  expect_error "staging heavy fee"
    "fee too low: stealth requires ou >= 100, got 9"
    (Tx_view.staging_submit_check
       ~min_ou:(Z.of_int 100)
       ~min_relay_fee:(Z.of_int 9)
       (sample_tx Transaction.StealthOp));
  expect_error "staging min relay"
    "fee too low (min: 1000)"
    (Tx_view.staging_submit_check
       ~min_ou:(Z.of_int 100)
       ~min_relay_fee:(Z.of_int 10)
       (sample_tx Transaction.Standard));
  let program =
    sample_tx
      ~amount:Z.zero
      ~ou:(Z.of_int 200_000)
      ~encrypted_data:(String.make 4_096 'x')
      Transaction.ProgramDeploy
  in
  expect_error "staging Program fee floor"
    "fee too low (min: 204000)"
    (Tx_view.staging_submit_check
       ~min_ou:Z.one
       ~min_relay_fee:Z.one
       program);
  expect_ok "staging Program fee floor accepted"
    (Tx_view.staging_submit_check
       ~min_ou:Z.one
       ~min_relay_fee:Z.one
       { program with Transaction.ou = Z.of_int 204_000 });
  expect_error "staging semantic"
    "amount must not be negative"
    (Tx_view.staging_submit_check
       ~min_ou:(Z.of_int 100)
       ~min_relay_fee:(Z.of_int 9)
       (sample_tx ~amount:(Z.of_int (-1)) Transaction.ProgramExec))

let test_staging_remove_auth () =
  let sender, priv_b64, pub_b64 = test_keys () in
  let tx_hash = "445566778899aabbccddeeff00112233445566778899aabbccddeeff00112233" in
  let msg = Tx_view.staging_remove_message tx_hash in
  let signature_b64 = Peer_auth.sign msg priv_b64 in
  let req =
    match Tx_view.staging_remove_params (`List [
      `String tx_hash;
      `String signature_b64;
      `String pub_b64;
    ]) with
    | Ok value -> value
    | Error e -> fail ("valid staging remove params rejected: " ^ e.Octra_core.Rpc.message)
  in
  if req.Tx_view.staging_remove_hash <> tx_hash then fail "staging remove hash mismatch";
  if req.Tx_view.staging_remove_signature_b64 <> signature_b64 then
    fail "staging remove signature mismatch";
  if req.Tx_view.staging_remove_pubkey_b64 <> pub_b64 then
    fail "staging remove pubkey mismatch";
  begin
    match Tx_view.staging_remove_params (`List []) with
    | Error e when e.Octra_core.Rpc.code = -32602 -> ()
    | Error e -> fail (Printf.sprintf "staging remove missing code %d" e.Octra_core.Rpc.code)
    | Ok _ -> fail "staging remove accepted missing hash"
  end;
  begin
    match Tx_view.staging_remove_auth
            ~sender
            ~tx_hash
            ~signature_b64
            ~pubkey_b64:pub_b64 with
    | Ok () -> ()
    | Error e -> fail ("valid staging remove auth rejected: " ^ e)
  end;
  begin
    match Tx_view.staging_remove_auth
            ~sender
            ~tx_hash
            ~signature_b64:(Peer_auth.sign (msg ^ ":other") priv_b64)
            ~pubkey_b64:pub_b64 with
    | Error "signature verification failed" -> ()
    | Error e -> fail ("wrong signature error changed: " ^ e)
    | Ok () -> fail "wrong staging remove signature accepted"
  end;
  begin
    match Tx_view.staging_remove_auth
            ~sender:"oct11111111111111111111111111111111111111111111"
            ~tx_hash
            ~signature_b64
            ~pubkey_b64:pub_b64 with
    | Error "pubkey does not match tx sender" -> ()
    | Error e -> fail ("wrong sender error changed: " ^ e)
    | Ok () -> fail "wrong staging remove sender accepted"
  end;
  begin
    match Tx_view.staging_remove_request_auth ~sender req with
    | Ok () -> ()
    | Error e -> fail ("valid staging remove request rejected: " ^ e)
  end

let test_pubkey_registration_auth () =
  let addr, priv_b64, pub_b64 = test_keys () in
  let msg = Tx_view.public_key_registration_message addr in
  let signature_b64 = Peer_auth.sign msg priv_b64 in
  begin
    match Tx_view.public_key_registration_auth
            ~addr
            ~pubkey_b64:pub_b64
            ~signature_b64 with
    | Ok () -> ()
    | Error e -> fail ("valid public key registration rejected: " ^ e)
  end;
  begin
    match Tx_view.public_key_registration_auth
            ~addr
            ~pubkey_b64:pub_b64
            ~signature_b64:(Peer_auth.sign (msg ^ ":bad") priv_b64) with
    | Error "signature verification failed" -> ()
    | Error e -> fail ("wrong registration signature error changed: " ^ e)
    | Ok () -> fail "wrong registration signature accepted"
  end;
  begin
    match Tx_view.public_key_registration_auth
            ~addr:"oct11111111111111111111111111111111111111111111"
            ~pubkey_b64:pub_b64
            ~signature_b64 with
    | Error "public key does not match address" -> ()
    | Error e -> fail ("wrong registration address error changed: " ^ e)
    | Ok () -> fail "wrong registration address accepted"
  end;
  begin
    match Tx_view.public_key_registration_auth
            ~addr
            ~pubkey_b64:"bad"
            ~signature_b64 with
    | Error "invalid key or signature length" -> ()
    | Error e -> fail ("bad registration length error changed: " ^ e)
    | Ok () -> fail "bad registration length accepted"
  end

let test_encrypted_balance_auth () =
  let addr, priv_b64, pub_b64 = test_keys () in
  let msg = Tx_view.encrypted_balance_message addr in
  let signature_b64 = Peer_auth.sign msg priv_b64 in
  let params = `List [`String addr; `String signature_b64; `String pub_b64] in
  begin
    match Tx_view.encrypted_balance_auth params ~addr with
    | Ok () -> ()
    | Error _ -> fail "valid encrypted balance auth rejected"
  end;
  begin
    match Tx_view.encrypted_balance_auth (`List [`String addr]) ~addr with
    | Error (Tx_view.Rpc_malformed "encryptedBalance requires [address, signature, pubkey]") -> ()
    | Error _ -> fail "encrypted balance missing args error changed"
    | Ok () -> fail "encrypted balance missing args accepted"
  end;
  begin
    let wrong_params =
      `List [`String addr; `String (Peer_auth.sign (msg ^ ":bad") priv_b64); `String pub_b64] in
    match Tx_view.encrypted_balance_auth wrong_params ~addr with
    | Error (Tx_view.Rpc_auth_error "signature verification failed") -> ()
    | Error _ -> fail "encrypted balance wrong signature error changed"
    | Ok () -> fail "encrypted balance wrong signature accepted"
  end;
  begin
    match Tx_view.encrypted_balance_auth params ~addr:"oct11111111111111111111111111111111111111111111" with
    | Error (Tx_view.Rpc_auth_error "pubkey does not match address") -> ()
    | Error _ -> fail "encrypted balance wrong address error changed"
    | Ok () -> fail "encrypted balance wrong address accepted"
  end

let test_standard_fields () =
  let fields =
    Tx_view.standard_fields
      ~decode_message:(fun s -> if s = "6869" then "hi" else s)
      ~from_addr:"fa"
      ~to_addr:"ta"
      ~amount_raw:"1000000"
      ~nonce:5
      ~ou:"7"
      ~timestamp:8.0
      ~message:(Some "6869")
  in
  let json = `Assoc fields in
  if string_field "op_type" json <> "standard" then fail "standard op mismatch";
  if string_field "from" json <> "fa" then fail "standard from mismatch";
  if string_field "amount_raw" json <> "1000000" then fail "standard amount mismatch";
  if string_field "message" json <> "hi" then fail "standard message mismatch"

let test_encrypted_payload_check () =
  if Tx_view.encrypted_payload_ok (sample_tx Transaction.EncryptOp) then
    fail "encrypt without payload admitted";
  if Tx_view.encrypted_payload_ok (sample_tx ~encrypted_data:"{}" Transaction.EncryptOp) then
    fail "malformed encrypt admitted";
  if Tx_view.encrypted_payload_ok (sample_tx Transaction.KeySwitch) then
    fail "key switch without payload admitted";
  if Tx_view.encrypted_payload_ok (sample_tx ~encrypted_data:"{}" Transaction.KeySwitch) then
    fail "malformed key switch admitted";
  if not (Tx_view.encrypted_payload_ok (sample_tx Transaction.PrivateOp)) then
    fail "disabled private op changed";
  if not (Tx_view.encrypted_payload_ok (sample_tx Transaction.RecryptOp)) then
    fail "disabled recrypt op changed";
  if not (Tx_view.encrypted_payload_ok (sample_tx Transaction.Standard)) then
    fail "standard tx rejected"

let test_call_params_check () =
  let harmless =
    { (sample_tx Transaction.ProgramExec) with
      Transaction.message = Some "[\"hello\",\"2 < 3\"]";
    }
  in
  if not (Tx_view.call_params_ok harmless) then fail "harmless program params rejected";
  let malicious =
    { (sample_tx Transaction.ProgramExec) with
      Transaction.message = Some "[\"<script>alert(1)</script>\"]";
    }
  in
  if Tx_view.call_params_ok malicious then fail "malicious program params admitted";
  let nested =
    { (sample_tx Transaction.CircleCall) with
      Transaction.message = Some "[{\"value\":\"<script>\"}]";
    }
  in
  if not (Tx_view.call_params_ok nested) then fail "legacy nested params behavior changed";
  let malformed =
    { (sample_tx Transaction.MultiExec) with
      Transaction.message = Some "[";
    }
  in
  if not (Tx_view.call_params_ok malformed) then fail "malformed params behavior changed";
  let standard =
    { (sample_tx Transaction.Standard) with
      Transaction.message = Some "[\"<script>\"]";
    }
  in
  if not (Tx_view.call_params_ok standard) then fail "standard params behavior changed"

let payload_limits = Tx_view.{
  encrypted_data_len = 5;
  message_len = 4;
  message_zkp_len = 8;
  message_validator_len = 10;
  message_program_len = 100;
}

let test_payload_check () =
  expect_payload_ok "standard payload"
    (Lwt_main.run (Tx_view.payload_check ~limits:payload_limits (sample_tx Transaction.Standard)));
  let message_too_large =
    { (sample_tx Transaction.Standard) with
      Transaction.message = Some "12345";
    }
  in
  expect_payload_error "message too large"
    ("malformed_transaction", "encrypted_data or message exceeds size limit")
    (Lwt_main.run (Tx_view.payload_check ~limits:payload_limits message_too_large));
  expect_payload_error "encrypted data too large"
    ("malformed_transaction", "encrypted_data or message exceeds size limit")
    (Lwt_main.run (Tx_view.payload_check
       ~limits:payload_limits
       (sample_tx ~encrypted_data:"123456" Transaction.Standard)));
  expect_payload_error "encrypt missing payload"
    ("malformed_transaction", "malformed or oversized encrypted_data")
    (Lwt_main.run (Tx_view.payload_check ~limits:payload_limits (sample_tx Transaction.EncryptOp)));
  let malicious =
    { (sample_tx Transaction.ProgramExec) with
      Transaction.message = Some "[\"<script>alert(1)</script>\"]";
    }
  in
  expect_payload_error "program params html"
    ("malformed_transaction", "contract call params contain invalid characters")
    (Lwt_main.run (Tx_view.payload_check ~limits:payload_limits malicious))

let test_payload_queue () =
  let module Memory = Octra_core.Compute_memory in
  let module Pool = Octra_core.Proof_pool in
  let limits = Tx_view.payload_limits in
  let malformed = Error ("malformed_transaction", "malformed or oversized encrypted_data") in
  let busy = Error ("pre_verify_busy", "payload parse queue is full") in
  let values = List.map (sample_tx ~encrypted_data:"{}")
    Transaction.[EncryptOp; DecryptOp; StealthOp; ClaimOp; KeySwitch] in
  let check tx = Tx_view.payload_check ~limits tx in
  let initial = Memory.stats Memory.shared in
  let quota = Memory.limit_of_getenv Sys.getenv_opt / 4 in
  let ticket = Memory.reserve Memory.shared ~speculative:true quota |> Option.get in
  Fun.protect ~finally:(fun () -> Memory.release ticket) (fun () ->
    List.iter (fun tx ->
      if Lwt_main.run (check tx) <> busy then fail "payload bypassed memory reservation") values;
    if Lwt_main.run (check (sample_tx Transaction.EncryptOp)) <> malformed then
      fail "missing payload classification changed";
    expect_payload_error "wire limit before queue"
      ("malformed_transaction", "encrypted_data or message exceeds size limit")
      (Lwt_main.run (Tx_view.payload_check ~limits:payload_limits
        (sample_tx ~encrypted_data:"123456" Transaction.KeySwitch))));
  let large = sample_tx ~encrypted_data:(String.make 1_000_000 'x') Transaction.KeySwitch in
  if Option.get (Tx_view.payload_parse_bytes large) < 3 * 32 * 1024 * 1024 then
    fail "parse reservation omitted decompression space";
  let mutex = Mutex.create () and condition = Condition.create () in
  let released = ref false in
  let block () =
    Mutex.lock mutex;
    while not !released do Condition.wait condition mutex done;
    Mutex.unlock mutex in
  let blockers = List.init Pool.capacity (fun _ ->
    Pool.try_run ~priority:Pool.Required ~bytes:0 block) in
  Lwt_main.run (Lwt.finalize (fun () ->
    let open Lwt.Syntax in
    let pending = List.init Octra_core.Resource_lanes.preverify_speculative_queue_limit
      (fun _ -> Pool.try_run ~priority:Pool.Speculative ~bytes:0 (fun () -> ())) in
    let* () = Lwt_list.iter_s (fun tx ->
      let* result = check tx in
      if result <> busy then fail "payload bypassed speculative capacity";
      Lwt.return_unit) values in
    List.iter Lwt.cancel pending;
    let before = Memory.stats Memory.shared in
    let tx = List.hd values in
    let completed = ref false in
    let job = Lwt.map (fun _ -> completed := true) (check tx) in
    if not (Lwt.is_sleeping job) then fail "payload did not wait for worker";
    let reserved = (Memory.stats Memory.shared).bytes - before.bytes in
    if reserved <> Option.get (Tx_view.payload_parse_bytes tx) then
      fail "queued payload reservation differs";
    Lwt.cancel job;
    if Lwt.state job <> Lwt.Fail Lwt.Canceled then fail "payload cancellation swallowed";
    if !completed || Memory.stats Memory.shared <> before then
      fail "cancelled payload retained work or bytes";
    Lwt.return_unit)
    (fun () ->
      Mutex.lock mutex;
      released := true;
      Condition.broadcast condition;
      Mutex.unlock mutex;
      Lwt_list.iter_s (fun job -> Lwt.map (fun _ -> ()) job) blockers));
  List.iter (fun tx ->
    if Lwt_main.run (check tx) <> malformed then fail "malformed payload outcome changed") values;
  if Memory.stats Memory.shared <> initial then fail "payload queue leaked reservation"

let test_payload_progress () =
  let module Memory = Octra_core.Compute_memory in
  let module Registry = Octra_core.Pvac_registry in
  let raw, image_bytes =
    let key, _ = Pvac_ffi.keygen_from_seed (Pvac_ffi.default_params ()) (Bytes.make 32 '\047') in
    let raw = Pvac_ffi.serialize_pubkey key |> Bytes.to_string in
    raw, Pvac_ffi.pubkey_image_size key in
  if String.length raw < 1_000_000 || image_bytes < 8 * 1024 * 1024 then
    fail "seeded key wire or vector size is too small";
  let durations = List.init 3 (fun _ ->
    Gc.full_major ();
    let started = Unix.gettimeofday () in
    let key = match Registry.load_pubkey raw with
      | Ok key -> key
      | Error reason -> fail ("seeded key parse refused: " ^ reason) in
    let elapsed = Unix.gettimeofday () -. started in
    if Pvac_ffi.pubkey_image_size key <> image_bytes then fail "seeded key image changed";
    elapsed) in
  let native_seconds = List.fold_left min infinity durations in
  if not (Float.is_finite native_seconds) || native_seconds < 0.008 then
    fail (Printf.sprintf "native parse window too short for heartbeat demonstration: %.3fms"
      (native_seconds *. 1000.));
  let body = Yojson.Safe.to_string (`Assoc [
    "new_pubkey", `String (Base64.encode_exn raw);
    "aes_kat", `String (Registry.expected_kat ());
  ]) in
  let tx = sample_tx ~amount:Z.zero ~encrypted_data:body Transaction.KeySwitch in
  expect_payload_ok "seeded key wire size"
    (Tx_view.payload_size_check ~limits:Tx_view.payload_limits tx);
  let bytes = Option.get (Tx_view.payload_parse_bytes tx) in
  let idle = Memory.stats Memory.shared in
  if idle.jobs <> 0 then fail "native parse test requires an idle compute pool";
  let charged () =
    let usage = Memory.stats Memory.shared in
    usage.jobs = idle.jobs + 1 && usage.bytes = idle.bytes + bytes
    && usage.speculative = idle.speculative + bytes in
  let rec settle deadline =
    let open Lwt.Syntax in
    if Memory.stats Memory.shared = idle then Lwt.return_unit
    else if Unix.gettimeofday () >= deadline then
      Lwt.fail_with "native parse completion did not release reservation"
    else let* () = Lwt_unix.sleep 0.001 in settle deadline in
  Printf.printf "event = payload_parse_key wire = %d image = %d reserved = %d native_ms = %.3f\n%!"
    (String.length body) image_bytes bytes (native_seconds *. 1000.);
  List.iter (fun cancel ->
    Gc.full_major ();
    Lwt_main.run (let open Lwt.Syntax in
      let pulses = ref 0 and completed = ref false in
      let started = Unix.gettimeofday () in
      let previous = ref started and max_gap = ref 0. in
      let tick () =
        let now = Unix.gettimeofday () in
        max_gap := max !max_gap (now -. !previous);
        previous := now in
      let rec heartbeat () =
        let* () = Lwt_unix.sleep 0.001 in
        tick ();
        if charged () then incr pulses;
        heartbeat () in
      let timer = heartbeat () in
      let active = ref None in
      Lwt.finalize (fun () -> Lwt_unix.with_timeout 20. (fun () ->
        let work = Tx_view.payload_check ~limits:Tx_view.payload_limits tx in
        active := Some work;
        let launch_seconds = Unix.gettimeofday () -. started in
        tick ();
        Lwt.on_success work (fun _ -> completed := true);
        if launch_seconds >= native_seconds *. 0.75 then
          fail (Printf.sprintf "native payload parse blocked before returning its promise: %.3fms native = %.3fms"
            (launch_seconds *. 1000.) (native_seconds *. 1000.));
        let* () = if cancel then begin
          let* () = Lwt_unix.sleep (native_seconds /. 4.) in
          if not (Lwt.is_sleeping work && charged ()) || !pulses < 2 then
            fail "running native cancellation had no charged heartbeat window";
          let held = Memory.stats Memory.shared in
          Lwt.cancel work;
          if Lwt.state work <> Lwt.Fail Lwt.Canceled then fail "running native parse swallowed cancellation";
          if Memory.stats Memory.shared <> held then fail "running native cancellation released bytes early";
          let* () = settle (Unix.gettimeofday () +. 20.) in
          let* () = Lwt.pause () in
          if !completed then fail "cancelled native parse resumed its consumer";
          Lwt.return_unit
        end else begin
          let* result = work in
          expect_payload_ok "valid native queued parse" result;
          Lwt.return_unit
        end in
        tick ();
        let elapsed = Unix.gettimeofday () -. started in
        Printf.printf "event = payload_parse_progress cancel = %b pulses = %d launch_ms = %.3f max_gap_ms = %.3f elapsed_ms = %.3f\n%!"
          cancel !pulses (launch_seconds *. 1000.) (!max_gap *. 1000.) (elapsed *. 1000.);
        if !pulses < 2 then fail "valid native parse did not interleave charged heartbeats";
        if !max_gap >= native_seconds *. 0.75 then fail "native payload parse blocked the heartbeat";
        if Memory.stats Memory.shared <> idle then fail "completed native parse retained bytes";
        Lwt.return_unit))
        (fun () ->
          Lwt.cancel timer;
          Option.iter Lwt.cancel !active;
          settle (Unix.gettimeofday () +. 20.))))
    [false; false; false; true; true]

let test_deep_message () =
  let deep = String.make 250_000 '[' ^ "0" ^ String.make 250_000 ']' in
  List.iter (fun op ->
    let tx = { (sample_tx op) with Transaction.message = Some deep } in
    if not (Tx_view.call_params_ok tx) then fail "deep message refused";
    if op <> Transaction.ProgramDeploy then
      expect_payload_ok "deep message"
        (Lwt_main.run (Tx_view.payload_check ~limits:{ payload_limits with
          message_program_len = 10_000_000 } tx)))
    [Transaction.LegacyCall; Transaction.ProgramExec; Transaction.MultiExec;
     Transaction.LegacyDeploy; Transaction.ProgramDeploy; Transaction.CircleCall]

let pre_route_ok tx =
  Tx_view.pre_route_check
    ~now:12.5
    ~max_timestamp_drift:1.0
    ~observer_rpc_mode:false
    ~bft_mode:false
    tx

let test_pre_route_check () =
  expect_payload_ok "pre route standard"
    (pre_route_ok (sample_tx Transaction.Standard));
  expect_payload_error "pre route timestamp"
    ("malformed_transaction", "timestamp drift 8s exceeds 1s limit")
    (Tx_view.pre_route_check
       ~now:20.5
       ~max_timestamp_drift:1.0
       ~observer_rpc_mode:false
       ~bft_mode:false
       (sample_tx Transaction.Standard));
  expect_payload_error "pre route observer"
    ("read_only_observer", "observer node is read-only")
    (Tx_view.pre_route_check
       ~now:12.5
       ~max_timestamp_drift:1.0
       ~observer_rpc_mode:true
       ~bft_mode:false
       (sample_tx Transaction.Standard));
  expect_payload_error "pre route bft op"
    ("unsupported_operation", Transaction.bft_reject_reason Transaction.EncryptOp)
    (Tx_view.pre_route_check
       ~now:12.5
       ~max_timestamp_drift:1.0
       ~observer_rpc_mode:false
       ~bft_mode:true
       (sample_tx Transaction.EncryptOp))

let test_bft_op_check () =
  expect_payload_ok "bft standard"
    (Tx_view.bft_op_check
       ~bft_mode:true
       (sample_tx Transaction.Standard));
  expect_payload_error "bft private blocked"
    ("unsupported_operation", Transaction.bft_reject_reason Transaction.StealthOp)
    (Tx_view.bft_op_check
       ~bft_mode:true
       (sample_tx Transaction.StealthOp));
  expect_payload_ok "single private unchanged"
    (Tx_view.bft_op_check
       ~bft_mode:false
       (sample_tx Transaction.StealthOp))

let test_devnet_profile () =
  if Sys.getenv_opt "OCTRA_BFT_RELEASE_PROFILE" <> Some "devnet_full_v1" then
    fail "devnet profile not selected";
  List.iter (fun (op_type, accepted) ->
    let tx = sample_tx op_type in
    let name = "devnet " ^ Transaction.op_type_to_string op_type in
    let expected = if accepted then Ok () else
      Error ("unsupported_operation", Transaction.bft_reject_reason op_type) in
    if Tx_view.bft_op_check ~bft_mode:true tx <> expected then
      fail (name ^ " operation check differs");
    if Tx_view.pre_route_check ~now:12.5 ~max_timestamp_drift:1.0
        ~observer_rpc_mode:false ~bft_mode:true tx <> expected then
      fail (name ^ " pre route check differs")) [
    Transaction.Standard, true;
    Transaction.EncryptOp, true;
    Transaction.StealthOp, true;
    Transaction.ComputeFund, true;
    Transaction.PrivateOp, false;
  ]

let test_signature_check () =
  let call, _ = signed_sample_tx ~op:Transaction.ProgramExec () in
  if call.signature <> "JEq9Lq45zQZ8NC9LylIVvhOkrYfgJgEpscRSpbCLB37euUbfDyNRNSRkRuDE4Gi+73D2TOsRhW94jAA/sgumBg==" then
    fail "program signature vector differs";
  expect_payload_error "signature from another network"
    ("invalid_signature", "signature verification failed")
    (Tx_view.signature_check ~signing:(Octra_core.Tx_signature.Network "another-chain") ~account_public_key:None call);
  let signed_tx, pub_b64 = signed_sample_tx () in
  expect_payload_ok "signature valid"
    (Tx_view.signature_check ~signing ~account_public_key:None signed_tx);
  let wire_pubkey_ignored =
    { signed_tx with Transaction.public_key = Some "not-base64"; }
  in
  expect_payload_ok "signature account pubkey priority"
    (Tx_view.signature_check ~signing
       ~account_public_key:(Some pub_b64)
       wire_pubkey_ignored);
  expect_payload_error "signature missing pubkey"
    ("invalid_signature", "no public key available")
    (Tx_view.signature_check ~signing
       ~account_public_key:None
       (sample_tx Transaction.Standard));
  let wrong_addr =
    { signed_tx with Transaction.from = "octwrong"; }
  in
  expect_payload_error "signature address mismatch"
    ("invalid_address", "address does not match public key")
    (Tx_view.signature_check ~signing ~account_public_key:None wrong_addr);
  let wrong_signature =
    { signed_tx with Transaction.signature = Base64.encode_exn (String.make 64 '\000'); }
  in
  expect_payload_error "signature invalid"
    ("invalid_signature", "signature verification failed")
    (Tx_view.signature_check ~signing ~account_public_key:None wrong_signature)

let test_sender_check () =
  expect_payload_ok "sender present"
    (Tx_view.sender_check
       ~sender_exists:true
       (sample_tx Transaction.Standard));
  expect_payload_error "sender ou"
    ("malformed_transaction", "OU must be greater than zero")
    (Tx_view.sender_check
       ~sender_exists:true
       (sample_tx ~ou:Z.zero Transaction.Standard));
  expect_payload_error "sender missing"
    ("sender_not_found", "sender account does not exist")
    (Tx_view.sender_check
       ~sender_exists:false
       (sample_tx Transaction.Standard))

let submit_pre_signature_ok tx =
  Tx_view.submit_pre_signature_check
    ~now:12.5
    ~max_timestamp_drift:1.0
    ~observer_rpc_mode:false
    ~bft_mode:false
    ~limits:payload_limits
    ~sender_exists:true
    tx

let test_submit_pre_signature () =
  expect_payload_ok "submit pre signature standard"
    (submit_pre_signature_ok (route_tx Transaction.Standard));
  let semantic_bad =
    { (route_tx Transaction.Standard) with
      Transaction.amount = Z.zero;
    }
  in
  expect_payload_error "submit pre signature semantic"
    ("malformed_transaction", "amount must be positive")
    (submit_pre_signature_ok semantic_bad);
  expect_payload_error "submit pre signature missing sender"
    ("sender_not_found", "sender account does not exist")
    (Tx_view.submit_pre_signature_check
       ~now:12.5
       ~max_timestamp_drift:1.0
       ~observer_rpc_mode:false
       ~bft_mode:false
       ~limits:payload_limits
       ~sender_exists:false
       (route_tx Transaction.Standard));
  expect_payload_error "submit pre signature route first"
    ("invalid_address", "malformed sender or recipient address")
    (submit_pre_signature_ok (route_tx ~to_addr:"bad" Transaction.Standard))

let valid_stealth_payload =
  `Assoc [
    "version", `Int 5;
    "delta_cipher", `String "cipher";
    "commitment", `String "commitment";
    "range_proof_delta", `String "range_delta";
    "range_proof_balance", `String "range_balance";
    "eph_pub", `String "eph";
    "stealth_tag", `String "tag";
    "enc_amount", `String "amount";
    "claim_pub", `String "claim";
    "amount_commitment", `String "amount_commitment";
    "send_zero_proof", `String "zero";
  ]
  |> Yojson.Safe.to_string

let stealth_payload_with_cipher delta_cipher =
  `Assoc [
    "version", `Int 5;
    "delta_cipher", `String delta_cipher;
    "commitment", `String (Base64.encode_exn (String.make 32 '\001'));
    "range_proof_delta", `String "rp_v1|YQ==";
    "range_proof_balance", `String "rp_v1|Yg==";
    "eph_pub", `String "eph";
    "stealth_tag", `String (String.make 32 '1');
    "enc_amount", `String "amount";
    "claim_pub", `String (String.make 64 '2');
    "amount_commitment", `String (Base64.encode_exn (String.make 32 '\003'));
    "send_zero_proof", `String "";
  ]
  |> Yojson.Safe.to_string

let test_stealth_delta_layer_limit () =
  let wallet_seed = Base64.encode_exn (String.make 32 '\017') in
  let pk, sk = FheBalance.derive_pvac_keys wallet_seed in
  let scalar =
    Pvac_ffi.enc_zero_seeded pk sk (Bytes.make 32 '\019')
    |> FheBalance.encode_cipher
  in
  let layered =
    Pvac_ffi.ct_mul_seeded
      pk
      (FheBalance.decode_cipher scalar |> Result.get_ok)
      (FheBalance.decode_cipher scalar |> Result.get_ok)
      (Bytes.make 32 '\023')
    |> FheBalance.encode_cipher
  in
  let layered_tx =
    sample_tx
      ~encrypted_data:(stealth_payload_with_cipher layered)
      Transaction.StealthOp
  in
  let layered_payload =
    match Tx_view.preverify_stealth_payload layered_tx with
    | Some payload -> payload
    | None -> fail "layered stealth sample did not parse"
  in
  let pubkey_blob = Bytes.to_string (Pvac_ffi.serialize_pubkey pk) in
  begin
    match
      Lwt_main.run
        (Tx_view.preverify_stealth_ranges ~keyed:false ~math:false
           ~strict:false
           ~pubkey_blob
           ~sender_enc:scalar
           layered_payload)
    with
    | Error (Tx_view.Preverify_invalid _) -> ()
    | Error (Tx_view.Preverify_unavailable reason) ->
      fail
        ("layered stealth preverify unavailable: "
         ^ Tx_view.preverify_unavailable_message reason)
    | Ok _ -> fail "layered stealth cipher reached subtraction"
  end;
  expect_payload_error "layered stealth refused"
    ("malformed_transaction", "malformed or oversized encrypted_data")
    (Lwt_main.run (Tx_view.payload_check ~limits:Tx_view.payload_limits layered_tx));
  expect_payload_ok "wrapped stealth accepted"
    (Lwt_main.run (Tx_view.payload_check
       ~limits:Tx_view.payload_limits
       (sample_tx
          ~encrypted_data:(stealth_payload_with_cipher scalar)
          Transaction.StealthOp)))

let test_preverify_stealth_payload () =
  begin
    match Tx_view.preverify_stealth_payload
            (sample_tx ~encrypted_data:valid_stealth_payload Transaction.Standard) with
    | None -> ()
    | Some _ -> fail "standard tx scheduled stealth preverify"
  end;
  begin
    match Tx_view.preverify_stealth_payload
            (sample_tx ~encrypted_data:"{" Transaction.StealthOp) with
    | None -> ()
    | Some _ -> fail "malformed stealth payload scheduled preverify"
  end;
  match Tx_view.preverify_stealth_payload
          (sample_tx ~encrypted_data:valid_stealth_payload Transaction.StealthOp) with
  | Some payload ->
    if payload.Octra_core.Crypto.StealthTransfer.version <> 5 then
      fail "stealth preverify payload version changed";
    let seed = Base64.encode_exn (String.make 32 '\017') in
    let pk, sk = FheBalance.derive_pvac_keys seed in
    let pubkey_blob = Bytes.to_string (Pvac_ffi.serialize_pubkey pk) in
    let cipher =
      Pvac_ffi.enc_zero_seeded pk sk (Bytes.make 32 '\019')
      |> FheBalance.encode_cipher in
    let payload = {
      payload with
      Octra_core.Crypto.StealthTransfer.delta_cipher = cipher;
    } in
    begin
      match
        Lwt_main.run
          (Tx_view.preverify_stealth_ranges ~keyed:false ~math:false
           ~strict:false
             ~pubkey_blob
             ~sender_enc:cipher
             payload)
      with
      | Ok (false, false) -> ()
      | Ok _ -> fail "stealth preverify accepted bogus ranges"
      | Error (Tx_view.Preverify_invalid reason) ->
        fail ("stealth preverify rejected valid pubkey: " ^ reason)
      | Error (Tx_view.Preverify_unavailable reason) ->
        fail
          ("stealth preverify unavailable: "
           ^ Tx_view.preverify_unavailable_message reason)
    end
  | None -> fail "valid stealth payload did not schedule preverify"

let test_preverify_saturation () =
  let cache_key = "saturated-preverify" in
  Preverify_cache.remove cache_key;
  let mutex = Mutex.create () in
  let condition = Condition.create () in
  let released = ref false in
  let block () =
    Mutex.lock mutex;
    while not !released do
      Condition.wait condition mutex
    done;
    Mutex.unlock mutex
  in
  let occupied =
    Octra_core.Proof_pool.capacity
    + Octra_core.Resource_lanes.preverify_speculative_queue_limit
  in
  let blockers =
    List.init occupied (fun _ ->
      Octra_core.Proof_pool.try_run
        ~priority:Octra_core.Compute_pool.Speculative
        ~bytes:0
        block)
  in
  let completed, resolve_completed = Lwt.task () in
  let compute () =
    let open Lwt.Syntax in
    let* value = Tx_view.run_preverify_compute ~bytes:0 (fun () -> 42) in
    match value with
    | Error reason -> Lwt.return (Preverify_submit.Unavailable reason)
    | Ok value ->
      let result =
        Preverify_submit.{
          delta_ok = true;
          balance_ok = true;
          sender_enc_snapshot = string_of_int value;
          strict = false;
          math = false;
          keyed = false;
        }
      in
      if Lwt.is_sleeping completed then Lwt.wakeup resolve_completed result;
      Lwt.return (Preverify_submit.Checked result)
  in
  begin
    match Preverify_cache.start_task ~registered:false ~keyed:false cache_key compute with
    | Preverify_submit.Started -> ()
    | _ -> fail "saturated preverify task was not admitted"
  end;
  begin
    match Preverify_cache.state ~registered:false ~keyed:false ~math:false cache_key with
    | Preverify_cache.Pending -> ()
    | Preverify_cache.Missing -> fail "saturated preverify task is missing"
    | Preverify_cache.Ready -> fail "saturated preverify completed before capacity release"
    | Preverify_cache.Unavailable_state reason ->
      fail
        ("saturated preverify unavailable: "
         ^ Tx_view.preverify_unavailable_message reason)
    | Preverify_cache.Failed reason -> fail ("saturated preverify failed: " ^ reason)
  end;
  begin
    match
      Preverify_cache.gate
        ~state:(Preverify_cache.state ~registered:false ~keyed:false ~math:false cache_key)
        ~defer_count:0
        ~max_defer:2
    with
    | Preverify_cache.Defer_gate { next_count = 1; status = "pending" } -> ()
    | _ -> fail "saturated preverify did not defer"
  end;
  Mutex.lock mutex;
  released := true;
  Condition.broadcast condition;
  Mutex.unlock mutex;
  let result =
    Lwt_main.run
      (let open Lwt.Syntax in
       let* blocker_results = Lwt.all blockers in
       if List.exists Option.is_none blocker_results then
         fail "proof pool rejected a reserved saturation slot";
       completed)
  in
  if result.Preverify_submit.sender_enc_snapshot <> "42" then
    fail "saturated preverify result changed";
  begin
    match Preverify_cache.state ~registered:false ~keyed:false ~math:false cache_key with
    | Preverify_cache.Ready -> ()
    | _ -> fail "saturated preverify did not become ready"
  end;
  Preverify_cache.remove cache_key

let test_preverify_submit_result () =
  let ok =
    Preverify_submit.result_of_ranges ~keyed:false
      ~math:false
      ~strict:false
      ~sender_enc_snapshot:"cipher-a"
      (Ok (true, false)) in
  begin
    match ok with
    | Preverify_submit.Checked result ->
      if not result.Preverify_submit.delta_ok then fail "preverify submit delta";
      if result.Preverify_submit.balance_ok then fail "preverify submit balance";
      if result.Preverify_submit.sender_enc_snapshot <> "cipher-a" then
        fail "preverify submit snapshot"
    | Preverify_submit.Unavailable _ -> fail "preverify submit became unavailable"
  end;
  let bad =
    Preverify_submit.result_of_ranges ~keyed:false
      ~math:false
      ~strict:false
      ~sender_enc_snapshot:"cipher-b"
      (Error (Tx_view.Preverify_invalid "bad pubkey")) in
  begin
    match bad with
    | Preverify_submit.Checked result ->
      if result.Preverify_submit.delta_ok then fail "preverify submit error delta";
      if result.Preverify_submit.balance_ok then fail "preverify submit error balance";
      if result.Preverify_submit.sender_enc_snapshot <> "cipher-b" then
        fail "preverify submit error snapshot"
    | Preverify_submit.Unavailable _ -> fail "invalid pubkey became unavailable"
  end;
  match
    Preverify_submit.result_of_ranges ~keyed:false
      ~math:false
      ~strict:false
      ~sender_enc_snapshot:"cipher-c"
      (Error
         (Tx_view.Preverify_unavailable
            (Tx_view.Proof_worker_unavailable "worker_missing")))
  with
  | Preverify_submit.Unavailable
      (Tx_view.Proof_worker_unavailable "worker_missing") -> ()
  | _ -> fail "preverify unavailable classification"

let test_preverify_tx_launch () =
  let launches = ref 0 in
  let inserts = ref [] in
  let sender_snapshots = ref [] in
  let launcher : Preverify_submit.launcher = {
    get_pvac_pubkey = (fun ~registered _ ->
      if not registered then fail "key read lost registered mode";
      Lwt.return (Some "pk"));
    sender_enc = (fun addr -> "cipher:" ^ addr);
    start_task = (fun ~registered ~keyed:_ ~math:_ hash f ->
      if not registered then fail "cache lost registered mode";
      incr launches;
      inserts := hash :: !inserts;
      ignore (f ());
      Preverify_submit.Started);
    strict = (fun () -> false);
    math = (fun () -> false);
    keyed = (fun () -> false);
    registered = (fun () -> true);
    verify_ranges = (fun ~keyed:_ ~math:_ ~strict:_ ~pubkey_blob:_ ~sender_enc ptd ->
      sender_snapshots := sender_enc :: !sender_snapshots;
      Lwt.return (Ok (ptd.Octra_core.Crypto.StealthTransfer.version = 5, false)));
    now = (fun () -> 1.0);
  } in
  begin
    match
      Preverify_submit.launch_for_tx
        launcher
        ~tx_hash:"standard-hash"
        (sample_tx Transaction.Standard)
    with
    | Preverify_submit.Unmanaged -> ()
    | _ -> fail "standard tx managed by stealth preverify"
  end;
  if !launches <> 0 then fail "standard tx launched preverify";
  begin
    match
      Preverify_submit.launch_for_tx
        launcher
        ~tx_hash:"stealth-hash"
        (sample_tx ~encrypted_data:valid_stealth_payload Transaction.StealthOp)
    with
    | Preverify_submit.Started -> ()
    | _ -> fail "stealth tx did not start preverify"
  end;
  if !launches <> 1 then fail "stealth tx did not launch preverify";
  if !inserts <> ["stealth-hash"] then fail "stealth preverify insert hash mismatch";
  if !sender_snapshots <> ["cipher:octfrom"] then fail "stealth preverify sender snapshot mismatch";
  let busy_launcher = {
    launcher with
    Preverify_submit.start_task = (fun ~registered:_ ~keyed:_ ~math:_ _ _ -> Preverify_submit.Busy);
  } in
  match
    Preverify_submit.launch_for_tx
      busy_launcher
      ~tx_hash:"busy-hash"
      (sample_tx ~encrypted_data:valid_stealth_payload Transaction.StealthOp)
  with
  | Preverify_submit.Busy -> ()
  | _ -> fail "busy stealth preverify was accepted"

let test_preverify_cache_plans () =
  let entry cache_key cache_ts cache_pending =
    Preverify_submit.{ cache_key; cache_ts; cache_pending }
  in
  let prune =
    Preverify_submit.cache_prune_plan
      ~now:100.0
      ~ttl:10.0
      ~max_entries:2
      [
        entry "old" 80.0 false;
        entry "fresh" 95.0 false;
        entry "expired-pending" 50.0 true;
        entry "newest" 99.0 false;
      ]
  in
  if prune.Preverify_submit.prune_expired <> ["old"] then
    fail "preverify cache expired plan mismatch";
  if prune.prune_overflow <> [] then fail "preverify cache unexpected overflow";
  let overflow =
    Preverify_submit.cache_prune_plan
      ~now:100.0
      ~ttl:100.0
      ~max_entries:2
      [
        entry "oldest" 90.0 false;
        entry "older" 91.0 false;
        entry "pending" 92.0 true;
        entry "newer" 93.0 false;
      ]
  in
  if overflow.Preverify_submit.prune_overflow <> ["oldest"] then
    fail "preverify cache overflow plan mismatch";
  let hard =
    Preverify_submit.hard_cap_plan
      ~max_entries:3
      [
        entry "oldest" 90.0 false;
        entry "older" 91.0 false;
        entry "pending" 92.0 true;
        entry "newer" 93.0 false;
      ]
  in
  if hard.Preverify_submit.hard_cap_requested_drop <> 2 then
    fail "preverify hard cap requested mismatch";
  if hard.hard_cap_drop <> ["oldest"; "older"] then
    fail "preverify hard cap drop mismatch";
  let none =
    Preverify_submit.hard_cap_plan
      ~max_entries:4
      [entry "a" 1.0 false; entry "b" 2.0 false]
  in
  if none.Preverify_submit.hard_cap_drop <> [] then fail "preverify hard cap unexpected drop"

let post_signature_ok tx =
  Tx_view.post_signature_check
    ~preverify_has_capacity:true
    ~preverify_pending:0
    ~preverify_pending_max:2
    ~bft_mode:false
    ~confirmed_nonce:7
    ~bft_window:32
    tx

let test_post_signature_check () =
  expect_payload_ok "post signature standard"
    (post_signature_ok (sample_tx Transaction.Standard));
  expect_payload_error "post signature recrypt payload"
    ("malformed_transaction", "FHE op requires encrypted_data with cipher + proofs")
    (post_signature_ok (sample_tx Transaction.RecryptOp));
  expect_payload_error "post signature stealth busy"
    ("pre_verify_busy", "stealth pre-verify busy (2/2), retry shortly")
    (Tx_view.post_signature_check
       ~preverify_has_capacity:false
       ~preverify_pending:2
       ~preverify_pending_max:2
       ~bft_mode:false
       ~confirmed_nonce:7
       ~bft_window:32
       (sample_tx ~encrypted_data:"payload" Transaction.StealthOp));
  expect_payload_error "post signature bft nonce"
    ("nonce_too_far", "nonce too far ahead for BFT admission window (confirmed=7 window=2)")
    (Tx_view.post_signature_check
       ~preverify_has_capacity:true
       ~preverify_pending:0
       ~preverify_pending_max:2
       ~bft_mode:true
       ~confirmed_nonce:7
       ~bft_window:2
       (sample_tx ~nonce:10 Transaction.Standard))

let submit_signature_ok ?account_public_key tx =
  Lwt_main.run (Tx_view.submit_signature_check ~signing
    ~account_public_key
    tx)

let test_submit_signature_check () =
  let signed_tx, pub_b64 = signed_sample_tx () in
  expect_payload_ok "submit signature valid"
    (submit_signature_ok signed_tx);
  expect_payload_ok "submit signature account pubkey"
    (submit_signature_ok ~account_public_key:pub_b64 signed_tx);
  expect_payload_error "submit signature before fhe payload"
    ("invalid_signature", "no public key available")
    (submit_signature_ok (sample_tx Transaction.RecryptOp));
  expect_payload_error "submit signature before proof parsing"
    ("invalid_signature", "no public key available")
    (submit_signature_ok (sample_tx ~encrypted_data:"{}" Transaction.EncryptOp));
  let proof_limit = Octra_core.Pvac_verify_policy.max_proof_encoded_bytes in
  if Octra_core.Pvac_verify_policy.proof_allowed (String.make (proof_limit + 1) 'a') then
    fail "proof size limit missing"

let test_runtime_profiles () =
  let module P = Octra_node_runtime.Consensus_profile in
  let module S = Octra_node_runtime.Status_read_rpc in
  let chain_id = "octra-devnet-9871-cluster" in
  List.iter (fun epoch ->
    let hash = P.hash ~chain_id ~epoch Sys.getenv_opt in
    let result = Lwt_main.run (S.runtime_version ~profile:None ~chain_id ~epoch
      ~signing:(Octra_core.Tx_signature.Network chain_id)
      ~validator_address:"validator" ~program_trust_hash:None
      ~runtime_profile_hash:(Some hash)
      ~validator_set_ref:(ref (Octra_consensus.C_types.make_validator_set []))
      ~scheduled_validator_set_ref:(ref None)) in
    let json = match result with Ok json -> json | Error _ -> fail "runtime profile read failed" in
    if int_field "profile_epoch" json <> epoch then fail "runtime epoch differs";
    let rows = list_field "runtime_profiles" json in
    let selected = List.fold_left (fun selected row ->
      if int_field "from_epoch" row <= epoch then Some (string_field "hash" row) else selected)
      None rows in
    if selected <> Some (Octra_node_runtime.Text.raw_to_hex hash) then fail "runtime schedule differs")
    [1_614_499; 1_614_500; 1_654_002; 1_662_999; 1_663_000; 1_688_733; 1_688_734]

let test_fee_quote () =
  let module Pool = Octra_core.Tx_staging in
  let module Rpc = Octra_node_runtime.Rest_read_rpc in
  let saved = !(Pool.total_ou) and z = Z.of_int in
  Fun.protect ~finally:(fun () -> Pool.total_ou := saved) (fun () ->
    List.iter (fun (usage, factor) ->
      Pool.total_ou := Z.cdiv (Z.mul Pool.max_ou (z usage)) (z 100);
      List.iter (fun floor -> List.iter (fun (op, base, heavy) ->
        let params = `List [`String (Transaction.op_type_to_string op)] in
        let quoted = Lwt_main.run (Rpc.recommended_fee ~params ~stealth_floor:(z floor)) |> Result.get_ok in
        let price = Z.of_string (string_field "minimum" quoted) in
        let expected = if heavy then max floor (base * factor) else base * factor in
        if not (Z.equal price (z expected)) then fail "quoted minimum differs from required price";
        let check ou =
          let tx = sample_tx ~ou op in
          Tx_view.staging_submit_check ~min_ou:(z floor) ~min_relay_fee:(Pool.min_relay_fee tx) tx in
        if Result.is_error (check price) || Result.is_ok (check (Z.pred price)) then fail "quote is not first accepted price")
        Transaction.[Standard, 1000, false; EncryptOp, 3000, true; DecryptOp, 3000, true]) [5000; 11731])
      [0, 1; 50, 1; 79, 1; 80, 2; 94, 2; 95, 5; 100, 5])

let test_default () =
  test_fee_quote ();
  test_runtime_profiles ();
  test_circle_tx_code ();
  test_public_calls ();
  test_private_views ();
  test_masking ();
  test_tx_fields ();
  test_staging_error ();
  test_status_json ();
  test_submit_rpc_helpers ();
  test_transaction_lookup_response ();
  test_staging_json ();
  test_staging_submit_effects ();
  test_route_check ();
  test_check_semantics ();
  test_staging_remove_auth ();
  test_pubkey_registration_auth ();
  test_encrypted_balance_auth ();
  test_standard_fields ();
  test_encrypted_payload_check ();
  test_call_params_check ();
  test_payload_check ();
  test_payload_queue ();
  test_payload_progress ();
  test_deep_message ();
  test_pre_route_check ();
  test_bft_op_check ();
  test_signature_check ();
  test_sender_check ();
  test_submit_pre_signature ();
  test_stealth_delta_layer_limit ();
  test_preverify_stealth_payload ();
  test_preverify_saturation ();
  test_preverify_submit_result ();
  test_preverify_tx_launch ();
  test_preverify_cache_plans ();
  test_post_signature_check ();
  test_submit_signature_check ();
  print_endline "status = pass test = tx_view"

let () =
  match Array.to_list Sys.argv with
  | [_] -> test_default ()
  | [_; "--devnet-profile"] ->
    test_devnet_profile ();
    print_endline "status = pass test = tx_view_devnet"
  | _ -> fail "unknown test mode"