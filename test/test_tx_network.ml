(* SPDX-License-Identifier: BSD-3-Clause *)
(* Copyright (c) 2023-2026 Octra Labs <dev@octra.org> *)

module T = Octra_core.Transaction
module S = Octra_core.Tx_signature
module V = Octra_node_runtime.Tx_view
module P = Octra_node_runtime.P2p_tx_admit

let check name ok = if not ok then failwith name

let keys byte =
  let key = Mirage_crypto_ec.Ed25519.priv_of_octets (String.make 32 byte) |> Result.get_ok in
  let pub = Mirage_crypto_ec.Ed25519.pub_of_priv key
    |> Mirage_crypto_ec.Ed25519.pub_to_octets |> Base64.encode_exn in
  Octra_core.Crypto.Address.address_from_pubkey pub,
  Mirage_crypto_ec.Ed25519.priv_to_octets key |> Base64.encode_exn, pub

let draft () =
  let address, key, pub = keys 'a' in
  let recipient, _, _ = keys 'b' in
  T.{from = address; to_ = recipient; amount = Z.one; nonce = 1;
    ou = Z.of_int 10; timestamp = 100.; signature = ""; public_key = Some pub;
    message = None; op_type = Standard; encrypted_data = None}, key, pub

let accepted signing pub tx =
  check "signature verification differs" (S.verify signing tx pub);
  check "network envelope differs" (S.check_active signing [tx] = Ok ());
  check "RPC signature differs" (V.signature_check ~signing ~account_public_key:(Some pub) tx = Ok ());
  check "P2P signature differs" (P.sig_valid ~signing tx (Some pub));
  check "P2P receive differs" (Lwt_main.run (P.admit ~signing ~now:tx.timestamp ~max_drift:300.
    ~sender_pk:(Some pub) tx) = P.Accept)

let refused signing pub tx =
  check "signature accepted wrong network" (not (S.verify signing tx pub));
  check "RPC accepted wrong network" (Result.is_error (V.signature_check ~signing ~account_public_key:(Some pub) tx));
  check "P2P accepted wrong network" (not (P.sig_valid ~signing tx (Some pub)));
  check "P2P receive accepted wrong network" (Lwt_main.run (P.admit ~signing ~now:tx.timestamp ~max_drift:300.
    ~sender_pk:(Some pub) tx) <> P.Accept);
  check "network envelope accepted wrong network" (Result.is_error (S.check_active signing [tx]))

let test_network () =
  let tx, key, pub = draft () in
  List.iter (fun (op, tag) ->
    let input = {tx with T.op_type = op; timestamp = 100.5} in
    let expected = Printf.sprintf
      {|{"from":"%s","to_":"%s","amount":"1","nonce":1,"ou":"10","timestamp":100.5,"op_type":"%s"}|}
      tx.from tx.to_ tag in
    check "program signing bytes differ" (T.serialize_for_signing input = expected);
    check "program wire name differs" (T.op_type_of_string tag = Ok op))
    T.[LegacyDeploy, "deploy"; LegacyCall, "call"; LegacyUpgrade, "upgrade";
      ProgramDeploy, "program_deploy"; ProgramUpgrade, "program_upgrade"; ProgramExec, "program_exec"];
  let signing = S.Network "wire-lab" in
  let pin = String.make 64 'a' in
  let msg hash = Yojson.Safe.to_string (`Assoc ["expected_code_hash", `String hash]) in
  let update = S.sign signing {tx with T.op_type = ProgramUpgrade; amount = Z.zero;
    encrypted_data = Some "source"; message = Some (msg pin)} key in
  check "owner signature missing" (S.check signing update = Ok ());
  List.iter (fun other -> check "owner signature transferred" (Result.is_error (S.check signing other)))
    [{update with op_type = T.ProgramDeploy}; {update with to_ = tx.from};
     {update with encrypted_data = Some "changed"}; {update with message = Some (msg (String.make 64 'b'))}];
  check "expected code hash differs" (Octra_core.Program_message.expected (msg pin) = Ok pin);
  List.iter (fun bad -> check "invalid upgrade header accepted" (Result.is_error (Octra_core.Program_message.expected bad)))
    ["{}"; msg "no"; Yojson.Safe.to_string (`Assoc ["expected_code_hash", `String pin; "expected_code_hash", `String pin])];
  let history = T.sign_with_privkey tx key in
  check "unscoped signature accepted" (Result.is_error (S.check (S.Network "") history));
  check "unscoped signature emitted" (try ignore (S.sign (S.Network "") tx key); false with Invalid_argument _ -> true);
  let networks = ["octra-devnet-9871-cluster"; "octra-mainnet"; "a\000b"] in
  List.iter (fun chain ->
    let mode = S.Network chain in
    let signed = S.sign mode tx key in
    accepted mode pub signed;
    refused mode pub history;
    check "network signature accepted as unscoped" (not (T.verify signed pub));
    List.iter (fun other -> if other <> chain then refused (S.Network other) pub signed) networks;
    refused mode pub {signed with nonce = signed.nonce + 1};
    refused mode pub {signed with amount = Z.succ signed.amount};
    refused mode pub {signed with message = Some chain};
    check "signed transaction lost network separation" (T.hash history <> T.hash signed);
    let cursor = Octra_net.Oce1.make_cursor (S.bytes mode tx) in
    check "network tag differs" (Octra_net.Oce1.get_string cursor = "octra:transaction:network");
    check "network field differs" (Octra_net.Oce1.get_string cursor = chain);
    check "signed body differs" (Octra_net.Oce1.get_string cursor = T.serialize_for_signing tx);
    check "unsigned bytes appended" (Octra_net.Oce1.remaining cursor = 0);
    check "carried key missing accepted" (Result.is_error (S.check mode {signed with public_key = None}))) networks;
  let mode epoch = S.assigned None ~chain_id:"test" ~epoch |> Result.get_ok in
  List.iter (fun epoch ->
    let signing = mode epoch in
    check "missing table changed signing scope" (signing = S.Network "test");
    refused signing pub history) [49L; 50L; 51L; Int64.max_int];
  let message = Yojson.Safe.to_string (`Assoc ["consensus_pubkey", `String pub;
    "head_epoch", `String "49"; "state_root", `String (String.make 64 'a')]) in
  let ready = {tx with op_type = T.ValidatorReady; to_ = tx.from; amount = Z.zero; message = Some message} in
  let frame fields = Octra_net.Oce1.encode (fun out -> List.iter (Octra_net.Oce1.put_string out) fields) in
  List.iter (fun (domain, prefix) ->
    let signing = S.for_domain ~chain_id:"test" ~domain in
    let body = T.serialize_for_signing ready in
    let order = {ready with T.ou = {T.max_fee = Z.of_int 7000; vm_budget = Z.of_int 400000}} in
    check "duty signing frame changed" (S.bytes signing ready = frame (prefix @ [body]));
    check "duty fee order frame changed" (S.order_bytes signing order =
      Ok (frame ["octra:transaction:fee_limit"; "test"; domain; T.signing_body T.limit_fields order])))
    ["test", ["octra:transaction:network"; "test"];
     "test.room", ["octra:transaction:scope"; "test"; "test.room"]];
  let signed = match Octra_node_runtime.Set_delivery.sign ~at:None ~signing:(mode 50L) ~key ready with
    | Ok signed -> signed | Error reason -> failwith reason in
  check "duty uses historical signature after transition" (S.verify (mode 50L) signed pub);
  check "duty signature crossed network" (not (S.verify (S.Network "other") signed pub))

let check_operation_domains () =
  let tx, _, _ = draft () in
  let chain = "wire-lab" in
  List.iter (fun domain ->
    let mode = S.for_domain ~chain_id:chain ~domain in
    List.iter (fun op ->
      let tag = T.op_type_to_string op in
      if domain = chain then List.iter (fun epoch ->
        let tableless = S.assigned None ~chain_id:chain ~epoch |> Result.get_ok in
        check ("signing scope changed without a table: " ^ tag)
          (S.bytes tableless {tx with T.op_type = op} = S.bytes mode {tx with T.op_type = op}))
        [0L; 49L; 50L; 51L];
      let purpose = match tag with
        | "call" | "deploy" | "upgrade" | "program_exec" | "program_deploy" | "program_upgrade"
        | "program_owner" | "multi_exec" -> Some "program"
        | "deploy_circle" -> Some "circle"
        | name when String.starts_with ~prefix:"circle_" name -> Some "circle"
        | "stealth" | "claim" -> Some tag
        | _ -> None in
      let exact = {tx with T.op_type = op} in
      let order = {exact with T.ou = {T.max_fee = Z.of_int 7000; vm_budget = Z.of_int 400000}} in
      let compare label ordinary bytes =
        let cursor = Octra_net.Oce1.make_cursor bytes in
        let expected = Option.fold ~none:ordinary ~some:((^) label) purpose in
        check ("transaction purpose differs: " ^ tag) (Octra_net.Oce1.get_string cursor = expected) in
      compare "octra:transaction:" (if domain = chain then "octra:transaction:network" else "octra:transaction:scope")
        (S.bytes mode exact);
      compare "octra:fee_order:" "octra:transaction:fee_limit" (Result.get_ok (S.order_bytes mode order))) T.all_ops) [chain; "wire-lab.opening"]

let check_wallet_vectors path =
  check_operation_domains ();
  let module J = Yojson.Safe.Util in
  let seen = Hashtbl.create 32 in
  let _, key, _ = draft () in
  let read row =
    let value name = J.member name row |> J.to_string in
    let chain_id = value "chain" and domain = value "domain" in
    let mode = S.for_domain ~chain_id ~domain in
    let current = value "mode" = "opening" in
    let wrong_chain = S.for_domain ~chain_id:"elsewhere" ~domain in
    let wrong_domain = S.for_domain ~chain_id ~domain:"elsewhere" in
    let json = J.member "request" row in
    let limited, bytes = match T.read_limits json with
      | Ok tx ->
        let read mode tx = S.read_order mode (T.request_wire (T.Budgeted tx)) in
        check "wallet order verdict differs" (Result.is_ok (read mode tx) = current);
        check "order crossed chain" (Result.is_error (read wrong_chain tx));
        check "order crossed scope" (Result.is_error (read wrong_domain tx));
        check "signed fee limit changed" (Result.is_error (read mode {tx with ou = {tx.ou with max_fee = Z.succ tx.ou.max_fee}}));
        check "signed work limit changed" (Result.is_error (read mode {tx with ou = {tx.ou with vm_budget = Z.succ tx.ou.vm_budget}}));
        true, S.order_bytes mode tx |> Result.get_ok
      | Error _ ->
        let tx = T.of_network_yojson json |> Result.get_ok in
        check "wallet signature verdict differs" (Result.is_ok (S.check mode tx) = current);
        check "wallet signature bytes differ" ((S.sign mode tx key = tx) = current);
        check "payment crossed chain" (Result.is_error (S.check wrong_chain tx));
        check "payment crossed scope" (Result.is_error (S.check wrong_domain tx));
        check "payment nonce changed" (Result.is_error (S.check mode {tx with nonce = tx.nonce + 1}));
        false, S.bytes mode tx in
    check "wallet preimage differs" ((Digestif.SHA256.(digest_string bytes |> to_hex) = value "preimage") = current);
    let item = domain, value "mode", J.member "op_type" json |> J.to_string, limited in
    check "duplicate signing vector" (not (Hashtbl.mem seen item));
    Hashtbl.add seen item () in
  List.iter read (Yojson.Safe.from_file path |> J.to_list);
  List.iter (fun (domain, prior) -> List.iter (fun mode -> List.iter (fun op ->
    List.iter (fun order -> check "missing signing vector" (Hashtbl.mem seen (domain, mode, op, order))) [false; true])
    ["program_exec"; "circle_call"; "stealth"; "claim"]) [prior; "opening"])
    ["wire-lab", "network"; "wire-lab.opening", "scoped"]

let wallet path =
  let address, priv, pub = keys 'a' in
  let out = open_out_gen [Open_wronly; Open_creat; Open_excl; Open_binary] 0o600 path in
  Fun.protect ~finally:(fun () -> close_out out) (fun () ->
    Yojson.Safe.to_channel out (`Assoc ["address", `String address; "pub", `String pub; "priv", `String priv]))

let transaction chain mode op ledger =
  let tx = Yojson.Safe.from_channel stdin |> T.of_yojson |> Result.get_ok in
  let address, _, pub = keys 'a' in
  check "operator sender differs" (tx.from = address && tx.public_key = Some pub);
  check "operator action differs" (T.op_type_to_string tx.op_type = op);
  let other = if chain = "octra-mainnet" then "octra-devnet-9871-cluster" else "octra-mainnet" in
  if mode <> "network" then failwith "transaction signing domain required";
  accepted (S.for_domain ~chain_id:ledger ~domain:chain) pub tx;
  check "operator signature accepted without a domain" (not (T.verify tx pub));
  refused (S.Network other) pub tx;
  if mode = "network" && chain <> ledger then begin
    refused (S.Network chain) pub tx;
    refused (S.Scoped (ledger ^ "-other", chain)) pub tx
  end;
  if tx.op_type = T.ValidatorBond then begin
    let module R = Octra_core.Validator_registry in
    let payload = R.bond_payload_of_message tx.message |> Result.get_ok in
    let proof chain_id = R.verify_bond_proof ~chain_id ~address ~amount:tx.amount ~nonce:tx.nonce payload in
    check "bond proof differs" (Result.is_ok (proof ledger) &&
      Result.is_error (proof (if ledger <> chain then chain else other)))
  end;
  print_endline (T.hash tx)

let () = match Array.to_list Sys.argv with
  | [_] -> test_network (); print_endline "status = pass test = tx_network"
  | [_; "vectors"; path] -> test_network (); check_wallet_vectors path; print_endline "status = pass test = signing_domains"
  | [_; "wallet"; path] -> wallet path
  | [_; "verify"; chain; mode; op] -> transaction chain mode op chain
  | [_; "verify"; domain; mode; op; chain] -> transaction domain mode op chain
  | _ -> failwith "unknown test action"