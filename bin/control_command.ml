(* SPDX-License-Identifier: BSD-3-Clause *)
(* Copyright (c) 2023-2026 Octra Labs <dev@octra.org> *)

open Lwt.Infix

type opening = {chain : string; first : int; domain : string}

let fail msg =
  prerr_endline msg;
  exit 1

let rec options = function
  | [] -> []
  | (("--prepare" | "--print-only" | "--check-payment") as key) :: rest -> (key, None) :: options rest
  | (("--wallet" | "--rpc" | "--op" | "--chain-id" | "--tx-domain" | "--exit-intent"
     | "--bonded-epoch" | "--amount" | "--ou" | "--to" | "--nonce" | "--message" | "--message-file") as key)
    :: value :: rest -> (key, Some value) :: options rest
  | key :: _ :: _ -> fail ("unknown option " ^ key)
  | [key] -> fail ("missing value for " ^ key)

let arg_value name args = Option.join (List.assoc_opt name args)

let require_arg name args =
  match arg_value name args with
  | Some value -> value
  | None -> fail ("missing " ^ name)

let json_string key = function
  | `Assoc fields ->
    begin
      match List.assoc_opt key fields with
      | Some (`String value) -> value
      | _ -> fail ("missing " ^ key)
    end
  | _ -> fail "expected object"

let json_int key = function
  | `Assoc fields ->
    begin
      match List.assoc_opt key fields with
      | Some (`Int value) -> value
      | _ -> fail ("missing " ^ key)
    end
  | _ -> fail "expected object"

let rpc ~url ~method_name ~params =
  let body =
    `Assoc [
      "jsonrpc", `String "2.0";
      "id", `Int (int_of_float (Unix.gettimeofday () *. 1000.) mod 1_000_000);
      "method", `String method_name;
      "params", `List params;
    ]
    |> Yojson.Safe.to_string
    |> Cohttp_lwt.Body.of_string
  in
  let headers =
    Cohttp.Header.init ()
    |> fun value -> Cohttp.Header.add value "content-type" "application/json"
    |> fun value -> Cohttp.Header.add value "user-agent" "octra-validator-control/1"
  in
  Cohttp_lwt_unix.Client.post
    ~headers
    ~body
    (Uri.of_string url)
  >>= fun (response, body) ->
  Cohttp_lwt.Body.to_string body >|= fun raw ->
  if not (Cohttp.Code.is_success (Cohttp.Code.code_of_status (Cohttp.Response.status response))) then
    fail "rpc request failed";
  let json =
    try Yojson.Safe.from_string raw
    with _ -> fail ("invalid rpc json: " ^ raw)
  in
  match json with
  | `Assoc fields ->
    begin
      match List.assoc_opt "error" fields with
      | Some error -> fail (Yojson.Safe.to_string error)
      | None ->
        begin
          match List.assoc_opt "result" fields with
          | Some result -> result
          | None -> fail ("missing rpc result: " ^ raw)
        end
    end
  | _ -> fail ("invalid rpc response: " ^ raw)

let read_file path =
  let ic = open_in_bin path in
  Fun.protect
    ~finally:(fun () -> close_in_noerr ic)
    (fun () ->
      really_input_string ic (in_channel_length ic))

let next_nonce ~rpc_url ~addr =
  rpc
    ~url:rpc_url
    ~method_name:"octra_account"
    ~params:[`String addr; `Int 1]
  >|= fun account ->
  json_int "nonce" account + 1

let nonce ~rpc_url ~addr args =
  match arg_value "--nonce" args with
  | None -> next_nonce ~rpc_url ~addr
  | Some raw ->
    begin
      try
        let value = int_of_string raw in
        if value < 0 then fail "nonce must be nonnegative";
        Lwt.return value
      with Failure _ ->
        fail "invalid --nonce"
    end

let tx_domain args =
  match List.filter_map (fun (key, value) -> if key = "--tx-domain" then value else None) args with
  | [] -> None
  | [name] when name <> "" && String.for_all (function
      | 'a'..'z' | 'A'..'Z' | '0'..'9' | '.' | '_' | '-' -> true | _ -> false) name -> Some name
  | _ -> fail "invalid --tx-domain"

let report_field key = function
  | `Assoc fields ->
    (match List.filter (fun (name, _) -> name = key) fields with
     | [] -> None | [_, value] -> Some value | _ -> fail "transaction signing profile differs")
  | _ -> fail "transaction signing profile differs"

let signing ~rpc_url ~chain_id ~plan ~domain ~opening ~local =
  let module S = Octra_core.Tx_signature in
  if local then Lwt.return (S.Historical, None) else
    rpc ~url:rpc_url ~method_name:"octra_runtimeVersion" ~params:[]
    >|= fun status ->
    (match report_field "chain_id" status with
     | None -> fail "missing chain_id" | Some (`String name) when name = chain_id -> ()
     | Some _ -> fail "transaction network mismatch");
    Option.iter (fun row -> match report_field "profile_epoch" status with
      | Some (`Int epoch) when epoch >= row.first -> ()
      | _ -> fail "operator opening is not active") opening;
    let expected = match domain, plan with
      | Some name, _ -> S.for_domain ~chain_id ~domain:name
      | None, None -> S.Historical
      | None, Some _ ->
        let epoch = json_int "profile_epoch" status in
        if epoch < 0 then fail "transaction epoch is invalid";
        S.at_plan ~chain_id ~activation_epoch:plan ~epoch:(Int64.of_int epoch) in
    (match report_field "tx_signing" status, expected with
     | None, S.Historical -> ()
     | None, (S.Network _ | S.Scoped _) -> fail "transaction signing profile unavailable"
     | Some report, mode ->
       let name, pinned = S.report mode in
       if report_field "mode" report <> Some (`String name) || report_field "domain" report <> Some (`String pinned)
       then fail "transaction signing profile differs");
    let target = match report_field "profile_epoch" status with Some (`Int epoch) -> Some epoch | _ -> None in
    expected, target

let check_payment ~rpc_url ~chain_id ~plan ~domain ~opening =
  let module T = Octra_core.Transaction in
  let data = Bytes.create 65_537 in
  let rec read pos =
    if pos = Bytes.length data then fail "saved payment exceeds outbox limit";
    match input stdin data pos (Bytes.length data - pos) with
    | 0 -> Bytes.sub_string data 0 pos | n -> read (pos + n) in
  let json = try Yojson.Safe.from_string (read 0) with Yojson.Json_error _ -> fail "invalid saved payment" in
  let tx = match T.of_network_yojson json with Ok tx -> tx | Error reason -> fail reason in
  if not (Yojson.Safe.equal json (T.to_yojson tx)) then fail "saved payment fields differ";
  (match tx.op_type with
   | T.ValidatorBond | T.ValidatorExit | T.ValidatorWithdraw -> ()
   | _ -> fail "not a validator payment");
  let scope, _ = Lwt_main.run (signing ~rpc_url ~chain_id ~plan ~domain ~opening ~local:false) in
  match Octra_core.Tx_signature.check scope tx with
  | Ok () -> print_endline (T.hash tx)
  | Error reason -> fail reason

let submit ~rpc_url tx =
  rpc
    ~url:rpc_url
    ~method_name:"octra_submit"
    ~params:[Octra_core.Transaction.to_yojson tx]

let validator_bond_payload ~chain_id ~address ~amount ~nonce ~pub ~priv =
  let pubkey =
    try Base64.decode_exn pub
    with _ -> fail "invalid wallet public key"
  in
  let key =
    match Mirage_crypto_ec.Ed25519.priv_of_octets (Base64.decode_exn priv) with
    | Ok value -> value
    | Error _ -> fail "invalid wallet private key"
  in
  let message =
    Octra_core.Validator_registry.bond_message
      ~chain_id
      ~address
      ~amount
      ~nonce
      ~pubkey
  in
  let proof =
    Mirage_crypto_ec.Ed25519.sign ~key message
    |> Base64.encode_exn
  in
  `Assoc [
    "consensus_pubkey", `String pub;
    "proof", `String proof;
  ]
  |> Yojson.Safe.to_string

let fee_limit text = match Z.of_string text with
  | n when Z.sign n > 0 && Z.to_string n = text -> n
  | _ | exception Invalid_argument _ -> fail "invalid fee limit"

let quoted_limit quote =
  let module P = Octra_core.Fee_policy in
  match json_string "charge" quote with
  | charge when charge = P.basis_label P.Listed -> fee_limit (json_string "limit" quote)
  | charge when charge = P.basis_label P.Work -> fail "--ou required for an operation charged the signed amount"
  | _ -> fail "fee charge rule differs"

let main ?(args = Array.to_list Sys.argv |> List.tl) ?(opening = fun () -> Ok None) ?(priced = fun _ -> Ok false) ~network () =
  Mirage_crypto_rng_unix.use_default ();
  if args = ["--capabilities"] then begin
    print_endline (Yojson.Safe.to_string (`Assoc [
      "exit_intent", `Bool true;
      "prepare_transaction", `Bool true;
      "check_payment", `Bool true;
      "tx_domain", `Bool true;
    ]));
    exit 0
  end;
  let args = options args in
  let domain = tx_domain args in
  if Option.is_some domain && List.mem_assoc "--exit-intent" args then fail "--tx-domain requires a transaction";
  let chain_id = require_arg "--chain-id" args in
  if List.mem_assoc "--chain-id" (List.remove_assoc "--chain-id" args) then fail "duplicate --chain-id";
  let opening = if List.mem_assoc "--exit-intent" args then None
    else match opening () with Ok value -> value | Error reason -> fail reason in
  let domain = match opening with
    | None -> domain
    | Some row ->
      if row.chain <> chain_id then fail "operator chain differs from opening";
      if Option.fold ~none:false ~some:((<>) row.domain) domain then fail "operator domain differs from opening";
      Some row.domain in
  let plan = match Octra_core.Rule_graph.control_network network chain_id with
    | Ok plan -> plan | Error reason -> fail reason in
  if List.mem_assoc "--check-payment" args then begin
    if List.sort String.compare (List.map fst args) <> ["--chain-id"; "--check-payment"; "--rpc"]
    then fail "payment check takes only chain and rpc";
    check_payment ~rpc_url:(require_arg "--rpc" args) ~chain_id ~plan ~domain ~opening;
    exit 0
  end;
  let wallet_path = require_arg "--wallet" args in
  let wallet = Yojson.Safe.from_file wallet_path in
  let from = json_string "address" wallet in
  let pub = json_string "pub" wallet in
  let priv = json_string "priv" wallet in
  begin match arg_value "--exit-intent" args with
  | None -> ()
  | Some action ->
    let identity = Octra_core.Validator_intent.{
      chain_id;
      address = from;
      pubkey = pub;
      bonded_epoch = Int64.of_string (require_arg "--bonded-epoch" args);
    } in
    let control = Octra_core.Validator_control.create
      ~data_dir:(Filename.dirname wallet_path) in
    let result = match action with
      | "request" ->
        Octra_core.Validator_control.request control identity ~privkey:priv
        |> Result.map (fun id -> `String id)
      | "cancel" ->
        Octra_core.Validator_control.cancel control identity ~privkey:priv
        |> Result.map (fun () -> `Null)
      | _ -> Error "invalid validator exit intent action"
    in
    begin match result with
    | Error reason -> fail reason
    | Ok id ->
      print_endline (Yojson.Safe.to_string
        (`Assoc ["intent_id", id; "status", `String action]));
      exit 0
    end
  end;
  let rpc_url = require_arg "--rpc" args in
  let op_raw = require_arg "--op" args in
  let print_only = List.mem_assoc "--print-only" args in
  let prepare = List.mem_assoc "--prepare" args in
  let local = (prepare || print_only) && Option.is_some (arg_value "--nonce" args) && Option.is_none domain && Option.is_none plan in
  let message =
    match arg_value "--message-file" args, arg_value "--message" args with
    | Some path, _ -> Some (read_file path)
    | None, Some value -> Some value
    | None, None -> None
  in
  let amount = Z.of_string (match arg_value "--amount" args with Some value -> value | None -> "0") in
  let op_type =
    match Octra_core.Transaction.op_type_of_string op_raw with
    | Ok op -> op
    | Error e -> fail e
  in
  let to_ =
    match arg_value "--to" args, op_type with
    | Some value, _ -> value
    | None, Octra_core.Transaction.ValidatorBond ->
      Octra_core.Validator_registry.escrow_address
    | None, _ -> from
  in
  let message_required =
    match op_type with
    | Octra_core.Transaction.ValidatorSetUpdate
    | Octra_core.Transaction.ValidatorReady
    | Octra_core.Transaction.ValidatorEvidence -> true
    | _ -> false
  in
  let has_message =
    match message with
    | Some value -> String.trim value <> ""
    | None -> false
  in
  if message_required && not has_message then
    fail (op_raw ^ " requires non-empty --message or --message-file");
  Lwt_main.run (
    signing ~rpc_url ~chain_id ~plan ~domain ~opening ~local >>= fun (signing, target) ->
    let full = match priced target with Ok value -> value | Error reason -> fail reason in
    nonce ~rpc_url ~addr:from args >>= fun nonce ->
    let message =
      match op_type, message with
      | Octra_core.Transaction.ValidatorBond, None ->
        Some (validator_bond_payload ~chain_id ~address:from ~amount ~nonce ~pub ~priv)
      | _ -> message
    in
    let draft = Octra_core.Transaction.{
      from;
      to_;
      amount;
      nonce;
      ou = Z.zero;
      timestamp = Unix.gettimeofday ();
      signature = "";
      public_key = Some pub;
      message;
      op_type;
      encrypted_data = None;
    } in
    let fee = match arg_value "--ou" args with
      | Some value -> Lwt.return (Z.of_string value)
      | None when not full -> Lwt.return (Octra_core.Transaction.ou_cost draft)
      | None when local -> fail "--ou required without RPC"
      | None -> rpc ~url:rpc_url ~method_name:"octra_recommendedFee" ~params:[`String op_raw]
        >|= quoted_limit in
    fee >>= fun ou ->
    let tx = { draft with Octra_core.Transaction.ou } in
    let signed = Octra_core.Tx_signature.sign signing tx priv in
    if prepare then begin
      print_endline (Yojson.Safe.to_string (`Assoc [
        "tx", Octra_core.Transaction.to_yojson signed;
        "tx_hash", `String (Octra_core.Transaction.hash signed);
      ]));
      Lwt.return_unit
    end else if print_only then begin
      print_endline (Yojson.Safe.to_string (Octra_core.Transaction.to_yojson signed));
      Lwt.return_unit
    end else
      submit ~rpc_url signed >|= fun result ->
      print_endline (Yojson.Safe.to_string result)
  )