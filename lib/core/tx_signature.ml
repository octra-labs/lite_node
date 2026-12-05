(* SPDX-License-Identifier: BSD-3-Clause *)
(* Copyright (c) 2023-2026 Octra Labs <dev@octra.org> *)

type t = Historical | Network of string | Scoped of string * string

let for_domain ~chain_id ~domain =
  if chain_id = domain then Network chain_id else Scoped (chain_id, domain)

let report = function
  | Historical -> "historical", ""
  | Network name -> "network", name
  | Scoped (_, domain) -> "scoped", domain

let at_plan ~chain_id ~activation_epoch ~epoch =
  match activation_epoch with
  | Some first when epoch >= first -> Network chain_id
  | Some _ | None -> Historical

let at ~chain_id ~epoch =
  at_plan ~chain_id ~epoch
    ~activation_epoch:(Option.map (fun plan -> Int64.of_int plan.Rule_graph.activation_epoch)
      (Rule_graph.tx_network_activation_for_chain chain_id))

let at_graph graph ~epoch =
  match Rule_graph.signing_plan graph with
  | Some (plan, domain) when epoch >= Int64.of_int plan.activation_epoch ->
    for_domain ~chain_id:(Rule_graph.chain_id graph) ~domain
  | Some _ -> Historical
  | None when Rule_graph.has_table graph -> Historical
  | None -> at ~chain_id:(Rule_graph.chain_id graph) ~epoch

let assigned rules ~chain_id ~epoch =
  Result.bind (Rule_graph.table_at ?rules ~chain_id epoch) (function
    | None -> Ok (at ~chain_id ~epoch)
    | Some graph -> Rule_graph.tx_network graph ~epoch:(Int64.to_int epoch)
      |> Result.map_error Rule_graph.fault_message
      |> Result.map (function Rule_graph.Prior -> Historical | Active -> at_graph graph ~epoch))

let bytes mode tx =
  let body = Transaction.serialize_for_signing tx in
  match mode with
  | Historical -> body
  | Network _ | Scoped _ ->
    let fields = match mode with
      | Network chain when chain <> "" -> ["octra:transaction:network"; chain; body]
      | Scoped (chain, domain) when chain <> "" && domain <> "" && chain <> domain ->
        ["octra:transaction:scope"; chain; domain; body]
      | _ -> invalid_arg "invalid transaction signing domain" in
    let buffer = Buffer.create (String.length body + 128) in
    List.iter (Octra_net.Oce1.put_string buffer) fields;
    Buffer.contents buffer

let verify mode tx pubkey =
  match mode with
  | Historical -> Transaction.verify tx pubkey
  | Network _ | Scoped _ ->
    try Octra_ed25519.verify ~pub:(Base64.decode_exn pubkey)
      ~msg:(bytes mode tx) (Base64.decode_exn tx.Transaction.signature)
    with _ -> false

let sign mode tx key =
  match mode with
  | Historical -> Transaction.sign_with_privkey tx key
  | Network _ | Scoped _ ->
    match Mirage_crypto_ec.Ed25519.priv_of_octets (Base64.decode_exn key) with
    | Error _ -> invalid_arg "transaction signing key is invalid"
    | Ok secret ->
      let signature = Mirage_crypto_ec.Ed25519.sign ~key:secret (bytes mode tx) in
      {tx with Transaction.signature = Base64.encode_exn signature}

let check mode tx =
  match tx.Transaction.public_key with
  | Some key when Crypto.Address.verify_address_pubkey tx.from key
      && verify mode tx key -> Ok ()
  | _ -> Error "transaction network signature is invalid"

let check_active mode txs =
  match mode with
  | Historical -> Ok ()
  | Network _ | Scoped _ ->
    let rec loop = function
      | [] -> Ok ()
      | tx :: rest -> Result.bind (check mode tx) (fun () -> loop rest) in
    loop txs

let order_bytes mode (order : Transaction.fee_order) =
  match mode with
  | Historical -> Error "fee order requires a transaction domain"
  | Scoped (chain, domain) when chain = domain -> Error "fee order scope matches network"
  | Network chain | Scoped (chain, _) ->
    let _, domain = report mode in
    if chain = "" || domain = "" then Error "fee order domain is empty" else
    let body = Transaction.signing_body Transaction.limit_fields order in
    Ok (Octra_net.Oce1.encode (fun out -> List.iter (Octra_net.Oce1.put_string out)
      ["octra:transaction:fee_limit"; chain; domain; body]))

let read_order mode json =
  let ( let* ) = Result.bind in
  let* order = Transaction.read_limits json in
  let* msg = order_bytes mode order in
  match order.public_key with
  | Some key when String.length key = 44 && String.length order.signature = 88
    && Crypto.Address.verify_address_pubkey order.from key ->
    (match Base64.decode key, Base64.decode order.signature with
    | Ok pub, Ok signature when String.length pub = 32 && String.length signature = 64
      && Base64.encode_exn pub = key && Base64.encode_exn signature = order.signature
      && Octra_ed25519.verify ~pub ~msg signature -> Ok order
    | _ -> Error "fee order signature differs")
  | _ -> Error "fee order sender differs"

let consensus_id = "ed25519:oce1:transaction_network:chain_id:signing_json"