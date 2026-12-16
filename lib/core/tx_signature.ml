(* SPDX-License-Identifier: BSD-3-Clause *)
(* Copyright (c) 2023-2026 Octra Labs <dev@octra.org> *)

type t = Network of string | Scoped of string * string

let for_domain ~chain_id ~domain =
  if chain_id = domain then Network chain_id else Scoped (chain_id, domain)

let report = function
  | Network name | Scoped (_, name) -> "opening", name

let of_graph graph =
  let chain_id = Rule_graph.chain_id graph in
  match Rule_graph.signing_plan graph with
  | Some (_, domain) -> for_domain ~chain_id ~domain
  | None -> Network chain_id

let assigned rules ~chain_id ~epoch =
  Result.bind (Rule_graph.table_at ?rules ~chain_id epoch) (function
    | None -> Ok (Network chain_id)
    | Some graph -> Rule_graph.tx_network graph ~epoch:(Int64.to_int epoch)
      |> Result.map_error Rule_graph.fault_message |> Result.map (fun _ -> of_graph graph))

let purpose = function
  | Transaction.LegacyDeploy | ProgramDeploy | ProgramUpgrade | LegacyCall | ProgramExec | MultiExec | LegacyUpgrade -> Some "program"
  | ProgramOwner -> Some "program"
  | CircleCall | CircleOwner -> Some "circle"
  | StealthOp -> Some "stealth"
  | ClaimOp -> Some "claim"
  | op when Transaction.is_circle_noncall op -> Some "circle"
  | _ -> None

let frame fields = Octra_net.Oce1.encode (fun out -> List.iter (Octra_net.Oce1.put_string out) fields)

let bytes mode tx =
  let body = Transaction.serialize_for_signing tx in
  match mode, purpose tx.op_type with
  | Network chain, op when chain <> "" ->
    (match op with None -> frame ["octra:transaction:network"; chain; body]
     | Some name -> frame ["octra:transaction:" ^ name; chain; chain; body])
  | Scoped (chain, domain), op when chain <> "" && domain <> "" && chain <> domain ->
    let label = match op with None -> "octra:transaction:scope" | Some name -> "octra:transaction:" ^ name in
    frame [label; chain; domain; body]
  | _ -> invalid_arg "invalid transaction signing domain"

let verify mode tx pubkey =
  try Octra_ed25519.verify ~pub:(Base64.decode_exn pubkey)
    ~msg:(bytes mode tx) (Base64.decode_exn tx.Transaction.signature)
  with _ -> false

let sign mode tx key =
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
  let rec loop = function
    | [] -> Ok ()
    | tx :: rest -> Result.bind (check mode tx) (fun () -> loop rest) in
  loop txs

let order_bytes mode (order : Transaction.fee_order) =
  match mode with
  | Scoped (chain, domain) when chain = domain -> Error "fee order scope matches network"
  | Network chain | Scoped (chain, _) ->
    let _, domain = report mode in
    if chain = "" || domain = "" then Error "fee order domain is empty" else
    let body = Transaction.signing_body Transaction.limit_fields order in
    let label = match purpose order.op_type with
      | Some name -> "octra:fee_order:" ^ name
      | None -> "octra:transaction:fee_limit" in
    Ok (frame [label; chain; domain; body])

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

let consensus_id = "ed25519:oce1:transaction_network:chain_id:signing_json:operation_purpose:fee_order"