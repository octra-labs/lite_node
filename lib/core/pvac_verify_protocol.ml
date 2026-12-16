(* SPDX-License-Identifier: BSD-3-Clause *)
(* Copyright (c) 2023-2026 Octra Labs <dev@octra.org> *)

type circle_proof =
  | Circle_none
  | Circle_zero
  | Circle_keyed_zero
  | Circle_range

type circle_cell = {
  pubkey : string;
  cipher : string;
  ciphertext_commitment : string;
  proof_kind : circle_proof;
  proof : string;
  amount_commitment : string;
  strict : bool;
}

type request =
  | Math of request
  | Proof_key of request
  | Ping
  | Owner_switch of {
      signer : string;
      stored : string;
      public : string;
      receipt : string;
      pubkey : string;
      cipher : string;
      range : string;
    }
  | Groth16 of {
      key : string;
      proof : string;
      inputs : string;
    }
  | Encrypt of {
      pubkey : string;
      cipher : string;
      amount : Z.t;
      proof : string;
      commitment : string;
      blinding : string;
      strict : bool;
    }
  | Claim of {
      pubkey : string;
      cipher : string;
      proof : string;
      commitment : string;
      strict : bool;
    }
  | Key_switch_claim of {
      pubkey : string;
      cipher : string;
      proof : string;
      commitment : string;
      strict : bool;
    }
  | Stored_key_claim of {
      pubkey : string;
      cipher : string;
      proof : string;
      commitment : string;
      strict : bool;
    }
  | Historical_migration_claim of {
      pubkey : string;
      cipher : string;
      proof : string;
      commitment : string;
      strict : bool;
    }
  | Range of {
      pubkey : string;
      cipher : string;
      proof : string;
      strict : bool;
    }
  | Zero of {
      pubkey : string;
      cipher : string;
      proof : string;
    }
  | Range_keyed of {
      pubkey : string;
      cipher : string;
      proof : string;
      commitment : string;
      strict : bool;
    }
  | Circle_cell of circle_cell

type response = {
  request_hash : string;
  accepted : bool;
  reason : string;
}

let schema = "octra_pvac_verify"

let max_request_bytes = 64 * 1024 * 1024

let max_response_bytes = 64 * 1024

let max_pubkey_bytes = 8 * 1024 * 1024

let max_value_bytes = 16 * 1024 * 1024

let rec input_bytes = function
  | Math request | Proof_key request -> input_bytes request
  | Ping -> 0
  | Owner_switch r -> Compute_memory.strings
      [r.signer; r.stored; r.public; r.receipt; r.pubkey; r.cipher; r.range]
  | Groth16 r -> Compute_memory.strings [r.key; r.proof; r.inputs]
  | Encrypt r -> Compute_memory.add
      (Compute_memory.strings [r.pubkey; r.cipher; r.proof; r.commitment; r.blinding])
      (Z.size r.amount * (Sys.word_size / 8))
  | Claim r -> Compute_memory.strings [r.pubkey; r.cipher; r.proof; r.commitment]
  | Key_switch_claim r -> Compute_memory.strings [r.pubkey; r.cipher; r.proof; r.commitment]
  | Stored_key_claim r -> Compute_memory.strings [r.pubkey; r.cipher; r.proof; r.commitment]
  | Historical_migration_claim r -> Compute_memory.strings [r.pubkey; r.cipher; r.proof; r.commitment]
  | Range r -> Compute_memory.strings [r.pubkey; r.cipher; r.proof]
  | Zero r -> Compute_memory.strings [r.pubkey; r.cipher; r.proof]
  | Range_keyed r -> Compute_memory.strings [r.pubkey; r.cipher; r.proof; r.commitment]
  | Circle_cell r -> Compute_memory.strings
      [r.pubkey; r.cipher; r.ciphertext_commitment; r.proof; r.amount_commitment]

let bind result f =
  match result with
  | Ok value -> f value
  | Error error -> Error error

let field name fields =
  match List.assoc_opt name fields with
  | Some value -> Ok value
  | None -> Error (name ^ "_missing")

let string_field name fields =
  bind (field name fields) (function
    | `String value -> Ok value
    | _ -> Error (name ^ "_invalid"))

let bool_field name fields =
  bind (field name fields) (function
    | `Bool value -> Ok value
    | _ -> Error (name ^ "_invalid"))

let strict_field fields =
  match List.assoc_opt "strict" fields with
  | None -> Ok false
  | Some (`Bool value) -> Ok value
  | Some _ -> Error "strict_invalid"

let lower_hex_char = function
  | '0' .. '9'
  | 'a' .. 'f' -> true
  | _ -> false

let lower_hex_64 value =
  String.length value = 64
  && String.for_all lower_hex_char value

let sized name limit value =
  if String.length value > limit then Error (name ^ "_too_large")
  else Ok value

let encode_pubkey pubkey =
  Base64.encode_exn pubkey

let decode_pubkey encoded =
  if String.length encoded > ((max_pubkey_bytes * 4) / 3) + 8 then
    Error "pubkey_too_large"
  else
    try
      let raw = Base64.decode_exn encoded in
      sized "pubkey" max_pubkey_bytes raw
    with _ ->
      Error "pubkey_invalid"

let circle_proof_name = function
  | Circle_none -> "none"
  | Circle_zero -> "zero"
  | Circle_keyed_zero -> "amount_zero"
  | Circle_range -> "range"

let circle_proof_of_name = function
  | "none" -> Ok Circle_none
  | "zero" -> Ok Circle_zero
  | "amount_zero" -> Ok Circle_keyed_zero
  | "range" -> Ok Circle_range
  | _ -> Error "proof_kind_invalid"

let rec request_fields request =
  let common op pubkey =
    [
      "schema", `String schema;
      "op", `String op;
      "pubkey", `String (encode_pubkey pubkey);
    ]
  in
  let strict value =
    if value then ["strict", `Bool true]
    else []
  in
  match request with
  | Math (Math _) -> invalid_arg "nested math request"
  | Math (Proof_key value) -> request_fields (Proof_key (Math value))
  | Math value -> request_fields value @ ["math", `Bool true]
  | Proof_key (Proof_key _) -> invalid_arg "nested proof key request"
  | Proof_key value -> request_fields value @ ["proof_key", `Bool true]
  | Owner_switch r ->
    common "owner_switch" r.pubkey @ [
      "signer", `String (Base64.encode_exn r.signer);
      "stored", `String r.stored;
      "public", `String (Base64.encode_exn r.public);
      "receipt", `String (Base64.encode_exn r.receipt);
      "cipher", `String r.cipher;
      "range", `String r.range;
    ]
  | Groth16 value ->
    [
      "schema", `String schema;
      "op", `String "groth16_bn254";
      "key", `String (Base64.encode_exn value.key);
      "proof", `String (Base64.encode_exn value.proof);
      "inputs", `String (Base64.encode_exn value.inputs);
    ]
  | Ping ->
    [
      "schema", `String schema;
      "op", `String "ping";
    ]
  | Encrypt value ->
    common "encrypt" value.pubkey @ [
      "cipher", `String value.cipher;
      "amount", `String (Z.to_string value.amount);
      "proof", `String value.proof;
      "commitment", `String value.commitment;
      "blinding", `String value.blinding;
    ] @ strict value.strict
  | Claim value ->
    common "claim" value.pubkey @ [
      "cipher", `String value.cipher;
      "proof", `String value.proof;
      "commitment", `String value.commitment;
    ] @ strict value.strict
  | Key_switch_claim value ->
    common "key_switch_claim" value.pubkey @ [
      "cipher", `String value.cipher;
      "proof", `String value.proof;
      "commitment", `String value.commitment;
    ] @ strict value.strict
  | Stored_key_claim value ->
    common "stored_key_claim" value.pubkey @ [
      "cipher", `String value.cipher;
      "proof", `String value.proof;
      "commitment", `String value.commitment;
    ] @ strict value.strict
  | Historical_migration_claim value ->
    common "historical_migration_claim" value.pubkey @ [
      "cipher", `String value.cipher;
      "proof", `String value.proof;
      "commitment", `String value.commitment;
    ] @ strict value.strict
  | Range value ->
    common "range" value.pubkey @ [
      "cipher", `String value.cipher;
      "proof", `String value.proof;
    ] @ strict value.strict
  | Zero value ->
    common "zero" value.pubkey @ [
      "cipher", `String value.cipher;
      "proof", `String value.proof;
    ]
  | Range_keyed value ->
    common "range_amount" value.pubkey @ [
      "cipher", `String value.cipher;
      "proof", `String value.proof;
      "commitment", `String value.commitment;
    ] @ strict value.strict
  | Circle_cell value ->
    common "circle_cell" value.pubkey @ [
      "cipher", `String value.cipher;
      "ciphertext_commitment", `String value.ciphertext_commitment;
      "proof_kind", `String (circle_proof_name value.proof_kind);
      "proof", `String value.proof;
      "amount_commitment", `String value.amount_commitment;
    ] @ strict value.strict

let request_json request =
  `Assoc (request_fields request)

let request_bytes request =
  Yojson.Safe.to_string (request_json request)

let hash_bytes raw =
  let state = Digestif.SHA256.init () in
  let state = Digestif.SHA256.feed_string state schema in
  let state = Digestif.SHA256.feed_string state "\000" in
  let state = Digestif.SHA256.feed_string state raw in
  Digestif.SHA256.(to_hex (get state))

let request_hash request =
  hash_bytes (request_bytes request)

let parse_amount fields =
  bind (string_field "amount" fields) (fun raw ->
    if String.length raw > 32 then Error "amount_invalid"
    else
      try Ok (Z.of_string raw)
      with _ -> Error "amount_invalid")

let parse_value name fields =
  bind (string_field name fields) (sized name max_value_bytes)

let parse_bytes name limit fields =
  bind (string_field name fields) (fun encoded ->
    bind (sized name (((limit + 2) / 3) * 4) encoded) (fun encoded ->
      match Base64.decode encoded with
      | Error _ -> Error (name ^ "_invalid")
      | Ok raw -> sized name limit raw))

let read_owner fields =
  let ( let* ) = Result.bind in
  let names = ["schema"; "op"; "signer"; "stored"; "public"; "receipt"; "pubkey";
    "cipher"; "range"; "math"; "proof_key"] in
  let keys = List.map fst fields in
  let fixed name size =
    let* encoded = string_field name fields in
    if String.length encoded <> ((size + 2) / 3) * 4 then Error (name ^ "_size")
    else match Base64.decode encoded with
      | Ok raw when String.length raw = size && Base64.encode_exn raw = encoded -> Ok raw
      | _ -> Error (name ^ "_invalid") in
  if List.length (List.sort_uniq String.compare keys) <> List.length keys ||
     not (List.for_all (fun key -> List.mem key names) keys) then Error "owner_switch_fields"
  else
    let* signer = fixed "signer" 32 in
    let* public = fixed "public" 136 in
    let* receipt = fixed "receipt" 356 in
    let* stored = parse_value "stored" fields in
    let* cipher = parse_value "cipher" fields in
    let* range = parse_value "range" fields in
    let* encoded = string_field "pubkey" fields in
    let* pubkey = decode_pubkey encoded in
    Ok (Owner_switch {signer; stored; public; receipt; pubkey; cipher; range})

let call_of_json = function
  | `Assoc fields ->
    bind (string_field "schema" fields) (fun parsed_schema ->
    if parsed_schema <> schema then Error "schema_invalid"
    else
      bind (string_field "op" fields) (fun op ->
        match op with
        | "owner_switch" -> read_owner fields
        | "ping" ->
          Ok Ping
        | "groth16_bn254" ->
          bind (parse_bytes "key" 2570 fields) (fun key ->
          bind (parse_bytes "proof" 262 fields) (fun proof ->
          bind (parse_bytes "inputs" 1024 fields) (fun inputs ->
            Ok (Groth16 { key; proof; inputs }))))
        | "encrypt" ->
          bind (string_field "pubkey" fields) (fun encoded_pubkey ->
          bind (decode_pubkey encoded_pubkey) (fun pubkey ->
          bind (parse_value "cipher" fields) (fun cipher ->
          bind (parse_amount fields) (fun amount ->
          bind (parse_value "proof" fields) (fun proof ->
          bind (parse_value "commitment" fields) (fun commitment ->
          bind (parse_value "blinding" fields) (fun blinding ->
          bind (strict_field fields) (fun strict ->
            Ok
              (Encrypt {
                 pubkey;
                 cipher;
                 amount;
                 proof;
                 commitment;
                 blinding;
                 strict;
               })))))))))
        | "claim" ->
          bind (string_field "pubkey" fields) (fun encoded_pubkey ->
          bind (decode_pubkey encoded_pubkey) (fun pubkey ->
          bind (parse_value "cipher" fields) (fun cipher ->
          bind (parse_value "proof" fields) (fun proof ->
          bind (parse_value "commitment" fields) (fun commitment ->
          bind (strict_field fields) (fun strict ->
            Ok (Claim { pubkey; cipher; proof; commitment; strict })))))))
        | "key_switch_claim" ->
          bind (string_field "pubkey" fields) (fun encoded_pubkey ->
          bind (decode_pubkey encoded_pubkey) (fun pubkey ->
          bind (parse_value "cipher" fields) (fun cipher ->
          bind (parse_value "proof" fields) (fun proof ->
          bind (parse_value "commitment" fields) (fun commitment ->
          bind (strict_field fields) (fun strict ->
            Ok
              (Key_switch_claim {
                 pubkey;
                 cipher;
                 proof;
                 commitment;
                 strict;
               })))))))
        | "stored_key_claim" ->
          bind (string_field "pubkey" fields) (fun encoded_pubkey ->
          bind (decode_pubkey encoded_pubkey) (fun pubkey ->
          bind (parse_value "cipher" fields) (fun cipher ->
          bind (parse_value "proof" fields) (fun proof ->
          bind (parse_value "commitment" fields) (fun commitment ->
          bind (strict_field fields) (fun strict ->
            Ok
              (Stored_key_claim {
                 pubkey;
                 cipher;
                 proof;
                 commitment;
                 strict;
               })))))))
        | "historical_migration_claim" ->
          bind (string_field "pubkey" fields) (fun encoded_pubkey ->
          bind (decode_pubkey encoded_pubkey) (fun pubkey ->
          bind (parse_value "cipher" fields) (fun cipher ->
          bind (parse_value "proof" fields) (fun proof ->
          bind (parse_value "commitment" fields) (fun commitment ->
          bind (strict_field fields) (fun strict ->
            Ok
              (Historical_migration_claim {
                 pubkey;
                 cipher;
                 proof;
                 commitment;
                 strict;
               })))))))
        | "range" ->
          bind (string_field "pubkey" fields) (fun encoded_pubkey ->
          bind (decode_pubkey encoded_pubkey) (fun pubkey ->
          bind (parse_value "cipher" fields) (fun cipher ->
          bind (parse_value "proof" fields) (fun proof ->
          bind (strict_field fields) (fun strict ->
            Ok (Range { pubkey; cipher; proof; strict }))))))
        | "zero" ->
          bind (string_field "pubkey" fields) (fun encoded_pubkey ->
          bind (decode_pubkey encoded_pubkey) (fun pubkey ->
          bind (parse_value "cipher" fields) (fun cipher ->
          bind (parse_value "proof" fields) (fun proof ->
            Ok (Zero { pubkey; cipher; proof })))))
        | "range_amount" ->
          bind (string_field "pubkey" fields) (fun encoded_pubkey ->
          bind (decode_pubkey encoded_pubkey) (fun pubkey ->
          bind (parse_value "cipher" fields) (fun cipher ->
          bind (parse_value "proof" fields) (fun proof ->
          bind (parse_value "commitment" fields) (fun commitment ->
          bind (strict_field fields) (fun strict ->
            Ok
              (Range_keyed { pubkey; cipher; proof; commitment; strict })))))))
        | "circle_cell" ->
          bind (string_field "pubkey" fields) (fun encoded_pubkey ->
          bind (decode_pubkey encoded_pubkey) (fun pubkey ->
          bind (parse_value "cipher" fields) (fun cipher ->
          bind
            (parse_value "ciphertext_commitment" fields)
            (fun ciphertext_commitment ->
          bind (string_field "proof_kind" fields) (fun proof_kind_raw ->
          bind (circle_proof_of_name proof_kind_raw) (fun proof_kind ->
          bind (parse_value "proof" fields) (fun proof ->
          bind
            (parse_value "amount_commitment" fields)
            (fun amount_commitment ->
          bind (strict_field fields) (fun strict ->
              Ok
                (Circle_cell {
                   pubkey;
                   cipher;
                   ciphertext_commitment;
                   proof_kind;
                   proof;
                   amount_commitment;
                   strict;
                 }))))))))))
        | _ ->
          Error "op_invalid"))
  | _ ->
    Error "request_invalid"

let request_of_json json =
  bind (call_of_json json) (fun request ->
    let keyed request fields =
      match List.filter (fun (name, _) -> String.equal name "proof_key") fields with
      | [] | ["proof_key", `Bool false] -> Ok request
      | ["proof_key", `Bool true] -> Ok (Proof_key request)
      | _ -> Error "proof_key_invalid" in
    match json with
    | `Assoc fields ->
      begin match List.filter (fun (name, _) -> String.equal name "math") fields with
      | [] | ["math", `Bool false] -> keyed request fields
      | ["math", `Bool true] -> keyed (Math request) fields
      | _ -> Error "math_invalid"
      end
    | _ -> Error "request_invalid")

let request_of_string raw =
  if String.length raw > max_request_bytes then Error "request_too_large"
  else
    try Yojson.Safe.from_string raw |> request_of_json
    with _ -> Error "request_json_invalid"

let response_json response =
  `Assoc [
    "schema", `String schema;
    "request_hash", `String response.request_hash;
    "accepted", `Bool response.accepted;
    "reason", `String response.reason;
  ]

let response_bytes response =
  Yojson.Safe.to_string (response_json response)

let response_of_json = function
  | `Assoc fields ->
    bind (string_field "schema" fields) (fun parsed_schema ->
    if parsed_schema <> schema then Error "schema_invalid"
    else
      bind (string_field "request_hash" fields) (fun request_hash ->
      bind (bool_field "accepted" fields) (fun accepted ->
      bind (string_field "reason" fields) (fun reason ->
        if not (lower_hex_64 request_hash) then Error "request_hash_invalid"
        else if String.length reason > 4096 then Error "reason_too_large"
        else Ok { request_hash; accepted; reason }))))
  | _ ->
    Error "response_invalid"

let response_of_string raw =
  if String.length raw > max_response_bytes then Error "response_too_large"
  else
    try Yojson.Safe.from_string raw |> response_of_json
    with _ -> Error "response_json_invalid"