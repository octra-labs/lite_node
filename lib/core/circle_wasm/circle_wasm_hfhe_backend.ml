(* SPDX-License-Identifier: BSD-3-Clause *)
(* Copyright (c) 2023-2026 Octra Labs <dev@octra.org> *)

let error_json message =
  `Assoc [
    "ok", `Bool false;
    "class", `String "rejected";
    "error", `String message;
  ]

let unavailable_json message =
  `Assoc [
    "ok", `Bool false;
    "class", `String "unavailable";
    "error", `String message;
  ]

let value_json value =
  `Assoc [
    "ok", `Bool true;
    "value", value;
  ]

module Hfhe_policy = Circle_wasm_hfhe_policy
module VW = Pvac_verify_worker

let verifier_lane = Mutex.create ()

let with_verifier_lane f =
  if not (Mutex.try_lock verifier_lane) then
    Error "hfhe verifier busy"
  else
    Fun.protect
      ~finally:(fun () -> Mutex.unlock verifier_lane)
      f

let verification_value = function
  | Ok () -> Ok true
  | Error (VW.Proof_rejected _) -> Ok false
  | Error failure -> Error (VW.verification_failure_message failure)

let verify_request request =
  VW.try_run_sync request |> VW.classified_outcome_result

let verify_zero_using verify ~keyed ~math ~pubkey ~cipher ~proof =
  verify (VW.with_rules ~keyed ~math (VW.P.Zero {pubkey; cipher; proof}))

let verify_range_using verify ~keyed ~math ~strict ~pubkey ~cipher ~proof ~commitment =
  verify (VW.with_rules ~keyed ~math (VW.P.Range_keyed {pubkey; cipher; proof; commitment; strict}))

let verify_claim_using verify ~keyed ~math ~strict ~pubkey ~cipher ~proof ~commitment =
  verify (VW.with_rules ~keyed ~math (VW.P.Claim {pubkey; cipher; proof; commitment; strict}))

let verify_zero_worker = verify_zero_using verify_request
let verify_range_worker = verify_range_using verify_request
let verify_claim_worker = verify_claim_using verify_request

let require_string fields key =
  match List.assoc_opt key fields with
  | Some (`String value) ->
    Ok value
  | _ ->
    Error ("missing " ^ key)

let require_strict fields =
  match List.assoc_opt "strict" fields with
  | None -> Ok false
  | Some (`Bool value) -> Ok value
  | Some _ -> Error "invalid strict"

let require_cap fields =
  match List.assoc_opt "cap" fields with
  | None -> Error "missing cap"
  | Some (`Bool value) -> Ok value
  | Some _ -> Error "invalid cap"

let decode_b64_cap
    ~encoded_allowed
    ~raw_allowed
    ~label
    value =
  if not (encoded_allowed value) then
    Error (label ^ " exceeds resource policy")
  else
    try
      let raw = Base64.decode_exn value in
      if raw_allowed raw then Ok raw
      else Error (label ^ " exceeds resource policy")
    with (Out_of_memory | Stack_overflow | Exec_resource.Unavailable _) as fault ->
      raise fault
    | _ ->
      Error ("invalid " ^ label)

let require_pubkey fields key =
  match require_string fields key with
  | Error _ as e ->
    e
  | Ok value ->
    begin
      match
        decode_b64_cap
          ~encoded_allowed:Hfhe_policy.pubkey_encoded_allowed
          ~raw_allowed:Hfhe_policy.pubkey_raw_allowed
          ~label:key
          value
      with
      | Error _ as e ->
        e
      | Ok raw ->
        Crypto.FheBalance.load_pubkey_result raw
    end

let require_seckey fields key =
  match require_string fields key with
  | Error _ as e ->
    e
  | Ok value ->
    begin
      match
        decode_b64_cap
          ~encoded_allowed:Hfhe_policy.seckey_encoded_allowed
          ~raw_allowed:Hfhe_policy.seckey_raw_allowed
          ~label:key
          value
      with
      | Error _ as e ->
        e
      | Ok raw ->
        begin
          try
            Ok (Pvac_ffi.deserialize_seckey (Bytes.of_string raw))
          with Failure reason when String.starts_with ~prefix:"pvac_ser: " reason ->
            Error ("invalid " ^ key)
        end
    end

let require_amount fields key =
  match require_string fields key with
  | Error _ as e ->
    e
  | Ok value ->
    begin
      try
        let amount = Z.of_string value in
        if Z.sign amount < 0 || Z.gt amount Denomination.max_supply then
          Error ("invalid " ^ key)
        else
          Ok amount
      with (Out_of_memory | Stack_overflow | Exec_resource.Unavailable _) as fault ->
        raise fault
      | _ ->
        Error ("invalid " ^ key)
    end

let require_int64 fields key =
  match require_string fields key with
  | Error _ as e ->
    e
  | Ok value ->
    begin
      try
        Ok (Int64.of_string value)
      with (Out_of_memory | Stack_overflow | Exec_resource.Unavailable _) as fault ->
        raise fault
      | _ ->
        Error ("invalid " ^ key)
    end

let require_nonnegative_int64 fields key =
  match require_int64 fields key with
  | Ok amount when amount < 0L -> Error ("invalid " ^ key)
  | result -> result

let require_blinding fields key =
  match require_string fields key with
  | Error _ as e ->
    e
  | Ok value ->
    if not (Hfhe_policy.commitment_allowed value) then
      Error (key ^ " exceeds resource policy")
    else match Base64.decode value with
      | Error _ -> Error ("invalid " ^ key)
      | Ok raw when String.length raw <> 32 -> Error (key ^ " must decode to 32 bytes")
      | Ok raw -> Ok (Bytes.of_string raw)

let require_seed fields key =
  match require_string fields key with
  | Error _ as e ->
    e
  | Ok value ->
    if not (Hfhe_policy.seed_allowed value) then
      Error (key ^ " exceeds resource policy")
    else
      require_blinding fields key

let decode_cipher_cap ~cap value =
  if not (Hfhe_policy.ciphertext_allowed value) then
    Error "ciphertext exceeds resource policy"
  else
    Crypto.FheBalance.decode_cipher ~cap value

let decode_verifier_cipher ~cap value =
  if not (Hfhe_policy.verifier_ciphertext_allowed value) then
    Error "ciphertext exceeds verifier resource policy"
  else match decode_cipher_cap ~cap value with
  | Error _ as e ->
    e
  | Ok cipher ->
    begin
      try
        if Hfhe_policy.verifier_shape_allowed (Pvac_ffi.cipher_shape cipher) then
          Ok cipher
        else
          Error "ciphertext exceeds verifier resource policy"
      with (Out_of_memory | Stack_overflow | Exec_resource.Unavailable _) as fault ->
        raise fault
      | _ ->
        Error "ciphertext exceeds verifier resource policy"
    end

let decode_zero_proof_cap value =
  if not (Hfhe_policy.proof_allowed value) then
    Error "proof exceeds resource policy"
  else
    Crypto.FheBalance.decode_zero_proof value

let decode_range_proof_cap value =
  let open Crypto.FheBalance in
  if not (Hfhe_policy.proof_allowed value) then
    Error "proof exceeds resource policy"
  else if String.length value <= range_proof_prefix_len
       || String.sub value 0 range_proof_prefix_len <> range_proof_prefix
  then
    Error "invalid range proof"
  else
    try
      let encoded =
        String.sub
          value
          range_proof_prefix_len
          (String.length value - range_proof_prefix_len) in
      Ok (Bytes.of_string (Base64.decode_exn encoded))
    with (Out_of_memory | Stack_overflow | Exec_resource.Unavailable _) as fault ->
      raise fault
    | _ ->
      Error "invalid range proof"

let verify_zero_cap ?(verify = verify_request) ~keyed ~math ~cap pk ciphertext proof =
  match decode_verifier_cipher ~cap ciphertext, decode_zero_proof_cap proof with
  | Ok cipher, Ok _ ->
    verify_zero_using verify ~keyed ~math
      ~pubkey:(Bytes.to_string (Pvac_ffi.serialize_pubkey pk))
      ~cipher:(Crypto.FheBalance.encode_cipher cipher)
      ~proof
    |> verification_value
  | _ ->
    Ok false

let verify_range_cap ?(verify = verify_request) ~keyed ~math ~strict ~cap pk ciphertext proof amount_commitment =
  match
    decode_verifier_cipher ~cap ciphertext,
    decode_range_proof_cap proof,
    require_blinding ["amount_commitment", `String amount_commitment] "amount_commitment"
  with
  | Ok cipher, Ok range_proof, Ok commitment ->
    verify_range_using verify ~keyed ~math
      ~strict
      ~pubkey:(Bytes.to_string (Pvac_ffi.serialize_pubkey pk))
      ~cipher:(Crypto.FheBalance.encode_cipher cipher)
      ~proof:
        (Crypto.FheBalance.range_proof_prefix
         ^ Base64.encode_exn (Bytes.to_string range_proof))
      ~commitment:(Base64.encode_exn (Bytes.to_string commitment))
    |> verification_value
  | _ ->
    Ok false

let verify_claim_cap ?(verify = verify_request) ~keyed ~math ~strict ~cap pk ciphertext proof amount_commitment =
  match
    decode_verifier_cipher ~cap ciphertext,
    decode_zero_proof_cap proof,
    require_blinding ["amount_commitment", `String amount_commitment] "amount_commitment"
  with
  | Ok cipher, Ok _, Ok commitment ->
    verify_claim_using verify ~keyed ~math
      ~strict
      ~pubkey:(Bytes.to_string (Pvac_ffi.serialize_pubkey pk))
      ~cipher:(Crypto.FheBalance.encode_cipher cipher)
      ~proof
      ~commitment:(Base64.encode_exn (Bytes.to_string commitment))
    |> verification_value
  | _ ->
    Ok false

let cipher_pair ~pairs operation pk lhs rhs =
  if pairs && (Pvac_ffi.cipher_shape lhs).slots <> (Pvac_ffi.cipher_shape rhs).slots then
    error_json "hfhe slot count mismatch"
  else if pairs && not
      (Pvac_ffi.cipher_matches_key pk lhs && Pvac_ffi.cipher_matches_key pk rhs) then
    error_json "hfhe key shape mismatch"
  else
    value_json (`String (Crypto.FheBalance.encode_cipher (operation pk lhs rhs)))

let ordinary_key ~inputs:_ fields = require_pubkey fields "pubkey_b64"

let next_key slot =
  let previous = !slot in
  slot := None;
  fun ~inputs fields ->
    match inputs, List.assoc_opt "pubkey_b64" fields, previous with
    | false, Some (`String wire), Some (prior, pk) when String.equal wire prior -> Ok pk
    | true, Some (`String wire), _ ->
      Result.map (fun pk -> slot := Some (wire, pk); pk) (ordinary_key ~inputs fields)
    | _ -> ordinary_key ~inputs fields

let run_action_cap ?(read_key = ordinary_key) ?(verify = verify_request) ~pairs ~keyed ~math ~cap fields =
  let open Crypto.FheBalance in
  match List.assoc_opt "action" fields with
  | Some (`String ("inputs_zero" | "inputs_range" | "inputs_keyed")) ->
    (match read_key ~inputs:true fields with
    | Ok _ -> value_json `Null
    | Error reason -> error_json reason)
  | Some (`String "encrypt_value_seeded") ->
    begin
      match require_pubkey fields "pubkey_b64", require_seckey fields "seckey_b64", require_nonnegative_int64 fields "amount", require_seed fields "seed_b64" with
      | Ok pk, Ok sk, Ok amount, Ok seed ->
        value_json (`String (encode_cipher (Pvac_ffi.enc_value_seeded pk sk amount seed)))
      | Error e, _, _, _
      | _, Error e, _, _
      | _, _, Error e, _
      | _, _, _, Error e ->
        error_json e
    end
  | Some (`String "encrypt_zero_seeded") ->
    begin
      match require_pubkey fields "pubkey_b64", require_seckey fields "seckey_b64", require_seed fields "seed_b64" with
      | Ok pk, Ok sk, Ok seed ->
        value_json (`String (encode_cipher (Pvac_ffi.enc_zero_seeded pk sk seed)))
      | Error e, _, _
      | _, Error e, _
      | _, _, Error e ->
        error_json e
    end
  | Some (`String "decrypt_value") ->
    begin
      match require_pubkey fields "pubkey_b64", require_seckey fields "seckey_b64", require_string fields "ciphertext" with
      | Ok pk, Ok sk, Ok ciphertext ->
        begin
          match decode_cipher_cap ~cap ciphertext with
          | Ok ct ->
            if (Pvac_ffi.cipher_shape ct).slots <> 1 then
              error_json "hfhe slot count mismatch"
            else if not (Pvac_ffi.cipher_matches_key pk ct) then
              error_json "hfhe key shape mismatch"
            else
              (match Pvac_ffi.dec_value pk sk ct with
              | value -> value_json (`String (Int64.to_string value))
              | exception Failure reason when reason = "pvac: decrypted field value is outside int64 range" ->
                error_json "hfhe operation rejected")
          | Error e ->
            error_json e
        end
      | Error e, _, _
      | _, Error e, _
      | _, _, Error e ->
        error_json e
    end
  | Some (`String "cipher_add") ->
    begin
      match require_pubkey fields "pubkey_b64", require_string fields "lhs_ciphertext", require_string fields "rhs_ciphertext" with
      | Ok pk, Ok lhs_ciphertext, Ok rhs_ciphertext ->
        begin
          match decode_cipher_cap ~cap lhs_ciphertext, decode_cipher_cap ~cap rhs_ciphertext with
          | Ok lhs, Ok rhs ->
            cipher_pair ~pairs Pvac_ffi.ct_add pk lhs rhs
          | Error e, _
          | _, Error e ->
            error_json e
        end
      | Error e, _, _
      | _, Error e, _
      | _, _, Error e ->
        error_json e
    end
  | Some (`String "cipher_sub") ->
    begin
      match require_pubkey fields "pubkey_b64", require_string fields "lhs_ciphertext", require_string fields "rhs_ciphertext" with
      | Ok pk, Ok lhs_ciphertext, Ok rhs_ciphertext ->
        begin
          match decode_cipher_cap ~cap lhs_ciphertext, decode_cipher_cap ~cap rhs_ciphertext with
          | Ok lhs, Ok rhs ->
            cipher_pair ~pairs Pvac_ffi.ct_sub pk lhs rhs
          | Error e, _
          | _, Error e ->
            error_json e
        end
      | Error e, _, _
      | _, Error e, _
      | _, _, Error e ->
        error_json e
    end
  | Some (`String "cipher_scale") ->
    begin
      match require_pubkey fields "pubkey_b64", require_string fields "ciphertext", require_int64 fields "factor" with
      | Ok pk, Ok ciphertext, Ok factor ->
        begin
          match decode_cipher_cap ~cap ciphertext with
          | Ok ct ->
            value_json (`String (encode_cipher (Pvac_ffi.ct_scale ~math pk ct factor)))
          | Error e ->
            error_json e
        end
      | Error e, _, _
      | _, Error e, _
      | _, _, Error e ->
        error_json e
    end
  | Some (`String "cipher_add_const") ->
    begin
      match require_pubkey fields "pubkey_b64", require_string fields "ciphertext", require_int64 fields "amount" with
      | Ok pk, Ok ciphertext, Ok amount ->
        begin
          match decode_cipher_cap ~cap ciphertext with
          | Ok ct ->
            let lo, hi =
              if math && amount < 0L then Int64.pred amount, Int64.max_int
              else amount, 0L
            in
            value_json (`String (encode_cipher (Pvac_ffi.ct_add_const ~math pk ct lo hi)))
          | Error e ->
            error_json e
        end
      | Error e, _, _
      | _, Error e, _
      | _, _, Error e ->
        error_json e
    end
  | Some (`String "cipher_sub_const") ->
    begin
      match require_pubkey fields "pubkey_b64", require_string fields "ciphertext", require_int64 fields "amount" with
      | Ok pk, Ok ciphertext, Ok amount ->
        begin
          match decode_cipher_cap ~cap ciphertext with
          | Ok ct ->
            let result =
              if math && amount < 0L then
                Pvac_ffi.ct_add_const ~math pk ct (Int64.neg amount) 0L
              else Pvac_ffi.ct_sub_const ~math pk ct amount
            in
            value_json (`String (encode_cipher result))
          | Error e ->
            error_json e
        end
      | Error e, _, _
      | _, Error e, _
      | _, _, Error e ->
        error_json e
    end
  | Some (`String "pedersen_commit") ->
    begin
      match require_nonnegative_int64 fields "amount", require_blinding fields "blinding_b64" with
      | Ok amount, Ok blinding ->
        let commitment = compute_amount_commitment amount blinding in
        value_json (`String (Base64.encode_exn (Bytes.to_string commitment)))
      | Error e, _
      | _, Error e ->
        error_json e
    end
  | Some (`String "commit_cipher") ->
    begin
      match require_pubkey fields "pubkey_b64", require_string fields "ciphertext" with
      | Ok pk, Ok ciphertext ->
        if not (Hfhe_policy.ciphertext_allowed ciphertext) then
          error_json "ciphertext exceeds resource policy"
        else begin
          match commit ~cap pk ciphertext with
          | Some value -> value_json (`String value)
          | None -> error_json "commit failed"
        end
      | Error e, _
      | _, Error e ->
        error_json e
    end
  | Some (`String "keyed_commitment") ->
    begin
      match require_pubkey fields "pubkey_b64", require_string fields "ciphertext", require_amount fields "amount" with
      | Ok pk, Ok ciphertext, Ok amount ->
        if not (Hfhe_policy.ciphertext_allowed ciphertext) then
          error_json "ciphertext exceeds resource policy"
        else begin
          match compute_cipher_amount_commitment ~cap pk ciphertext amount with
          | Some value -> value_json (`String value)
          | None -> error_json "bound commitment failed"
        end
      | Error e, _, _
      | _, Error e, _
      | _, _, Error e ->
        error_json e
    end
  | Some (`String "verify_zero") ->
    begin
      match
        read_key ~inputs:false fields,
        require_string fields "ciphertext",
        require_string fields "proof"
      with
      | Ok pk, Ok ciphertext, Ok proof ->
        begin
          match
            with_verifier_lane
              (fun () -> verify_zero_cap ~verify ~keyed ~math ~cap pk ciphertext proof)
          with
          | Ok value -> value_json (`Bool value)
          | Error e -> unavailable_json e
        end
      | Error e, _, _
      | _, Error e, _
      | _, _, Error e ->
        error_json e
    end
  | Some (`String "verify_range") ->
    begin
      match
        read_key ~inputs:false fields,
        require_string fields "ciphertext",
        require_string fields "proof",
        require_string fields "amount_commitment",
        require_strict fields
      with
      | Ok pk, Ok ciphertext, Ok proof, Ok amount_commitment, Ok strict ->
        begin
          match
            with_verifier_lane
              (fun () ->
                verify_range_cap ~verify ~keyed ~math
                  ~strict
                  ~cap
                  pk
                  ciphertext
                  proof
                  amount_commitment)
          with
          | Ok value -> value_json (`Bool value)
          | Error e -> unavailable_json e
        end
      | Error e, _, _, _, _
      | _, Error e, _, _, _
      | _, _, Error e, _, _
      | _, _, _, Error e, _
      | _, _, _, _, Error e ->
        error_json e
    end
  | Some (`String "verify_keyed") ->
    begin
      match
        read_key ~inputs:false fields,
        require_string fields "ciphertext",
        require_string fields "proof",
        require_string fields "amount_commitment",
        require_strict fields
      with
      | Ok pk, Ok ciphertext, Ok proof, Ok amount_commitment, Ok strict ->
        begin
          match
            with_verifier_lane
              (fun () ->
                verify_claim_cap ~verify ~keyed ~math
                  ~strict
                  ~cap
                  pk
                  ciphertext
                  proof
                  amount_commitment)
          with
          | Ok value -> value_json (`Bool value)
          | Error e -> unavailable_json e
        end
      | Error e, _, _, _, _
      | _, Error e, _, _, _
      | _, _, Error e, _, _
      | _, _, _, Error e, _
      | _, _, _, _, Error e ->
        error_json e
    end
  | Some (`String action) ->
    error_json ("unsupported action: " ^ action)
  | _ ->
    error_json "missing action"

let run_action ?read_key ?(verify = verify_request) fields =
  let keyed =
    match List.filter (fun (name, _) -> name = "proof_key") fields with
    | [] -> Ok false
    | [_, `Bool keyed] -> Ok keyed
    | _ -> Error "invalid proof_key"
  in
  let math =
    match List.filter (fun (name, _) -> name = "math") fields with
    | [] -> Ok false
    | [_, `Bool math] -> Ok math
    | _ -> Error "invalid math"
  in
  let pairs =
    match List.filter (fun (name, _) -> name = "hfhe_pairs") fields with
    | [] -> Ok false
    | [_, `Bool pairs] -> Ok pairs
    | _ -> Error "invalid hfhe_pairs"
  in
  match require_cap fields, math, pairs, keyed with
  | Ok cap, Ok math, Ok pairs, Ok keyed -> run_action_cap ?read_key ~verify ~pairs ~keyed ~math ~cap fields
  | Error e, _, _, _ | _, Error e, _, _ | _, _, Error e, _ | _, _, _, Error e -> error_json e

let call_json_using ?key ?start ?(verify = verify_request) input_json =
  let clear () = Option.iter (fun slot -> slot := None) key in
  let output_json =
    if not (Hfhe_policy.request_allowed input_json) then begin
      clear (); error_json "hfhe request exceeds resource policy"
    end
    else try
      match Yojson.Safe.from_string input_json with
      | `Assoc ["check_fuel", `Int fuel] when fuel >= 0 ->
        let reply = match start with Some start -> start fuel | None -> unavailable_json "circle check channel absent" in
        (match reply with `Assoc fields when List.assoc_opt "ok" fields = Some (`Bool true) -> () | _ -> clear ());
        reply
      | `Assoc fields ->
        run_action ?read_key:(Option.map next_key key) ~verify fields
      | _ ->
        clear (); error_json "invalid payload"
    with _ ->
      clear (); unavailable_json "hfhe backend exception"
  in
  Yojson.Safe.to_string output_json

let call_json input = call_json_using input

let ensure_registered () = ()

let () =
  Callback.register "octra_circle_wasm_host_hfhe_call_json" call_json