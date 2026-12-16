(* SPDX-License-Identifier: BSD-3-Clause *)
(* Copyright (c) 2023-2026 Octra Labs <dev@octra.org> *)

module FB = Crypto.FheBalance
module P = Pvac_verify_protocol
module R = Pvac_registry

let historical_pubkey ~keyed blob =
  match FB.load_pubkey_result blob with
  | Error error -> Error error
  | Ok pubkey when FB.pubkey_supports_alias_rejection pubkey ->
    Error "historical migration requires a historical proof profile"
  | Ok pubkey when keyed && not (Key_profile.verdict ~profile:Key_profile.historical blob (fun () ->
      try Pvac_ffi.historical_key pubkey with Failure _ -> raise (Exec_resource.Unavailable Host))) ->
    Error "historical public key profile differs"
  | Ok pubkey -> Ok pubkey

let rec digests ~keyed ~math = function
  | P.Math (P.Math _) | P.Proof_key (P.Proof_key _) | P.Ping | P.Groth16 _ -> []
  | P.Math request -> digests ~keyed ~math:true request
  | P.Proof_key request -> digests ~keyed:true ~math request
  | _ when not keyed -> []
  | P.Owner_switch _ when not math -> []
  | P.Stored_key_claim {strict = false; _} -> []
  | P.Historical_migration_claim {pubkey; _} -> [Key_profile.digest ~profile:Key_profile.historical pubkey]
  | P.Owner_switch {pubkey; _} | P.Encrypt {pubkey; _} | P.Claim {pubkey; _} | P.Key_switch_claim {pubkey; _}
  | P.Stored_key_claim {pubkey; _} | P.Range {pubkey; _} | P.Zero {pubkey; _} | P.Range_keyed {pubkey; _}
  | P.Circle_cell {pubkey; _} -> [Key_profile.digest ~profile:Key_profile.wallet pubkey]

let profile_digests request = digests ~keyed:false ~math:false request

let decode_commitment encoded =
  try
    let value = Base64.decode_exn encoded |> Bytes.of_string in
    if Bytes.length value = 32 then Ok value
    else Error "commitment must be 32 bytes"
  with (Out_of_memory | Stack_overflow) as error -> raise error | _ ->
    Error "invalid commitment"

let decode_range_proof encoded =
  let prefix_len = FB.range_proof_prefix_len in
  if
    String.length encoded <= prefix_len
    || String.sub encoded 0 prefix_len <> FB.range_proof_prefix
  then
    Error "invalid range proof"
  else
    try
      let raw =
        String.sub encoded prefix_len (String.length encoded - prefix_len)
        |> Base64.decode_exn
        |> Bytes.of_string
      in
      Ok raw
    with (Out_of_memory | Stack_overflow) as error -> raise error | _ ->
      Error "invalid range proof"

let verify_circle_proof
    ~keyed ~math
    ~strict
    pubkey
    cipher
    kind
    proof
    amount_commitment =
  match kind with
  | P.Circle_none ->
    if proof = "" && amount_commitment = "" then Ok ()
    else Error "unexpected circle proof fields"
  | P.Circle_zero ->
    begin
      match FB.decode_zero_proof proof with
      | Error _ -> Error "invalid zero proof"
      | Ok value ->
        if Pvac_ffi.verify_zero ~keyed ~math pubkey cipher value then Ok ()
        else Error "zero proof verification failed"
    end
  | P.Circle_keyed_zero ->
    begin
      match FB.decode_zero_proof proof, decode_commitment amount_commitment with
      | Error _, _ -> Error "invalid keyed zero proof"
      | _, Error error -> Error error
      | Ok value, Ok commitment ->
        if
          (if strict then Pvac_ffi.verify_zero_amount ~keyed ~math
           else Pvac_ffi.verify_zero_amount_prior ~keyed ~math)
            pubkey
            cipher
            value
            commitment
        then Ok ()
        else Error "keyed zero proof verification failed"
    end
  | P.Circle_range ->
    begin
      match decode_range_proof proof, decode_commitment amount_commitment with
      | Error error, _ -> Error error
      | _, Error error -> Error error
      | Ok value, Ok commitment ->
        if
          (if strict then Pvac_ffi.verify_range_amount ~keyed ~math
           else Pvac_ffi.verify_range_amount_prior ~keyed ~math)
            pubkey
            cipher
            value
            commitment
        then Ok ()
        else Error "keyed range proof verification failed"
    end

let verify_circle_cell ~keyed ~math (value : P.circle_cell) =
  if not (Pvac_verify_policy.ciphertext_allowed value.cipher) then
    Error "ciphertext exceeds verifier resource policy"
  else if
    value.proof <> ""
    && not (Pvac_verify_policy.proof_allowed value.proof)
  then
    Error "proof exceeds verifier resource policy"
  else
    match
      R.check_key ~keyed value.pubkey,
      FB.decode_cipher ~strict:value.strict ~cap:value.strict value.cipher,
      decode_commitment value.ciphertext_commitment
    with
    | Error error, _, _ -> Error error
    | _, Error error, _ -> Error error
    | _, _, Error error -> Error error
    | Ok pubkey, Ok cipher, Ok expected_commitment ->
      if not (Pvac_verify_policy.shape_allowed (Pvac_ffi.cipher_shape cipher)) then
        Error "ciphertext exceeds verifier resource policy"
      else
        let actual_commitment = Pvac_ffi.commit_ct pubkey cipher in
        if not (Bytes.equal actual_commitment expected_commitment) then
          Error "ciphertext commitment mismatch"
        else
          verify_circle_proof
            ~keyed ~math
            ~strict:value.strict
            pubkey
            cipher
            value.proof_kind
            value.proof
            value.amount_commitment

let rec execute ~keyed ?(math = false) request =
  match request with
  | P.Math (P.Math _) -> Error "nested math request"
  | P.Math request -> execute ~keyed ~math:true request
  | P.Proof_key (P.Proof_key _) -> Error "nested proof key request"
  | P.Proof_key request -> execute ~keyed:true ~math request
  | P.Ping ->
    Ok ()
  | P.Owner_switch r ->
    if not (keyed && math) then Error "owner switch requires current proofs"
    else
      let ( let* ) = Result.bind in
      let* key = R.check_key ~keyed:true r.pubkey in
      let* cipher = FB.decode_cipher ~strict:true ~cap:true r.cipher in
      let* range = decode_range_proof r.range in
      if Pvac_ffi.verify_owner_switch ~signer:r.signer ~stored:r.stored ~public:r.public
           ~receipt:r.receipt key cipher range then Ok ()
      else Error "owner switch proof rejected"
  | P.Groth16 value ->
    if Zk_ffi.groth16_verify_bn254
        (Bytes.of_string value.key)
        (Bytes.of_string value.proof)
        (Bytes.of_string value.inputs)
    then Ok ()
    else Error "groth16 proof rejected"
  | P.Encrypt value ->
    begin
      match R.check_key ~keyed value.pubkey with
      | Error error -> Error error
      | Ok pubkey ->
        FB.verify_encrypt_proof ~keyed ~math
          ~strict:value.strict
          pubkey
          value.cipher
          value.amount
          value.proof
          value.commitment
          value.blinding
    end
  | P.Claim value ->
    begin
      match R.check_key ~keyed value.pubkey with
      | Error error -> Error error
      | Ok pubkey ->
        FB.verify_stealth_claim_amount ~keyed ~math
          ~strict:value.strict
          pubkey
          value.cipher
          value.proof
          value.commitment
    end
  | P.Key_switch_claim value ->
    begin
      match R.check_key ~keyed value.pubkey with
      | Error error -> Error error
      | Ok pubkey ->
        FB.verify_key_switch_claim_amount ~keyed ~math
          ~strict:value.strict
          pubkey
          value.cipher
          value.proof
          value.commitment
    end
  | P.Stored_key_claim value ->
    if not keyed || not value.strict then
      Error "stored key claim requires full key proof"
    else begin
      match R.check_key ~keyed value.pubkey with
      | Error error -> Error error
      | Ok pubkey ->
        FB.verify_key_switch_claim_amount ~keyed:true ~math
          ~strict:true
          pubkey
          value.cipher
          value.proof
          value.commitment
    end
  | P.Historical_migration_claim value ->
    begin
      match
        historical_pubkey ~keyed value.pubkey,
        FB.decode_cipher ~strict:value.strict ~cap:value.strict value.cipher,
        FB.decode_zero_proof value.proof,
        decode_commitment value.commitment
      with
      | Error error, _, _, _ -> Error error
      | _, Error error, _, _ -> Error error
      | _, _, Error error, _ -> Error error
      | _, _, _, Error error -> Error error
      | Ok pubkey, Ok cipher, Ok proof, Ok commitment ->
        if
          (if value.strict
           then Pvac_ffi.verify_zero_amount_historical_migration ~keyed ~math
           else Pvac_ffi.verify_zero_amount_historical_prior ~keyed ~math)
            pubkey
            cipher
            proof
            commitment
        then Ok ()
        else Error "historical migration proof verification failed"
    end
  | P.Range value ->
    begin
      match R.check_key ~keyed value.pubkey with
      | Error error -> Error error
      | Ok pubkey ->
        if FB.verify_range ~keyed ~math ~strict:value.strict pubkey value.cipher value.proof then Ok ()
        else Error "range proof verification failed"
    end
  | P.Zero value ->
    begin
      match R.check_key ~keyed value.pubkey with
      | Error error -> Error error
      | Ok pubkey ->
        if FB.verify_zero ~keyed ~math pubkey value.cipher value.proof then Ok ()
        else Error "zero proof verification failed"
    end
  | P.Range_keyed value ->
    begin
      match
        R.check_key ~keyed value.pubkey,
        FB.decode_cipher ~strict:value.strict ~cap:value.strict value.cipher
      with
      | Error error, _ -> Error error
      | _, Error error -> Error error
      | Ok pubkey, Ok cipher ->
        begin
          try
            let prefix_len = FB.range_proof_prefix_len in
            if
              String.length value.proof <= prefix_len
              || String.sub value.proof 0 prefix_len
                 <> FB.range_proof_prefix
            then
              Error "invalid range proof"
            else
              let proof =
                String.sub
                  value.proof
                  prefix_len
                  (String.length value.proof - prefix_len)
                |> Base64.decode_exn
                |> Bytes.of_string
              in
              let commitment =
                Base64.decode_exn value.commitment
                |> Bytes.of_string
              in
              if Bytes.length commitment <> 32 then
                Error "amount commitment must be 32 bytes"
              else if
                (if value.strict then Pvac_ffi.verify_range_amount ~keyed ~math
                 else Pvac_ffi.verify_range_amount_prior ~keyed ~math)
                  pubkey
                  cipher
                  proof
                  commitment
              then
                Ok ()
              else
                Error "keyed range proof verification failed"
          with (Out_of_memory | Stack_overflow) as error -> raise error | _ ->
            Error "invalid keyed range proof"
        end
    end
  | P.Circle_cell value ->
    verify_circle_cell ~keyed ~math value

let response ~keyed request =
  let hash = P.request_hash request in
  match execute ~keyed request with
  | Ok () ->
    P.{ request_hash = hash; accepted = true; reason = "" }
  | Error reason ->
    P.{ request_hash = hash; accepted = false; reason }