(* SPDX-License-Identifier: BSD-3-Clause *)
(* Copyright (c) 2023-2026 Octra Labs <dev@octra.org> *)

module K = Octra_core
module P = Pvac_ffi
module F = K.Crypto.FheBalance

let b64 value = Base64.encode_exn (Bytes.to_string value)

let () =
  if Array.length Sys.argv <> 2 then failwith "range output required";
  let seed byte = Bytes.make 32 byte in
  let pk, sk = P.keygen_from_seed (P.default_params ()) (seed 's') in
  let amount = 23L and blind = seed 'b' in
  let cipher = P.enc_value_seeded pk sk amount (seed 'c') in
  let point = P.pedersen_commit_amount amount blind in
  let proof = P.make_zero_proof_amount_range ~keyed:true ~math:true pk sk cipher amount blind
    |> P.serialize_amount_range_proof in
  let encoded = F.encode_cipher_public cipher in
  let public = F.decode_cipher ~strict:true encoded |> Result.get_ok in
  if not (P.verify_range_amount ~keyed:true ~math:true pk public proof point) then
    failwith "range statement refused";
  if P.verify_range_amount ~keyed:true ~math:true pk public proof (P.pedersen_commit_amount 24L blind) then
    failwith "different amount commitment accepted";
  let request = K.Circle_wasm_codec.encode_request ~method_name:"fhe_verify_range"
    [`String (b64 (P.serialize_pubkey pk)); `String encoded;
      `String (F.range_proof_prefix ^ b64 proof); `String (b64 point)] |> Result.get_ok in
  Out_channel.with_open_bin Sys.argv.(1) (fun stream -> output_string stream request);
  Printf.printf "case = range_input bytes = %d proof_bytes = %d\n%!" (String.length request) (Bytes.length proof)