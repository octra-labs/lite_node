(* SPDX-License-Identifier: BSD-3-Clause *)
(* Copyright (c) 2023-2026 Octra Labs <dev@octra.org> *)

module P = Pvac_ffi
module F = Octra_core.Crypto.FheBalance
module V = Octra_core.Pvac_verify_protocol
module T = Octra_core.Transaction

let need reason value = if not value then failwith reason

let () =
  let wallet = Cipher_payment.wallet 'B' 'k' in
  let pk = wallet.pk and sk = wallet.sk and seed = Cipher_payment.seed in
  let cipher amount salt = P.enc_value_seeded pk sk amount (seed salt) in
  let opening = P.ct_add pk (P.ct_sub pk (cipher 600000L 'o') (cipher 5L 'd')) (cipher 10L 'e') in
  let amount = 600005L and blind = seed 'n' in
  let fresh = cipher amount 'm' in
  need "wallet layers differ" (P.cipher_base_layers opening = 6 && P.cipher_base_layers fresh = 2);
  need "wallet amount differs" (P.dec_value pk sk opening = amount && P.dec_value pk sk fresh = amount);
  let wrong_length = try
      ignore (P.make_key_balance ~keyed:true ~math:true pk sk opening amount (Bytes.make 33 'n'));
      false
    with Invalid_argument reason -> reason = "key balance blinding length differs" in
  need "other blinding length accepted" wrong_length;
  let proof point = P.make_key_balance ~keyed:true ~math:true pk sk point amount blind |> F.encode_zero_proof in
  let old = proof opening and issued = proof fresh and pubkey = Bytes.to_string (P.serialize_pubkey pk) in
  let check = Octra_core.Pvac_verify_direct.execute ~keyed:true ~math:true in
  let commitment value = Cipher_payment.b64 (P.pedersen_commit_amount value blind) in
  let stored value = V.Stored_key_claim {pubkey; cipher = F.encode_cipher opening;
    proof = old; commitment = commitment value; strict = true} in
  need "stored wallet amount refused" (check (stored amount) = Ok ());
  need "other wallet amount accepted" (Result.is_error (check (stored 600000L)));
  need "new wallet amount refused" (check (V.Claim {pubkey; cipher = F.encode_cipher fresh;
    proof = issued; commitment = commitment amount; strict = true}) = Ok ());
  let pair = Cipher_payment.pair wallet wallet ~opening:fresh ~amount ~timestamp:0.5 in
  let signed = List.find (fun tx -> tx.T.op_type = T.DecryptOp) pair in
  need "ordinary debit signature differs" (T.verify signed wallet.public);
  let fields = Yojson.Safe.from_string (Option.get signed.encrypted_data) in
  let field name = Yojson.Safe.Util.member name fields |> Yojson.Safe.Util.to_string in
  let delta = F.decode_cipher ~strict:true (field "cipher") |> Result.get_ok in
  let result = P.ct_sub pk fresh delta in
  need "renewed wallet debit differs" (P.dec_value pk sk result = 600000L
    && check (V.Range {pubkey; cipher = F.encode_cipher result; proof = field "range_proof_balance"; strict = true}) = Ok ());
  print_endline "event = wallet_balance before = 600005 after = 600000"