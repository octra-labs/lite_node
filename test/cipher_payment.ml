(* SPDX-License-Identifier: BSD-3-Clause *)
(* Copyright (c) 2023-2026 Octra Labs <dev@octra.org> *)

module P = Pvac_ffi
module FB = Octra_core.Crypto.FheBalance
module T = Octra_core.Transaction

type wallet = {address : string; public : string; signing : string; pk : P.pubkey; sk : P.seckey}

let seed c = Bytes.make 32 c
let b64 bytes = Base64.encode_exn (Bytes.to_string bytes)

let wallet sign_seed enc_seed =
  let raw = Bytes.to_string (seed sign_seed) in
  let key = Mirage_crypto_ec.Ed25519.priv_of_octets raw |> Result.get_ok in
  let public = Mirage_crypto_ec.Ed25519.pub_of_priv key
    |> Mirage_crypto_ec.Ed25519.pub_to_octets |> Base64.encode_exn in
  let pk, sk = P.keygen_from_seed (P.default_params ()) (seed enc_seed) in
  {address = Octra_core.Crypto.Address.address_from_pubkey public;
    public; signing = Base64.encode_exn raw; pk; sk}

let batch_wallet i = wallet (Char.chr (128 + i)) (Char.chr (159 + i))

let signed_for rule wallet tx =
  let signed = Octra_core.Tx_signature.sign rule tx wallet.signing in
  match Octra_core.Tx_signature.check rule signed with
  | Ok () -> signed
  | Error reason -> failwith reason

let amount_proof wallet delta amount blind =
  FB.encode_zero_proof (P.make_zero_proof_amount ~keyed:true ~math:true wallet.pk wallet.sk delta amount blind)

let operation ?(nonce = 1) ~fee ~timestamp wallet op_type amount delta blind extra =
  let fields =
    ["cipher", `String (FB.encode_cipher delta);
      "amount_commitment", `String (b64 (P.pedersen_commit_amount amount blind));
      "blinding", `String (b64 blind);
      "zero_proof", `String (amount_proof wallet delta amount blind)] @ extra in
  let tx = T.sign_with_privkey T.{from = wallet.address; to_ = wallet.address; public_key = Some wallet.public;
    amount = Z.of_int64 amount; nonce; ou = Z.of_int fee; timestamp;
    signature = ""; op_type; message = None; encrypted_data = Some (Yojson.Safe.to_string (`Assoc fields))} wallet.signing in
  if not (T.verify tx wallet.public) then failwith "private payment signature differs"; tx

let deposit ~fee ~timestamp w seed blind =
  operation ~fee ~timestamp w T.EncryptOp 10L (P.enc_value_seeded w.pk w.sk 10L seed) blind []

let range b remaining balance proof =
  let range = P.make_zero_proof_amount_range ~keyed:true ~math:true b.pk b.sk
    remaining balance (seed proof) in
  FB.encode_keyed_range_proof range

let withdraw ?(public = false) ~fee ~timestamp ~nonce b ~opening ~balance amount salt blind proof =
  let debit = P.enc_value_seeded b.pk b.sk amount (seed salt) in
  let field, next = if public then "public_range_proof", P.ct_sub_const ~math:true b.pk opening amount
    else "range_proof_balance", P.ct_sub b.pk opening debit in
  let value = range b next (Int64.sub balance amount) proof in
  operation ~nonce ~fee ~timestamp b T.DecryptOp amount debit (seed blind) [field, `String value]

let pair ?(fee = 3000) a b ~opening ~amount ~timestamp =
  [deposit ~fee ~timestamp a (seed 'e') (seed 'i');
    withdraw ~fee ~timestamp ~nonce:1 b ~opening ~balance:amount 5L 'd' 'j' 'r']
    |> T.consensus_order