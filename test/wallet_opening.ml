(* SPDX-License-Identifier: BSD-3-Clause *)
(* Copyright (c) 2023-2026 Octra Labs <dev@octra.org> *)

open Cipher_payment
module SA = Octra_core.Crypto.StealthAddress
module PT = Octra_core.Crypto.PrivateTransferV4
module SC = Octra_core.Crypto.StealthClaimV5
module Row = Octra_core.Ledger_types

let packet = "fyyFwbfvLBYqAYRGFlsCYP4Q52J4qPlslu0ZF0BL2hGE7v+39UnSEEPkkxjEVYAylV7lebXnfbJkcNYNYKh+QpY0xTw="
let ephemeral = "MoaJTNKEWm22oo+/BndgX4DlpiOFv04Qp5CuX942c2s="
let hex = SA.stealth_tag_to_hex
let get = function Ok x -> x | Error reason -> failwith reason
let point amount blind = b64 (P.pedersen_commit_amount amount blind)

let signed w op_type to_ nonce payload =
  T.sign_with_privkey T.{from = w.address; to_; public_key = Some w.public; nonce; op_type;
    amount = Z.zero; ou = Z.of_int 5000; timestamp = 1000.; signature = ""; message = None;
    encrypted_data = Some (Yojson.Safe.to_string payload)} w.signing

let send a ~public ~address ~opening =
  let view = SA.ed25519_pub_to_view_pubkey public |> Option.get |> Base64.decode_exn in
  let shared = get (SA.ecdh_shared_secret (Bytes.to_string (seed 'E')) view) in
  let delta = P.enc_value_seeded a.pk a.sk 7L (seed 'd') in
  let next = P.ct_sub a.pk opening delta in
  let blind = seed 'c' in
  let fields = PT.{version = 5; delta_cipher = FB.encode_cipher delta;
    commitment = b64 (P.commit_ct a.pk delta);
    range_proof_delta = range a delta 7L 'p'; range_proof_balance = range a next 3L 'q';
    eph_pub = ephemeral; stealth_tag = hex (SA.compute_stealth_tag shared); enc_amount = packet;
    claim_pub = hex (SA.compute_claim_pub (SA.compute_claim_secret shared) address);
    amount_commitment = point 7L blind; send_zero_proof = amount_proof a delta 7L blind} in
  signed a T.StealthOp "stealth" 2 (PT.to_json fields)

let open_note w (row : Row.stealth_output) =
  let view, _ = SA.derive_view_keypair w.signing in
  let shared = get (SA.ecdh_shared_secret view (Base64.decode_exn row.eph_pub)) in
  let secret = SA.compute_claim_secret shared in
  let wire = Base64.decode_exn row.enc_amount in
  if String.length wire <> 68 || row.stealth_tag <> hex (SA.compute_stealth_tag shared)
    || row.claim_pub <> hex (SA.compute_claim_pub secret w.address) then None else
  let key = Mirage_crypto.AES.GCM.of_secret shared in
  match Mirage_crypto.AES.GCM.authenticate_decrypt ~key ~nonce:(String.sub wire 0 12) (String.sub wire 12 56) with
  | None -> None
  | Some plain ->
    let amount = String.get_int64_le plain 0 and blind = Bytes.of_string (String.sub plain 8 32) in
    if amount < 0L || row.amount_commitment <> point amount blind then None else Some (amount, blind, hex secret)

let claim w row =
  let amount, blind, secret = Option.get (open_note w row) in
  let cipher = P.enc_value_seeded w.pk w.sk amount (seed 'v') in
  let fields = SC.{version = 5; output_id = row.id; claim_cipher = FB.encode_cipher cipher;
    commitment = b64 (P.commit_ct w.pk cipher); claim_secret = secret; zero_proof = amount_proof w cipher amount blind} in
  signed w T.ClaimOp w.address 1 (SC.to_json fields)