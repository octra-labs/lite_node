(* SPDX-License-Identifier: BSD-3-Clause *)
(* Copyright (c) 2023-2026 Octra Labs <dev@octra.org> *)

module C = Octra_consensus.C_types
module Q = Octra_consensus.C_qc
module H = Octra_consensus.C_hash
module Codec = Octra_consensus.C_codec

let check path =
  let json = Yojson.Safe.from_file path in
  let open Yojson.Safe.Util in
  let field name = json |> member name |> to_string in
  let validator_set = Codec.decode_validator_set (Base64.decode_exn (field "validator_set")) in
  let final = Codec.decode_finalize (Base64.decode_exn (field "finalize")) in
  let chain_id = final.chain_id in
  let verify_vote (v : C.vote) = Option.fold ~none:false ~some:(fun pubkey_raw ->
    H.verify_vote ~pubkey_raw v) (C.pubkey_of_addr validator_set v.validator) in
  let live = Q.validate_persisted_finalize ~chain_id ~validator_set ~verify_vote in
  if Octra_consensus.Finality_log.hex (Octra_consensus.C_config.validator_set_hash validator_set) = field "signers"
    || live final = Q.Valid || List.exists verify_vote final.precommits then failwith "old checkpoint accepted";
  let module Ed = Mirage_crypto_ec.Ed25519 in
  let keys = List.init 5 (fun i ->
    let key = Ed.priv_of_octets (String.make 32 (Char.chr (65 + i))) |> Result.get_ok in
    Ed.(pub_of_priv key |> pub_to_octets), key) in
  let header = {final.header with parent_commit_hash = Octra_net.Hash_domain.nil_hash} in
  let proposal_id = H.proposal_id header in
  let sign (v : C.vote) =
    let public = Option.get (C.pubkey_of_addr validator_set v.validator) in
    let vote = {v with proposal_id} in
    {vote with signature = Ed.sign ~key:(List.assoc public keys) (H.vote_sign_bytes vote)} in
  let precommits = List.map sign final.precommits in
  let current = {final with header; proposal_id; precommits; parent_commit = None} in
  if live current <> Q.Valid then failwith "assigned certificate refused";
  match precommits with
  | first :: rest ->
    let broken = {first with signature = String.make 64 '\x00'} in
    if live {current with precommits = broken :: rest} <> Q.Invalid "signature"
      || live {current with precommits = []} <> Q.Invalid "quorum"
    then failwith "certificate verification differs"
  | [] -> failwith "checkpoint votes missing"