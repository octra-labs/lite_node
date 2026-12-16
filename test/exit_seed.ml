(* SPDX-License-Identifier: BSD-3-Clause *)
(* Copyright (c) 2023-2026 Octra Labs <dev@octra.org> *)

type key = {
  address : string;
  public : string;
  secret : string;
}

let from_secret secret =
  let private_key =
    match Mirage_crypto_ec.Ed25519.priv_of_octets secret with
    | Ok value -> value
    | Error _ -> failwith "test key rejected"
  in
  let public =
    Mirage_crypto_ec.Ed25519.pub_of_priv private_key
    |> Mirage_crypto_ec.Ed25519.pub_to_octets
  in
  let address =
    Octra_core.Crypto.Address.address_from_pubkey (Base64.encode_exn public)
  in
  { address; public; secret }

let key index = from_secret (String.init 32 (fun byte -> Char.chr (index + byte)))
let assigned = Array.exists ((=) "--opening-replay") Sys.argv
let owner = key 1
let peers = if assigned then List.init 7 (fun i -> from_secret (String.make 32 (Char.chr (65 + i))))
  else List.init 4 (fun i -> key (40 + i))
let balance = Z.of_int (if assigned then 1_012_000 else 2_000_000)
let voters = List.map (fun (k : key) -> Octra_consensus.C_types.{address = k.address; pubkey = k.public},
    (if assigned then Octra_core.Validator_policy.min_bond else Z.one)) peers
  |> Octra_consensus.C_types.make_weighted_validator_set |> Result.get_ok