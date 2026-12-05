(* SPDX-License-Identifier: BSD-3-Clause *)
(* Copyright (c) 2023-2026 Octra Labs <dev@octra.org> *)

type cipher_class =
  | Empty
  | Proven_cipher
  | Legacy_hfhe
  | Foreign
  | Malformed of string

type key_class =
  | Current
  | Historical
  | Missing
  | Malformed_key of string

type material = Without_source of key_class | Historical_commitment

type route =
  | Direct_key_switch
  | Keyed_migration
  | History_migration
  | Blocked

type status = {
  cipher_class : cipher_class;
  key_class : key_class;
  route : route;
  reason : string;
  source_commitment : bool;
  source_shape : bool;
}

let cipher_class_to_string = function
  | Empty -> "empty"
  | Proven_cipher -> "v3"
  | Legacy_hfhe -> "legacy_hfhe"
  | Foreign -> "foreign"
  | Malformed _ -> "malformed"

let key_class_to_string = function
  | Current -> "current"
  | Historical -> "historical"
  | Missing -> "missing"
  | Malformed_key _ -> "malformed"

let route_to_string = function
  | Direct_key_switch -> "direct_key_switch"
  | Keyed_migration -> "bound_migration"
  | History_migration -> "history_migration"
  | Blocked -> "blocked"

let can_key_switch status =
  status.route = Direct_key_switch

let can_keyed_migrate status =
  status.route = Keyed_migration

let needs_history_migration status =
  status.route = History_migration

let history_route ~active status =
  needs_history_migration status
  || (active && status.cipher_class = Proven_cipher && status.key_class = Missing)

let format_name = function
  | Empty -> "empty"
  | Proven_cipher -> "proven"
  | Legacy_hfhe -> "historical"
  | Foreign -> "foreign"
  | Malformed _ -> "malformed"

let read_cipher ~cap = function
  | "" | "0" -> `Class Empty
  | cipher when not (Crypto.FheBalance.is_fhe_cipher cipher) -> `Class Foreign
  | cipher ->
    match Crypto.FheBalance.decode_cipher ~cap cipher with
    | Ok ct when Pvac_ffi.cipher_has_key_linked_material ct -> `Proven ct
    | Ok _ -> `Class Legacy_hfhe
    | Error e -> `Class (Malformed e)

let classify_cipher ?(cap = true) cipher =
  match read_cipher ~cap cipher with `Class kind -> kind | `Proven _ -> Proven_cipher

let read_key ~details = function
  | None -> Without_source Missing
  | Some blob ->
    match Crypto.FheBalance.load_pubkey_result blob with
    | Error error -> Without_source (Malformed_key error)
    | Ok pk when Crypto.FheBalance.pubkey_supports_alias_rejection pk -> Without_source Current
    | Ok pk when details && Pvac_ffi.has_historical_commitment pk -> Historical_commitment
    | Ok _ -> Without_source Historical

let class_of_material = function
  | Without_source kind -> kind
  | Historical_commitment -> Historical

let inspect_key = read_key ~details:true
let classify_key blob = class_of_material (read_key ~details:false blob)

let status_of_material cipher_class material =
  let key_class = class_of_material material in
  let describe route reason =
    {cipher_class; key_class; route; reason; source_commitment = material = Historical_commitment; source_shape = false} in
  match cipher_class, key_class with
  | Empty, _ -> describe Direct_key_switch "encrypted balance is empty"
  | Proven_cipher, Current -> describe Keyed_migration "key-linked encrypted balance can migrate with equality proofs"
  | Proven_cipher, Historical -> describe History_migration "pvac pubkey proof circuit requires public or commitment history migration"
  | Proven_cipher, Missing -> describe Blocked "encrypted balance has no pvac pubkey"
  | Proven_cipher, Malformed_key error -> describe Blocked error
  | Legacy_hfhe, _ -> describe History_migration "legacy hfhe balance needs public-history replay or ciphertext migration proof"
  | Foreign, _ -> describe Blocked "encrypted balance is not hfhe"
  | Malformed error, _ -> describe Blocked ("encrypted balance is malformed: " ^ error)

let status_of_classes cipher_class key_class = status_of_material cipher_class (Without_source key_class)

let inspect_cipher ~cap cipher material =
  match read_cipher ~cap cipher with
  | `Class kind -> status_of_material kind material
  | `Proven ct ->
    let status = status_of_material Proven_cipher material in
    {status with source_shape = status.source_commitment && Pvac_ffi.historical_source_shape ct}

let status_of_state ~cap ~cipher ~pubkey =
  inspect_cipher ~cap cipher (inspect_key pubkey)