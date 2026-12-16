(* SPDX-License-Identifier: BSD-3-Clause *)
(* Copyright (c) 2023-2026 Octra Labs <dev@octra.org> *)

type pubkey
type seckey
type evalkey
type cipher
type params
type zero_proof
type range_proof
type cipher_shape = {
  slots : int;
  layers : int;
  edges : int;
  c0 : int;
  base_layers : int;
}

val isolate_worker : unit -> unit
val default_params : unit -> params
val keygen : params -> pubkey * seckey
val keygen_from_seed : params -> bytes -> pubkey * seckey
val make_evalkey : pubkey -> seckey -> int -> int -> evalkey

val enc_value_seeded : pubkey -> seckey -> int64 -> bytes -> cipher
val enc_values_seeded : pubkey -> seckey -> int64 array -> bytes -> cipher
val enc_zero_seeded : pubkey -> seckey -> bytes -> cipher

val dec_value : pubkey -> seckey -> cipher -> int64
val dec_values : pubkey -> seckey -> cipher -> int64 array

val ct_add : pubkey -> cipher -> cipher -> cipher
val ct_sub : pubkey -> cipher -> cipher -> cipher
val ct_mul_seeded : ?math:bool -> pubkey -> cipher -> cipher -> bytes -> cipher
val ct_mul_work : bool * int -> pubkey -> cipher -> cipher -> bytes -> cipher
val ct_scale : ?math:bool -> pubkey -> cipher -> int64 -> cipher
val ct_add_const : ?math:bool -> pubkey -> cipher -> int64 -> int64 -> cipher
val ct_sub_const : ?math:bool -> pubkey -> cipher -> int64 -> cipher
val ct_div_const : pubkey -> cipher -> int64 -> int64 -> cipher
val ct_square_seeded : ?math:bool -> pubkey -> cipher -> bytes -> cipher
val ct_recrypt_seeded : pubkey -> evalkey -> cipher -> bytes -> cipher

val commit_ct : pubkey -> cipher -> bytes
val cipher_has_key_linked_material : cipher -> bool
val historical_source_shape : cipher -> bool
val cipher_base_layers : cipher -> int
val cipher_shape : cipher -> cipher_shape
val cipher_matches_key : pubkey -> cipher -> bool
val cipher_bit_words : cipher -> int
val pubkey_bit_words : pubkey -> int
type sampling = {
  rows : int;
  columns : int;
  weight : int;
  noise : int;
  branches : int;
}
val pubkey_sampling : pubkey -> sampling
val pubkey_image_size : pubkey -> int
val cipher_mul_depth : cipher -> int
val cipher_is_wrapped_scalar : cipher -> bool
val pubkey_is_key_linked_extension : pubkey -> pubkey -> bool
val pubkey_powers_ok : pubkey -> bool
val balance_key : pubkey -> bool
val historical_key : pubkey -> bool
val balance_key_size : unit -> int
val wallet_key_wire : string -> bool
val wallet_key_material : string -> bool
val read_wallet_key : string -> pubkey option
val wallet_key_terms : unit -> bytes
val pubkey_supports_alias_rejection : pubkey -> bool
val has_historical_commitment : pubkey -> bool
val cipher_is_key_linked_extension : cipher -> cipher -> bool

val make_zero_proof : ?math:bool -> keyed:bool -> pubkey -> seckey -> cipher -> zero_proof

val verify_zero : ?math:bool -> keyed:bool -> pubkey -> cipher -> zero_proof -> bool

val make_zero_proof_amount : ?math:bool -> keyed:bool -> pubkey -> seckey -> cipher -> int64 -> bytes -> zero_proof

val verify_zero_amount : ?math:bool -> keyed:bool -> pubkey -> cipher -> zero_proof -> bytes -> bool

val verify_zero_amount_prior : ?math:bool -> keyed:bool -> pubkey -> cipher -> zero_proof -> bytes -> bool

val make_key_balance : ?math:bool -> keyed:bool -> pubkey -> seckey -> cipher -> int64 -> bytes -> zero_proof

val verify_zero_amount_key_switch :
  ?math:bool -> keyed:bool -> pubkey -> cipher -> zero_proof -> bytes -> bool

val verify_zero_amount_key_switch_prior :
  ?math:bool -> keyed:bool -> pubkey -> cipher -> zero_proof -> bytes -> bool

val make_zero_proof_amount_historical_migration :
  ?math:bool -> keyed:bool -> pubkey -> seckey -> cipher -> int64 -> bytes -> zero_proof

val verify_zero_amount_historical_migration :
  ?math:bool -> keyed:bool -> pubkey -> cipher -> zero_proof -> bytes -> bool

val verify_zero_amount_historical_prior :
  ?math:bool -> keyed:bool -> pubkey -> cipher -> zero_proof -> bytes -> bool

val make_zero_proof_amount_range : ?math:bool -> keyed:bool -> pubkey -> seckey -> cipher -> int64 -> bytes -> zero_proof

val pedersen_commit_amount : int64 -> bytes -> bytes
val pedersen_identity : unit -> bytes
val pedersen_add : bytes -> bytes -> bytes
val pedersen_sub : bytes -> bytes -> bytes

val make_range_proof : ?math:bool -> keyed:bool -> pubkey -> seckey -> cipher -> int64 -> range_proof

val verify_range : ?math:bool -> keyed:bool -> pubkey -> cipher -> range_proof -> bool

type agg_range_proof
val make_aggregated_range_proof : ?math:bool -> keyed:bool -> pubkey -> seckey -> cipher -> int64 -> agg_range_proof
val serialize_agg_range_proof : agg_range_proof -> bytes

val verify_range_any : ?math:bool -> keyed:bool -> pubkey -> cipher -> bytes -> bool -> bool
val verify_range_amount : ?math:bool -> keyed:bool -> pubkey -> cipher -> bytes -> bytes -> bool
val verify_owner_switch : signer:string -> stored:string -> public:string -> receipt:string ->
  pubkey -> cipher -> bytes -> bool
val verify_range_amount_prior : ?math:bool -> keyed:bool -> pubkey -> cipher -> bytes -> bytes -> bool

val serialize_cipher : cipher -> bytes
val serialize_cipher_public : cipher -> bytes
val deserialize_cipher : ?strict:bool -> ?cap:bool -> bytes -> cipher
val deserialize_cipher_result : bytes -> (cipher, string) result
val deserialize_cipher_prior_result : bytes -> (cipher, string) result
val deserialize_cipher_cap_result : bytes -> (cipher, string) result
val serialize_pubkey : pubkey -> bytes
val serialize_pubkey_historical : pubkey -> bytes
val deserialize_pubkey : bytes -> pubkey
val deserialize_pubkey_result : bytes -> (pubkey, string) result
val serialize_seckey : seckey -> bytes
val deserialize_seckey : bytes -> seckey
val serialize_zero_proof : zero_proof -> bytes
val serialize_amount_range_proof : zero_proof -> bytes
val deserialize_zero_proof : bytes -> zero_proof
val serialize_range_proof : range_proof -> bytes
val deserialize_range_proof : bytes -> range_proof

val aes_kat : unit -> bytes