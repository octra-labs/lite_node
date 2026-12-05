(* SPDX-License-Identifier: BSD-3-Clause *)
(* Copyright (c) 2023-2026 Octra Labs <dev@octra.org> *)

type kat =
  | Kat_missing
  | Kat_current
  | Kat_mismatch

type failure = {
  tag : string;
  reason : string;
  user_reason : string;
}

exception Worker_retry of string
exception Worker_stopped of string

val cipher_proof_id : string

val worker_retry : ?wait:(float -> unit Lwt.t) -> ?report:(float -> string -> unit) ->
  (unit -> 'a Lwt.t) -> 'a Lwt.t

type failure_action = Reject | Retry

type history_lookup = address:string -> cipher:string -> Pvac_legacy_public_replay.decision

type field_policy =
  | First_field
  | Unique_fields
  | Public_debit_fields

val field_policy_of_mode : Rule_graph.mode -> field_policy
val fields_at : Rule_graph.t -> epoch:int -> (field_policy, Rule_graph.fault) result
val output_number : string option -> (int64, string) result

type balance_plan = {
  current_cipher : string;
  next_cipher : string;
}

type key_switch_plan = {
  old_key_hash : string;
  old_pubkey : string option;
  new_key_hash : string;
  new_pubkey : string;
  new_cipher : string option;
  source_cipher : string;
}

type key_switch_artifact

type private_artifact

val plan_bytes : private_artifact -> int option

type key_switch_apply = {
  old_key_hash : string;
  new_key_hash : string;
  migrated_cipher : bool;
}

type key_switch_rejection = {
  failure : failure;
  consume_nonce : bool;
}

type key_switch_outcome =
  | Key_switch_applied of key_switch_apply
  | Key_switch_rejected of key_switch_rejection

type stealth_plan = {
  stealth_current_cipher : string;
  stealth_next_cipher : string;
  stealth_delta_cipher : string;
  stealth_range_proof_delta : string;
  stealth_range_proof_balance : string;
  stealth_tag : string;
  stealth_eph_pub : string;
  stealth_enc_amount : string;
  stealth_claim_pub : string;
  stealth_amount_commitment : string;
}

type stealth_range = {
  delta_ok : bool;
  balance_ok : bool;
}

type claim_plan = {
  claim_output_id : int;
  claim_cipher : string;
}

type prepared =
  | Prepared_encrypt of balance_plan
  | Prepared_decrypt of balance_plan
  | Prepared_key_switch of key_switch_plan
  | Prepared_stealth of stealth_plan
  | Prepared_claim of claim_plan * balance_plan

type private_rejection = {
  private_error : failure;
  private_preverify_reason : string;
}

type key_switch_binding =
  | Key_switch_prepared of prepared
  | Key_switch_source_changed
  | Key_switch_artifact_invalid of failure

type private_binding =
  | Private_prepared of prepared
  | Private_source_changed
  | Private_artifact_invalid of private_rejection

val hash_prepared : prepared -> string

val keyed_stealth_output_marker : string

val stealth_output_is_keyed :
  Ledger_types.stealth_output ->
  bool

val claim_gate :
  string ->
  Ledger_types.stealth_output ->
  Crypto.StealthClaimV5.t ->
  (unit, failure) result

val kat_state : Ledger.t -> string -> kat

val backfill_kat : Ledger.t -> string -> unit

val encrypt_plan : registered:bool ->
  keyed:bool -> ?math:bool ->
  field_policy:field_policy ->
  strict:bool ->
  ?worker_priority:Compute_pool.priority ->
  ?result_policy:Private_result_policy.t ->
  Ledger.t ->
  Transaction.t ->
  (balance_plan, failure) result Lwt.t

val prepare_encrypt_plan : registered:bool ->
  field_policy:field_policy ->
  ?cap:bool ->
  ?result_policy:Private_result_policy.t ->
  Ledger.t ->
  Transaction.t ->
  (balance_plan, failure) result Lwt.t

val decrypt_plan : registered:bool ->
  keyed:bool -> ?math:bool ->
  field_policy:field_policy ->
  strict:bool ->
  ?worker_priority:Compute_pool.priority ->
  ?result_policy:Private_result_policy.t ->
  Ledger.t ->
  Transaction.t ->
  (balance_plan, failure) result Lwt.t

val prepare_decrypt_plan : registered:bool ->
  field_policy:field_policy ->
  ?cap:bool ->
  ?result_policy:Private_result_policy.t ->
  Ledger.t ->
  Transaction.t ->
  (balance_plan, failure) result Lwt.t

val apply_encrypt_plan :
  fee:Z.t ->
  Ledger.t ->
  Transaction.t ->
  balance_plan ->
  (balance_plan, failure) result Lwt.t

val apply_decrypt_plan :
  fee:Z.t ->
  Ledger.t ->
  Transaction.t ->
  balance_plan ->
  (balance_plan, failure) result Lwt.t

val apply_encrypt : registered:bool ->
  keyed:bool -> ?math:bool ->
  field_policy:field_policy ->
  strict:bool ->
  ?result_policy:Private_result_policy.t ->
  Ledger.t ->
  Transaction.t ->
  (balance_plan, failure) result Lwt.t

val apply_decrypt : registered:bool ->
  keyed:bool -> ?math:bool ->
  field_policy:field_policy ->
  strict:bool ->
  ?result_policy:Private_result_policy.t ->
  Ledger.t ->
  Transaction.t ->
  (balance_plan, failure) result Lwt.t

val key_switch_plan : registered:bool ->
  keyed:bool -> ?math:bool ->
  ?cipher_mode:Rule_graph.mode ->
  field_policy:field_policy ->
  strict:bool ->
  ?history:history_lookup ->
  Ledger.t ->
  Transaction.t ->
  (key_switch_plan, failure) result Lwt.t

val preverify_key_switch_artifact : registered:bool ->
  keyed:bool -> ?math:bool ->
  ?cipher_mode:Rule_graph.mode ->
  field_policy:field_policy ->
  strict:bool ->
  ?worker_priority:Compute_pool.priority ->
  Ledger.t ->
  Transaction.t ->
  (key_switch_artifact, failure) result Lwt.t

val key_switch_failure_retryable : failure -> bool

val private_failure_retryable : failure -> bool

val failure_action : failure -> failure_action

val bind_key_switch_artifact : registered:bool ->
  keyed:bool -> ?math:bool ->
  ?cipher_mode:Rule_graph.mode ->
  field_policy:field_policy ->
  strict:bool ->
  Ledger.t ->
  Transaction.t ->
  key_switch_artifact ->
  key_switch_binding Lwt.t

val preverify_private_artifact : registered:bool ->
  keyed:bool -> ?math:bool ->
  field_policy:field_policy ->
  strict:bool ->
  ?worker_priority:Compute_pool.priority ->
  ?result_policy:Private_result_policy.t ->
  Ledger.t ->
  Transaction.t ->
  (private_artifact, failure) result Lwt.t

val verify_private : registered:bool ->
  keyed:bool -> ?math:bool ->
  field_policy:field_policy ->
  strict:bool ->
  ?worker_priority:Compute_pool.priority ->
  ?result_policy:Private_result_policy.t ->
  Ledger.t ->
  Transaction.t ->
  (prepared, private_rejection) result Lwt.t

val bind_private_artifact : registered:bool ->
  keyed:bool -> ?math:bool ->
  field_policy:field_policy ->
  strict:bool ->
  ?result_policy:Private_result_policy.t ->
  Ledger.t ->
  Transaction.t ->
  private_artifact ->
  private_binding Lwt.t

val prepared_current : registered:bool ->
  field_policy:field_policy ->
  ?cap:bool ->
  Ledger.t ->
  Transaction.t ->
  prepared ->
  bool Lwt.t

val key_switch_cache_key : registered:bool ->
  keyed:bool -> ?math:bool ->
  ?cipher_mode:Rule_graph.mode ->
  field_policy ->
  bool ->
  Ledger.t ->
  Transaction.t ->
  string Lwt.t

val prepare_key_switch_plan : registered:bool ->
  keyed:bool -> ?math:bool ->
  ?cipher_mode:Rule_graph.mode ->
  field_policy:field_policy ->
  ?cap:bool ->
  Ledger.t ->
  Transaction.t ->
  (key_switch_plan, failure) result Lwt.t

val key_switch_requests_legacy_public_migration :
  field_policy:field_policy ->
  Transaction.t ->
  bool

val key_switch_requests_historical_owner_proof :
  field_policy:field_policy ->
  Transaction.t ->
  bool

val key_switch_requests_cipher_proof :
  field_policy:field_policy -> Transaction.t -> bool

val key_switch_requests_legacy_audit :
  ?cipher_mode:Rule_graph.mode ->
  field_policy:field_policy ->
  Transaction.t ->
  bool

val apply_key_switch : registered:bool ->
  keyed:bool -> ?math:bool ->
  ?cipher_mode:Rule_graph.mode ->
  field_policy:field_policy ->
  strict:bool ->
  ?history:history_lookup ->
  Ledger.t ->
  Transaction.t ->
  key_switch_outcome Lwt.t

val apply_key_switch_plan : registered:bool ->
  fee:Z.t ->
  Ledger.t ->
  Transaction.t ->
  key_switch_plan ->
  key_switch_outcome Lwt.t

val record_switch : registered:bool -> keyed:bool -> math:bool -> field_policy:field_policy ->
  history:history_lookup -> fee:Z.t -> Ledger.t -> Transaction.t ->
  (key_switch_plan * (unit -> key_switch_outcome Lwt.t), failure) result Lwt.t

val stealth_plan : registered:bool ->
  field_policy:field_policy ->
  ?cap:bool ->
  ?worker_priority:Compute_pool.priority ->
  ?result_policy:Private_result_policy.t ->
  Ledger.t ->
  Transaction.t ->
  (stealth_plan, failure) result Lwt.t

val prepare_stealth_plan : registered:bool ->
  field_policy:field_policy ->
  ?cap:bool ->
  ?worker_priority:Compute_pool.priority ->
  ?result_policy:Private_result_policy.t ->
  Ledger.t ->
  Transaction.t ->
  (stealth_plan, failure) result Lwt.t

val stealth_inline_range : registered:bool ->
  keyed:bool -> ?math:bool ->
  strict:bool ->
  ?worker_priority:Compute_pool.priority ->
  Ledger.t ->
  Transaction.t ->
  stealth_plan ->
  (stealth_range, failure) result Lwt.t

val stealth_accept_range :
  stealth_range ->
  (unit, failure) result

val stealth_binding : registered:bool ->
  keyed:bool -> ?math:bool ->
  field_policy:field_policy ->
  strict:bool ->
  ?worker_priority:Compute_pool.priority ->
  Ledger.t ->
  Transaction.t ->
  stealth_plan ->
  (unit, failure) result Lwt.t

val claim_plan : registered:bool ->
  keyed:bool -> ?math:bool ->
  field_policy:field_policy ->
  strict:bool ->
  ?worker_priority:Compute_pool.priority ->
  Ledger.t ->
  Transaction.t ->
  (claim_plan, failure) result Lwt.t

val prepare_claim_plan :
  field_policy:field_policy ->
  ?cap:bool ->
  Ledger.t ->
  Transaction.t ->
  (claim_plan, failure) result Lwt.t

val claim_balance_plan : registered:bool ->
  ?cap:bool ->
  ?worker_priority:Compute_pool.priority ->
  ?result_policy:Private_result_policy.t ->
  Ledger.t ->
  Transaction.t ->
  claim_plan ->
  (balance_plan, failure) result Lwt.t