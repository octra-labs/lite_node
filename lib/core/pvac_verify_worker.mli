(* SPDX-License-Identifier: BSD-3-Clause *)
(* Copyright (c) 2023-2026 Octra Labs <dev@octra.org> *)


module P = Pvac_verify_protocol
module Channel = Compute_pool

type priority = Channel.priority = Required | Speculative

type outcome = Completed of P.response | Timed_out | Memory_exceeded | Busy | Unavailable of string | Failed of string

type verification_failure = Proof_rejected of string
  | Worker_busy
  | Worker_unavailable of string
  | Worker_timed_out
  | Worker_memory_exceeded
  | Worker_failed of string

type control = Proof_link.control = Continue | Cancel

type stream = { fd : Unix.file_descr; data : Buffer.t; mutable open_ : bool; }
val capacity_of_getenv : (string -> string option) -> int
val capacity : int
val proof_channel : Channel.t
val float_env : string -> float -> float -> float -> float
val int_env : string -> int -> int -> int -> int
val timeout_seconds : unit -> float
val max_rss_mb : unit -> int
val executable_paths : unit -> string list
val executable : string -> bool
val worker_path : unit -> string option
val monotonic_seconds : unit -> float

external wait_io : Unix.file_descr -> Unix.file_descr -> Unix.file_descr -> int -> int = "octra_io_wait"
val read_rss_mb : int -> int option
val close_noerr : Unix.file_descr -> unit
val terminate : int -> unit
val close_stream : ?close:(Unix.file_descr -> unit) -> stream -> unit
val append : stream -> int -> bytes -> int -> (unit, string) result
val read_available : ?close:(Unix.file_descr -> unit) -> stream -> int -> bytes -> (unit, string) result
val write_available : Unix.file_descr -> string -> int ref -> (bool, string) result
val poll_status : int -> Unix.process_status option
val process_response : string -> string -> string -> Unix.process_status -> outcome
val exchange : ?control:control Atomic.t -> ?pipe:(unit -> Unix.file_descr * Unix.file_descr) ->
  ?arguments:string list -> ?limit:int -> ?deadline:float -> ?memory:int -> string -> string ->
  (string * string * Unix.process_status, outcome) result
val run_process : ?control:control Atomic.t -> ?pipe:(unit -> Unix.file_descr * Unix.file_descr) ->
  ?deadline:float -> ?memory:int -> string -> P.request -> outcome

type session = { program : string; pid : int; input : Unix.file_descr; output : Unix.file_descr; key : (string * string) option; }
val close_session : session -> unit
val retire_pid : int -> unit Lwt.t
val retire_session : session -> unit Lwt.t
val open_session : ?on_exit:(int -> unit) -> ?arguments:string list -> string -> session
val session_exchange : ?read:(Unix.file_descr -> bytes -> int -> int -> int) -> ?write:(Unix.file_descr ->
  string -> int -> int -> int) -> ?wait:(Unix.file_descr -> Unix.file_descr -> Unix.file_descr -> int ->
  int) -> control:control Atomic.t -> deadline:float -> session -> string -> (string, outcome) result
val run_recovery : Proof_keeper.t -> control:control Atomic.t -> memory:int -> string -> P.request ->
  Proof_keeper.recovery -> outcome
val run_prepared : ?deadline:float -> control:Proof_link.control Atomic.t -> memory:int -> string ->
  Proof_keeper.t -> Pvac_verify_protocol.request -> outcome
type check_use = {worker : string; hash : string; slots : Proof_keeper.slot_view list;
  selected : int option; warm : int; cold : int; reused : bool; answer : outcome}
val with_check_trace : (check_use -> unit) -> (unit -> 'a) -> 'a
val run_unmanaged : ?control:control Atomic.t -> ?deadline:float -> Pvac_verify_protocol.request -> outcome
val run_sync : ?priority:priority -> P.request -> outcome
val try_run_sync : ?priority:priority -> P.request -> outcome
val run : ?priority:priority -> P.request -> outcome Lwt.t
val checked_job : ?reservation:Channel.reservation -> ?wait:bool -> priority:Channel.priority ->
  (control:control Atomic.t -> P.request -> outcome) -> P.request -> outcome Lwt.t

module Reply : sig
  type 'a t
  val empty : 'a t
  val find : 'a -> string -> string -> 'a t -> P.response option
  val record : slots:int -> 'a -> string -> string -> outcome -> 'a t -> 'a t
end

val run_joined : ?reservation:Channel.reservation -> ?priority:priority -> P.request -> outcome Lwt.t
val channel_stats : unit -> Channel.stats
val verification_failure_message : verification_failure -> string
val classified_outcome_result : outcome -> (unit, verification_failure) result
val outcome_result : outcome -> (unit, string) result
val with_rules : keyed:bool -> math:bool -> P.request -> P.request
val classified_result : ?math:bool -> keyed:bool -> ?priority:priority -> P.request ->
  (unit, verification_failure) result Lwt.t
val result : ?math:bool -> keyed:bool -> ?priority:priority -> P.request -> (unit, string) result Lwt.t
val result_sync : ?math:bool -> keyed:bool -> ?priority:priority -> P.request -> (unit, string) result
val classified_result_sync : ?math:bool -> keyed:bool -> ?priority:priority -> P.request ->
  (unit, verification_failure) result
val try_classified_result_sync : ?math:bool -> keyed:bool -> ?priority:priority -> P.request ->
  (unit, verification_failure) result
val try_result_sync : ?math:bool -> keyed:bool -> ?priority:priority -> P.request -> (unit, string) result
val session_ready : unit -> (unit, string) result
val prepared_config : workers:int -> memory:int -> (unit, string) result
val start_prepared : ?workers:int -> unit -> unit
val ready_sync : unit -> (unit, string) result
val ready : unit -> (unit, string) result Lwt.t
val verify_encrypt_with_priority : keyed:bool -> math:bool -> priority -> strict:bool -> pubkey:string ->
  cipher:string -> amount:Z.t -> proof:string -> commitment:string -> blinding:string ->
  (unit, string) result Lwt.t
val verify_encrypt_classified_with_priority : keyed:bool -> math:bool -> priority -> strict:bool ->
  pubkey:string -> cipher:string -> amount:Z.t -> proof:string -> commitment:string -> blinding:string ->
  (unit, verification_failure) result Lwt.t
val verify_encrypt : keyed:bool -> math:bool -> strict:bool -> pubkey:string -> cipher:string ->
  amount:Z.t -> proof:string -> commitment:string -> blinding:string -> (unit, string) result Lwt.t
val verify_claim_with_priority : keyed:bool -> math:bool -> priority -> strict:bool -> pubkey:string ->
  cipher:string -> proof:string -> commitment:string -> (unit, string) result Lwt.t
val verify_claim : keyed:bool -> math:bool -> strict:bool -> pubkey:string -> cipher:string ->
  proof:string -> commitment:string -> (unit, string) result Lwt.t
val verify_claim_classified_with_priority : keyed:bool -> math:bool -> priority -> strict:bool ->
  pubkey:string -> cipher:string -> proof:string -> commitment:string ->
  (unit, verification_failure) result Lwt.t
val verify_claim_classified : keyed:bool -> math:bool -> strict:bool -> pubkey:string -> cipher:string ->
  proof:string -> commitment:string -> (unit, verification_failure) result Lwt.t
val verify_key_switch_claim_with_priority : keyed:bool -> math:bool -> priority -> strict:bool ->
  pubkey:string -> cipher:string -> proof:string -> commitment:string -> (unit, string) result Lwt.t
val verify_key_switch_claim : keyed:bool -> math:bool -> strict:bool -> pubkey:string -> cipher:string ->
  proof:string -> commitment:string -> (unit, string) result Lwt.t
val verify_key_switch_claim_classified_with_priority : keyed:bool -> math:bool -> priority -> strict:bool ->
  pubkey:string -> cipher:string -> proof:string -> commitment:string ->
  (unit, verification_failure) result Lwt.t
val verify_key_switch_claim_classified : keyed:bool -> math:bool -> strict:bool -> pubkey:string ->
  cipher:string -> proof:string -> commitment:string -> (unit, verification_failure) result Lwt.t
val verify_historical_migration_claim_with_priority : keyed:bool -> math:bool -> priority -> strict:bool ->
  pubkey:string -> cipher:string -> proof:string -> commitment:string -> (unit, string) result Lwt.t
val verify_historical_migration_claim : keyed:bool -> math:bool -> strict:bool -> pubkey:string ->
  cipher:string -> proof:string -> commitment:string -> (unit, string) result Lwt.t
val verify_historical_migration_claim_classified_with_priority : keyed:bool -> math:bool -> priority ->
  strict:bool -> pubkey:string -> cipher:string -> proof:string -> commitment:string ->
  (unit, verification_failure) result Lwt.t
val verify_historical_migration_claim_classified : keyed:bool -> math:bool -> strict:bool -> pubkey:string ->
  cipher:string -> proof:string -> commitment:string -> (unit, verification_failure) result Lwt.t
val verify_range_with_priority : keyed:bool -> math:bool -> priority -> strict:bool -> pubkey:string ->
  cipher:string -> proof:string -> (unit, string) result Lwt.t
val verify_range_classified_with_priority : keyed:bool -> math:bool -> priority -> strict:bool ->
  pubkey:string -> cipher:string -> proof:string -> (unit, verification_failure) result Lwt.t
val verify_range : keyed:bool -> math:bool -> strict:bool -> pubkey:string -> cipher:string ->
  proof:string -> (unit, string) result Lwt.t
val verify_zero_sync : keyed:bool -> math:bool -> pubkey:string -> cipher:string -> proof:string ->
  (unit, string) result
val verify_zero_sync_classified : keyed:bool -> math:bool -> pubkey:string -> cipher:string ->
  proof:string -> (unit, verification_failure) result
val verify_claim_sync : keyed:bool -> math:bool -> strict:bool -> pubkey:string -> cipher:string ->
  proof:string -> commitment:string -> (unit, string) result
val verify_claim_sync_classified : keyed:bool -> math:bool -> strict:bool -> pubkey:string ->
  cipher:string -> proof:string -> commitment:string -> (unit, verification_failure) result
val verify_range_sync : keyed:bool -> math:bool -> strict:bool -> pubkey:string -> cipher:string ->
  proof:string -> (unit, string) result
val verify_range_amount_sync : keyed:bool -> math:bool -> strict:bool -> pubkey:string -> cipher:string ->
  proof:string -> commitment:string -> (unit, string) result
val verify_range_amount_sync_classified : keyed:bool -> math:bool -> strict:bool -> pubkey:string ->
  cipher:string -> proof:string -> commitment:string -> (unit, verification_failure) result
val try_verify_range_amount_sync_classified : keyed:bool -> math:bool -> strict:bool -> pubkey:string ->
  cipher:string -> proof:string -> commitment:string -> (unit, verification_failure) result
val try_verify_zero_sync : keyed:bool -> math:bool -> pubkey:string -> cipher:string -> proof:string ->
  (unit, string) result
val try_verify_zero_sync_classified : keyed:bool -> math:bool -> pubkey:string -> cipher:string ->
  proof:string -> (unit, verification_failure) result
val try_verify_claim_sync : keyed:bool -> math:bool -> strict:bool -> pubkey:string -> cipher:string ->
  proof:string -> commitment:string -> (unit, string) result
val try_verify_claim_sync_classified : keyed:bool -> math:bool -> strict:bool -> pubkey:string ->
  cipher:string -> proof:string -> commitment:string -> (unit, verification_failure) result
val try_verify_range_sync : keyed:bool -> math:bool -> strict:bool -> pubkey:string -> cipher:string ->
  proof:string -> (unit, string) result
val try_verify_range_sync_classified : keyed:bool -> math:bool -> strict:bool -> pubkey:string ->
  cipher:string -> proof:string -> (unit, verification_failure) result
val verify_circle_cell_with_priority : keyed:bool -> math:bool -> priority -> strict:bool -> pubkey:string ->
  cipher:string -> ciphertext_commitment:string -> proof_kind:P.circle_proof -> proof:string ->
  amount_commitment:string -> (unit, string) result Lwt.t
val verify_circle_cell : keyed:bool -> math:bool -> strict:bool -> pubkey:string -> cipher:string ->
  ciphertext_commitment:string -> proof_kind:P.circle_proof -> proof:string -> amount_commitment:string ->
  (unit, string) result Lwt.t
val verify_circle_cell_sync : keyed:bool -> math:bool -> strict:bool -> pubkey:string -> cipher:string ->
  ciphertext_commitment:string -> proof_kind:P.circle_proof -> proof:string -> amount_commitment:string ->
  (unit, string) result