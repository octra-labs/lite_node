(* SPDX-License-Identifier: BSD-3-Clause *)
(* Copyright (c) 2023-2026 Octra Labs <dev@octra.org> *)

type schedule
type t
type head = { height : int64; root : string }
type signature = { signer : string; bytes : string }
type authority
type clock_vote = { through : int; signature : signature }
type marks
type slot = private { clock : string; index : Z.t }
type funding_point = private { clock_id : string; period_id : int64; skipped : int }
type work = Earned | Missing | Disqualified
type participation = private { address : string; weight : Z.t; count : int; signed : marks; until : int }
type part = private { first : int; stop : int; stake : Z.t; members : participation list }
type progress = private {
  period : int64;
  first_slot : Z.t;
  horizon : int;
  before : int;
  through : int;
  eligible : int;
  reward_hash : string;
  time_policy : string;
  opening : string;
  set_hash : string;
  parts : part list;
}

val schedule :
  chain_id:string -> origin_ms:Z.t -> window_ms:Z.t ->
  grace_ms:Z.t -> skew_ms:Z.t -> windows:int -> (schedule, string) result
val finalized_clock : schedule -> schedule
val uses_finalized_clock : schedule -> bool
val identity : schedule -> string
val chain_id : schedule -> string
val period_id : t -> int64
val matches_period : t -> id:int64 -> closed:int -> opening:string -> bool
val first_open : t -> Z.t
val member_key : t -> string -> string option
val work_slot : t -> int -> (Z.t, string) result
val current_window : t -> now_ms:Z.t -> int option
val due :
  ?validators:Octra_consensus.C_types.validator_set -> t ->
  signer:string -> now_ms:Z.t -> (int option, string) result
val period_seconds : schedule -> Z.t
val windows : schedule -> int
val signing_room : schedule -> error_ms:Z.t -> delay_ms:Z.t -> (Z.t, string) result
val fold_marks : (int -> 'a -> 'a) -> participation -> 'a -> 'a
val slot_at : schedule -> Z.t -> (slot, string) result
val opening_ms : schedule -> Z.t -> Z.t
val first_edge : schedule -> int64 -> Z.t
val funding_edge : schedule -> at_ms:Z.t -> (funding_point, string) result
val funded_time : schedule -> funding_point -> opening:string ->
  validators:Octra_consensus.C_types.validator_set -> (t, string) result
val fee_slot : schedule -> epoch_ts:float -> (slot, string) result
val work_at : progress -> slot -> ((string * Z.t * work) list, string) result
val encode_schedule : schedule -> string
val decode_schedule : string -> (schedule, string) result
val create :
  schedule -> period:int64 -> first:int -> opening:string ->
  validators:Octra_consensus.C_types.validator_set -> (t, string) result
val work_guard : t -> window:int -> now_ms:Z.t -> bool
val check_epoch : t -> through:int -> epoch_ts:float -> (unit, string) result
val clock_limit : int
val due_clock : t -> now_ms:Z.t -> int option
val resumes : t -> through:int -> bool
val next_period : t -> through:int -> (int64, string) result
val authority : since:int64 -> Octra_consensus.C_types.validator_set -> (authority, string) result
val closing_term : authority -> int64 * string
val closing_members : authority -> Octra_consensus.C_types.validator_set
val clock_set : t -> authority option -> Octra_consensus.C_types.validator_set
val retired_clock : authority -> t -> through:int -> term:(int64 * string) -> pub:string -> signature:string ->
  (unit, string) result
val clock_message : ?authority:authority -> t -> through:int -> (string, string) result
val sign_clock :
  ?authority:authority -> t -> key:Mirage_crypto_ec.Ed25519.priv -> now_ms:Z.t -> through:int ->
  (signature, string) result
val check_clock : ?authority:authority -> t -> through:int -> signature -> (unit, string) result
val close_clocks :
  ?authority:authority -> ?cut:(string -> int64 option) -> ?work:(int * Octra_consensus.C_types.validator_set) list ->
  t -> through:int -> reward_hash:string -> clock_vote list ->
  (t * progress, string) result
val work_message :
  ?validators:Octra_consensus.C_types.validator_set -> t ->
  window:int -> head:head -> (string, string) result
val sign_work :
  ?validators:Octra_consensus.C_types.validator_set -> t -> key:Mirage_crypto_ec.Ed25519.priv ->
  now_ms:Z.t -> window:int -> head:head -> (signature, string) result
val note :
  ?validators:Octra_consensus.C_types.validator_set -> t ->
  window:int -> head:head -> signature -> (t, string) result
val note_at :
  ?validators:Octra_consensus.C_types.validator_set -> t -> epoch_ts:float ->
  window:int -> head:head -> signature -> (t, string) result
val encode : t -> string
val decode :
  schedule -> validators:Octra_consensus.C_types.validator_set -> string ->
  (t, string) result
val decode_using :
  schedule -> validators:Octra_consensus.C_types.validator_set ->
  lookup:(Z.t -> (Octra_consensus.C_types.validator_set, string) result Lwt.t) ->
  string -> (t, string) result Lwt.t
type lookup = Z.t -> (Octra_consensus.C_types.validator_set, string) result
val decode_range :
  schedule -> validators:Octra_consensus.C_types.validator_set ->
  range:(start:Z.t -> stop:Z.t -> (lookup, string) result Lwt.t) ->
  string -> (t * lookup, string) result Lwt.t