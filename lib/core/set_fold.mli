(* SPDX-License-Identifier: BSD-3-Clause *)
(* Copyright (c) 2023-2026 Octra Labs <dev@octra.org> *)

type t

type cfg = {
  window : int64;
  challenge : int64;
  rejoin_span : int64;
  pulse_gap : int64;
  cadence : int64;
  delay : int64;
  max_members : int;
  minimum : Validator_participation.minimum;
}

type final = {
  epoch : int64;
  proposal_id : string;
  set_hash : string;
  round : int option;
}

type proof = {
  vote : Octra_consensus.C_types.vote;
  commit : Octra_consensus.C_types.parent_commit;
}

type mark_claim = { epoch : int64; signature : string }
type mark_set = int64 * string * Octra_consensus.C_types.validator_set
type evidence = Pulse | Commit of proof | Marks of mark_claim list
type parent_view
val prepare_parent : ?rules:Rule_graph.t -> marks:bool -> chain_id:string ->
  Octra_consensus.C_types.parent_commit -> (parent_view, string) result

val marks_id : string
val encode_marks : mark_claim list -> string
val decode_marks : cfg -> string -> (mark_claim list, string) result
val evidence_of_message : marks:bool -> cfg -> string option -> (evidence, string) result
val verify_mark_claim : cfg -> chain_id:string -> epoch:int64 -> address:string ->
  sets:mark_set list -> mark_claim -> t -> (unit, string) result
val check_mark_claims : cfg -> epoch:int64 -> mark_claim list -> t -> (unit, string) result

type counts = {
  live : int;
  shadow : int;
  allowed : int;
}

type receipt = {
  marked : int64 list;
  pulse : int64 option;
}

type exclusion =
  | Member_missing
  | Pulse_missing
  | Pulse_future of int64
  | Pulse_old of int64
  | Pulse_short of { first : int64; last : int64 }
  | Marks_short of { low : int64; high : int64; signed : int; required : int }

type bonds
type cap_mode = Reject | Prune | By_bond of bonds
val by_bond : (unit -> (string * Z.t) list) -> cap_mode

val apply_mark_claims : ?cap_mode:cap_mode -> cfg -> chain_id:string -> epoch:int64 ->
  active:bool -> address:string -> sets:mark_set list -> mark_claim list -> t -> (t, string) result

val meta_key : string
val standard : cfg
val participating : cfg
val empty : t
val validate_cfg : cfg -> (unit, string) result
val consensus_id : cfg -> string
val replacement_limit : cfg -> int64
val note_set :
  cfg ->
  epoch:int64 ->
  active:string list ->
  t ->
  (t, string) result
val lock :
  cfg ->
  active:string list ->
  t ->
  ((t * bool), string) result
val seats : t -> int option
val receipt : address:string -> t -> receipt
val delay : cfg -> at:int64 -> t -> (t, string) result
val note_final :
  ?cap_mode:cap_mode ->
  cfg ->
  at:int64 ->
  active:string list ->
  final:final ->
  signers:string list ->
  t ->
  (t, string) result
val note_pulse :
  ?cap_mode:cap_mode ->
  ?credit:int64 ->
  cfg ->
  epoch:int64 ->
  active:bool ->
  address:string ->
  t ->
  (t, string) result
val find_final : int64 -> t -> final option
val apply_proof :
  ?rules:Rule_graph.t ->
  ?cap_mode:cap_mode ->
  cfg ->
  chain_id:string ->
  epoch:int64 ->
  active:bool ->
  address:string ->
  proof ->
  t ->
  (t, string) result
val allows :
  cfg ->
  start:int64 ->
  source:int64 ->
  address:string ->
  t ->
  bool
val change_epochs : cfg -> start:int64 -> t -> int64 list
val exclusion :
  cfg ->
  start:int64 ->
  source:int64 ->
  address:string ->
  t ->
  exclusion option
val filter :
  cfg ->
  start:int64 ->
  source:int64 ->
  Validator_entry.entry list ->
  t ->
  Validator_entry.entry list * counts
val decode_proof :
  vote_b64:string ->
  commit_b64:string ->
  (proof, string) result
val read_parent :
  ?rules:Rule_graph.t ->
  ?prepared:parent_view ->
  ?marks:bool ->
  chain_id:string ->
  Octra_consensus.C_types.parent_commit ->
  ((final * string list * string list), string) result
val advance :
  ?rules:Rule_graph.t ->
  ?prepared:parent_view ->
  ?cap_mode:cap_mode ->
  ?marks:bool ->
  cfg ->
  chain_id:string ->
  start:int64 ->
  at:int64 ->
  parent:Octra_consensus.C_types.parent_commit option ->
  t ->
  ((t * string option * bool), string) result
val proof_of_message : string option -> (proof option, string) result
val to_yojson : t -> Yojson.Safe.t
val of_yojson : Yojson.Safe.t -> (t, string) result
val to_string : t -> string
val of_string : string -> (t, string) result