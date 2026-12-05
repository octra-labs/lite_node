(* SPDX-License-Identifier: BSD-3-Clause *)
(* Copyright (c) 2023-2026 Octra Labs <dev@octra.org> *)

val eligible :
  ?pulse:bool ->
  ?paid:bool ->
  ?cfg:Octra_core.Set_fold.cfg ->
  marks:bool ->
  mode:Octra_core.Rule_graph.mode ->
  head:int64 ->
  bonded_epoch:int64 ->
  snapshot:(Status_read_rpc.enrollment_snapshot, string) result ->
  Octra_core.Transaction.t ->
  Set_post.eligibility

val delivery_at :
  rules:Octra_core.Rule_graph.t -> signing:(unit -> Octra_core.Tx_signature.t) -> timed:(int -> bool) ->
  head:int option -> bonded_epoch:int64 -> snapshot:(Status_read_rpc.enrollment_snapshot, string) result ->
  Octra_core.Transaction.t -> Set_post.eligibility

val qualifying :
  address:string -> pubkey:string -> epoch:int -> Status_read_rpc.enrollment_snapshot -> (bool, string) result

val first_bond :
  Octra_consensus.C_types.validator_set -> address:string -> pubkey:string -> head:int ->
  Octra_core.Validator_entry.entry option -> (int64 option, string) result

val enrollment_views :
  first:(unit -> (int64 option, string) result) -> address:string -> pubkey:string -> epoch:int -> Status_read_rpc.enrollment_snapshot ->
  (Status_read_rpc.enrollment_snapshot, string) result * (Status_read_rpc.enrollment_snapshot, string) result

val generation :
  ?sets:(string option * string option) -> address:string -> pubkey:string -> head:int ->
  Octra_core.Validator_entry.entry option -> (int64 option, string) result

val bonded :
  control:Octra_core.Validator_control.t ->
  address:string ->
  pubkey:string ->
  (Status_read_rpc.enrollment_snapshot, string) result ->
  (bool, string) result