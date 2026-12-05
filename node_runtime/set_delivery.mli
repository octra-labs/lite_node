(* SPDX-License-Identifier: BSD-3-Clause *)
(* Copyright (c) 2023-2026 Octra Labs <dev@octra.org> *)

val receipt_at : store:Octra_core.Store_irmin.t -> head:(unit -> Octra_core.Head_manifest.t option) ->
  address:string -> epoch:int64 -> (Octra_core.Set_fold.receipt, string) result Lwt.t

type staged

type transport = Octra_net.P2p_frame.frame -> Octra_core.Transaction.t ->
  (unit, Set_post.failure) result Lwt.t

val proof_fields : Octra_core.Set_fold.proof -> (string * Yojson.Safe.t) list
val mark_fields : ?base:(string * Yojson.Safe.t) list -> ?cfg:Octra_core.Set_fold.cfg -> epoch:int64 -> chain_id:string -> address:string ->
  state:Octra_core.Set_fold.t -> Octra_core.Set_fold.proof list ->
  ((string * Yojson.Safe.t) list, string) result

val mark_fields_at : ?base:(string * Yojson.Safe.t) list -> ?cfg:Octra_core.Set_fold.cfg -> store:Octra_core.Store_irmin.t ->
  head:(unit -> Octra_core.Head_manifest.t option) -> epoch:int64 -> state_root:string ->
  chain_id:string -> address:string -> Octra_core.Set_fold.proof list ->
  ((string * Yojson.Safe.t) list, string) result Lwt.t

val sign : ?timed:bool -> ?marks:bool -> ?book:Octra_core.Fee_opening.t -> at:(Octra_core.Rule_graph.t * int64) option ->
  signing:Octra_core.Tx_signature.t -> key:string -> Octra_core.Transaction.t -> (Octra_core.Transaction.t, string) result

val stage : ?frame:Opening_frame.t -> ?opening:Octra_core.Fee_state.block -> ?fees:Octra_core.Fee_opening.t ->
  ?guard:Node_rest_facade.guard -> bft_mode:bool -> Node_rest_facade.runtime -> Octra_core.Ledger.t ->
  Octra_core.Transaction.t -> (staged, string) result Lwt.t

val put : retry:Set_post.retry -> Set_post.t -> staged -> unit

val submit_reply : id:int -> status:int -> Octra_core.Transaction.t -> string ->
  (unit, Set_post.failure) result

val retry : ?frame:Opening_frame.t -> ?opening:Octra_core.Fee_state.block -> ?fees:Octra_core.Fee_opening.t ->
  ?guard:Node_rest_facade.guard -> bft_mode:bool -> Node_rest_facade.runtime -> Octra_core.Ledger.t -> deliver:transport ->
  Octra_core.Transaction.t -> (unit, Set_post.failure) result Lwt.t

module Relay : sig
  type t

  val create : ?wait:(float -> unit Lwt.t) ->
    broadcast:(Octra_net.P2p_frame.frame -> unit Lwt.t) ->
    post:(Octra_core.Transaction.t -> (unit, Set_post.failure) result Lwt.t) ->
    warn:(string -> unit) -> unit -> t

  val retry : ?current:(unit -> bool) -> ?frame:Opening_frame.t -> ?opening:Octra_core.Fee_state.block ->
    ?fees:Octra_core.Fee_opening.t -> ?guard:Node_rest_facade.guard -> bft_mode:bool -> Node_rest_facade.runtime -> Octra_core.Ledger.t ->
    t -> Octra_core.Transaction.t -> (unit, Set_post.failure) result Lwt.t

  val shutdown : t -> unit Lwt.t
end