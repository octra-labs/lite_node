(* SPDX-License-Identifier: BSD-3-Clause *)
(* Copyright (c) 2023-2026 Octra Labs <dev@octra.org> *)

type report = {height : int; epoch : int; parent : string; funded : string}

val signer_session : packet:string -> height:int64 -> public:string -> votes:string -> string

val inspect : ?bond_release:bool -> env:(string -> string option) -> dir:string -> predecessor:Opening_release.predecessor -> sha256:string -> string -> report
val inspect_member : env:(string -> string option) -> dir:string -> address:string -> pubkey:string -> string * int * string

val with_writer :
  env:(string -> string option) -> dir:string -> predecessor:Opening_release.predecessor -> sha256:string -> string ->
  (epoch:int -> Octra_core.Rule_graph.t -> Octra_consensus.C_types.parent_commit option -> Opening_frame.t ->
    Octra_core.Store_chaindata.t -> Octra_core.Store_irmin.t -> 'a) -> 'a

type node = private {
  epoch : int;
  prefix : Octra_core.Stopped_files.proof option;
  received : Octra_core.Head_manifest.t option;
  member_session : address:string -> pubkey:string -> string * string option *
    (Octra_consensus.C_opening_pipe.history -> Octra_consensus.C_opening_pipe.position option);
  parent : Octra_consensus.C_types.parent_commit option;
  frame : Opening_frame.t;
  data : Octra_core.Store_chaindata.t;
  store : Octra_core.Store_irmin.t;
  ledger : Octra_core.Ledger.t;
}

val with_node : env:(string -> string option) -> dir:string -> Opening_release.archive -> (node -> 'a) -> 'a

val restart : env:(string -> string option) -> dir:string -> wait:float -> Sync_cert.trust -> (node -> 'a) -> 'a option

val inspect_restart : env:(string -> string option) -> dir:string -> Sync_cert.trust -> (unit -> unit) -> unit option