(* SPDX-License-Identifier: BSD-3-Clause *)
(* Copyright (c) 2023-2026 Octra Labs <dev@octra.org> *)

val chain : string
val stopped : sha256:string -> head:string -> string -> (Octra_core.Rule_graph.t, string) result
val read : string -> (Sync_cert.trust, string) result
val change_table : changes:(int * string * string * [ `Paid_marks | `Table of string ]) list ->
  archive:(string * [ `Certified of string | `Stopped of string ]) option -> Octra_core.Rule_graph.t -> string ->
  (string * Yojson.Safe.t) list -> (Octra_core.Rule_graph.t, string) result
val funding : sha256:string -> head:string -> string ->
  (Sync_cert.trust * (Octra_core.Store_irmin.t -> (Opening_frame.t, string) result Lwt.t), string) result
val frame : sha256:string -> head:string -> string -> Octra_core.Store_irmin.t -> (Opening_frame.t, string) result Lwt.t
val store_rules : sha256:string -> string -> (Octra_core.Rule_graph.t, string) result
val assigned : (Sync_cert.trust, string) result Lazy.t
val configured : unit -> bool
val funded_members : unit -> (Octra_consensus.C_types.validator_set option, string) result
type predecessor = [ `Certified of string | `Stopped of string ]
type archive = private {raw : string; sha256 : string; predecessor : predecessor; devices : (string * string) list}
val sealed : predecessor:predecessor -> sha256:string -> ?head:string -> string ->
  (Sync_cert.trust * (Octra_core.Store_irmin.t -> (Opening_frame.t, string) result Lwt.t), string) result
val sealed_files : predecessor:predecessor -> sha256:string -> head:string -> string ->
  ((Sync_cert.trust * (Octra_core.Store_irmin.t -> (Opening_frame.t, string) result Lwt.t)) * Octra_core.Stopped_files.t option, string) result
val archive : unit -> (archive, string) result
val pinned_stopped : head:string -> sha256:string -> signers:string -> (archive, string) result
val for_chain : chain_id:string -> (Sync_cert.trust, string) result
val signing_room : string -> error_ms:Z.t -> delay_ms:Z.t -> (Z.t, string) result
type circle_price = { fee : Z.t; reserve : Z.t; slots : int }
val circle_room : sha256:string -> string -> (circle_price * circle_price, string) result