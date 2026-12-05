(* SPDX-License-Identifier: BSD-3-Clause *)
(* Copyright (c) 2023-2026 Octra Labs <dev@octra.org> *)

val client_progress_body_cap : int

val chunk_read_limit : string option -> int

val manifest_epoch_limit : int64

val snapshot_epoch_state :
  current_epoch:int64 ->
  snapshot_epoch:int64 ->
  [ `Old_epoch of int64 | `Ready of int64 ]

val committed_epoch :
  int ref ->
  int64

val certificate_path :
  data_dir:string ->
  string

val shutdown : unit -> unit Lwt.t

val read_body :
  Cohttp_lwt.Body.t ->
  (string, string) result Lwt.t

val handle_manifest :
  authority:(unit -> (Sync_cert.trust, string) result) ->
  data_dir:string ->
  chain_id:string ->
  current_epoch:int ref ->
  (Cohttp.Response.t * Cohttp_lwt.Body.t) Lwt.t

val handle_head :
  authority:(unit -> (Sync_cert.trust, string) result) ->
  data_dir:string ->
  chain_id:string ->
  current_epoch:int ref ->
  (Cohttp.Response.t * Cohttp_lwt.Body.t) Lwt.t

val handle_chunk :
  authority:(unit -> (Sync_cert.trust, string) result) ->
  data_dir:string ->
  chain_id:string ->
  (string * string list) list ->
  (Cohttp.Response.t * Cohttp_lwt.Body.t) Lwt.t

val handle_range :
  ?rules:Octra_core.Rule_graph.t ->
  ranges:Sync_range.t ->
  validator_set:Octra_consensus.C_types.validator_set ->
  (string * string list) list ->
  (Cohttp.Response.t * Cohttp_lwt.Body.t) Lwt.t

val handle :
  ?rules:Octra_core.Rule_graph.t ->
  authority:(unit -> (Sync_cert.trust, string) result) ->
  data_dir:string ->
  ledger:Octra_core.Ledger.t ->
  tree_ref:Octra_core.Tree.t ref ->
  validator:string ->
  chain_id:string ->
  validator_set:Octra_consensus.C_types.validator_set ->
  current_epoch:int ref ->
  ranges:Sync_range.t ->
  supply:Supply_read.reader ->
  Cohttp.Request.t ->
  Cohttp_lwt.Body.t ->
  (Cohttp.Response.t * Cohttp_lwt.Body.t) Lwt.t