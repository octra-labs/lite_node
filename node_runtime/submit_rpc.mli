(* SPDX-License-Identifier: BSD-3-Clause *)
(* Copyright (c) 2023-2026 Octra Labs <dev@octra.org> *)

type rpc_result = (Yojson.Safe.t, Octra_core.Rpc.rpc_error) result

type validate =
  Octra_core.Transaction.t ->
  (string, string * string) result Lwt.t

type program = Octra_core.Transaction.fee_order -> (string, string * string) result Lwt.t

type accept = Octra_core.Transaction.t -> (string * Tx_view.price option, string * string) result Lwt.t

val unpinned : validate -> accept

val pinned :
  ?program:program ->
  ?required:(Octra_core.Transaction.t -> Tx_view.price Lwt.t) ->
  accept:accept ->
  Yojson.Safe.t ->
  rpc_result Lwt.t

val submit :
  ?program:program ->
  ?required:(Octra_core.Transaction.t -> Tx_view.price Lwt.t) ->
  validate:validate ->
  Yojson.Safe.t ->
  rpc_result Lwt.t

val batch :
  ?program:program ->
  accept:accept ->
  Yojson.Safe.t ->
  rpc_result Lwt.t

val submit_batch :
  ?program:program ->
  validate:validate ->
  Yojson.Safe.t ->
  rpc_result Lwt.t

val staging_remove :
  notify:(unit -> unit) ->
  Yojson.Safe.t ->
  rpc_result Lwt.t

val private_transfer :
  validate:validate ->
  Yojson.Safe.t ->
  rpc_result Lwt.t