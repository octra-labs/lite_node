(* SPDX-License-Identifier: BSD-3-Clause *)
(* Copyright (c) 2023-2026 Octra Labs <dev@octra.org> *)

val read :
  ?stopped:Octra_core.Head_record.t ->
  Octra_core.Store_irmin.t ->
  params:Yojson.Safe.t ->
  (Yojson.Safe.t, Octra_core.Rpc.rpc_error) result Lwt.t