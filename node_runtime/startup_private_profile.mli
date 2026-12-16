(* SPDX-License-Identifier: BSD-3-Clause *)
(* Copyright (c) 2023-2026 Octra Labs <dev@octra.org> *)

val required : chain_id:string -> crypto:bool -> bool

val opening_size : int -> bool

val run :
  enabled:bool ->
  full:bool ->
  store:Octra_core.Store_irmin.t ->
  exit_fatal:(unit -> unit) ->
  unit