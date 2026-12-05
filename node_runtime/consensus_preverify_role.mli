(* SPDX-License-Identifier: BSD-3-Clause *)
(* Copyright (c) 2023-2026 Octra Labs <dev@octra.org> *)

type runner =
  string ->
  Octra_core.Transaction.t list ->
  Octra_core.Preverify_worker.batch Lwt.t

type build
type validate

val build : runner -> build
val validate : runner -> validate

val run_build : build -> runner
val run_validate : validate -> runner

val for_pools :
  private_pool:Consensus_private_preverify.t ->
  key_pool:Consensus_key_switch_preverify.t ->
  ((Octra_core.Transaction.t -> Octra_core.Private_ledger.prepared Octra_core.Preverify_availability.t Lwt.t) -> runner) ->
  build * validate