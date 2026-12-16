(* SPDX-License-Identifier: BSD-3-Clause *)
(* Copyright (c) 2023-2026 Octra Labs <dev@octra.org> *)

val prepare :
  ?at:(Octra_core.Rule_graph.t * int) ->
  ?fold:Octra_core.Epoch_exec.fold_ctx ->
  ?scalar_work:bool ->
  ?resource_errors:bool ->
  backend:Octra_core.Epoch_exec.backend ->
  point_ops:bool ->
  Octra_core.Transaction.t ->
  (Octra_core.Circle_deploy.compiled option, string * string) result Lwt.t

val admit :
  ?at:(Octra_core.Rule_graph.t * int) ->
  ?scalar_work:bool ->
  ?resource_errors:bool ->
  store:Octra_core.Store_irmin.t ->
  program_trust:Octra_vm.Program_trust.t ->
  point_ops:bool ->
  Octra_core.Transaction.t ->
  (unit, string * string) result Lwt.t