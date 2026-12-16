(* SPDX-License-Identifier: BSD-3-Clause *)
(* Copyright (c) 2023-2026 Octra Labs <dev@octra.org> *)

let trust getenv = match getenv "OCTRA_PROGRAM_RELEASE_KEYS" with
  | None -> Ok Octra_vm.Program_trust.empty
  | Some _ -> Error "program release keys are not permitted"

let from_opening rules ~epoch address = Option.fold ~none:false ~some:(fun graph ->
  Local_fault.rule (Octra_core.Rule_graph.stored_program graph ~epoch address) = Octra_core.Rule_graph.Active) rules