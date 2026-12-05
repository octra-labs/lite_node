(* SPDX-License-Identifier: BSD-3-Clause *)
(* Copyright (c) 2023-2026 Octra Labs <dev@octra.org> *)

exception Policy_unavailable of string

let storage = function
  | Unix.Unix_error _ | Sys_error _ | Irmin.Closed | Irmin_pack.RO_not_allowed
  | Irmin_pack_unix.Errors.Pack_error _ | Irmin_pack_unix.Pack_store.Invalid_read _ | Irmin_pack_unix.Pack_store.Dangling_hash
  | Octra_core.Store_irmin.Irmin_write_failed _ | Octra_core.Store_irmin.Irmin_remove_failed _
  | Octra_core.Store_irmin.Store.Tree.Dangling_hash _ | Octra_core.Store_irmin.Store.Tree.Pruned_hash _ -> true
  | _ -> false

let mem = function
  | Stack_overflow | Out_of_memory | Lwt.Canceled
  | Octra_core.Exec_resource.Unavailable _
  | Octra_core.Private_slots.Full
  | Octra_circle_runtime.Circle_exec.Execution_unavailable _
  | Octra_vm.Tx_effects.Commit_failed _
  | Policy_unavailable _ -> true
  | error -> storage error

let named = function
  | Octra_vm.Tx_effects.Commit_failed _ -> true
  | _ -> false

let rule = function
  | Ok value -> value
  | Error fault -> raise (Policy_unavailable (Octra_core.Rule_graph.fault_message fault))