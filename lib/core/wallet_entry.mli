(* SPDX-License-Identifier: BSD-3-Clause *)
(* Copyright (c) 2023-2026 Octra Labs <dev@octra.org> *)

val pin : Store_irmin.t -> head:(unit -> Head_manifest.t option) -> epoch:int64 -> string ->
  (int64 -> bool, string) result Lwt.t

val admit : signing:Tx_signature.t -> Transaction.t -> (unit, string) result Lwt.t

val plan : ?prepared:Private_ledger.key_switch_artifact -> Private_ledger.field_policy -> Ledger.t -> Transaction.t ->
  (Private_ledger.key_switch_plan, Private_ledger.failure) result Lwt.t

val apply : ?prepared:Private_ledger.key_switch_artifact -> rules:Rule_graph.t -> epoch:int -> ledger:Ledger.t ->
  expected:string -> least:Z.t -> due:Fee_policy.due ->
  Transaction.t -> (Z.t, string * string) result Lwt.t