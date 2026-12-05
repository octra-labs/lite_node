(* SPDX-License-Identifier: BSD-3-Clause *)
(* Copyright (c) 2023-2026 Octra Labs <dev@octra.org> *)

type t

val non_key : string -> bool
val selects : t -> depth:int -> deployer:string -> bytecode_raw:string -> bool

type runner = limit:int -> method_name:string -> params:Yojson.Safe.t list -> caller:string -> amount:Z.t ->
  Octra_vm.Program.exec_result Lwt.t

val route : table:Octra_core.Rule_graph.t option -> trust:Octra_vm.Program_trust.t ->
  journal:Octra_vm.Program_journal.t -> Octra_core.Store_irmin.t -> op:Octra_core.Transaction.op_type ->
  ctx:Octra_vm.Program_vm.exec_ctx -> string -> (runner, string) result

val batch_table : Octra_core.Resource_lanes.call_rate -> Octra_core.Rule_graph.t option -> Octra_core.Rule_graph.t option

val limit : rate:Octra_core.Resource_lanes.call_rate -> ctx:Octra_vm.Program_vm.exec_ctx -> Octra_core.Transaction.t -> int

val call : table:Octra_core.Rule_graph.t option -> trust:Octra_vm.Program_trust.t ->
  journal:Octra_vm.Program_journal.t -> Octra_core.Store_irmin.t -> 'price Octra_core.Transaction.body ->
  method_name:string -> ctx:Octra_vm.Program_vm.exec_ctx -> limit:int -> params:Yojson.Safe.t list ->
  Octra_vm.Program.exec_result Lwt.t

val execute :
  t -> journal:Octra_vm.Program_journal.t -> ctx:Octra_vm.Program_vm.exec_ctx ->
  depth:int -> limit:int -> params:Octra_vm.Program_vm.v list ->
  Octra_core.Store_irmin.t -> deployer:string -> bytecode_raw:string -> nonce:int ->
  (Octra_vm.Program_vm.spawn_result, string) result Lwt.t

val run :
  table:Octra_core.Rule_graph.t option -> historical:(unit -> Octra_core.Rule_graph.mode) ->
  rules:(unit -> Octra_core.Rule_graph.mode * Octra_core.Rule_graph.mode) ->
  metered:bool -> rate:Octra_core.Resource_lanes.call_rate -> ctx:Octra_vm.Program_vm.exec_ctx ->
  make_ctx:(t -> Octra_vm.Program_vm.exec_ctx) -> tx:Octra_core.Transaction.t ->
  call:Octra_vm.Call_plan.direct_exec ->
  exec:(ctx:Octra_vm.Program_vm.exec_ctx -> limit:int -> params:Yojson.Safe.t list ->
    Octra_vm.Program.exec_result Lwt.t) -> Octra_vm.Program.exec_result Lwt.t