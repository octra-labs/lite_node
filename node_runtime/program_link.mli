(* SPDX-License-Identifier: BSD-3-Clause *)
(* Copyright (c) 2023-2026 Octra Labs <dev@octra.org> *)

type t

val image_load : string -> Z.t
val installed_method : target:string -> name:string -> inputs:string list -> output:string ->
  limit:Z.t -> string -> (t, string) result
val stored_method : archived:bool -> target:string -> name:string -> inputs:string list -> output:string ->
  limit:Z.t -> string -> (t, string) result
val prepare : compiler:Octra_vm.Program_package.compiler -> target:string -> name:string -> inputs:string list -> output:string ->
  allowed:string list -> limit:Z.t -> package:string -> (t, string) result
val matches : t -> string -> bool
val installed : sites:bool -> compiler:Octra_vm.Program_package.compiler -> target:string -> name:string -> limit:Z.t -> package:string -> image:string -> (t, string) result
val result : t -> spent:int -> limit:int -> Octra_vm.Program.exec_result ->
  (Octra_vm.Program_vm.subcall_result, string) result
val report : t -> root:string -> Yojson.Safe.t
type caller
val package_work : t -> Z.t
val compile_caller : ?persist:bool -> t list -> limit:Z.t -> string -> (string, string) result
val read_caller : persist:bool -> t list -> limit:Z.t -> source:string -> image:string ->
  (caller * Octra_vm.Program_package.admitted * Z.t, string) result
val admit_caller : t list -> limit:Z.t -> source:string -> image:string ->
  (caller * Octra_vm.Code_check.t * Z.t, string) result
val context : caller -> caller:string -> store:Octra_core.Store_irmin.t ->
  journal:Octra_vm.Program_journal.t -> Octra_vm.Program_vm.exec_ctx -> Octra_vm.Program_vm.exec_ctx