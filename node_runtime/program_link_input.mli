(* SPDX-License-Identifier: BSD-3-Clause *)
(* Copyright (c) 2023-2026 Octra Labs <dev@octra.org> *)

type checked = private {
  targets : Program_link.t list;
  caller : Program_link.caller;
  package : Octra_vm.Program_package.admitted;
  program : Octra_vm.Code_check.t;
  image : string;
  spent : Z.t;
  limit : Z.t;
}

val json_payload : string -> bool
val valid_payload : Octra_core.Rule_graph.t -> epoch:int -> fee:Z.t -> string -> bool
type stored = string -> (string * (unit -> ([ `Binary of bool | `Source ], string) result), string) result
val stored_target : rules:Octra_core.Rule_graph.t -> epoch:int -> (string -> (string * string) option) -> stored
val build : ?stored:stored -> ?sites:bool -> compiler:Octra_vm.Program_package.compiler -> lookup:(string -> (string, string) result) -> limit:Z.t -> string -> (Yojson.Safe.t, string) result
val check : ?stored:stored -> ?sites:bool -> compiler:Octra_vm.Program_package.compiler -> lookup:(string -> (string, string) result) -> limit:Z.t -> string -> (checked, string) result
val check_signed : ?upgrade:bool -> rules:Octra_core.Rule_graph.t -> epoch:int -> store:Octra_core.Store_irmin.t ->
  journal:Octra_vm.Program_journal.t -> scalar:bool -> limit:Z.t -> Octra_core.Transaction.t -> (checked, string) result
val report : root:string -> checked -> Yojson.Safe.t
val deploy_signed : rules:Octra_core.Rule_graph.t -> epoch:int -> store:Octra_core.Store_irmin.t ->
  journal:Octra_vm.Program_journal.t -> limit:Z.t -> ctx:Octra_vm.Program_vm.exec_ctx -> Octra_core.Transaction.t ->
  (checked * Octra_vm.Program.exec_result, string) result Lwt.t