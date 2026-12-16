(* SPDX-License-Identifier: BSD-3-Clause *)
(* Copyright (c) 2023-2026 Octra Labs <dev@octra.org> *)

type ask = {
  op : Octra_core.Transaction.op_type;
  target : string;
  method_name : string;
  message : string;
  caller : string;
  amount : Z.t;
}

type cost = {work : int; checks : int}

type answer = Measured of {cost : cost; ou : Z.t} | Refused of string | Unavailable of string | Limited

val validator_reason : string
val checks_room : Octra_core.Transaction.op_type -> int
val probe : price:Z.t -> balance:Z.t -> enhanced_update:bool -> ask -> Z.t
val needed : price:Z.t -> floor:Z.t -> cost -> Z.t
val settle : price:Z.t -> floor:Z.t -> ou:Z.t -> cost -> answer
val read_run : (Octra_core.Epoch_exec.tx_effect, string * string) result -> string option -> (cost, string) result
val asks : Yojson.Safe.t -> bool
val ask : Octra_core.Transaction.op_type -> target:string -> Yojson.Safe.t -> (ask, Octra_core.Rpc.rpc_error) result
val fields : ask -> Z.t -> cost -> (string * Yojson.Safe.t) list
val reply : answer -> (cost * Z.t, Octra_core.Rpc.rpc_error) result
val failed : exn -> answer option

val run :
  rules:Octra_core.Rule_graph.t ->
  store:Octra_core.Store_irmin.t ->
  ledger:Octra_core.Ledger.t ->
  trust:Octra_vm.Program_trust.t ->
  validator:bool ->
  floor:Z.t ->
  parent:Octra_core.Head_record.t ->
  prices:Octra_core.Fee_state.block ->
  ask ->
  answer Lwt.t