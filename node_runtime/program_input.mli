(* SPDX-License-Identifier: BSD-3-Clause *)
(* Copyright (c) 2023-2026 Octra Labs <dev@octra.org> *)

val calls : scalar_work:bool Lazy.t -> max_calls:int -> string option -> (Octra_vm.Call_plan.call list, string) result
val format : string
val check : scalar_work:bool -> max_calls:int -> Octra_core.Transaction.t -> (unit, string) result