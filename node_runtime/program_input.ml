(* SPDX-License-Identifier: BSD-3-Clause *)
(* Copyright (c) 2023-2026 Octra Labs <dev@octra.org> *)

module Call_plan = Octra_vm.Call_plan
module Transaction = Octra_core.Transaction

let calls ~scalar_work ~max_calls = function
  | None -> Error "multi_exec requires calls payload"
  | Some calls_json -> Call_plan.parse_multi_exec_calls ~scalar_work:(Lazy.force scalar_work) ~max_calls calls_json

let format = "invalid program call format"

let check ~scalar_work ~max_calls (tx : Transaction.t) =
  match tx.op_type with
  | Transaction.MultiExec -> Result.map ignore (calls ~scalar_work:(lazy scalar_work) ~max_calls tx.message)
  | Transaction.LegacyCall | Transaction.ProgramExec ->
    begin match Call_plan.parse_direct_call ~method_name:tx.encrypted_data ~params_json:tx.message with
    | Some _ -> Ok ()
    | None -> Error format
    | exception ((Stack_overflow | Out_of_memory) as error) -> raise error
    | exception _ -> Error format
    end
  | _ -> Ok ()