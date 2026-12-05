(* SPDX-License-Identifier: BSD-3-Clause *)
(* Copyright (c) 2023-2026 Octra Labs <dev@octra.org> *)

module M = Octra_vm.Check_meter

let cut = Option.fold ~none:0 ~some:M.cut

let with_receipt hash action =
  Lwt.catch action (function
    | Octra_core.Circle_wasm_host.Check_receipt_mismatch -> Lwt.fail (Octra_vm.Direct_exec.Receipt_mismatch hash)
    | error -> Lwt.fail error)

let budget meter =
  M.work meter, fun fuel ->
    let prior = M.cut meter in
    if M.start meter ~used:0 ~frame:fuel then Ok (M.cut meter - prior)
    else Error (Option.get (M.refusal meter))

let subcall meter call request =
  let before = M.cut meter in
  let open Lwt.Syntax in
  let+ reply = call request in
  match reply with
  | `Assoc fields -> `Assoc (("check_cut", `Int (M.cut meter - before)) :: fields)
  | _ -> raise (Octra_core.Exec_resource.Unavailable Host)