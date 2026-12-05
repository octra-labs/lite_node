(* SPDX-License-Identifier: BSD-3-Clause *)
(* Copyright (c) 2023-2026 Octra Labs <dev@octra.org> *)

module K = Octra_core

type error = Input of string | Routing of string | Accounting of string

let reason = function Input why | Routing why | Accounting why -> why

let prepare ~ledger ~rules ~parent ~block wire plan =
  let ( let* ) = Lwt_result.bind in
  let store = ledger.K.Ledger.store in
  let accounting result = Lwt_result.map_error (fun why -> Accounting why) result in
  let* order, reserve, ticket = accounting (K.Fee_state.program_reserve store block ~rules ~parent wire) in
  let* execute = Lwt.return (plan order) in
  K.Tx_savepoint.run ~ledger ~store (fun () ->
    let* outcome = Lwt_result.ok (K.Tx_savepoint.run ~ledger ~store (fun () ->
      let funds = if Z.equal order.amount Z.zero then K.Ledger.debit ledger order.from reserve.held order.nonce
        else K.Ledger.transfer ledger ~from:order.from ~to_:order.to_ ~amount:order.amount ~fee:reserve.held order.nonce
          |> Result.map_error (function K.Ledger.Debit_rejected why | Credit_rejected why -> why) in
      match funds with
      | Error why -> Lwt.return_error (`Funds why)
      | Ok () ->
        let open Lwt.Syntax in
        let+ (receipt : Octra_vm.Program.exec_result) = execute ~limit:(Z.to_int reserve.work) in
        if receipt.success then Ok receipt else Error (`Refused receipt))) in
    match outcome with
    | Error (`Funds why) -> Lwt.return_error (Input why)
    | Ok receipt | Error (`Refused receipt) ->
      let* payment = accounting (K.Fee_state.program_charge store ticket ~used:(Z.of_int receipt.effort_used)) in
      let* () = accounting (Lwt.return (if not receipt.success then K.Ledger.debit ledger order.from payment.charged order.nonce
        else if Z.equal payment.refund Z.zero then Ok () else K.Ledger.credit ledger order.from payment.refund)) in
      Lwt.return_ok (receipt, payment))

let run ~ledger ~rules ~parent ~block wire execute =
  prepare ~ledger ~rules ~parent ~block wire (fun order -> Ok (execute order))
  |> Lwt_result.map_error reason