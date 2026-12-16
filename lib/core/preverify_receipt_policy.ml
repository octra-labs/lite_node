(* SPDX-License-Identifier: BSD-3-Clause *)
(* Copyright (c) 2023-2026 Octra Labs <dev@octra.org> *)

let activation_epoch_of getenv =
  match getenv "OCTRA_PREVERIFY_RECEIPT_ACTIVATION_EPOCH" with
  | Some raw ->
    (try
       let epoch = int_of_string raw in
       if epoch < 0 then max_int else epoch
     with _ -> max_int)
  | None -> max_int

let activation_epoch () =
  activation_epoch_of Sys.getenv_opt

let active ~epoch_id =
  epoch_id >= activation_epoch ()

let should_check ~epoch_id ~receipts =
  receipts <> [] || active ~epoch_id

let check ?rules ~chain_id ~rejections ~epoch_id ~receipts txs =
  let ( let* ) = Result.bind in
  let* calls, private_work, rate, enhanced_update = Fee_opening.gate_terms ?rules ~chain_id (Int64.of_int epoch_id) in
  let charged = List.exists (fun (item : Tx_outcome.rejection) ->
    item.charged && Preverify_commit.heavy item.tx) rejections in
  let has_call = calls = Rule_graph.Active && List.exists (fun tx -> tx.Transaction.op_type = Transaction.CircleCall) txs in
  let has_private = Option.is_some private_work && List.exists (fun tx -> Resource_lanes.private_unit tx.Transaction.op_type) txs in
  if should_check ~epoch_id ~receipts || charged || has_call || has_private then
    let* hosts = Rule_graph.host_names_at ?rules ~chain_id (Int64.of_int epoch_id) in
    Preverify_commit.check_strings ?hosts ~calls ?private_work ~rate ~enhanced_update
      receipts (Tx_outcome.executed ~confirmed:txs rejections)
  else
    Ok ()