(* SPDX-License-Identifier: BSD-3-Clause *)
(* Copyright (c) 2023-2026 Octra Labs <dev@octra.org> *)

module K = Octra_core
module T = K.Transaction
module B = Consensus_bundle_validation
module D = Octra_consensus.C_driver
module Ids = Set.Make(String)

type body =
  | Earlier of D.bundle_response_record option
  | Missing
  | Method of B.request_body * string list
  | Invalid of string

let select ~rules ~header ~hashes ~cached ~complete ~current ~query =
  let open Lwt.Syntax in
  let read (ids, _, notes as raw) =
    if ids <> hashes then Error "proposal member list differs"
    else Result.map (fun body -> body, notes) (B.read_requests ~header raw) in
  let choose reply = function
    | Error reason -> Invalid reason
    | Ok (body, receipts) ->
      if List.exists (function T.Budgeted _ -> true | Exact _ -> false) body.B.inputs
      then Method (body, receipts) else Earlier reply in
  if Consensus_bundle_cache.header_has_empty_bundle header then Lwt.return (Earlier None) else
  match Octra_bootstrap.State_sync.method_book rules header.epoch_id with
  | Error reason -> Lwt.return (Invalid reason)
  | Ok None -> Lwt.return (Earlier None)
  | Ok (Some _) ->
    match cached () with
    | Some raw -> Lwt.return (choose None (read raw))
    | None when complete && header.receipt_root = Octra_consensus.C_hash.receipt_root [] ->
      Lwt.return (Earlier None)
    | None ->
      let parse (reply : D.bundle_response_record) =
        read (List.map Text.hash32_hex reply.tx_hashes, reply.txs_json, reply.receipts_json) in
      let held = ref None in
      let validate reply = match parse reply with
        | Error _ -> false
        | Ok result -> held := Some (reply, result); true in
      let+ reply = query ~validate in
      if not (current ()) then Missing else
      match reply with
      | None -> if complete then Earlier None else Missing
      | Some reply ->
        let checked = match !held with
          | Some (seen, result) when seen == reply -> Ok result
          | _ -> parse reply in
        choose (Some reply) checked

let partition wire execution =
  let module X = K.Epoch_exec in
  let rows = execution.X.artifacts in
  let charged = List.filter_map (fun row -> if row.X.charged then Some row.tx else None) rows.rejected in
  let rejected = List.map (fun row -> row.X.tx, row.error_type, row.reason) rows.rejected in
  K.Tx_outcome.Signed.verify_replay ~inputs:wire.B.inputs ~confirmed:wire.confirmed ~rejections:wire.notes.rejections
    ~observed:(List.map fst rows.confirmed) ~charged rejected

let receipt_bytes wire local =
  let module R = K.Preverify_receipt in
  let paid = List.filter_map (fun (row : _ K.Tx_outcome.refused) -> if row.charged then Some row.tx else None) wire.B.notes.rejections in
  let ids = List.fold_left (fun ids tx -> Ids.add (T.request_id tx) ids) Ids.empty (wire.confirmed @ paid) in
  List.filter (fun receipt -> Ids.mem receipt.R.tx_hash ids) local.K.Preverify_commit.receipts
  |> K.Preverify_worker.json_of_receipts

let has_order = List.exists (function T.Budgeted _ -> true | Exact _ -> false)

let ordinary = List.filter_map (function T.Exact tx -> Some tx | Budgeted _ -> None)

module Positions = Map.Make (String)

let before ~excluded items =
  let first = List.fold_left (fun acc tx ->
    let sender, nonce = T.request_position tx in
    Positions.update sender (fun old -> Some (min nonce (Option.value old ~default:nonce))) acc) Positions.empty excluded in
  List.filter (fun tx -> let sender, nonce = T.request_position tx in
    Option.fold ~none:true ~some:(fun stop -> nonce < stop) (Positions.find_opt sender first)) items

let ready_members accepted items =
  let ids = List.fold_left (fun acc tx -> Ids.add (T.hash tx) acc) Ids.empty accepted in
  let excluded = List.filter (function T.Exact tx -> not (Ids.mem (T.hash tx) ids) | Budgeted _ -> false) items in
  before ~excluded items

let authored inputs result local =
  let module X = K.Epoch_exec in
  let module Notes = K.Tx_outcome.Signed in
  let ( let* ) = Result.bind in
  let rows = result.X.artifacts in
  let confirmed = List.map fst rows.confirmed in
  let charged = List.filter_map (fun row -> if row.X.charged then Some row.tx else None) rows.rejected in
  let* rejections = Notes.build ~inputs ~charged (List.map (fun row -> row.X.tx, row.error_type, row.reason) rows.rejected) in
  let* merged = Notes.merge ~confirmed ~rejections in
  if merged <> T.request_order inputs || result.post_state_root = "" then Error "Program preview differs from selection"
  else
    let wire = B.{confirmed; inputs = merged; notes = {preverify = []; rejections}} in
    Ok (confirmed, Notes.encode (receipt_bytes wire local) rejections)