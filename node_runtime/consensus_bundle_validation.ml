(* SPDX-License-Identifier: BSD-3-Clause *)
(* Copyright (c) 2023-2026 Octra Labs <dev@octra.org> *)

module Transaction = Octra_core.Transaction
module C_types = Octra_consensus.C_types
module C_driver = Octra_consensus.C_driver

type accepted = {
  tx_hashes : string list;
  txs : Transaction.t list;
  receipts_json : string list;
  rejections : Octra_core.Tx_outcome.rejection list;
}

let read_response read =
  try read () with
  | Out_of_memory -> raise Out_of_memory
  | exn -> Error (Printexc.to_string exn)

let members ~hashes wires =
  let module P = Octra_core.Tx_payload in
  let ( let* ) = Result.bind in
  let rec read acc hashes wires = match hashes, wires with
    | [], [] -> Ok (List.rev acc)
    | hash :: hashes, wire :: wires ->
      let* () = Octra_net.Json_depth.check wire in
      let* tx = P.read_request ~exact:P.decode_final (Yojson.Safe.from_string wire)
        |> Result.map_error (fun why -> "of_yojson: " ^ why) in
      if Transaction.request_id tx <> hash then Error "bundle tx hash mismatch"
      else (match tx with
        | Transaction.Budgeted _ when Transaction.request_bytes tx <> wire -> Error "transaction encoding mismatch"
        | _ -> read (tx :: acc) hashes wires)
    | _ -> Error "bundle length mismatch" in
  if List.compare_lengths hashes wires <> 0 then Error "bundle length mismatch" else
  read_response (fun () -> read [] hashes wires)

let exact_list items =
  let rec exact acc = function
    | [] -> Ok (List.rev acc)
    | tx :: rest -> match Octra_core.Tx_payload.exact_request tx with
      | Error _ as error -> error | Ok tx -> exact (tx :: acc) rest in
  exact [] items

let exact_members ~hashes wires = Result.bind (members ~hashes wires) exact_list

let receipt_root_matches header receipts_json =
  Octra_consensus.C_hash.receipt_root receipts_json = header.C_types.receipt_root

let tx_list_hash_matches header tx_hashes =
  let tx_list_hash =
    Octra_net.Hash_domain.hash "octra:tx_list" (String.concat "" tx_hashes)
  in
  tx_list_hash = header.C_types.tx_list_hash

let check_inputs ?rules ~historical_charges ~(header : C_types.epoch_header) ~rejections inputs =
  let module G = Octra_core.Rule_graph in
  let module E = Octra_core.Tx_envelope in
  let ( let* ) = Result.bind in
  let chain_id = header.chain_id and epoch = header.epoch_id in
  let* () = E.check_epoch ?rules ~chain_id ~epoch inputs in
  let* () = E.check_updates rules ~epoch rejections in
  if not (List.exists (fun (row : Octra_core.Tx_outcome.rejection) -> row.charged) rejections)
  then Ok () else
  let height = Int64.to_int (Int64.min (Int64.of_int max_int) epoch) in
  match rules with
  | Some graph when G.has_table graph ->
    let at rule = rule graph ~epoch:height |> Result.map_error G.fault_message in
    let* compute = at G.vm_bytes in
    let* program = at G.program_result in
    E.check_charged ~at:(graph, height) ~program compute rejections
  | _ when historical_charges ->
    E.check_charged ~program:(G.program_result_at ~chain_id ~epoch:height)
      (G.vm_bytes_at ~chain_id ~epoch:height) rejections
  | _ -> Ok ()

let response_hashes r =
  List.map Text.hash32_hex r.C_driver.tx_hashes

type 'a decoded = {
  confirmed : 'a list;
  inputs : 'a list;
  notes : 'a Octra_core.Tx_outcome.rows;
}

type request_body = Transaction.request decoded

let decode members split merge ~header (tx_hashes, txs_json, receipts_json) =
  let ( let* ) = Result.bind in
  if List.compare_lengths tx_hashes txs_json <> 0 then Error "bundle length mismatch"
  else if not (tx_list_hash_matches header tx_hashes) then Error "bundle tx_list_hash mismatch"
  else if not (receipt_root_matches header receipts_json) then Error "bundle receipt_root mismatch"
  else let* confirmed = members ~hashes:tx_hashes txs_json in
    let reason why = "bundle outcome: " ^ why in
    let* notes = Result.map_error reason (split receipts_json) in
    let* inputs = Result.map_error reason (merge ~confirmed ~rejections:notes.Octra_core.Tx_outcome.rejections) in
    Ok {confirmed; inputs; notes}

let read_requests = decode members Octra_core.Tx_outcome.Signed.split Octra_core.Tx_outcome.Signed.merge

let fee_parent rules fees (header : C_types.epoch_header) =
  let module Fees = Octra_core.Fee_state in
  Fees.matches rules ~chain_id:header.chain_id ~epoch:header.epoch_id fees && Option.fold ~none:true ~some:(fun block ->
    match Octra_core.Rule_graph.first_parent rules ~epoch:header.epoch_id with
    | Some s -> Fees.parent block = s.head && s.previous = header.prev_state_root
    | None -> Consensus_epoch_apply_guard.raw32_of_pre_root (Fees.parent block).state_root = header.prev_state_root) fees

let receipts ?rules ~(header : C_types.epoch_header) preverify confirmed rejections =
  let module K = Octra_core in
  let ( let* ) = Result.bind in
  let* calls, private_work, rate, enhanced_update = K.Fee_opening.gate_terms ?rules ~chain_id:header.chain_id header.epoch_id in
  let* hosts = K.Rule_graph.host_names_at ?rules ~chain_id:header.chain_id header.epoch_id in
  K.Preverify_commit.check_strings ?hosts ~calls ?private_work ~rate ~enhanced_update
    preverify (K.Tx_outcome.executed ~confirmed rejections)
  |> Result.map_error (fun why -> "bundle preverify: " ^ why)

let check_priced rules (header : C_types.epoch_header) wire =
  let module K = Octra_core in
  let ( let* ) = Result.bind in
  let exact = function Transaction.Exact tx -> Some tx | Budgeted _ -> None in
  let rows = List.filter_map (fun (row : _ K.Tx_outcome.refused) ->
    Option.map (fun tx -> {row with tx}) (exact row.tx)) wire.notes.rejections in
  let* () = receipts ~rules ~header wire.notes.preverify (List.filter_map exact wire.confirmed) rows in
  let* () = K.Tx_envelope.check_requests rules ~epoch:header.epoch_id wire.inputs in
  let* () = K.Tx_envelope.check_updates (Some rules) ~epoch:header.epoch_id rows in
  K.Tx_envelope.check_signed_charges rules ~epoch:header.epoch_id wire.notes.rejections

let priced_inputs store ~rules ~limits ~head ~header raw =
  let module K = Octra_core in
  let ( let* ) = Lwt_result.bind in
  let* wire = Lwt.return (read_requests ~header raw) in
  let* private_work = Lwt.return (K.Rule_graph.private_work ~rules ~chain_id:header.chain_id header.epoch_id) in
  let totals = Proposal_budget.totals ?private_work ~member:Fun.id wire.inputs in
  let* () = Lwt.return (if Proposal_budget.fits limits totals then Ok () else Error "bundle proposal limit") in
  let* () = Lwt.return (check_priced rules header wire) in
  let* parent = Lwt.return (Option.to_result ~none:"verification fee parent differs" (head ())) in
  let* priced = K.Fee_state.execution store ~rules:(Some rules) ~chain_id:header.chain_id ~epoch:header.epoch_id
    ~root:parent.K.Head_record.state_root ~head wire.inputs in
  match priced with
  | Some block when parent = K.Fee_state.parent block && head () = Some parent && fee_parent (Some rules) priced header ->
    Lwt.return_ok (wire, block)
  | _ -> Lwt.return_error "verification fee parent differs"

let body ?rules ~header (tx_hashes, _, receipts_json as raw) =
  let module O = Octra_core.Tx_outcome in
  let ( let* ) = Result.bind in
  let* wire = decode exact_members O.split_admit O.merge ~header raw in
  let txs = wire.confirmed and rejections = wire.notes.rejections in
  let* () = receipts ?rules ~header wire.notes.preverify txs rejections in
  let* () = check_inputs ?rules ~historical_charges:false ~header ~rejections wire.inputs in
  Ok {tx_hashes; txs; receipts_json; rejections}

let certified_with ~body ?rules ~(header : C_types.epoch_header) (hashes, wires, receipts as raw) =
  let ( let* ) = Result.bind in
  let module Range = Octra_bootstrap.State_sync in
  let* book = if wires = [] && receipts = [] then Ok None else Range.method_book rules header.epoch_id in
  match book with
  | None ->
    let* block = body ~header raw in
    Ok (List.map (fun tx -> Transaction.Exact tx) block.txs)
  | Some (graph, prices) ->
    if List.compare_lengths hashes wires <> 0 then Error "bundle length mismatch"
    else if not (tx_list_hash_matches header hashes) then Error "bundle tx_list_hash mismatch"
    else if not (receipt_root_matches header receipts) then Error "bundle receipt_root mismatch"
    else if header.epoch_id < 0L || header.epoch_id > Int64.of_int max_int then Error "bundle height differs"
    else Range.metered_range graph prices ~chain_id:header.chain_id ~epoch_id:(Int64.to_int header.epoch_id)
      (List.combine hashes wires) receipts

let certified ?rules ~header raw = certified_with ~body:(body ?rules) ?rules ~header raw

let finalized ?rules ~header (r : C_driver.bundle_response_record) =
  if List.compare_lengths r.tx_hashes r.txs_json <> 0 then Error "bundle length mismatch"
  else body ?rules ~header (response_hashes r, r.txs_json, r.receipts_json)

let proposal ?rules ~header ~expected_hashes (r : C_driver.bundle_response_record) =
  if List.compare_lengths r.tx_hashes r.txs_json <> 0 then Error "bundle length mismatch"
  else if List.compare_lengths r.tx_hashes expected_hashes <> 0 then Error "bundle expected length mismatch"
  else if response_hashes r <> expected_hashes then Error "bundle tx hash mismatch"
  else body ?rules ~header (expected_hashes, r.txs_json, r.receipts_json)