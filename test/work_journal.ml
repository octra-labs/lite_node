(* SPDX-License-Identifier: BSD-3-Clause *)
(* Copyright (c) 2023-2026 Octra Labs <dev@octra.org> *)

module B = Compute_paid_block
module C = Octra_core
module V = Octra_consensus.C_types
module D = C.Store_chaindata
module J = Octra_node_runtime.Consensus_finality_journal
module I = C.Epoch_index_commitment
module H = Octra_consensus.C_hash

let pin parent = B.hex (H.parent_commit_hash parent)

let read ~rules ~directory f =
  let data = D.open_chaindata ~rules (Filename.concat directory "chaindata") in
  Fun.protect ~finally:(fun () -> D.close data) (fun () -> f data)

let row ~rules ~directory ~data height =
  let epoch = D.get_epoch_header data height |> Option.get in
  let high = Int64.add epoch.start_txid (Int64.of_int (epoch.tx_count - 1)) in
  match J.read_at_head ~rules ~chain_id:B.chain_id ~epoch:(Int64.of_int height) ~state_root:epoch.state_root ~txid_hi:high directory with
  | J.Valid {finalize; validator_set; bundle} ->
    let parent = V.{certificate = certificate_of_finalize finalize; validator_set} in
    let hash, index = D.get_epoch_index_commitment data height in
    let stored, at, json, _, _, _ = D.read_tx_record_at_txid data high |> Option.get in
    let tx = C.Tx_payload.decode_final (Yojson.Safe.from_string json) |> B.ok in
    let receipts = match C.Preverify_receipt_store.read directory ~epoch_id:height with
      | Some receipts -> receipts | None -> failwith "work archived receipts missing" in
    B.need "work journal transaction differs" (epoch.tx_count = 1 && at = height && stored = C.Transaction.hash tx
      && finalize.header.tx_list_hash = B.Proposal.tx_list_hash [stored] && finalize.header.receipt_root = H.receipt_root receipts);
    Option.iter (fun (b : J.bundle) -> B.need "work head bundle differs" (b.txs = [C.Transaction.Exact tx] && b.tx_hashes = [stored]
      && b.receipts_json = receipts)) bundle;
    parent, Option.get hash, Option.get index, stored, receipts
  | J.Invalid why -> failwith why
  | _ -> failwith "work journal missing"

let resume ~rules ~directory ~anchor ~origin =
  read ~rules ~directory (fun data ->
    let floor = D.history_floor data |> B.ok |> Option.get in
    let parent, hash, index, tx, _ = row ~rules ~directory ~data 8 in
    let base = C.History_floor.parent_commit floor in
    let initial = C.History_floor.epoch_index_root floor in
    B.need "work restart origin differs" (pin base = origin && B.hex base.certificate.header.proposed_state_root = anchor
      && C.History_floor.validator_set_hash floor = B.hex (Octra_consensus.C_config.validator_set_hash parent.validator_set)
      && parent.certificate.header.parent_commit_hash = H.parent_commit_hash_opt (Some base)
      && D.last_epoch_id data = Ok (Some 8) && D.next_txid data = 2L);
    B.need "work restart index differs" (I.next_root_from_hashes ~prev:initial ~epoch_id:8 ~start_txid:1L [tx] = (hash, index));
    parent, hash, index)

let check ~rules ~directory ~index records =
  read ~rules ~directory (fun data ->
    let _, next = List.fold_left (fun (index, start) (record : B.Wire.catchup_epoch_record) ->
      let height = Int64.to_int record.epoch_id in
      let parent, hash, after, tx, receipts = row ~rules ~directory ~data height in
      B.need "work archived record differs" (B.hex record.state_root = B.hex parent.certificate.header.proposed_state_root
        && record.tx_hashes = [B.raw tx] && record.receipts_json = receipts
        && I.next_root_from_hashes ~prev:index ~epoch_id:height ~start_txid:start [tx] = (hash, after));
      after, Int64.succ start) (index, 1L) records in
    B.need "work archived cursor differs" (next = D.next_txid data && D.last_epoch_id data = Ok (Some 9)))