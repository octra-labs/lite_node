(* SPDX-License-Identifier: BSD-3-Clause *)
(* Copyright (c) 2023-2026 Octra Labs <dev@octra.org> *)

module K = Octra_core
module D = K.Store_chaindata
module J = Consensus_finality_journal
module P = Consensus_parent_commit
module F = Octra_consensus.Finality_log

let get = function Ok value -> value | Error reason -> failwith reason
let require reason holds = if not holds then failwith reason

let first_journal rules dir =
  let ( let* ) = Result.bind in
  let* s = Option.to_result ~none:"opening predecessor missing" (K.Rule_graph.stopped_parent rules) in
  match J.read_validated ~rules ~chain_id:Opening_release.chain ~validator_set:s.voters dir with
  | J.Missing -> Error "opening successor certificate missing"
  | J.Invalid why -> Error why
  | J.Valid record ->
    let* () = P.first_header s record.finalize.header in
    Ok record

let check ?successor dir (head : K.Head_manifest.t) set_hash =
  let chain_id = "octra-mainnet" in
  let entry = match Unix.lstat (F.dir dir), Unix.lstat (F.path dir) with
    | folder, log when folder.st_kind = Unix.S_DIR && log.st_kind = Unix.S_REG -> F.last_entry_fast dir
    | _ -> failwith "opening finality path differs"
    | exception Unix.Unix_error (Unix.ENOENT, _, _) -> None in
  let entry = Option.to_result ~none:"parent finality entry is missing" entry |> get in
  let recorded = match successor with
    | Some final when entry.height <> head.epoch_id ->
      require "opening successor finality differs" (entry.height = head.epoch_id + 1 && F.line entry = F.line (F.of_finalize final));
      true
    | _ -> false in
  let entry = if recorded then get (Option.to_result ~none:"parent finality entry is missing" (F.recent_entry ~previous:true dir)) else entry in
  require "opening parent finality height differs" (entry.height = head.epoch_id);
  let path = Filename.concat dir "chaindata" in
  require "opening chaindata is not a directory" ((Unix.lstat path).st_kind = Unix.S_DIR);
  let db = D.open_chaindata ~readonly:true path in
  Fun.protect ~finally:(fun () -> D.close db) (fun () ->
    require "opening parent requires archived history" (get (D.history_floor db) = None);
    let epoch = Int64.of_int head.epoch_id in
    let source = get (P.create ~chain_id ~data_dir:dir ~chaindata:db (fun _ -> None)) in
    let parent = get (if recorded then P.load_head source ~epoch_id:epoch else P.proposal source ~epoch_id:(Int64.succ epoch))
      |> Option.to_result ~none:"opening parent is missing" |> get in
    let cert = parent.certificate in
    let hash = Octra_consensus.C_config.validator_set_hash parent.validator_set in
    require "opening parent signer set differs" (F.hex hash = set_hash);
    require "opening parent HEAD differs" (cert.epoch_id = epoch && cert.header.txid_hi = head.txid_hi
      && cert.header.ts = head.ts && F.hex cert.header.proposed_state_root = head.state_root);
    let row = get (D.checked_epoch_header db head.epoch_id) in
    require "opening parent epoch row differs" (row.id = head.epoch_id && row.state_root = head.state_root
      && get (D.epoch_txid_hi row) = head.txid_hi);
    require "opening parent previous root differs" (row.prev_state_root = F.hex cert.header.prev_state_root);
    require "opening parent journal time differs" (row.finalized_at = cert.header.ts);
    let record = match J.read_committed_validated ~chain_id ~entry dir with
      | J.Valid record -> record
      | J.Invalid reason -> failwith reason
      | J.Missing -> failwith "parent commit journal is missing" in
    let durable = F.of_finalize record.finalize in
    let matches hash = Option.fold ~none:true ~some:(fun value -> Some value = durable.qc_hash) hash in
    require "opening parent finality differs" (durable.proposal_id = F.hex cert.proposal_id
      && matches entry.qc_hash && matches head.quorum_cert_hash
      && F.line {durable with qc_hash = entry.qc_hash} = F.line entry);
    parent)