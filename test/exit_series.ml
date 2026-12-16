(* SPDX-License-Identifier: BSD-3-Clause *)
(* Copyright (c) 2023-2026 Octra Labs <dev@octra.org> *)

module C = Octra_consensus.C_types
module H = Octra_consensus.C_hash
module I = Octra_core.Epoch_index_commitment
module A = Octra_bootstrap.Sync_anchor
module T = Octra_core.Transaction
module G = Octra_core.Rule_graph

type row = {final : C.finalize; ledger : string; index : string; index_root : string}

let rows = ref []
let raw s = Digestif.SHA256.(of_hex s |> to_raw_string)

let parent row = C.{certificate = certificate_of_finalize row.final; validator_set = Exit_seed.voters}

let sign ~stamp rules height ledger index index_root txid txs prior =
  let chain_id = G.chain_id rules and epoch_id = Int64.of_int height in
  let validators = Exit_seed.voters in
  let parent_commit = Option.map parent prior in
  let header = C.{proto_version = proto_version_current; epoch_id; chain_id;
    prev_state_root = Option.fold ~none:Octra_net.Hash_domain.nil_hash ~some:(fun r -> r.final.header.proposed_state_root) prior;
    tx_list_hash = Octra_consensus.C_engine.tx_list_hash_for_header (List.map (fun tx -> raw (T.hash tx)) txs);
    receipt_root = H.receipt_root []; proposed_state_root = raw (I.folded_state_root ~ledger_state_root:ledger ~epoch_index_root:index_root);
    parent_commit_hash = H.parent_commit_hash_opt parent_commit; creator_addr = (leader_of validators ~epoch_id ~round:0).address;
    txid_hi = txid; ts = stamp} in
  let proposal_id = H.proposal_id header in
  let precommits = List.map (fun (key : Exit_seed.key) ->
    let vote = C.{chain_id; epoch_id; round = 0; vote_type = Precommit; proposal_id; validator = key.address; signature = ""} in
    {vote with signature = H.sign_ed25519 ~priv_raw:key.secret ~msg:(H.vote_sign_bytes vote)}) Exit_seed.peers in
  let final = C.{chain_id; epoch_id; commit_round = 0; header; proposal_id; precommits; parent_commit} in
  let policy = G.quorum_at ~rules ~chain_id epoch_id |> Result.get_ok in
  (match A.verify_finalize ?policy ~chain_id ~validator_set:validators final with
   | Ok () -> () | Error why -> failwith ("exit block certificate: " ^ why));
  {final; ledger; index; index_root}

let start rules (head : Octra_core.Head_record.t) proof ledger =
  let chain_id = G.chain_id rules in
  let check msg = function Ok x -> x | Error why -> failwith (msg ^ ": " ^ why) in
  let c = proof.C.certificate in
  let height = head.epoch_id + 1 in
  if c.epoch_id <> Int64.of_int height || c.header.txid_hi <> head.txid_hi
    || Octra_consensus.C_config.validator_set_hash proof.validator_set <>
       Octra_consensus.C_config.validator_set_hash Exit_seed.voters then failwith "opening successor differs";
  ignore (Octra_core.Opening_successor.parent (Some rules) proof |> check "opening successor");
  let final = C.{chain_id; epoch_id = c.epoch_id; header = c.header; proposal_id = c.proposal_id;
    commit_round = c.commit_round; precommits = c.precommits; parent_commit = None} in
  let policy = G.quorum_at ~rules ~chain_id c.epoch_id |> check "opening quorum" in
  ignore (A.verify_finalize ?policy ~chain_id ~validator_set:proof.validator_set final |> check "opening certificate");
  let index, index_root = I.next_root_from_hashes ~prev:I.genesis_root ~epoch_id:height ~start_txid:(Int64.succ head.txid_hi) [] in
  if raw (I.folded_state_root ~ledger_state_root:ledger ~epoch_index_root:index_root) <> final.header.proposed_state_root
    then failwith "opening successor ledger differs";
  rows := [{final; ledger; index; index_root}]

let append ~stamp rules height ledger txs = match !rows with
  | [] -> failwith "exit history has no parent"
  | prior :: _ ->
    if Int64.succ prior.final.epoch_id <> Int64.of_int height then failwith "exit history skipped a height";
    let cursor = prior.final.header.txid_hi in
    let index, index_root = I.next_root_from_hashes ~prev:prior.index_root ~epoch_id:height
      ~start_txid:(Int64.succ cursor) (List.map T.hash txs) in
    let txid = Int64.add cursor (Int64.of_int (List.length txs)) in
    rows := sign ~stamp rules height ledger index index_root txid txs (Some prior) :: !rows