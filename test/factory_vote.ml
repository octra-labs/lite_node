(* SPDX-License-Identifier: BSD-3-Clause *)
(* Copyright (c) 2023-2026 Octra Labs <dev@octra.org> *)

module N = Octra_node_runtime
module K = Octra_core
module C = Octra_consensus.C_types
module H = Octra_consensus.C_hash
module Wire = Octra_consensus.C_codec
module Cache = N.Consensus_bundle_cache
module W = K.Wal

let need = Opening_chain.require
let ok = Opening_chain.get

let read dir signer pid hashes members =
  let trust = Lazy.force N.Opening_release.assigned |> ok in
  let rules = Option.get trust.rules and validator_set = Wire.decode_validator_set (Base64.decode_exn members) in
  let entry = match W.read_pending_commits dir with [row] -> row | _ -> failwith "expected one pending vote" in
  let row = N.Consensus_pending_commit_recovery.recover_record ~rules ~chain_id:Proof_request.chain ~validator_set entry |> ok in
  need "restored vote identity differs" (row.vote.validator = signer && N.Text.hash32_hex row.vote.proposal_id = pid
    && row.vote.proposal_id = H.proposal_id row.proposal.header);
  let module B = Octra_consensus.C_engine in
  let engine = B.create ~chain_id:Proof_request.chain ~my_addr:signer ~validator_set
    ~start_height:row.vote.epoch_id ~can_vote:(fun () -> false) in
  B.restore_precommit_lock engine row.proposal |> ok;
  need "restored lock differs" (engine.state.locked_round = row.vote.round && engine.state.locked_value = Some row.proposal.header);
  need "restored vote inputs differ" (String.concat "," (List.map K.Transaction.request_id row.txs) = hashes
    && H.receipt_root row.receipts_json = row.proposal.header.receipt_root);
  let without_parent = Wire.encode_propose {row.proposal with parent_commit = None} |> Base64.encode_exn in
  need "missing vote parent not noticed" (N.Consensus_pending_commit_recovery.recover_record
    ~rules ~chain_id:Proof_request.chain ~validator_set {entry with proposal_b64 = Some without_parent}
    = Error "pending parent commit mismatch");
  Printf.printf "event = restored_factory_vote epoch = %Ld inputs = %d receipts = %d signer = %s\n%!"
    row.vote.epoch_id (List.length row.txs) (List.length row.receipts_json) signer

let write ~dir ~rules set txs receipts (proposal : C.propose) (vote : C.vote) =
  let header = proposal.header and signer = vote.validator in
  let pid = H.proposal_id header and hashes = List.map K.Transaction.hash txs in
  let dir = Filename.concat dir (Printf.sprintf "signed-%Ld-%s" header.epoch_id signer) in
  Unix.mkdir dir 0o700;
  let cache = Cache.create ~cap:2 in
  ignore (Cache.store cache ~pid ~tx_hashes:hashes ~txs ~receipts_json:receipts);
  let current = ref [] and refusals = ref 0 in
  let deps = N.Consensus_proposal.{chain_id = Proof_request.chain; validator_set = (fun () -> set);
    current_tx_hashes = (fun () -> !current); cached_bundle = Cache.peek_raw cache;
    sync_bundle = (fun ~tx_hashes ~txs:parsed ~receipts_json ->
      need "synced vote inputs differ" (parsed = List.map (fun tx -> K.Transaction.Exact tx) txs && receipts_json = receipts);
      current := tx_hashes);
    mark_unsynced = (fun () -> incr refusals); write_pending = W.write_pending_commit dir; now = (fun () -> header.ts)} in
  let save ?rules ?(root = header.proposed_state_root) who = N.Consensus_proposal.handle_before_precommit ?rules deps ~epoch_id:header.epoch_id
    ~round:vote.round ~proposal_id:pid ~proposed_state_root:root ~txid_hi:header.txid_hi
    ~validator_addr:who ~proposal_wire:(Wire.encode_propose proposal) ~vote_wire:(Wire.encode_vote vote) in
  let refused action =
    let before = !refusals in
    need "unexpected durable vote" (not (action ()) && !refusals = before + 1 && !current = []
      && W.read_pending_commits dir = []) in
  refused (fun () -> save ~rules "");
  refused (fun () -> save ~rules ~root:"" signer);
  if List.length (List.filter (fun tx -> tx.K.Transaction.op_type = K.Transaction.CircleCall) txs) > 1 then
    refused (fun () -> save signer);
  need "signed vote did not reach disk" (save ~rules signer && !current = hashes);
  need "repeated signed vote differs" (save ~rules signer);
  let self = Unix.realpath Sys.executable_name in
  let args = [self; "--read-factory-vote"; dir; signer; N.Text.hash32_hex pid; String.concat "," hashes;
    Wire.encode_validator_set set |> Base64.encode_exn] in
  need "fresh process lost signed vote" (Lwt_main.run (Lwt_process.exec (self, Array.of_list args)) = Unix.WEXITED 0)