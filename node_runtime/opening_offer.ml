(* SPDX-License-Identifier: BSD-3-Clause *)
(* Copyright (c) 2023-2026 Octra Labs <dev@octra.org> *)

module C = Octra_consensus.C_types
module H = Octra_consensus.C_hash
module W = Octra_core.Wal

let path dir = Filename.concat dir "opening_proposal"

let write dir entry =
  let raw = W.pending_commit_to_json entry in
  if String.length raw > W.max_pending_commit_bytes then failwith "opening proposal exceeds storage limit";
  let staged = path dir ^ ".next" in
  (match Unix.lstat staged with
   | stat when stat.st_kind = Unix.S_REG && stat.st_nlink = 1 -> Unix.unlink staged
   | _ -> failwith "invalid opening proposal staging file"
   | exception Unix.Unix_error (Unix.ENOENT, _, _) -> ());
  let fd = Unix.openfile staged [Unix.O_WRONLY; Unix.O_CREAT; Unix.O_EXCL; Unix.O_CLOEXEC] 0o600 in
  let channel = Unix.out_channel_of_descr fd in
  Fun.protect ~finally:(fun () ->
    close_out_noerr channel;
    try Unix.unlink staged with Unix.Unix_error (Unix.ENOENT, _, _) -> ()) (fun () ->
      output_string channel raw;
      flush channel;
      Unix.fsync fd;
      close_out channel;
      Unix.rename staged (path dir));
  Octra_core.Epoch_commit_marker.sync_directory dir

let save ?rules ~dir members (vote : C.vote) (proposal : C.propose) (tx_hashes, txs_json, receipts_json as body) =
  let preserve () =
    let ( let* ) = Result.bind in
    if vote.vote_type <> C.Precommit || Octra_net.Hash_domain.is_nil vote.proposal_id
      || not (C.is_validator members vote.validator && Octra_consensus.C_driver.proposal_binds_vote vote proposal
        && C.proposal_is_well_formed ~chain_id:vote.chain_id ~validator_set:members proposal
        && Option.fold ~none:false ~some:(fun pubkey_raw -> H.verify_propose ~pubkey_raw proposal)
          (C.pubkey_of_addr members proposal.proposer))
      || Octra_consensus.C_engine.tx_list_hash_for_header proposal.tx_hashes <> proposal.header.tx_list_hash
      || H.parent_commit_hash_opt proposal.parent_commit <> proposal.header.parent_commit_hash
      || List.map Text.hash32_hex proposal.tx_hashes <> tx_hashes
    then Error "opening vote and proposal differ" else
    let* () = match Octra_core.Rule_graph.first_parent rules ~epoch:vote.epoch_id with
      | None -> Ok ()
      | Some parent when proposal.parent_commit = None && C.same_voting_set members parent.voters ->
        Octra_core.Opening_successor.header parent proposal.header
      | Some _ -> Error "opening proposal parent or members differ" in
    let* _ = Consensus_bundle_validation.certified ?rules ~header:proposal.header body in
    write dir W.{epoch_id = Int64.to_int vote.epoch_id; round = vote.round; proposal_id = Text.hash32_hex vote.proposal_id;
      proposed_state_root = Text.hash32_hex proposal.header.proposed_state_root; txid_hi = proposal.header.txid_hi;
      ts = proposal.header.ts; validator_addr = vote.validator;
      proposal_b64 = Some (Base64.encode_exn (Octra_consensus.C_codec.encode_propose proposal)); vote_b64 = None;
      tx_hashes; txs_json; receipts_json};
    Ok () in
  Lwt_preemptive.detach (fun () ->
    try preserve () with (Failure _ | Invalid_argument _ | Sys_error _ | Unix.Unix_error _) ->
      Error "opening proposal could not be retained") ()

let complete ?rules ~dir members (vote : C.vote) =
  try
    let raw = Octra_core.Regular_input.read "opening proposal" W.max_pending_commit_bytes (path dir) in
    let entry = W.pending_commit_of_json raw in
    if entry.vote_b64 <> None then Error "opening proposal already contains a vote" else
    let entry = {entry with vote_b64 = Some (Base64.encode_exn (Octra_consensus.C_codec.encode_vote vote))} in
    Result.map (fun _ -> entry) (Consensus_pending_commit_recovery.recover_record ?rules
      ~chain_id:vote.chain_id ~validator_set:members entry)
  with Unix.Unix_error (Unix.ENOENT, _, _) -> Error "opening precommit requires its saved proposal"
    | (Failure _ | Invalid_argument _ | Unix.Unix_error _ | Sys_error _ | Yojson.Json_error _ | Yojson.Safe.Util.Type_error _) ->
      Error "opening proposal could not be read"