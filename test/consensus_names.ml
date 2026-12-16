(* SPDX-License-Identifier: BSD-3-Clause *)
(* Copyright (c) 2023-2026 Octra Labs <dev@octra.org> *)

module C = Octra_consensus.C_types
module H = Octra_consensus.C_hash
module Config = Octra_consensus.C_config
module E = Octra_consensus.C_evidence
module S = Digestif.SHA256

let expected file =
  let rows = Hashtbl.create 44 in
  In_channel.with_open_bin file (fun fd -> In_channel.input_all fd |> String.trim |> String.split_on_char '\n' |> List.iter (fun line ->
    match String.split_on_char '\t' line with
    | [tag; bytes; digest] when not (Hashtbl.mem rows tag) ->
      let raw = String.init (String.length bytes / 2) (fun i ->
        Char.chr (int_of_string ("0x" ^ String.sub bytes (2 * i) 2))) in
      if S.(to_hex (digest_string raw)) <> digest then failwith tag;
      Hashtbl.add rows tag digest
    | _ -> failwith "invalid consensus sample"));
  if Hashtbl.length rows <> 44 then failwith "consensus samples missing";
  let take name bytes =
    if Some S.(to_hex (of_raw_string bytes)) <> Hashtbl.find_opt rows name then failwith name;
    Hashtbl.remove rows name in
  take, (fun () -> if Hashtbl.length rows <> 0 then failwith "unused consensus samples")

let check take =
  let chain_id = "wire" and who = "member" and h = String.make 32 '\x11' and k = String.make 32 '\x22' in
  let signature = String.make 64 '\x33' in
  let member = C.{address = who; pubkey = k} in
  let plain = C.make_validator_set [member] and weights = Result.get_ok (C.make_weighted_validator_set [member, Z.of_int 9]) in
  take "validator_set:members" (Config.validator_set_hash plain);
  take "validator_set:weights" (Config.validator_set_hash weights);
  let config validator_set = Config.hash ~chain_id ~validator_set in
  take "consensus_config:members" (config plain ());
  take "consensus_config:program_trust" (config plain ~program_trust_hash:h ());
  take "consensus_config:runtime_profile" (config plain ~runtime_profile_hash:k ());
  take "consensus_config:weighted" (config weights ~program_trust_hash:h ~runtime_profile_hash:k ());
  let header = C.{proto_version = proto_version_current; chain_id; epoch_id = 7L; prev_state_root = h; tx_list_hash = k;
    receipt_root = h; proposed_state_root = k; parent_commit_hash = h; creator_addr = who; txid_hi = 11L; ts = 12.5} in
  let basic = {header with proto_version = C.proto_version_parent_legacy; parent_commit_hash = Octra_net.Hash_domain.nil_hash} in
  List.iter (fun (name, header) ->
    take ("proposal_id:" ^ name) (H.proposal_id header);
    take ("proposal:" ^ name) (H.propose_sign_bytes C.{chain_id; epoch_id = 7L; round = 1; valid_round = None;
      header; tx_hashes = []; parent_commit = None; proposer = who; signature})) ["header",basic; "parent_header",header];
  let vote = C.{chain_id; epoch_id = 7L; round = 1; vote_type = Precommit; proposal_id = h; validator = who; signature} in
  take "consensus:vote" (H.vote_sign_bytes vote);
  take "round_sync" (H.round_sync_sign_bytes {chain_id; epoch_id = 7L; round = 1; step = C.PrecommitStep;
    request = true; validator = who; signature});
  let clash = Option.get (E.vote_conflict vote {vote with proposal_id = k}) in
  take "vote_conflict" (E.vote_conflict_id clash);
  take "vote_conflict_root" (E.vote_conflict_root [clash]);
  take "vote_slot" (E.vote_slot_id vote);
  take "parent_commit" (H.parent_commit_hash {validator_set = weights; certificate = {
    chain_id; epoch_id = 7L; commit_round = 1; header; proposal_id = h; precommits = [vote]}});
  take "proof_task" (H.proof_task_id ~tx_hash:h ~proof_kind:C.Range ~inputs_hash:k);
  take "proof_cert" (H.proof_cert_sign_bytes ~chain_id {task_id = h; result = true; validator = who; signature});
  take "proof_qc_hash" (H.proofqc_hash {task_id = h; result = true; certs = [who,signature]});
  take "preverify_receipt_root" (H.receipt_root ["row"]);
  take "tx_list_hash" (H.tx_list_hash [h]);
  take "epoch_root_response" (H.epoch_root_response_sign_bytes ~chain_id ~epoch_id:7L ~state_root:(Some h)
    ~responder_addr:who ~responder_head_epoch:11L);
  take "bundle_response" (H.bundle_response_sign_bytes {chain_id; epoch_id = 7L; proposal_id = h; responder_addr = who;
    tx_hashes = [k]; txs_json = ["tx"]; receipts_json = ["row"]; signature});
  take "catchup_range_response" (H.catchup_range_response_sign_bytes ~chain_id ~request_id:k ~responder_addr:who
    ~from_epoch:7L ~records_root:h);
  take "catchup_records:certified" (H.catchup_records_root []);
  take "catchup_records:basic" (H.catchup_records_root_basic []);
  take "light_root" (Octra_consensus.C_light_root.sign_bytes {chain_id; validator_addr = who; head_epoch = 7L; state_root = h;
    ledger_state_root = None; epoch_index_root = Some k; txid_hi = 11L; config_hash = h; signature});
  take "light_account" (Octra_consensus.C_light_account.hash_fields ~chain_id ~address:who ~head_epoch:7L ~state_root:h
    ~balance:"8" ~nonce:1 ~public_key:None ~encrypted_balance:None ~decrypt_allowance:"0");
  take "validator_bond" S.(to_raw_string (digest_string (Octra_core.Validator_registry.bond_message ~chain_id
    ~address:who ~amount:(Z.of_int 9) ~nonce:1 ~pubkey:"key")));
  Peer_names.check take ~chain_id ~who ~h ~k;
  let module N = Octra_node_runtime in
  let hex = S.(to_hex (of_raw_string h)) in
  take "tx_list" (N.Consensus_proposal.tx_list_hash [hex]);
  take "seen:consensus" (Octra_consensus.C_driver.frame_digest ~generation:7 Octra_net.P2p_frame.msg_cons_vote h);
  take "catchup_range_request_id" (H.range_request_digest ~address:who ~from_epoch:7L ~max_epochs:16 ~nonce:12.5 "offer");
  take "opening:signer_session" (N.Opening_start.signer_session ~packet:k ~height:7L ~public:h ~votes:k);
  let ready = N.Consensus_join_rpc.ready_marker ~data_dir:"." ~consensus_role:"observer" ~leader_rpc:""
    ~chain_id ~validator:who ~validator_pubkey:(Base64.encode_exn k) ~priv_b64:(Base64.encode_exn h)
    ~ready_epoch:7L ~state_root:hex ~records_verified:11 ~generated_at:12.5 in
  let body = Yojson.Safe.Util.(ready.payload |> member "sign_payload" |> to_string) in
  take "observer:readiness" S.(to_raw_string (digest_string body));
  take "weighted_leader" S.(to_raw_string (C.leader_digest weights ~epoch_id:7L ~round:1));
  let choice = Octra_core.Validator_entry.leader_hash ~seed:"seed" ~epoch_id:7L ~round:1 in
  take "validator_leader" (String.init 32 (fun i -> Char.chr (Z.to_int (Z.extract choice ((31 - i) * 8) 8))))

let () =
  let take, finished = expected Sys.argv.(1) in
  check take;
  finished ();
  Checkpoint_case.check Sys.argv.(2);
  print_endline "status = pass test = consensus_names samples = 44 checkpoint = checked"