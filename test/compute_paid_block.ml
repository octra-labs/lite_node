(* SPDX-License-Identifier: BSD-3-Clause *)
(* Copyright (c) 2023-2026 Octra Labs <dev@octra.org> *)

module X = Octra_core.Epoch_exec
module Tx = Octra_core.Transaction
module O = Octra_core.Tx_outcome
module I = Octra_core.Epoch_index_commitment
module S = Octra_core.Store_irmin
module L = Octra_core.Ledger
module C = Octra_consensus.C_types
module H = Octra_consensus.C_hash
module Wire = Octra_consensus.C_codec
module Catch = Octra_node_runtime.Consensus_catchup_shell
module Proposal = Octra_node_runtime.Consensus_proposal
module Reward = Octra_node_runtime.Consensus_reward_attribution
module Bytes_io = Octra_net.Oce1

let ok = function Ok value -> value | Error reason -> failwith reason
let need reason value = if not value then failwith reason
let run = Lwt_main.run
let raw = Octra_node_runtime.Text.hex_to_string

let finalize members parent (header : C.epoch_header) =
  let proposal_id = H.proposal_id header in
  let precommits = List.map (fun ((m : C.validator_info), key) ->
    let vote = C.{chain_id = header.chain_id; epoch_id = header.epoch_id; round = 0;
      vote_type = Precommit; proposal_id; validator = m.address; signature = ""} in
    {vote with signature = Mirage_crypto_ec.Ed25519.sign ~key (H.vote_sign_bytes vote)}) members in
  C.{chain_id = header.chain_id; epoch_id = header.epoch_id; commit_round = 0; proposal_id;
    header; precommits; parent_commit = parent}

let partition txs (result : X.exec_result) =
  let items = result.artifacts.rejected in
  let charged = List.filter_map (fun (r : X.tx_reject) -> if r.charged then Some r.tx else None) items in
  let refused = List.map (fun (r : X.tx_reject) -> r.tx, r.error_type, r.reason) items in
  List.map fst result.artifacts.confirmed, O.encode [] (O.build ~inputs:txs ~charged refused |> ok)

let reward ~rules (parent : C.parent_commit) =
  let header = parent.certificate.header in
  let validator_pubkeys = List.map (fun (m : C.validator_info) -> m.address, Base64.encode_exn m.pubkey) parent.validator_set.validators in
  Reward.resolve_for_epoch ~rules ~chain_id:header.chain_id
    ~proposer_addr:header.creator_addr ~validator_pubkeys ~epoch_id:(Int64.succ header.epoch_id) (Some parent) |> ok

let seal ~rules ~(env : X.env) ~members ~validators ~(parent : C.parent_commit) ~eic ~start ~post confirmed receipts =
  let epoch = Int64.of_int env.epoch_id in
  let parent_header = parent.certificate.header in
  let opening = env.prev_state_root in
  let hashes = List.map Tx.hash confirmed in
  let high = Int64.pred (Int64.add start (Int64.of_int (List.length hashes))) in
  let _, next = I.next_root_from_hashes ~prev:eic ~epoch_id:env.epoch_id ~start_txid:start hashes in
  let folded = I.folded_state_root ~ledger_state_root:post ~epoch_index_root:next in
  let header = C.{parent_header with epoch_id = epoch; prev_state_root = raw opening;
    proposed_state_root = raw folded; txid_hi = high; ts = env.epoch_ts;
    tx_list_hash = Proposal.tx_list_hash hashes;
    receipt_root = H.receipt_root receipts; parent_commit_hash = H.parent_commit_hash_opt (Some parent)} in
  let result = finalize (List.filteri (fun i _ -> i < 3) members) (Some parent) header in
  let source = reward ~rules parent |> Reward.to_source |> ok in
  let record = Wire.{epoch_id = epoch; prev_state_root = header.prev_state_root;
    state_root = header.proposed_state_root; tx_list_hash = header.tx_list_hash;
    tx_hashes = List.map raw hashes; txs_json = List.map (fun tx -> Yojson.Safe.to_string (Tx.to_yojson tx)) confirmed;
    receipt_root = header.receipt_root; receipts_json = receipts; epoch_ts = env.epoch_ts;
    creator_addr = env.proposer_addr; commit_round = 0; reward_source = Some source;
    finality = Some {finalize = result; validator_set = validators}} in
  record, folded

let write path record =
  Out_channel.with_open_bin path (fun out -> output_string out
    (Bytes_io.encode (fun buf -> Wire.encode_catchup_epoch_record_full buf record)))

let read path =
  In_channel.with_open_bin path In_channel.input_all |> Bytes_io.decode Wire.decode_catchup_epoch_record_full

let chain_id = "octra-mainnet"
let start = 1L
let index_hash, eic = I.next_root_from_hashes ~prev:I.genesis_root ~epoch_id:199 ~start_txid:start []
let hex bytes = Digestif.SHA256.(to_hex (of_raw_string bytes))

let apply ?opening ~index ~rules ~(parent : C.parent_commit) ~source ~stamp ~proposer ~reward txs store ledger =
  let members = parent.validator_set and c = parent.certificate in
  let height = Int64.to_int c.epoch_id + 1 and before = hex c.header.proposed_state_root in
  let policy = Option.get (Octra_core.Rule_graph.table_quorum rules) in
  let authority clock = Octra_core.Reward_assignment.certified ~index_root:index source ~clock ~policy
    ~epoch:(height - 1) ~state_root:before ~proposal:c.proposal_id
    ~set_hash:(Octra_consensus.C_config.validator_set_hash members) parent in
  let closing_source = X.{quorum_at = Some policy; parent = (fun clock -> Lwt_result.map (fun active -> active, None) (authority clock))} in
  let env = X.{chain_id; epoch_id = height; epoch_ts = stamp; prev_state_root = before;
    proposer_addr = proposer; validator_addrs = List.map (fun v -> v.C.address) members.validators;
    validator_pubkeys = List.map (fun v -> v.C.address, Base64.encode_exn v.C.pubkey) members.validators;
    ready_state_root_at = None; ready_max_lag = 0} in
  let fold = Octra_node_runtime.Set_rule.resolve rules ~chain_id ~parent:(Some parent) in
  let execution_profile = Octra_node_runtime.Consensus_profile.execution_reader (Some rules) Sys.getenv_opt |> ok in
  let backend = X.make_live_backend ~rules ~fold ~execution_profile ~closing_source ~voting_set:(height, members)
    ~compute:(Octra_node_runtime.Compute_settle.make ()) store ledger in
  List.iter (fun tx -> Octra_core.Tx_signature.check (Network chain_id) tx |> ok) txs;
  Octra_node_runtime.Opening_frame.preview opening ~rules ~epoch:height backend (fun backend ->
    X.run_transition_rewarded ~reward ~preverify:(Octra_core.Preverify_commit.create []) ~backend ~env
      ~txs ~process_tx:(X.confirmed_process X.process_standard_tx))

let scope ~anchor pay =
  Octra_core.Tx_signature.check (Network chain_id) pay |> ok;
  let check graph epoch expected =
    let skipped = Proposal.first_disabled_bft_tx ~rules:graph ~chain_id ~epoch [pay] in
    let allowed = Octra_core.Tx_envelope.check_epoch ~rules:graph ~chain_id ~epoch [pay] in
    need "work envelope permission differs" (Result.is_ok allowed = expected);
    need "work proposal permission differs" (skipped = if expected then None else Some pay) in
  List.iter (fun (bytes, settle) ->
    let graph = Compute_table_case.rules ~timed:true ~bytes ~chain_id ~root:anchor settle in
    let enabled = match pay.Tx.op_type with
      | ComputeReturn -> bytes
      | ComputeSettle -> bytes && settle
      | _ -> failwith "unexpected work operation" in
    List.iter (fun height -> check graph height (height >= 8L && enabled)) [7L; 8L; 9L])
    [false, false; false, true; true, false; true, true]

let operator_env () =
  let profile = "OCTRA_BFT_RELEASE_PROFILE" in
  let full = Tx.bft_release_profile_name Tx.Devnet_full in
  let keep entry = not (String.starts_with ~prefix:(profile ^ "=") entry) in
  Array.of_list ((profile ^ "=" ^ full) :: List.filter keep (Array.to_list (Unix.environment ())))

let replay ~settle copy path anchor pin =
  let rules = Compute_table_case.rules ~timed:true ~chain_id ~root:anchor settle in
  let record = read path in
  let proof = Option.get record.finality in
  let parent = Option.get proof.finalize.parent_commit in
  need "work block parent differs" (parent.certificate.epoch_id = 199L && record.epoch_id = 200L
    && record.epoch_ts -. parent.certificate.header.ts = 0.25
    && pin = hex (H.parent_commit_hash parent) && proof.finalize.header.parent_commit_hash = H.parent_commit_hash_opt (Some parent));
  let set_hash = Octra_consensus.C_config.validator_set_hash parent.validator_set in
  ignore (Catch.validate_record ~rules ~chain_id ~expected_validator_set_hash:set_hash ~prev_eic:eic
    ~start_txid:start ~head_before_record:199 record |> ok);
  let store = run (S.open_store copy) in
  Fun.protect ~finally:(fun () -> run (S.close store)) (fun () ->
    let directory = copy ^ "-history" in
    Unix.mkdir directory 0o700;
    run (S.tag_epoch store 199);
    let policy = Option.get (Octra_core.Rule_graph.table_quorum rules) in
    let authority clock = Octra_core.Reward_assignment.certified ~index_root:eic store ~clock ~policy ~epoch:199
      ~state_root:(hex parent.certificate.header.proposed_state_root) ~proposal:parent.certificate.proposal_id
      ~set_hash parent in
    let closing = X.{quorum_at = Some policy; parent = (fun clock -> Lwt_result.map (fun active -> active, None) (authority clock))} in
    run (Work_replay.check ~rules ~store ~directory ~parent ~pin ~index:eic ~index_hash ~closing record))

let check ~anchor ~store ~ledger ~(env : X.env) ~members ~validators ~pay ~repeat ~unpaid ~fees ~check_state ~directory =
  let rules = Compute_table_case.rules ~timed:true ~chain_id ~root:anchor true in
  scope ~anchor pay;
  let origin = run (S.state_hash store) in
  let opening = I.folded_state_root ~ledger_state_root:origin ~epoch_index_root:eic in
  let env = {env with prev_state_root = opening; epoch_ts = 199.25} in
  let header = C.{chain_id; epoch_id = 199L; proto_version = proto_version_current;
    prev_state_root = Octra_net.Hash_domain.nil_hash; proposed_state_root = raw opening;
    parent_commit_hash = H.parent_commit_hash_opt None; tx_list_hash = Proposal.tx_list_hash [];
    receipt_root = H.receipt_root []; txid_hi = 0L; creator_addr = env.proposer_addr; ts = 199.} in
  let parent = C.{certificate = certificate_of_finalize (finalize members None header); validator_set = validators} in
  let reward = reward ~rules parent in
  let txs = [pay; repeat; unpaid] in
  let execute = apply ~index:eic ~rules ~parent ~source:store ~stamp:env.epoch_ts ~proposer:env.proposer_addr ~reward txs in
  run (S.tag_epoch store 199);
  let preview = run (Octra_core.State_preview.with_state ~base_store:store ~base_ledger:ledger
    ~epoch_id:200 ~proposal_id:"funded work block" execute) |> ok in
  need "work preview changed opening" (run (S.state_hash store) = origin);
  let confirmed, receipts = partition txs preview in
  need "work block receipts differ" (confirmed = [pay] && preview.artifacts.confirmed_fees = fees
    && match (O.decode_final ~confirmed receipts |> ok).rejections with
      | [r; u] -> r.position = 1 && r.tx = repeat && r.charged && r.reason = "compute payment has no unpaid work"
        && u.position = 2 && u.tx = unpaid && not u.charged && u.reason = "compute fee or nonce differs"
      | _ -> false);
  let record, folded = seal ~rules ~env ~members ~validators ~parent ~eic ~start ~post:preview.post_state_root confirmed receipts in
  let path = Filename.concat directory "paid.block" and copy = Filename.concat directory "paid-copy" in
  write path record;
  let pin = hex (H.parent_commit_hash parent) in
  let commit = Option.get (run (S.get_commit_hash store)) in
  run (S.create_compact_store store ~expected_commit:commit ~target:copy) |> ok |> ignore;
  let applied = run (execute store ledger) |> ok in
  need "work block live result differs" (partition txs applied = (confirmed, receipts) && applied.post_state_root = preview.post_state_root);
  check_state store ledger;
  let reader ?env mode file = let exe = Sys.executable_name in
    run (Lwt_process.exec ?env (exe, [|exe; mode; copy; file; anchor; pin|])) in
  need "work permission follows local profile" (reader ~env:(operator_env ()) "--work-permits" path = Unix.WEXITED 0);
  let final = Option.get record.finality in
  need "work quorum size differs" (List.length final.finalize.precommits = 3 && List.length members = 4);
  let votes = List.tl final.finalize.precommits in
  let thin = Filename.concat directory "partial.block" in
  write thin {record with finality = Some {final with finalize = {final.finalize with precommits = votes}}};
  need "partial work certificate advanced" (reader "--read-work" thin = Unix.WEXITED 5);
  let altered = Filename.concat directory "other.block" in
  write altered {record with state_root = record.prev_state_root};
  need "work record root was not refused" (reader "--read-work" altered = Unix.WEXITED 3);
  need "closed work block was not refused" (reader "--read-closed" path = Unix.WEXITED 4);
  let prior = run (S.open_store ~readonly:true copy) in
  Fun.protect ~finally:(fun () -> run (S.close prior)) (fun () ->
    need "refused work touched opening" (run (S.state_hash prior) = origin));
  need "work block cold replay failed" (reader "--read-work" path = Unix.WEXITED 0);
  let reopened = run (S.open_store ~readonly:true copy) in
  Fun.protect ~finally:(fun () -> run (S.close reopened)) (fun () ->
    need "work cold store differs" (run (S.state_hash reopened) = preview.post_state_root);
    check_state reopened (L.create_from_store reopened));
  let charged, unpaid = List.partition (fun (r : X.tx_reject) -> r.charged) applied.artifacts.rejected in
  Printf.printf "test = work_block votes = %d members = %d confirmed = %d charged = %d unpaid = %d root = %s fees = %s\n%!"
    (List.length final.finalize.precommits) (List.length members) (List.length applied.artifacts.confirmed)
    (List.length charged) (List.length unpaid) folded (Z.to_string applied.artifacts.confirmed_fees)