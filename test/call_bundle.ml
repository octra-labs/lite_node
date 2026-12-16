(* SPDX-License-Identifier: BSD-3-Clause *)
(* Copyright (c) 2023-2026 Octra Labs <dev@octra.org> *)

open Source_case

module H = Octra_consensus.C_types
module B = Consensus_bundle_validation

let second_call_room = 154_000_000 - 1_000_000

let signing rules epoch =
  C.Tx_signature.assigned (Some rules) ~chain_id:(R.chain_id rules) ~epoch:(Int64.of_int epoch) |> unwrap

let packet env epoch txs receipts =
  let hashes = List.map T.hash txs in
  let raw = List.map Consensus_epoch_apply_guard.raw32_of_pre_root hashes in
  let header = H.{proto_version = proto_version_current; chain_id = env.E.chain_id; epoch_id = epoch;
    prev_state_root = env.prev_state_root; tx_list_hash = Octra_consensus.C_engine.tx_list_hash_for_header raw;
    receipt_root = Octra_consensus.C_hash.receipt_root receipts; proposed_state_root = ""; parent_commit_hash = "";
    creator_addr = env.proposer_addr; txid_hi = Int64.of_int (List.length txs); ts = env.epoch_ts} in
  let body = Octra_consensus.C_driver.{responder_addr = env.proposer_addr;
    tx_hashes = raw;
    txs_json = List.map (fun tx -> T.to_yojson tx |> Yojson.Safe.to_string) txs; receipts_json = receipts} in
  header, body, hashes

let cached_calls ?(refused = []) rules shared env txs receipts after =
  let module Cache = Consensus_bundle_cache in
  let module Fetch = Consensus_bundle_fetch in
  let module Apply = Consensus_epoch_apply_source in
  let module Hash = Octra_consensus.C_hash in
  let module Parent = Octra_consensus.C_parent_commit in
  let key, public, owner = identity 123 in
  let set = H.make_validator_set [H.{address = owner; pubkey = Base64.decode_exn public}] in
  let raw = Consensus_epoch_apply_guard.raw32_of_pre_root in
  let header, body, hashes = packet env 43L txs receipts in
  let header = {header with creator_addr = owner; prev_state_root = raw env.E.prev_state_root;
    proposed_state_root = raw after; parent_commit_hash = Hash.parent_commit_hash_opt None} in
  let proposal_id = Hash.proposal_id header in
  let vote = H.{chain_id = header.chain_id; epoch_id = header.epoch_id; round = 0; vote_type = Precommit;
    proposal_id; validator = owner; signature = ""} in
  let signature = Hash.sign_ed25519 ~priv_raw:(Base64.decode_exn key) ~msg:(Hash.vote_sign_bytes vote) in
  let final = H.{chain_id = header.chain_id; epoch_id = header.epoch_id; header; proposal_id;
    commit_round = 0; precommits = [{vote with signature}]; parent_commit = None} in
  let expected = Parent.{chain_id = header.chain_id; epoch_id = header.epoch_id; proposal_id; state_root = raw after;
    validator_set_hash = Octra_consensus.C_config.validator_set_hash set} in
  need "call certificate differs" (Parent.validate expected H.{certificate = certificate_of_finalize final; validator_set = set} = Parent.Valid);
  let cache = Cache.create ~cap:2 in
  let active = Cache.node_runtime ~rules:shared cache and prior = Cache.node_runtime ~rules cache in
  let waiting = active.wait_bundle header in
  let before_store = prior.wait_bundle header in
  need "empty cache woke reader" (Lwt.is_sleeping waiting);
  let fetch = Fetch.{cached_bundle = (fun () -> Option.is_some (active.cached_bundle header));
    header_has_empty_bundle = (fun () -> active.header_has_empty_bundle header);
    store_empty_bundle = (fun () -> failwith "unexpected empty body");
    validate_bundle = (fun row -> Result.to_option (Consensus_finalized_apply.peer_body ~rules:shared ~header row));
    query_bundle = (fun ~validate -> Lwt.return (if validate body then Some body else None));
    store_accepted_bundle = (fun row -> active.restore_members ~proposal_id ~tx_hashes:row.bundle.tx_hashes
      ~txs:row.bundle.txs ~receipts_json:row.bundle.receipts_json)} in
  need "call body not received" (run (Fetch.ensure_finalized fetch ~epoch_id:header.epoch_id) = Fetch.Finalized_ready);
  need "cache lost ordered calls" (active.cached_bundle header = Some (hashes, txs, receipts));
  run (Lwt_unix.with_timeout 2. (fun () -> waiting));
  run (Lwt.pause ());
  let after_store = prior.wait_bundle header in
  let check_wait name task =
    need name (match txs, Lwt.state task with
      | [_], Lwt.Return () -> true
      | _ :: _ :: _, Lwt.Sleep -> true
      | _ -> false);
    Lwt.cancel task in
  check_wait "prior reader before store differs" before_store;
  check_wait "prior reader after store differs" after_store;
  need "assigned reader missed stored body" (Lwt.state (active.wait_bundle header) = Lwt.Return ());
  need "prior call count differs" (Option.is_some (prior.cached_bundle header) = (List.length txs = 1));
  let selected = Apply.run_node {rules = shared; find_finalized = (function 43 -> Some final | _ -> None);
    cached_bundle = active.cached_bundle; receipt_root_matches = active.receipt_root_matches;
    header_has_empty_bundle = active.header_has_empty_bundle; store_empty_bundle = active.store_empty_bundle;
    staging_txs = (fun () -> failwith "unexpected staging read"); fatal = failwith; exit = (fun () -> failwith "unexpected exit")}
    {epoch_id = 43; override_ordered_txs = None; override_receipts_json = None; consensus_mode = true} in
  let parts = C.Tx_outcome.split_admit receipts |> unwrap in
  need "applied body differs" (selected.txs = txs && selected.receipts_json = receipts
    && selected.preverify_json = parts.preverify && selected.rejections = refused && selected.effects = []);
  header, selected

let measured image count phase work =
  let clock = Mtime_clock.now_ns () and cpu = Unix.times () in
  let result = work () in
  let elapsed = Int64.sub (Mtime_clock.now_ns ()) clock in
  let stop = Unix.times () in
  let used row = row.Unix.tms_utime +. row.tms_stime +. row.tms_cutime +. row.tms_cstime in
  Printf.printf "event = circle_work image = %s calls = %d phase = %s elapsed_ms = %.3f cpu_ms = %.3f heap_peak_words = %d\n%!"
    image count phase (Int64.to_float elapsed /. 1e6) (1000. *. (used stop -. used cpu)) (Gc.quick_stat ()).top_heap_words;
  result

let receipt_work rules source env txs preverify =
  Test_workspace.with_dir "call-meter" (fun dir ->
    let target = Filename.concat dir "store" in
    let expected_commit = Option.get (run (S.get_commit_hash source)) in
    let point = run (S.create_compact_store source ~expected_commit ~target) |> unwrap in
    need "call meter parent differs" (point.tree_hash = env.E.prev_state_root);
    let store = run (S.open_store target) in
    Fun.protect ~finally:(fun () -> run (S.close store)) (fun () ->
      let ledger = C.Ledger.create store in
      let chain_id = env.chain_id and epoch = env.epoch_id in
      let active rule = rule rules ~epoch |> unwrap = R.Active in
      let backend = E.make_live_backend ~rules ~math:(active R.math)
        ~fold:(Set_rule.resolve rules ~chain_id ~parent:None) store ledger in
      let payer = (List.hd txs).T.from in
      let account () = run (S.get_account store payer) |> Option.get in
      let before = account () in
      run (backend.begin_batch (R.account_pack rules ~epoch |> unwrap));
      let apply (used, room) tx =
        let outcome, receipt = validator ~preverify ~circle_mode:(R.circle rules ~epoch |> unwrap)
          ~object_cost:(active R.object_cost) backend env tx in
        need "metered call not confirmed" (outcome = (true, "confirmed") && tx.T.from = payer);
        let field name = Yojson.Safe.Util.member name (Option.get receipt) in
        need "metered call receipt differs" (field "success" = `Bool true && field "method" = `String "spawn_media"
          && field "contract" = `String tx.to_ && field "epoch" = `Int epoch);
        let effort = Yojson.Safe.Util.to_int (field "effort") |> Z.of_int in
        let reserve = (C.Resource_lanes.work tx).ou in
        need "factory effort is not its reservation" (Z.sign effort > 0 && Z.lt effort reserve);
        Z.add used effort, Z.add room reserve in
      let effort, reserved = List.fold_left apply (Z.zero, Z.zero) txs in
      run (backend.flush_dirty ()); run (backend.commit_batch ());
      let after = account () in
      need "metered call nonce differs" (after.nonce = before.nonce + List.length txs);
      effort, reserved, Z.sub before.balance after.balance))

let capacity rules shared store ledger env call engine reward =
  let key, _, _ = identity 123 and root = env.E.prev_state_root in
  let plain = match Yojson.Safe.from_string (Option.get call.T.message) with
    | `List [`String raw; role] ->
      let module I = C.Circles in
      let payload = I.deploy_payload_of_yojson (Yojson.Safe.from_string raw) |> unwrap in
      let body = I.yojson_of_deploy_payload {payload with runtime = I.Octb; code_b64 = None} |> C.Json_tree.write in
      {call with message = Some (C.Json_tree.write (`List [`String body; role]))}
    | _ -> failwith "factory payload differs" in
  let trial image call count offer =
    let fee = Z.of_int offer in
    let txs = List.init count (fun i ->
      C.Tx_signature.sign (signing shared env.E.epoch_id) {call with T.nonce = call.T.nonce + i; ou = fee; signature = ""} key) in
    let corpus = String.concat "" (List.map T.hash txs) |> Digestif.SHA256.digest_string |> Digestif.SHA256.to_hex in
    let proposal = measured image count "preview" (fun () ->
      run (engine.Consensus_proposal_preview_shell.prepare ~epoch_id:env.epoch_id ~proposal_id:"factory-work"
        ~expected_prev_root:(Some root) ~preverify:(C.Preverify_commit.create []) ~parent_commit:None ~reward ~env ~txs) |> unwrap) in
    let result = proposal.execution and fees = Z.mul (Z.of_int count) fee in
    need "factory work confirmation differs" (List.map fst result.artifacts.confirmed = txs && result.artifacts.rejected = []
      && List.length proposal.preverify.receipts = count && Z.equal result.artifacts.confirmed_fees fees);
    let receipts = List.map (fun tx -> C.Preverify_commit.receipt_for_tx proposal.preverify tx |> unwrap
      |> C.Preverify_receipt.to_yojson |> Yojson.Safe.to_string) txs in
    let header, selected = measured image count "cache" (fun () ->
      cached_calls rules shared env txs receipts result.post_state_root) in
    let verified = measured image count "verify" (fun () ->
      match verify_body ~rules:shared ledger header selected.txs selected.receipts_json with
      | Ok value -> value | Error _ -> failwith "factory work certificate differs") in
    let repeated = measured image count "execute" (fun () ->
      run (engine.run ~epoch_id:env.epoch_id ~proposal_id:"factory-work" ~expected_prev_root:(Some root)
        ~parent_commit:None ~preverify:verified.preverify ~reward ~env ~txs:selected.txs) |> unwrap) in
    need "factory work result differs" (repeated = result && result.post_state_root <> root && run (S.state_hash store) = root);
    let effort, reserved, debit = receipt_work shared store env selected.txs verified.preverify in
    need "metered call debit differs" (Z.equal debit fees && Z.equal debit repeated.artifacts.confirmed_fees);
    need "metered call reserve differs" (Z.equal reserved (Z.of_int (count * 1_000_000)));
    Printf.printf "event = circle_work image = %s calls = %d corpus = %s fees = %s reserve_ou = %s vm_effort = %s root = %s\n%!"
      image count corpus (Z.to_string debit) (Z.to_string reserved) (Z.to_string effort) result.post_state_root;
    effort in
  let pair count =
    let small = trial "plain" plain count 1_000_000 in
    let large = trial "code" call count 1_000_000 in
    need "factory images lost their work difference" (Z.lt small large);
    small, large in
  let plain_unit, code_unit = pair 1 in
  need "factory offer changed measured work" (Z.equal code_unit (trial "code" call 1 700_000));
  List.iter (fun count ->
    let small, large = pair count in
    let total = Z.mul (Z.of_int count) in
    need "factory receipt sum differs" (Z.equal small (total plain_unit) && Z.equal large (total code_unit))) [2; 20]

let check rules shared store ledger env a b =
  let key, public, owner = identity 123 in
  let sign = C.Tx_signature.sign (signing shared env.E.epoch_id) in
  let sign (tx : T.t) fee = sign {tx with ou = Z.of_int fee; signature = ""} key in
  let higher = sign a 1000001 and a = sign a 700000 in
  let more = sign b (second_call_room + 1) and b = sign b second_call_room in
  let engine = Consensus_proposal_preview_shell.node_backend ~rules:shared ~program_trust:V.Program_trust.empty
    ~legacy_replay:(fun ~epoch:_ ~address:_ ~cipher:_ -> failwith "unexpected private replay")
    ~private_result_policy:(fun _ -> C.Private_result_policy.Recoverable) ~max_fhe:1 ~max_stealth:1 store ledger in
  let reward = Consensus_reward_attribution.full_set ~proposer_addr:owner ~validator_pubkeys:[owner, public] in
  capacity rules shared store ledger env a engine reward;
  let root = env.E.prev_state_root in
  let preview txs = run (engine.prepare ~epoch_id:env.epoch_id ~proposal_id:"factory-order"
    ~expected_prev_root:(Some root) ~preverify:(C.Preverify_commit.create [])
    ~parent_commit:None ~reward ~env ~txs) in
  let prepared txs = match preview txs with Ok value -> value | Error error -> failwith ("factory preview: " ^ error) in
  let pair = prepared [a; b] in
  let calls = pair.execution.artifacts in
  need ("ordered factory calls differ: " ^ String.concat "; " (List.map (fun row -> row.E.reason) calls.rejected))
    (List.map fst calls.confirmed = [a; b] && calls.rejected = [] && calls.confirmed_fees = Z.of_int 153_700_000);
  let receipt gate tx = C.Preverify_commit.receipt_for_tx gate tx |> unwrap |> C.Preverify_receipt.to_yojson |> Yojson.Safe.to_string in
  let first = receipt pair.preverify a and second = receipt pair.preverify b in
  let gap fee = sign {b with nonce = b.nonce + 1} fee in
  let unpaid = gap second_call_room in
  let mixed = prepared [a; unpaid] and paid = prepared [a] in
  let effects = mixed.execution.artifacts in
  let row = match effects.rejected with
    | [row] when row.tx = unpaid && not row.charged -> row | _ -> failwith "expected one unpaid call" in
  need "unpaid call changed payment" (List.map fst effects.confirmed = [a] && effects.confirmed_fees = a.ou
    && mixed.execution.post_state_root = paid.execution.post_state_root);
  let refused = C.Tx_outcome.build ~inputs:[a; unpaid] [unpaid, row.error_type, row.reason] |> unwrap in
  let wire = C.Tx_outcome.encode [receipt mixed.preverify a] refused in
  let header, selected = cached_calls ~refused rules shared env [a] wire mixed.execution.post_state_root in
  let checked = match verify_body ~rules:shared ledger header selected.txs wire with
    | Ok value -> value | Error _ -> failwith "signed unpaid input refused" in
  need "unpaid input lost its signature check" (checked.inputs = [a; unpaid] && checked.rejections = refused);
  let partition execution = Consensus_proposal.verify_preview_partition ~inputs:checked.inputs ~confirmed:[a]
    ~rejections:refused (Ok execution) in
  need "unpaid outcome was not reproduced" (partition mixed.execution = Ok ()
    && partition paid.execution = Error "preview_rejection_mismatch");
  let applied = C.Tx_outcome.executed ~confirmed:selected.txs selected.rejections in
  let repeated = run (engine.run ~epoch_id:env.epoch_id ~proposal_id:"unpaid-call" ~expected_prev_root:(Some root)
    ~preverify:checked.preverify ~parent_commit:None ~reward ~env ~txs:applied) |> unwrap in
  need "unpaid call replay differs" (applied = [a] && repeated.post_state_root = mixed.execution.post_state_root
    && repeated.artifacts.confirmed_fees = a.ou && run (S.state_hash store) = root);
  let high = gap (second_call_room + 1) in
  let high_rows = C.Tx_outcome.build ~inputs:[a; high] [high, row.error_type, row.reason] |> unwrap in
  let wires = C.Tx_outcome.encode [receipt paid.preverify a] high_rows in
  let h, body, hashes = packet env 43L [a] wires in
  need "unpaid input exceeded verification reserve" (preview [a; high] = Error "preverify_commit_gate:lane_budget:circle_compute:ou"
    && B.proposal ~rules:shared ~header:h ~expected_hashes:hashes body = Error "circle work exceeds block budget"
    && B.finalized ~rules:shared ~header:h body = Error "circle work exceeds block budget");
  let extra = receipt (prepared [higher]).preverify higher in
  let alone = prepared [b] in
  need "missing earlier nonce accepted" (alone.execution.artifacts.confirmed = [] && alone.preverify.receipts = []);
  need "ordered work exceeded" (match preview [a; more] with
    | Error "preverify_commit_gate:lane_budget:circle_compute:ou" -> true | _ -> false);
  need "ordered preview changed parent" (run (S.state_hash store) = root);
  let test ?rules epoch txs receipts result =
    let header, body, hashes = packet env epoch txs receipts in
    let accepted (row : B.accepted) =
      need "accepted bundle differs" (row.txs = txs && row.tx_hashes = hashes && row.receipts_json = receipts && row.rejections = []) in
    let show = function Ok () -> "accepted" | Error reason -> reason in
    List.iter (fun answer -> let got = Result.map accepted answer in
      need ("Circle bundle: expected " ^ show result ^ ", got " ^ show got) (got = result))
      [B.proposal ?rules ~header ~expected_hashes:hashes body; B.finalized ?rules ~header body] in
  let one = Error "bundle preverify: lane_budget:circle_compute:tx_count" in
  let txs = [a; b] and receipts = [first; second] in
  let header, selected = cached_calls rules shared env txs receipts pair.execution.post_state_root in
  test ~rules:shared 43L txs receipts (Ok ());
  test ~rules 43L txs receipts one;
  test ~rules:shared 42L txs receipts one;
  test 43L txs receipts one;
  test ~rules:shared 43L [higher; b] [extra; second] (Error "bundle preverify: lane_budget:circle_compute:ou");
  test ~rules:shared 43L txs [first] (Error ("bundle preverify: missing_receipt:" ^ T.hash b));
  let verified = match verify_body ~rules:shared ledger header selected.txs selected.receipts_json with
    | Ok row -> row | Error _ -> failwith "signed shared calls refused" in
  let replay = run (engine.run ~epoch_id:env.epoch_id ~proposal_id:"factory-receipts"
    ~expected_prev_root:(Some root) ~preverify:verified.preverify ~parent_commit:None ~reward ~env ~txs:selected.txs) in
  (match replay with
   | Error reason -> failwith ("ordered factory replay: " ^ reason)
   | Ok value -> need "ordered factory replay differs" (value = pair.execution && value.post_state_root <> root));
  need "factory replay changed parent" (run (S.state_hash store) = root);
  let module L = C.Resource_lanes in
  let used = C.Preverify_commit.check_budget verified.preverify [] a |> unwrap in
  need "reserved call work not charged" (C.Preverify_commit.check_budget verified.preverify used more
    = Error "lane_budget:circle_compute:ou");
  let room = 4194304 - L.tx_bytes a in
  let bytes n = C.Preverify_commit.check_budget verified.preverify [L.Circle_compute, {L.zero with bytes = n}] a in
  need "exact call bytes refused" (Result.is_ok (bytes room));
  need "extra call byte accepted" (bytes (room + 1) = Error "lane_budget:circle_compute:bytes");
  let profile graph =
    let chain_id = R.chain_id graph and getenv _ = None in
    let profile = Consensus_profile.assigned_profile (Some graph) ~chain_id ~height:43L getenv |> unwrap |> Option.get in
    fun epoch -> Digestif.SHA256.(of_raw_string (Consensus_profile.peer_hash ~profile ~chain_id ~epoch getenv) |> to_hex) in
  let old = profile rules and assigned = profile shared in
  Printf.printf "event = circle_profile before = %s single = %s shared = %s\n%!" (old 42) (old 43) (assigned 43);
  need "prior Circle profile differs" (old 42 = "4cdd751ed8ed2684c52f001c6a4c4c9cacc3306850f7f60a6ee69ff2f8871ed9");
  need "single Circle profile differs" (old 43 = "ab33183151cb08423ab297ec2d4a662059ed9d771df8e4713ec6bc01379779f4");
  need "shared Circle profile differs" (assigned 43 = "8bbbdeeb2a2d4fab88e606d6783aa7bb6db1f2454601ddfb1ae5a2823454dcbd");
  need "call profile activation differs" (old 42 = assigned 42 && old 43 <> assigned 43);
  need "historical call count changed" (verify_body ~rules ledger header txs receipts
    = Error (Consensus_proposal.Preverify_gate_failed "lane_budget:circle_compute:tx_count"))