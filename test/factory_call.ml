(* SPDX-License-Identifier: BSD-3-Clause *)
(* Copyright (c) 2023-2026 Octra Labs <dev@octra.org> *)

open Source_case

module I = C.Circles

let image path =
  let code = In_channel.with_open_bin path In_channel.input_all |> Base64.encode_exn in
  I.{runtime = Wasm; code_b64 = Some code; privacy_class = Public; browser_mode = Native_sealed;
    resource_mode = Public_resources; policy_hash = None; members_root = None; export_policy = None;
    limits = default_limits}

let inputs rules factory vault =
  let key, public, owner = identity 123 in
  let mode = C.Tx_signature.Network (R.chain_id rules) in
  let parent = I.circle_id_of_deploy ~deployer:owner ~nonce:1 factory in
  let sign nonce op_type data body =
    let tx = T.{from = owner; to_ = parent; nonce; op_type; amount = Z.zero; ou = Z.of_int 2_000_000;
      timestamp = 1800000000.; signature = ""; public_key = Some public; encrypted_data = data;
      message = Some (C.Json_tree.write body)} in
    C.Tx_signature.sign mode tx key in
  let payload = C.Json_tree.write (I.yojson_of_deploy_payload vault) in
  let call nonce role = sign nonce T.CircleCall (Some "spawn_media") (`List [`String payload; `String role]) in
  [sign 1 T.CircleDeploy None (I.yojson_of_deploy_payload factory); call 2 "parent"; call 3 "caller"]

let transactions input =
  Yojson.Safe.from_file input |> Yojson.Safe.Util.to_list |> List.map (fun json -> T.of_yojson json |> unwrap)

let inspect store txs =
  let _, _, owner = identity 123 in
  let deploy = List.hd txs in
  let parse tx = Option.get tx.T.message |> Yojson.Safe.from_string in
  let policy = I.deploy_payload_of_yojson (parse deploy) |> unwrap in
  let parent = I.circle_id_of_deploy ~deployer:owner ~nonce:1 policy in
  let saved address who code =
    let row = run (S.get_circle_info store address) in
    need "stored Circle owner differs" (Option.map (fun info -> info.I.owner) row = Some who);
    need "stored Circle image differs" (run (S.get_circle_program_code_b64 store address) = code) in
  saved parent owner policy.code_b64;
  let children = List.mapi (fun i tx ->
    let role, who = if i = 0 then I.Spawn_owner_parent, parent else I.Spawn_owner_caller, owner in
    let payload = match parse tx with
      | `List [`String body; `String word] when word = I.string_of_spawn_owner role -> body
      | _ -> failwith "unexpected factory arguments" in
    let child = I.circle_id_of_spawn ~parent ~caller:owner ~tx_hash:(T.hash tx) ~spawn_nonce:0
      ~owner_mode:role ~payload_json:payload in
    let image = I.deploy_payload_of_yojson (Yojson.Safe.from_string payload) |> unwrap in
    saved child who image.code_b64;
    child) (List.tl txs) in
  need "child addresses coincide" (List.sort_uniq String.compare (parent :: children) |> List.length = List.length txs);
  let payer = Option.get (run (S.get_account store owner)) in
  let count = List.length txs in
  need "factory payer differs" (payer.nonce = count && Z.equal payer.balance (Z.sub initial (Z.of_int (2_000_000 * count))))

let reopen dir root input =
  let store = run (S.open_store ~readonly:true (Filename.concat dir "store")) in
  Fun.protect ~finally:(fun () -> run (S.close store)) (fun () ->
    need "reopened factory root differs" (run (S.state_hash store) = root);
    inspect store (transactions input))

let prepare rules store ledger env root tx =
  let module P = Consensus_circle_preverify in
  let runtime = P.{rules; store; ledger; program_trust = V.Program_trust.empty;
    env = (fun ~pre_state_root -> {env with E.prev_state_root = pre_state_root})} in
  let result = run (P.run runtime ~pre_state_hash:(C.Preverify_worker.state_hash root) ~pre_state_root:root tx) in
  let circle = match result with Ok c -> c | Error (`Invalid e | `Unavailable e) -> failwith e in
  let receipt = match C.Preverify_worker.circle_receipt tx circle with Ready r -> r
    | Defer e | Skip e -> failwith e in
  C.Preverify_commit.check_receipt tx receipt |> unwrap;
  run (C.Preverify_commit.check_state ledger tx receipt) |> unwrap;
  need "factory preview changed base" (run (S.state_hash store) = root);
  C.Preverify_commit.create [receipt]

let child_block rules store ledger env tx reason =
  let _, public, owner = identity 123 in
  let engine = Consensus_proposal_preview_shell.node_backend ~rules ~program_trust:V.Program_trust.empty
    ~legacy_replay:(fun ~epoch:_ ~address:_ ~cipher:_ -> failwith "unexpected private replay")
    ~private_result_policy:(fun _ -> C.Private_result_policy.Recoverable) ~max_fhe:1 ~max_stealth:1 store ledger in
  let reward = Consensus_reward_attribution.full_set ~proposer_addr:owner ~validator_pubkeys:[owner, public] in
  let root = env.E.prev_state_root in
  let proposal = run (engine.prepare ~epoch_id:env.epoch_id ~proposal_id:"child-charge" ~expected_prev_root:(Some root)
    ~preverify:(C.Preverify_commit.create []) ~parent_commit:None ~reward ~env ~txs:[tx]) |> unwrap in
  let result = proposal.execution.artifacts in
  let row = match result.rejected with [row] when row.E.tx = tx -> row | _ -> failwith "expected one child refusal" in
  Printf.printf "event = child_preview type = %s charged = %b fees = %s receipts = %d\n%!"
    row.error_type row.charged (Z.to_string result.confirmed_fees) (List.length proposal.preverify.receipts);
  need "child preview altered parent" (run (S.state_hash store) = root && result.confirmed = []
    && row.reason = reason && Z.equal result.confirmed_fees tx.ou);
  need "child fee missing from proposal" (row.charged && row.error_type = "circle_call_failed");
  let rejected = C.Tx_outcome.build ~inputs:[tx] ~charged:[tx] [tx, row.error_type, row.reason] |> unwrap in
  let receipt = C.Preverify_commit.receipt_for_tx proposal.preverify tx |> unwrap
    |> C.Preverify_receipt.to_yojson |> Yojson.Safe.to_string in
  let receipts = C.Tx_outcome.encode [receipt] rejected in
  let header, body, _ = Call_bundle.packet env 43L [] receipts in
  let final = Consensus_bundle_validation.finalized ~rules ~header body |> unwrap in
  let verified = verify_body ~rules ledger header final.txs final.receipts_json |> unwrap in
  let executed = C.Tx_outcome.executed ~confirmed:final.txs verified.rejections in
  need "child fee absent from body" (executed = [tx] && verified.rejections = rejected && final.txs = []);
  let replay = run (engine.run ~epoch_id:env.epoch_id ~proposal_id:"child-charge" ~expected_prev_root:(Some root)
    ~parent_commit:None ~preverify:verified.preverify ~reward ~env ~txs:executed) |> unwrap in
  need "child fee replay differs" (replay = proposal.execution && run (S.state_hash store) = root);
  let partition rows = Consensus_proposal.verify_preview_partition ~inputs:executed ~confirmed:[] ~rejections:rows (Ok replay) in
  need "changed child fee accepted" (partition rejected = Ok ()
    && partition (List.map (fun (row : C.Tx_outcome.rejection) -> {row with charged = false}) rejected)
      = Error "preview_rejection_mismatch")

let child_charge rules source env dir tx live reason =
  let dir = Filename.concat dir (T.hash tx) in
  Unix.mkdir dir 0o700;
  let copy path =
    let path = Filename.concat dir path in
    Unix.mkdir path 0o700;
    let target = Filename.concat path "store" in
    let expected_commit = Option.get (run (S.get_commit_hash source)) in
    let point = run (S.create_compact_store source ~expected_commit ~target) |> unwrap in
    need "child charge copy differs" (point.tree_hash = env.E.prev_state_root);
    path, target in
  let use target f =
    let store = run (S.open_store target) in
    Fun.protect ~finally:(fun () -> run (S.close store)) (fun () -> f store (C.Ledger.create store)) in
  let _, reference = copy "fee-only" in
  let expected = use reference (fun store ledger ->
    C.Ledger.debit ledger tx.T.from tx.ou tx.nonce |> unwrap;
    run (C.Ledger.flush_dirty_lwt ledger);
    run (S.state_hash store)) in
  let path, target = copy "call-only" in
  use target (fun store ledger ->
    let chain_id = R.chain_id rules in
    C.Tx_signature.check (C.Tx_signature.Network chain_id) tx |> unwrap;
    need "outer call is not assigned" (C.Tx_envelope.permits_tx ~rules ~chain_id ~epoch:43L tx);
    if live then child_block rules store ledger env tx reason;
    let parent = C.Ledger.find ledger tx.from in
    let proof = prepare rules store ledger env env.E.prev_state_root tx in
    let backend = E.make_live_backend ~rules ~math:true ~fold:(Set_rule.resolve rules ~chain_id ~parent:None) store ledger in
    run (backend.begin_batch (R.account_pack rules ~epoch:env.epoch_id |> unwrap));
    let result, receipt = if live then sender ~object_cost:true ~rules path backend env tx else
      validator ~preverify:proof ~circle_mode:R.Active ~object_cost:true backend env tx in
    need ("child creation decision differs: " ^ snd result) (result = (false, reason));
    let field name = Yojson.Safe.Util.member name (Option.get receipt) in
    need "child fee receipt differs" (field "success" = `Bool false && field "error" = `String reason
      && Yojson.Safe.Util.to_int (field "effort") > 0);
    run (backend.flush_dirty ()); run (backend.commit_batch ());
    let account = run (S.get_account store tx.from) |> Option.get in
    need "child fee debit differs" (Z.equal account.balance (Z.sub parent.balance tx.ou) && account.nonce = parent.nonce + 1);
    need "child refusal changed more than fee" (run (S.state_hash store) = expected));
  Printf.printf "event = child_debit path = %s fee = %s nonce = %d root = %s\n%!"
    (if live then "sender" else "validator") (Z.to_string tx.ou) tx.nonce expected;
  expected

let private_child rules tx =
  let key, _, _ = identity 123 in
  match Yojson.Safe.from_string (Option.get tx.T.message) with
  | `List [`String raw; role] ->
    let image = Yojson.Safe.from_string raw |> I.deploy_payload_of_yojson |> unwrap in
    let payload = I.yojson_of_deploy_payload {image with privacy_class = I.Sealed} |> C.Json_tree.write in
    let message = Some (C.Json_tree.write (`List [`String payload; role])) in
    C.Tx_signature.sign (Call_bundle.signing rules 43) {tx with message; signature = ""} key
  | _ -> failwith "unexpected child input"

let route ?shared ~closed rules input dir start live =
  let _, _, owner = identity 123 in
  let chain_id = R.chain_id rules in
  let env = {(environment 1800000000. owner) with E.chain_id; epoch_id = 43} in
  let store = run (S.open_store (Filename.concat dir "store")) in
  Fun.protect ~finally:(fun () -> run (S.close store)) (fun () ->
    let ledger = C.Ledger.create store in
    need "factory starting root differs" (run (S.state_hash store) = start);
    let active rule = rule rules ~epoch:env.epoch_id |> unwrap = R.Active in
    let object_cost = active R.object_cost in
    let backend = E.make_live_backend ~rules ~math:(active R.math) ~fold:(Set_rule.resolve rules ~chain_id ~parent:None) store ledger in
    let txs = transactions input in
    let step (past, rows) tx =
      let prior = run (S.state_hash store) in
      let env = {env with E.prev_state_root = prior} in
      C.Tx_signature.check (C.Tx_signature.Network chain_id) tx |> unwrap;
      need "factory operation not assigned" (C.Tx_envelope.permits_tx ~rules ~chain_id ~epoch:43L tx);
      let preverify = if not live && tx.op_type = T.CircleCall then Some (prepare rules store ledger env prior tx) else None in
      run (backend.begin_batch (R.account_pack rules ~epoch:env.epoch_id |> unwrap));
      let result, receipt = if live then sender ~object_cost ~rules dir backend env tx
        else validator ?preverify ~circle_mode:(R.circle rules ~epoch:env.epoch_id |> unwrap) ~object_cost backend env tx in
      need ("factory transaction refused: " ^ snd result) (result = (true, "confirmed"));
      run (backend.flush_dirty ()); run (backend.commit_batch ());
      let root = run (S.state_hash store) in
      if tx.T.op_type = T.CircleDeploy then begin
        let env = {env with prev_state_root = root} in
        match txs with
        | [_; a; b] ->
          let paid = child_charge closed store env dir a live "circle code changes not active" in
          let hidden = child_charge rules store env dir (private_child rules a) live "circle image is not explicitly public" in
          need "child debits differ" (paid = hidden);
          save (Filename.concat dir "child-fee.json") (`String paid);
          Option.iter (fun graph -> Call_bundle.check rules graph store ledger env a b) shared
        | _ -> failwith "factory inputs missing"
      end;
      need "factory transaction changed no state" (prior <> root);
      let past = tx :: past in
      inspect store (List.rev past);
      let proof = if tx.op_type = T.CircleDeploy then [] else
        let row = Option.get receipt in
        let field name = Yojson.Safe.Util.member name row in
        need "factory receipt differs" (field "success" = `Bool true && field "method" = `String "spawn_media"
          && field "contract" = `String tx.to_ && field "epoch" = `Int 43 && field "error" = `Null
          && Yojson.Safe.Util.to_int (field "effort") > 0);
        List.map field ["contract"; "epoch"; "success"; "method"; "effort"; "events"; "error"] in
      past, `List [`String root; `List proof] :: rows in
    List.fold_left step ([], []) txs |> snd)

let seed dir paths =
  let _, public, owner = identity 123 in
  let store = run (S.open_store (Filename.concat dir "seed")) in
  Fun.protect ~finally:(fun () -> run (S.close store)) (fun () ->
    let ledger = C.Ledger.create store in
    C.Ledger.add_account_with_pubkey ledger owner initial public |> unwrap;
    run (S.set_meta store "total_supply" (Z.to_string initial));
    run (S.set_meta store "last_epoch" "42");
    run (S.set_meta store "current_epoch" "43");
    run (C.Ledger.flush_dirty_lwt ledger);
    let start = run (S.state_hash store) and expected_commit = Option.get (run (S.get_commit_hash store)) in
    List.iter (fun path ->
      Unix.mkdir path 0o700;
      let point = run (S.create_compact_store store ~expected_commit ~target:(Filename.concat path "store")) |> unwrap in
      need "factory seed differs" (point.tree_hash = start && point.commit_hash = expected_commit)) paths;
    start)

let replay ~closed rules input path start =
  save (Filename.concat path "results.json") (`List (route ~closed rules input path start false))

let work prior rules txs =
  let chain_id = R.chain_id rules and key, _, _ = identity 123 in
  let tx, a, b = match txs with [d; a; b] -> d, a, b | _ -> failwith "factory inputs missing" in
  let sign = C.Tx_signature.sign (Call_bundle.signing rules 43) in
  let sign (call : T.t) ou = sign {call with ou; signature = ""} key in
  let a = sign a (Z.of_int 700000) in
  let b fee = sign b (Z.of_int fee) in
  let block ?rules height rows = C.Tx_envelope.check_epoch ?rules ~chain_id ~epoch:height rows in
  let room = Call_bundle.second_call_room in
  let full = [tx; a; b room] and over = [a; b (room + 1)] in
  let refusal = Error "circle work exceeds block budget" in
  need "single call rules charged shared work" (block ~rules:prior 43L over = Ok ());
  need "exact block work refused" (block ~rules 43L full = Ok ());
  need "reserved block work missing" (block ~rules 43L over = refusal && block ~rules 43L (List.rev over) = refusal);
  need "individual call refused" (List.for_all (fun row -> block ~rules 43L [row] = Ok ()) over);
  need "call fee changed to work" ((C.Resource_lanes.cost a).ou = Z.of_int 700000 && (C.Resource_lanes.work a).ou = Z.of_int 1000000);
  need "large work narrowed" (block ~rules 43L [sign a (Z.shift_left Z.one 100)] = refusal);
  need "work changed before opening" (block ~rules 42L over = Error "circle calls not active");
  need "work changed without opening" (block 43L over = Ok ());
  let stored = C.Tx_envelope.check_outcome ~rules ~chain_id ~epoch:43L in
  need "stored block skipped work" (stored ~receipts:[] over = refusal);
  let failed ?(charged = true) fee = C.Tx_outcome.encode [] [{position = 1; tx = b fee; error_type = "circle_call_failed";
    reason = "call refused"; charged}] in
  need "charged outcome lost work" (stored ~receipts:(failed room) [a] = Ok ()
    && stored ~receipts:(failed (room + 1)) [a] = refusal);
  need "unpaid input lost its verification reserve" (stored ~receipts:(failed ~charged:false room) [a] = Ok ()
    && stored ~receipts:(failed ~charged:false (room + 1)) [a] = refusal)

let check ~closed ~shared rules factory vault = Test_workspace.with_dir "factory-calls" (fun dir ->
  let input = Filename.concat dir "signed.json" in
  let txs = inputs rules (image factory) (image vault) in
  work rules shared txs;
  save input (`List (List.map T.to_yojson txs));
  let live = Filename.concat dir "sender" and cold = Filename.concat dir "validator" in
  let start = seed dir [live; cold] and exe = Sys.executable_name in
  let child args = need "factory process failed"
    (run (Lwt_process.exec (exe, Array.of_list (exe :: args))) = Unix.WEXITED 0) in
  let rows = route ~closed ~shared rules input live start true in
  child ["child-replay"; cold; input; start];
  let fee path = Yojson.Safe.from_file (Filename.concat path "child-fee.json") in
  need "reopened child fee differs" (fee live = fee cold);
  need "factory roots or receipts differ" (Yojson.Safe.from_file (Filename.concat cold "results.json") = `List rows);
  let root = match rows with `List [`String value; _] :: _ -> value | _ -> failwith "missing factory root" in
  List.iter (fun path -> child ["child-state"; path; root; input]) [live; cold];
  Printf.printf "event = factory_calls children = 2 transactions = %d root = %s\n%!" (List.length rows) root)