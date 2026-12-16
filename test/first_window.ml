(* SPDX-License-Identifier: BSD-3-Clause *)
(* Copyright (c) 2023-2026 Octra Labs <dev@octra.org> *)

module K = Octra_core
module C = Octra_consensus.C_types
module N = Octra_node_runtime
module H = K.Head_manifest
module I = K.Epoch_index_commitment
module S = K.Store_irmin
module Tx = K.Transaction
let run = Lwt_main.run
let ok = function Ok value -> value | Error reason -> failwith reason
let need why passed = if not passed then failwith why
let chain_id = "octra-mainnet"

let balances ~address ~qualified dir root authors =
  let store = run (S.open_store ~readonly:true (Filename.concat dir "irmin_store")) in
  Fun.protect ~finally:(fun () -> run (S.close store)) (fun () ->
    need "first window database differs" (run (S.state_hash store) = root && run (S.get_meta store "last_epoch") = Some "15");
    let pool = (if qualified then 9 else 7) * 720 in
    let base = 400000 * 60 / 240 in
    let count = if qualified then 3 else 1 in
    let tips who = List.fold_left2 (fun n a f -> if who = a then n + f else n) 0 authors [480; count * 80; 0; 240] in
    List.iteri (fun i (before, nonce) ->
      let who = address i in
      let row = Option.get (run (S.get_account store who)) in
      let closes = if List.mem i [4; 1; 2] then 1 else 0 in
      let marked = if List.mem i (if qualified then [1; 2; 3] else [2]) then 1 else 0 in
      let weight = if not qualified || marked = 0 then 0 else if i = 3 then 80000 else 100000 in
      let earned = base * weight / 400000 + pool * weight / 400000 in
      let expected = before + tips who - 1000 * (closes + marked) + earned in
      need (Printf.sprintf "first window account %d expected %d got %s" i expected (Z.to_string row.balance))
        (row.balance = Z.of_int expected && row.nonce = nonce + closes + marked))
      [2029000, 1; 1999000, 1; 2023000, 2; 1799000, 1; 99000, 1];
    let amount name = Option.get (run (S.get_meta store name)) |> Z.of_string in
    let credited = if qualified then 280000 else 0 in
    let part = base * credited / 400000 and fees = pool * credited / 400000 in
    let issued = Z.of_int (9073800 + part - (count + 3) * 200 - (pool - fees)) in
    let raw name = Option.get (run (S.get_meta store name)) in
    let terms = K.Reward_profile.decode ~chain_id (raw K.Reward_profile.key) |> ok in
    let money = K.Reward_cycle.decode terms.policy (raw K.Reward_payout.money_key) |> ok in
    need "window period did not close" ((Option.get money.period).id = 2L && (Option.get (Octra_core.Reward_cycle.total money)) = issued);
    need "first window supply differs" (amount "total_supply" = issued && amount "emission_remaining" = Z.sub K.Denomination.max_supply issued
      && Z.add (run (S.sum_balances store)) (Z.of_int 600000) = issued);
    Printf.printf "event = first_payout epoch = 15 weight = %d issuance = %d fees = %d supply = %s\n%!"
      credited part fees (Z.to_string issued))

let check ~first_ns ~close_ns ~qualified ~key ~address ~sign ~dir ~path ~rules ~store ~ledger ~environment ~set ~(head : H.t) ~parent
    ~record ~script ~binary ~worker ~voters =
  let read_floor () =
    let data = K.Store_chaindata.open_chaindata ~rules ~readonly:true (Filename.concat dir "chaindata") in
    Fun.protect ~finally:(fun () -> K.Store_chaindata.close data) (fun () -> K.Store_chaindata.history_floor data) in
  let source = N.Reward_pool.closing_reader ~rules:(Some rules) ~policy:(fun () -> K.Rule_graph.table_quorum rules)
    ~store ~chain_id ~data_dir:dir ~read_floor in
  let duty = N.Reward_pool.wallet_parent source in
  let current () = H.load dir in
  let memo = N.Reward_pool.head_reader ~rules ~policy:(fun () -> K.Rule_graph.table_quorum rules) duty
    ~store ~head:current ~chain_id in
  let profile ~epoch = Some (N.Reward_pool.view_profile ~rules ~chain_id ~epoch:(epoch - 1)) in
  let draft at i =
    let who = address i in
    let tx = run (N.Ready_sender.read_duty ~parent:duty ~profile ~store ~head:current ~address:who ~now_ms:(fun () -> Z.of_int at)
      (N.Ready_sender.draft ~address:who ~key:(key i))) |> ok |> Option.get in
    let pool = run (N.Reward_pool.read_with ~rules duty ~store ~head:current ~chain_id) in
    let saved = run (memo ()) in
    need "window wallet refused" (tx.from = who && N.Reward_pool.check pool tx = Ok ());
    need "window memo differs" (N.Reward_pool.check saved tx = Ok () && run (memo ()) == saved);
    tx in
  let append (head : H.t) parent stamp txs =
    let epoch = head.epoch_id + 1 in
    let height = Int64.of_int epoch in
    let shell, request = Proof_request.request ~dir rules store ledger set (Some parent) head stamp txs in
    let prepared = run (N.Consensus_proposal_preview_shell.prepare shell ~catch_exn:true request) |> ok in
    let output = prepared.execution in
    need "window transactions not confirmed" (List.map fst output.artifacts.confirmed = txs && output.artifacts.rejected = []);
    let receipts = Proof_request.receipt prepared in
    let _, index = I.next_root_from_hashes ~prev:(Option.get head.epoch_index_root) ~epoch_id:epoch
      ~start_txid:(Int64.succ head.txid_hi) (List.map Tx.hash txs) in
    let after = I.folded_state_root ~ledger_state_root:output.post_state_root ~epoch_index_root:index in
    let child : C.parent_commit = sign ~receipts ~stamp (Some parent) epoch set head.state_root after txs in
    let c = child.certificate in
    let final = C.{chain_id; epoch_id = height; commit_round = c.commit_round; header = c.header;
      proposal_id = c.proposal_id; precommits = c.precommits; parent_commit = Some parent} in
    let proposer = c.header.creator_addr in
    Epoch_archive_case.stage ~receipts ~rules dir set final txs;
    let reward = N.Consensus_reward_attribution.resolve_for_epoch ?policy:(K.Rule_graph.table_quorum rules)
      ~chain_id ~epoch_id:height ~proposer_addr:proposer ~validator_pubkeys:[] (Some parent) |> ok in
    let written, _ = run (Reward_journal.apply_close ~certified:c.header.proposed_state_root ~receipts ~dir ~head ~rules
      ~store ~ledger ~reward ~parent:(Some parent) ~env:(environment head proposer stamp set) ~set
      ~proposer:K.Epochlog.{creator_addr = proposer; commit_round = 0} txs) in
    let committed = Mtime_clock.now_ns () in
    need "first window preview differs" (written.state_root = after && H.ledger_state_root written = output.post_state_root);
    N.Consensus_finality_journal.promote_applied ~rules dir ~epoch:height ~state_root:c.header.proposed_state_root;
    run (S.tag_epoch store epoch);
    written, child, Reward_journal.read_close ~dir ~rules ~chain_id written, committed in
  run (S.tag_epoch store head.epoch_id);
  let txs, sent = Window_send.work ~dir ~rules ~chain_id ~parent:duty ~store ~ledger ~head:current ~address ~key
    (if qualified then [1; 2; 3] else [2]) in
  List.iter (fun tx ->
    let mark = K.Reward_ready.decode tx.Tx.message |> ok in
    need "first window mark differs" (mark.period = 1L && mark.window = 0 && mark.head.height = 12L
      && mark.head.root = K.Epoch_exec.normalize_ready_state_root head.state_root)) txs;
  let h13, p13, r13, applied = append head parent 249. txs in
  K.Tx_staging.remove_processed r13.tx_hashes;
  List.iter (fun (hash, sign, send, stage) ->
    need "measured transaction not confirmed" (List.mem hash r13.tx_hashes && K.Tx_staging.find_by_hash hash = None);
    Printf.printf "event = window_sample tx = %s first_ns = %Ld close_ns = %Ld clock_ns = %Ld send_ns = %Ld stage_ns = %Ld applied_ns = %Ld\n%!"
      hash first_ns close_ns sign send stage applied) sent;
  let h14, p14, r14, _ = append h13 p13 487. [] in
  let votes = Tx.consensus_order (List.map (draft 488000) [4; 1; 2]) in
  List.iter (fun tx ->
    let vote = K.Reward_close.decode tx.Tx.message |> ok in
    need "period closing scope differs" (vote.period = 1L && vote.through = 4)) votes;
  let h15, _, r15, credited = append h14 p14 488. votes in
  Printf.printf "event = window_paid root = %s at_ns = %Ld\n%!" h15.state_root credited;
  let rows = [head, record; h13, r13; h14, r14; h15, r15] in
  let pages = List.concat_map (fun (h, row) -> Epoch_archive_case.page dir h row) rows in
  let authors = List.map (fun (_, row) -> row.N.Consensus_join_rpc.creator_addr) rows in
  let args = Array.of_list (["python3"; "-B"; script; binary; worker; path; voters; Unix.realpath Sys.executable_name;
    string_of_bool qualified] @ authors @ pages) in
  need "first window replay differed" (run (Lwt_process.exec ("python3", args)) = Unix.WEXITED 0)