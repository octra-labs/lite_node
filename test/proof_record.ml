(* SPDX-License-Identifier: BSD-3-Clause *)
(* Copyright (c) 2023-2026 Octra Labs <dev@octra.org> *)

module K = Octra_core
module N = Octra_node_runtime
module H = K.Head_manifest
module S = K.Store_irmin
module D = K.Store_chaindata
module J = N.Consensus_join_rpc
let run = Lwt_main.run
let ok = Circle_proposal.unwrap
let require = Circle_proposal.expect

let floor dir rules chain members (head : H.t) parent =
  let data = D.open_chaindata ~rules (Filename.concat dir "chaindata") in
  Fun.protect ~finally:(fun () -> D.close data) (fun () ->
    let base = K.History_floor.create ~rules:(Some rules) ~chain_id:chain ~epoch:head.epoch_id ~state_root:head.state_root
      ~ledger_state_root:(H.ledger_state_root head) ~txid_hi:head.txid_hi ~config_hash:(Option.get (K.Rule_graph.table_hash rules))
      ~validator_set_hash:(N.Text.raw_to_hex (Octra_consensus.C_config.validator_set_hash members))
      ~epoch_index_hash:(Option.get head.epoch_index_hash) ~epoch_index_root:(Option.get head.epoch_index_root)
      ~parent_commit:parent |> ok in
    D.seed_history_floor data base |> ok;
    let seg, off = D.txlog_position data in
    let saved = {head with H.txlog_seg = Some seg; txlog_off = Some off; epochlog_off = Some (D.epochlog_offset data)} in
    H.atomic_write dir saved;
    saved)

let payment store ledger circle caller proposer balance nonce =
  let tip = if caller = proposer then 1_600_000 else 0 in
  let wallet = K.Ledger.find ledger caller in
  require "proof caller charge differs" (wallet.nonce = nonce + 1 && wallet.balance = Z.sub balance (Z.of_int (20_000_007 - tip)));
  require "proof destination credit differs" ((K.Ledger.find ledger circle).balance = Z.of_int 7);
  let cells = run (S.load_circle_stable_storage store circle) |> ok in
  require "proof destination result differs" (Option.bind (Hashtbl.find_opt cells "paid") (fun bytes ->
    Result.to_option (K.Circle_wasm_codec.decode_response bytes)) = Some (K.Circle_wasm_codec.Resp_bool true))

let recover ~dir ~rules ~members ~chain ~circle ~caller =
  let cold = Filename.concat dir "proof-parent" in
  let parent = Option.get (H.load cold) and last = Option.get (H.load dir) in
  require "proof recovery heights differ" (parent.epoch_id >= 12 && last.epoch_id = parent.epoch_id + 1);
  let record = Reward_journal.read_close ~dir ~rules ~chain_id:chain last in
  let cursor = J.{epoch = Int64.of_int last.epoch_id; prev_root = parent.state_root; txid = Int64.succ parent.txid_hi; eic = Option.get parent.epoch_index_root} in
  let expected_validator_set_hash = Octra_consensus.C_config.validator_set_hash members in
  let check = J.prepare_record ~rules ~chain_id:chain ~expected_validator_set_hash ~cursor in
  ignore (check record);
  let refused = try ignore (check {record with receipts_json = []}); false
    with Failure why -> why = Printf.sprintf "join receipt_root mismatch epoch = %d" last.epoch_id in
  require "proof recovery accepted absent receipt" refused;
  let store = run (S.open_store (Filename.concat cold "irmin_store")) in
  Fun.protect ~finally:(fun () -> run (S.close store)) (fun () ->
    let data = D.open_chaindata ~rules (Filename.concat cold "chaindata") in
    Fun.protect ~finally:(fun () -> D.close data) (fun () ->
      let report = run (K.Startup_recovery.recover ~data_dir:cold ~chaindata:data ~store) in
      require "proof parent recovery differs" (report.irmin_last_epoch_before = parent.epoch_id && report.eic_checked));
    require "proof recovery did not start at parent" (run (S.state_hash store) = H.ledger_state_root parent);
    let ledger = K.Ledger.create_from_store store in
    let wallet = K.Ledger.find ledger caller in
    let balance = wallet.balance and nonce = wallet.nonce in
    let meta key = run (S.get_meta store key) |> Option.get |> Z.of_string in
    let supply = meta "total_supply" and reserve = meta "emission_remaining" in
    let apply ~txs ~receipts_json ~proposer_info ~reward ~epoch_ts ~validator_set ~parent_commit =
      let _, env = Opening_payment.context rules store members parent_commit last.epoch_id epoch_ts parent.state_root store ledger in
      let env = {env with K.Epoch_exec.ready_state_root_at = Some (fun _ -> Lwt.return_none)} in
      Reward_journal.apply_close ~certified:record.finality.finalize.header.proposed_state_root ~receipts:receipts_json
        ~dir:cold ~head:parent ~rules ~store ~ledger ~reward ~parent:parent_commit ~env ~set:validator_set
        ~proposer:(Option.get proposer_info) txs in
    let root, index, cursor = Reward_journal.recover ~rpc:false ~dir:cold ~rules ~chain_id:chain ~set:members ~parent ~record apply in
    require "proof recovery state differs" (root = last.state_root && Some index = last.epoch_index_root
      && cursor = Int64.succ last.txid_hi && run (S.state_hash store) = H.ledger_state_root last);
    payment store ledger circle caller record.creator_addr balance nonce;
    require "proof recovery supply differs" (meta "total_supply" = Z.sub supply (Z.of_int 4_000_000)
      && meta "emission_remaining" = Z.add reserve (Z.of_int 4_000_000));
    require "proof recovery lost receipt" (List.length record.receipts_json = 1
      && K.Preverify_receipt_store.read cold ~epoch_id:last.epoch_id = Some record.receipts_json));
  Printf.printf "event = proof_record status = passed height = %d\n%!" last.epoch_id