(* SPDX-License-Identifier: BSD-3-Clause *)
(* Copyright (c) 2023-2026 Octra Labs <dev@octra.org> *)

module SC = Octra_core.Store_chaindata
module EL = Octra_core.Epochlog
module Eic = Octra_core.Epoch_index_commitment
module Floor = Octra_core.History_floor
module Head = Octra_core.Head_manifest
module S = Octra_node_runtime.Startup_history_shell
module C = Octra_consensus.C_types
module Hash = Octra_consensus.C_hash
module Config = Octra_consensus.C_config
module Text = Octra_node_runtime.Text
module Ed = Mirage_crypto_ec.Ed25519

let expect label condition = if not condition then failwith label
let hash text = Digestif.SHA256.(digest_string text |> to_hex)

let floor ~chain_id ~ledger_root ~txid_hi =
  let signers = List.init 4 (fun index ->
    let key, pub = Ed.generate () in
    key, C.{address = "validator-" ^ string_of_int index; pubkey = Ed.pub_to_octets pub}) in
  let validators = C.make_validator_set (List.map snd signers) in
  let epoch_index_root = hash "epoch-root" in
  let state_root = Eic.folded_state_root ~ledger_state_root:ledger_root ~epoch_index_root in
  let header = C.{
    proto_version = proto_version_current; chain_id;
    epoch_id = 100L; prev_state_root = String.make 32 'a'; tx_list_hash = Hash.tx_list_hash [];
    receipt_root = Hash.receipt_root [];
    proposed_state_root = Octra_node_runtime.Consensus_epoch_apply_guard.raw32_of_pre_root state_root;
    parent_commit_hash = Octra_net.Hash_domain.nil_hash; creator_addr = "validator-0";
    txid_hi; ts = 1.;
  } in
  let proposal_id = Hash.proposal_id header in
  let votes = List.map (fun (key, validator) ->
    let vote = C.{chain_id = header.chain_id; epoch_id = header.epoch_id; round = 0;
      vote_type = Precommit; proposal_id; validator = validator.address; signature = ""} in
    {vote with signature = Ed.sign ~key (Hash.vote_sign_bytes vote)}) signers in
  let parent_commit = C.{validator_set = validators; certificate = {
    chain_id = header.chain_id; epoch_id = header.epoch_id; commit_round = 0;
    header; proposal_id; precommits = votes}} in
  Floor.create ~rules:None ~chain_id:header.chain_id ~epoch:100 ~state_root
    ~ledger_state_root:ledger_root ~txid_hi ~config_hash:(hash "config")
    ~validator_set_hash:(Text.raw_to_hex (Config.validator_set_hash validators))
    ~epoch_index_hash:(hash "epoch") ~epoch_index_root ~parent_commit
  |> Result.get_ok

let run store visits =
  S.run_startup_checks {
    int_value = (fun _ default -> default);
    first_epoch = (fun () -> SC.first_history_epoch store |> Result.get_ok);
    last_epoch = (fun () -> SC.last_epoch_id store |> Result.get_ok);
    status_at = (fun epoch -> visits := epoch :: !visits; SC.get_epoch_index_status store epoch);
    marker_path = "marker"; marker_exists = (fun _ -> false);
    irmin_stealth_counter = (fun () -> 0L);
    chaindata_next_txid = (fun () -> SC.next_txid store);
    exit_fatal = (fun () -> failwith "snapshot history refused");
  }

let test_floor () =
  let floor = floor ~chain_id:"octra-devnet-9871-cluster" ~ledger_root:(hash "ledger") ~txid_hi:0L in
  Test_workspace.with_dir "snapshot_read" (fun dir ->
    Head.cached := None;
    let store = SC.open_chaindata (Filename.concat dir "chaindata") in
    Fun.protect ~finally:(fun () -> SC.close store; Head.cached := None) (fun () ->
      SC.seed_history_floor store floor |> Result.get_ok;
      expect "first local epoch differs" (SC.first_history_epoch store = Ok 101);
      let visits = ref [] in
      run store visits;
      expect "snapshot tried to read omitted history" (!visits = []);
      SC.begin_batch store;
      SC.set_epoch store {EL.empty_epoch_header with id = 101; start_txid = 1L;
        tx_count = 0; state_root = hash "next-state"};
      SC.fsync store;
      SC.commit_batch store;
      run store visits;
      expect "snapshot did not verify local epoch" (!visits = [101])))

let test_floor_position () =
  let floor = floor ~chain_id:"octra-mainnet" ~ledger_root:(hash "position") ~txid_hi:7L in
  Test_workspace.with_dir "floor_position" (fun dir ->
    let use f =
      let store = SC.open_chaindata (Filename.concat dir "chaindata") in
      Fun.protect ~finally:(fun () -> SC.close store) (fun () -> f store) in
    let start = 0, Octra_core.Txlog.header_size in
    let row store id count =
      SC.set_epoch store {EL.empty_epoch_header with id; start_txid = 8L; tx_count = count};
      SC.set_epoch_index_commitment store ~epoch_id:id ~epoch_hash:(hash (string_of_int id)) ~root:(hash "index") in
    let position store id =
      Result.map (fun p -> p.SC.txlog_seg, p.SC.txlog_off) (SC.epoch_position store id) in
    let finish = use (fun store ->
      SC.seed_history_floor store floor |> Result.get_ok;
      SC.begin_batch store;
      row store 101 0;
      SC.commit_batch store;
      expect "first signed successor does not end at the header" (position store 101 = Ok start);
      SC.begin_batch store;
      SC.save_tx store ~hash:(hash "deposit") ~epoch_id:102 ~from_addr:"from"
        ~to_addr:"to" ~tx_json:"{}" ~op_type:"standard" ~encrypted_data:"" ~message:"";
      row store 102 1;
      SC.commit_batch store;
      SC.fsync store;
      SC.txlog_position store) in
    use (fun store ->
      expect "later transaction did not advance the physical log" (finish <> start && position store 102 = Ok finish);
      expect "empty signed successor moved after append and reopen" (position store 101 = Ok start);
      let refused epoch count high = Result.is_error (SC.txlog_end store epoch count high) in
      expect "another inherited high accepted" (refused 101 0 6L && refused 101 0 (-1L));
      expect "floor accepted as its own successor" (refused 100 0 7L);
      expect "populated epoch used the inherited high" (refused 101 1 7L);
      expect "empty prefix end skipped a committed transaction" (refused 103 0 7L)))

let test_bad_floor () =
  Test_workspace.with_dir "snapshot_bad" (fun dir ->
    let store = SC.open_chaindata (Filename.concat dir "chaindata") in
    Fun.protect ~finally:(fun () -> SC.close store) (fun () ->
      Octra_core.Chaindata_index.set_meta_direct (SC.index store) "history_floor" "invalid";
      expect "invalid floor accepted" (Result.is_error (SC.first_history_epoch store))))

let restart_history dir =
  let module R = Recovery_case in
  let module I = Octra_core.Store_irmin in
  let module X = Octra_core.Epoch_exec in
  let module Shell = Octra_node_runtime.Startup_store_shell in
  let profile = String.make 32 'p' in
  let last = 105 in
  let base, rows = R.with_stores dir (fun data store ->
    let commit id =
      let run = Lwt_main.run in
      run (I.begin_epoch_batch store);
      run (I.set_meta store "last_epoch" (string_of_int id));
      run (I.set_meta store "current_epoch" (string_of_int (id + 1)));
      let marker = X.execution_marker_to_string {epoch = id; profile} |> Result.get_ok in
      run (I.set_meta store X.execution_meta_key marker);
      run (I.commit_epoch_batch store "snapshot test");
      Option.get (run (I.get_head_hash store)) in
    let base = floor ~chain_id:"octra-mainnet" ~ledger_root:(commit 100) ~txid_hi:0L in
    SC.seed_history_floor data base |> Result.get_ok;
    let rec append id previous index =
      let ledger = commit id in
      let epoch_hash, root = Eic.next_root ~prev:index ~epoch_id:id [] in
      let state_root = Eic.folded_state_root ~ledger_state_root:ledger ~epoch_index_root:root in
      let row = {EL.empty_epoch_header with id; state_root; prev_state_root = previous; start_txid = 1L} in
      let offset = SC.epochlog_offset data in
      SC.begin_batch data;
      SC.set_epoch data row;
      SC.set_epoch_index_commitment data ~epoch_id:id ~epoch_hash ~root;
      SC.commit_batch data;
      if id < last then (row, offset) :: append (id + 1) state_root root
      else begin
        SC.fsync data;
        let segment, pos = SC.txlog_position data in
        Head.atomic_write dir Head.{schema_version; generation = id; epoch_id = id; state_root;
          ledger_state_root = Some ledger; irmin_commit = Lwt_main.run (I.get_commit_hash store);
          txid_hi = 0L; txlog_seg = Some segment; txlog_off = Some pos;
          epochlog_off = Some (SC.epochlog_offset data); commit_id = "history-test"; ts = 0.;
          quorum_cert_hash = None; epoch_index_hash = Some epoch_hash; epoch_index_root = Some root};
        [row, offset]
      end in
    base, append 101 (Floor.state_root base) (Floor.epoch_index_root base)) in
  let row id = List.find (fun ((item : EL.epoch_header), _) -> item.id = id) rows in
  let run id root =
    let plan = Octra_core.Rule_graph.{anchor_epoch = id; activation_epoch = id + 1; anchor_state_root = root} in
    let before = R.inventory dir in
    let result = try
      let restart = Shell.reserve_mainnet ~lock_wait:0.
        ~plan ~profile:(fun ~epoch -> if epoch = last then Some profile else None) dir in
      Shell.release_restart restart; Ok ()
    with Octra_core.Startup_recovery.Refused reason -> Error reason in
    expect "restart changed history files" (before = R.inventory dir);
    result in
  let anchor = (fst (row 101)).state_root in
  let denied = Error "history floor is not part of the restart plan" in
  expect "earlier floor refused" (run 101 anchor = Ok ());
  expect "floor at anchor accepted" (run 100 (Floor.state_root base) = denied);
  expect "later floor accepted" (run 99 (hash "earlier") = denied);
  let set value = R.with_stores dir (fun data _ ->
    Octra_core.Chaindata_index.set_meta_direct (SC.index data) SC.history_floor_key (Floor.to_string value)) in
  set (floor ~chain_id:"other-chain" ~ledger_root:(Floor.ledger_state_root base) ~txid_hi:0L);
  expect "other floor chain accepted" (run 101 anchor = denied);
  set base;
  let item, offset = row 103 in
  let journal = Filename.concat dir "chaindata/epochlog/epochs.dat" in
  let write value =
    let bytes = EL.epoch_to_json value in
    expect "middle row length differs" (String.length bytes = String.length (EL.epoch_to_json item));
    let channel = open_out_gen [Open_wronly; Open_binary] 0 journal in
    Fun.protect ~finally:(fun () -> close_out channel) (fun () ->
      seek_out channel (offset + 4); output_string channel bytes; output_string channel (EL.checksum bytes));
    R.with_stores dir (fun data _ ->
      let index = SC.index data in
      expect "middle index write failed" (Lmdb.Txn.go Lmdb.Rw index.env (fun txn ->
        Lmdb.Map.set index.epoch_meta ~txn (Int32.of_int item.id) bytes) = Some ())) in
  write {item with prev_state_root = hash "different parent"};
  expect "middle history link accepted" (run 101 anchor = Error "restart epoch root differs");
  write item;
  expect "restored history refused" (run 101 anchor = Ok ())

let () =
  Mirage_crypto_rng_unix.use_default ();
  test_floor ();
  test_floor_position ();
  test_bad_floor ();
  Test_workspace.with_dir "restart-history" restart_history;
  print_endline "event = snapshot_read status = passed"