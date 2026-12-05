(* SPDX-License-Identifier: BSD-3-Clause *)
(* Copyright (c) 2023-2026 Octra Labs <dev@octra.org> *)

module C = Octra_consensus.C_types
module D = Octra_core.Store_chaindata
module H = Octra_core.Head_manifest
module I = Octra_core.Epoch_index_commitment
module S = Octra_core.Store_irmin
module F = Octra_node_runtime.Consensus_finality_journal
module Log = Octra_consensus.Finality_log
let run = Lwt_main.run
let require reason value = if not value then failwith reason

let check_transfer dir tx =
  let module T = Octra_core.Transaction in
  let data = D.open_chaindata ~readonly:true (Filename.concat dir "chaindata") in
  Fun.protect ~finally:(fun () -> D.close data) (fun () ->
    require "retained transfer has a floor" (D.history_floor data = Ok None);
    match D.read_tx_at_txid data 0L with
    | Some (hash, 0, body) ->
      require "retained transfer differs" (hash = T.hash tx && T.parse_raw_json body = Some tx)
    | _ -> failwith "retained transfer missing")

let check_range ~rules ~chain_id dir expected =
  let module N = Octra_node_runtime in
  let module Read = N.Consensus_driver_read in
  let module Wire = Octra_consensus.C_codec in
  let module E = Octra_core.Epochlog in
  let data = D.open_chaindata ~readonly:true (Filename.concat dir "chaindata") in
  Fun.protect ~finally:(fun () -> D.close data) (fun () ->
    let cached_head () = H.load dir in
    let deps = Read.node_store_deps ~rules ~chain_id ~chaindata:data ~data_dir:dir ~cached_head
      ~root_to_raw32:N.Consensus_epoch_apply_guard.raw32_of_pre_root ~lookup_bundle:(fun _ -> None)
      ~reward_source:(fun _ _ -> failwith "peer range read local settings") in
    let read deps epoch count = Read.catchup_range ~rules deps ~from_epoch:epoch ~max_epochs:count in
    (match read deps 10L 3 with
     | `Ok (rows, _) ->
       let found = List.map (fun (row : Wire.catchup_epoch_record) ->
         let proof = Option.get row.finality in
         proof.finalize, proof.validator_set, Option.get row.reward_source) rows in
       require "peer historical records differ" (found = expected)
     | _ -> failwith "peer historical range missing");
    let changed height origin = {deps with get_epoch_json = (fun epoch ->
      Option.map (fun raw -> if epoch <> height then raw else
        let header = Option.get (E.epoch_of_json raw) in
        E.epoch_to_json {header with reward_source = origin}) (deps.get_epoch_json epoch))} in
    let _, _, next = List.nth expected 1 in
    require "peer served another historical roster" (read (changed 10 (Some next)) 10L 1 = `NotFound);
    require "peer served an absent weighted record" (read (changed 11 None) 11L 1 = `NotFound);
    let broken = {deps with read_finality = (fun epoch -> Option.map (fun (proof : Wire.catchup_finality) ->
      {proof with finalize = {proof.finalize with precommits = []}}) (deps.read_finality epoch))} in
    require "peer served absent signatures" (read broken 10L 1 = `NotFound);
    let key = Octra_core.Validator_policy.env_name in
    let saved = Sys.getenv_opt key and head = H.get_cached () and enabled = Sys.getenv_opt "OCTRA_STATE_SYNC_ENABLE" in
    let reader = N.Sync_range_read.create ~rules ~data_dir:dir ~chain_id data in
    Fun.protect ~finally:(fun () -> run (N.Sync_range.shutdown reader); H.cached := head;
      Unix.putenv key (Option.value ~default:"" saved);
      Unix.putenv "OCTRA_STATE_SYNC_ENABLE" (Option.value ~default:"" enabled)) (fun () ->
      Unix.putenv key "not-a-height";
      Unix.putenv "OCTRA_STATE_SYNC_ENABLE" "1";
      H.set_cached (Option.get (cached_head ()));
      let resp, body = run (N.State_sync_http.handle_range ~rules ~ranges:reader
        ~validator_set:(C.make_validator_set []) ["from_epoch", ["10"]; "max_epochs", ["3"]]) in
      let json = Yojson.Safe.from_string (run (Cohttp_lwt.Body.to_string body)) in
      let rows = match N.Consensus_join_rpc.parse_range ~from_epoch:10L json with
        | N.Consensus_join_rpc.Records rows -> List.map (fun (r : N.Consensus_join_rpc.record) ->
          r.finality.finalize, r.finality.validator_set, r.reward_source) rows
        | _ -> failwith "assigned HTTP range missing" in
      require "assigned HTTP range used local settings" (Cohttp.Response.status resp = `OK && rows = expected)))

let stage ?(receipts = []) ~rules dir set (final : C.finalize) txs =
  let hashes = List.map (fun tx -> Octra_node_runtime.Consensus_epoch_apply_guard.raw32_of_pre_root
    (Octra_core.Transaction.hash tx)) txs in
  F.guard dir final (fun () ->
    let saved = F.stage ~rules dir ~chain_id:final.chain_id ~validator_set:set
      ~bundle:{txs = List.map (fun tx -> Octra_core.Transaction.Exact tx) txs; tx_hashes = hashes; receipts_json = receipts} final in
    let entry = Log.of_finalize saved in
    Log.check_write dir entry;
    Log.write dir entry)

let next_page ?inputs ~payments ~sign ~dir ~rules ~chain_id ~store ~ledger ~environment ~set ~(head : H.t) ~parent () =
  let module N = Octra_node_runtime in
  let module N = Octra_node_runtime in
  let epoch = head.epoch_id + 1 in
  let height = Int64.of_int epoch in
  let proposer = (C.leader_of set ~epoch_id:height ~round:0).address in
  let reward = N.Consensus_reward_attribution.resolve_for_epoch ?policy:(Octra_core.Rule_graph.table_quorum rules)
    ~chain_id ~epoch_id:height ~proposer_addr:proposer ~validator_pubkeys:[] (Some parent) |> Result.fold ~ok:Fun.id ~error:failwith in
  let stamp = head.ts +. 1. in
  run (S.tag_epoch store head.epoch_id);
  let block = environment head proposer stamp set in
  let producer = Octra_core.Epochlog.{creator_addr = proposer; commit_round = 0} in
  let txs, receipts = match inputs, payments with
    | Some provide, None -> provide set stamp
    | None, None -> [], []
    | None, Some allowed -> Cipher_page.inputs ~allowed rules store ledger epoch stamp
    | Some _, Some _ -> failwith "two payment sources" in
  let child, second = if payments = Some false then
    Cipher_page.refused ~sign ~stamp ~head ~parent ~set ~reward txs receipts
  else begin
    let child, _ = run (Reward_journal.apply_close ~receipts ~dir ~head ~rules ~store ~ledger ~reward
      ~parent:(Some parent) ~env:block ~set ~proposer:producer txs) in
    let signed : C.parent_commit = sign ~receipts ~stamp (Some parent) epoch set head.state_root child.state_root txs in
    let c = signed.certificate in
    let final = C.{chain_id; epoch_id = height; commit_round = c.commit_round; header = c.header;
      proposal_id = c.proposal_id; precommits = c.precommits; parent_commit = Some parent} in
    stage ~receipts ~rules dir set final txs;
    F.promote_applied ~rules dir ~epoch:height ~state_root:c.header.proposed_state_root;
    child, Reward_journal.read_close ~dir ~rules ~chain_id child
  end in
  Option.iter (fun paid -> Cipher_page.amounts ~paid store parent.C.certificate.header.creator_addr proposer) payments;
  child, second

let page dir (head : H.t) record =
  let module J = Octra_node_runtime.Consensus_join_rpc in
  let from_epoch = Int64.of_int head.epoch_id in
  let frame = Option.get (J.range_response ~source:"history" ~from_epoch ~max_epochs:1 (J.Records [record])) in
  let path = Filename.concat dir (Printf.sprintf "range_%d.json" head.epoch_id) in
  Octra_bootstrap.State_sync_manifest.write_json path (Octra_bootstrap.State_sync.range_response
    ~head:(Some head) ~from_epoch ~max_epochs:1 (`Ok (frame.records, frame.next_epoch)));
  [path; head.state_root; Option.get head.epoch_index_root; H.ledger_state_root head]

let replay_pages ?checked ?input ~rotation ~payments ~sign ~dir ~paths ~binary ~script ~worker ~voters ~rules ~chain_id ~store ~ledger
    ~environment ~set ~(head : H.t) ~parent first =
  let inputs = Option.map (fun (_, rows, _) _ _ -> rows) checked in
  let child, second = next_page ?inputs ~payments ~sign ~dir ~rules ~chain_id ~store ~ledger ~environment ~set ~head ~parent () in
  let prior = parent.C.certificate.header.creator_addr and proposer = second.finality.finalize.header.creator_addr in
  let mode = match checked, payments with
    | Some (name, _, inspect), None -> inspect child prior proposer; name
    | None, Some true when Option.is_some (Octra_core.Rule_graph.result_epoch rules) -> "scheduled"
    | None, None -> "empty" | None, Some true -> "paid" | None, Some false -> "refused"
    | Some _, Some _ -> failwith "conflicting record inputs" in
  let check mode record =
    let pages = page dir head first @ page dir child record in
    List.iter (fun path ->
      let args = Array.of_list (["python3"; "-B"; script; binary; worker; path; voters; mode;
        Unix.realpath Sys.executable_name; prior; proposer] @ pages @ Option.to_list input) in
      require "signed cold records differ" (run (Lwt_process.exec ("python3", args)) = Unix.WEXITED 0)) paths in
  if not rotation then check mode second else begin
    require "roster pages unchanged" (first.finality.validator_set <> set);
    check "roster" second;
    let actual = second.finality.finalize in
    let vote = List.hd actual.precommits in
    let limited = {actual with precommits = [vote]} in
    check "short" {second with finality = {second.finality with finalize = limited}};
    let previous = first.finality.validator_set in
    let height = Int64.of_int child.epoch_id in
    let signed = sign ~receipts:[] ~stamp:child.ts (Some parent) child.epoch_id previous head.state_root child.state_root [] in
    let c = signed.certificate in
    let finalize = C.{chain_id; epoch_id = height; commit_round = c.commit_round; header = c.header;
      proposal_id = c.proposal_id; precommits = c.precommits; parent_commit = Some parent} in
    check "prior" {second with creator_addr = c.header.creator_addr; commit_round = c.commit_round;
      finality = {validator_set = previous; finalize}}
  end

let append ?source dir (store : S.t) (final : C.finalize) txs =
  let module E = Octra_core.Epochlog in
  let epoch = Int64.to_int final.epoch_id and header = final.header in
  let raw = Octra_node_runtime.Consensus_epoch_apply_guard.raw32_of_pre_root in
  let prior = H.load dir in
  let parents, previous, base = match prior with
    | None when epoch = 0 -> [], I.genesis_root, I.genesis_root
    | Some head when head.epoch_id + 1 = epoch ->
      let parent = run (S.Store.Branch.find store.repo ("epoch_" ^ string_of_int head.epoch_id)) |> Option.get in
      require "archive parent commit differs" (head.irmin_commit = Some (Irmin.Type.to_string S.Store.Hash.t (S.Store.Commit.hash parent)));
      [S.Store.Commit.key parent], head.state_root, Option.get head.epoch_index_root
    | _ -> failwith "archive epoch skipped" in
  require "archive parent root differs" (header.prev_state_root = raw previous);
  let tree = S.Store.Commit.tree (Option.get (run (S.Store.Head.find store.store))) in
  let info = S.Store.Info.v ~author:"archive" ~message:"retained epoch" final.epoch_id in
  let commit = run (S.Store.Commit.v store.repo ~info ~parents tree) in
  run (S.Store.Head.set store.store commit);
  run (S.tag_epoch store epoch);
  let ledger = Irmin.Type.to_string S.Store.Hash.t (S.Store.Tree.hash tree) in
  let data = D.open_chaindata (Filename.concat dir "chaindata") in
  Fun.protect ~finally:(fun () -> D.close data) (fun () ->
    require "retained history contains a floor" (D.history_floor data = Ok None);
    let start = D.next_txid data in
    let hashes = List.map Octra_core.Transaction.hash txs in
    let hash, index = I.next_root_from_hashes ~prev:base ~epoch_id:epoch ~start_txid:start hashes in
    let root = I.folded_state_root ~ledger_state_root:ledger ~epoch_index_root:index in
    require "signed archive root differs" (raw root = header.proposed_state_root);
    require "signed archive body differs" (Octra_consensus.C_engine.tx_list_hash_for_header (List.map raw hashes) = header.tx_list_hash);
    D.begin_batch data;
    List.iter2 (fun hash (tx : Octra_core.Transaction.t) ->
      D.save_tx data ~hash ~epoch_id:epoch ~from_addr:tx.from ~to_addr:tx.to_
        ~tx_json:(Yojson.Safe.to_string (Octra_core.Transaction.to_yojson tx))
        ~op_type:"standard" ~encrypted_data:"" ~message:(Option.value ~default:"" tx.message)) hashes txs;
    require "signed archive cursor differs" (Int64.pred (D.next_txid data) = header.txid_hi);
    D.set_epoch data {E.empty_epoch_header with id = epoch; state_root = root; prev_state_root = previous; start_txid = start;
      reward_source = source;
      tx_count = List.length txs; fees_total = Z.to_string (List.fold_left (fun s (tx : Octra_core.Transaction.t) -> Z.add s tx.ou) Z.zero txs);
      parent_commit = Option.fold ~none:"" ~some:(fun h -> h.H.commit_id) prior; finalized_by = header.creator_addr;
      finalized_at = header.ts; proposer = {creator_addr = header.creator_addr; commit_round = final.commit_round}};
    D.set_epoch_index_commitment data ~epoch_id:epoch ~epoch_hash:hash ~root:index;
    D.commit_batch data;
    D.fsync data;
    let seg, off = D.txlog_position data in
    H.atomic_write dir H.{schema_version; generation = epoch; epoch_id = epoch; state_root = root;
      ledger_state_root = Some ledger; irmin_commit = Some (Irmin.Type.to_string S.Store.Hash.t (S.Store.Commit.hash commit));
      txid_hi = header.txid_hi; txlog_seg = Some seg; txlog_off = Some off; epochlog_off = Some (D.epochlog_offset data);
      commit_id = Octra_bootstrap.Sync_anchor.finalize_hash final; ts = header.ts; quorum_cert_hash = None;
      epoch_index_hash = Some hash; epoch_index_root = Some index})