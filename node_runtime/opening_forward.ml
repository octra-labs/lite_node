(* SPDX-License-Identifier: BSD-3-Clause *)
(* Copyright (c) 2023-2026 Octra Labs <dev@octra.org> *)

module K = Octra_core
module D = K.Store_chaindata
module S = K.Store_irmin
module H = K.Head_manifest
module J = Consensus_finality_journal
module F = Octra_consensus.Finality_log
module Mark = K.Epoch_commit_marker

let refuse why = raise (K.Startup_recovery.Refused why)
let require why valid = if not valid then refuse why
let get = function Ok value -> value | Error why -> refuse why

let received data (s : K.Rule_graph.stopped) digest (final : Octra_consensus.C_types.finalize) =
  let head = s.head in
  require "opening restart received origin differs"
    (get (K.Opening_successor.received data.D.rules (Some digest)) = Some s && D.history_floor data = Ok None);
  if D.epochlog_offset data = K.Epochlog.header_size then get (K.Stopped_cursor.received data s digest)
  else begin
    let at = Int64.to_int final.epoch_id in
    let indexed height = match K.Chaindata_index.read_head data.index height with
      | Some (Ok row, Ok None) -> row | _ -> refuse "opening restart received index differs" in
    require "opening restart received parent has an index row" (indexed head.epoch_id = None);
    let expected = get (Option.to_result ~none:"opening restart received row missing" (indexed at)) in
    let _, size, row = match K.Epochlog.read_record_at ~expected
      ~on_error:(fun e -> refuse (K.Epochlog.read_error_message e)) data.epochlog.fd at K.Epochlog.header_size with
      | Some entry -> entry | None -> refuse "opening restart received frame missing" in
    require "opening restart received frame differs" (D.epochlog_offset data = K.Epochlog.header_size + size + 4
      && row.start_txid = Int64.succ head.txid_hi && row.prev_state_root = head.state_root
      && row.state_root = F.hex final.header.proposed_state_root && row.finalized_at = final.header.ts
      && get (D.epoch_txid_hi row) = final.header.txid_hi);
    require "opening restart received cursor differs" (final.header.txid_hi < Int64.max_int
      && D.next_txid data = Int64.succ final.header.txid_hi
      && get (D.txlog_end data at row.tx_count final.header.txid_hi) = D.txlog_position data)
  end

let signed_record dir rules (trust : Sync_cert.trust) (head : H.t) predecessor =
  let record = match predecessor with
    | `Stopped _ -> get (Opening_parent.first_journal rules dir)
    | `Certified _ ->
      let validator_set = get (Octra_bootstrap.Sync_anchor.raw_validator_set trust.validators) in
      match J.read_validated ~rules ~chain_id:trust.chain ~validator_set dir with
      | J.Valid value -> value | J.Missing -> refuse "opening restart certificate missing" | J.Invalid why -> refuse why in
  let body = get (Option.to_result ~none:"opening restart body missing" record.bundle) in
  let final = record.finalize in
  let parent = match predecessor with
    | `Certified signers ->
      let parent = try Opening_parent.check ~successor:final dir head signers with Failure why -> refuse why in
      require "opening restart predecessor differs"
        (final.epoch_id = Int64.succ (Int64.of_int head.epoch_id) && F.hex final.header.prev_state_root = head.state_root
          && Octra_consensus.C_hash.parent_commit_hash_opt final.parent_commit = Octra_consensus.C_hash.parent_commit_hash_opt (Some parent));
      Some parent
    | `Stopped _ ->
      let s = get (Option.to_result ~none:"opening restart predecessor missing" (K.Rule_graph.stopped_parent rules)) in
      require "opening restart history differs" (head = s.head && final.parent_commit = None && not (J.committed dir)
        && (match F.last_entry_fast dir with None -> true | Some entry ->
          F.line entry = F.line (F.of_finalize final) && F.recent_entry ~previous:true dir = None));
      let data = D.open_chaindata ~rules ~readonly:true (Filename.concat dir "chaindata") in
      Fun.protect ~finally:(fun () -> D.close data) (fun () ->
        match D.get_meta data K.Stopped_cursor.key with
        | Some digest -> received data s digest final
        | None ->
        let row = get (D.checked_epoch_header data head.epoch_id) in
        let last = get (D.epoch_txid_hi row) in
        let seg, off = get (D.txlog_end data head.epoch_id row.tx_count last) in
        require "opening restart log position differs" (get (D.history_floor data) = None && row.id = head.epoch_id && row.state_root = head.state_root
          && last = head.txid_hi && row.finalized_at = head.ts && Some seg = head.txlog_seg && Some off = head.txlog_off
          && D.epochlog_offset_after data head.epoch_id = head.epochlog_off));
      None in
  parent, final, body.txs

let signed dir rules trust head predecessor =
  let parent, final, txs = signed_record dir rules trust head predecessor in
  parent, final.header, txs

exception Written

let inspect_store ~strict ~data_dir ~chaindata ~store =
  let archive = match Option.bind chaindata.D.rules K.Rule_graph.stopped_parent, D.get_meta chaindata K.Stopped_cursor.key with
    | Some ({files = Some _; _} as stop), None -> Some stop
    | _ -> None in
  Lwt.map fst (K.Startup_recovery.inspect_case archive ~strict ~data_dir ~chaindata ~store)

let staged ~restore dir (head : H.t) (header : Octra_consensus.C_types.epoch_header) txs data store =
  let module R = K.Recovery_phase in
  let at = head.epoch_id + 1 in
  let original () = Lwt_main.run (inspect_store ~strict:false ~data_dir:dir ~chaindata:data ~store), None in
  let (input, plan, pending, disk), stopped = match Option.bind data.D.rules K.Rule_graph.stopped_parent with
    | Some stop when head = stop.head && (stop.files <> None || D.get_meta data K.Stopped_cursor.key <> None) ->
      let input, plan, disk = Lwt_main.run (K.Startup_recovery.inspect_phase ~data_dir:dir ~chaindata:data ~store) in
      (match plan with R.Cut _ -> (input, plan, K.Wal.read_pending_commits dir, disk), Some stop | _ -> original ())
    | _ -> original () in
  require "opening restart journal differs" (disk = Some head && Option.is_some head.irmin_commit
    && List.for_all (fun (row : K.Wal.pending_commit) -> row.epoch_id = at) pending);
  match plan with
  | R.Publish _ -> raise Written
  | R.Stay (same, _) when same = head && input.marker = None && input.wal = [] ->
    let attempts = get (K.Commit_attempt.read ~epoch:at ~generation:head.generation input.journal) in
    require "opening restart has an unfinished attempt" (get (K.Commit_attempt.active attempts) = None);
    ignore (K.Recovery_index.inspect ~strict:true data (Some head));
    require "opening restart cursor differs" (D.next_txid data = Int64.succ head.txid_hi);
    false
  | R.Cut (same, entry, _) when same = head && input.wal = [entry] ->
    require "opening restart staged write differs" (entry.irmin_parent = head.irmin_commit && entry.epoch_id = at
      && input.chain_epoch = at && Option.fold ~none:false ~some:(fun (mark : Mark.marker) ->
        mark.epoch_id = at && (mark.phase = "chaindata_committed" || mark.phase = "irmin_begin")) input.marker);
    let row = get (D.checked_epoch_header data at) in
    let epoch_index_hash, epoch_index_root = D.get_epoch_index_commitment data at in
    let root = F.hex header.proposed_state_root in
    let commit_id = get (R.prepare input head at header.txid_hi root) in
    require "opening restart staged certificate differs" (row.state_root = root && row.prev_state_root = head.state_root
      && row.finalized_at = header.ts && row.parent_commit = entry.parent_commit && row.start_txid = entry.start_txid
      && row.tx_count = entry.tx_count && row.tx_count = List.length txs && get (D.epoch_txid_hi row) = header.txid_hi);
    let segment, offset = input.tx_position in
    let extent = {head with H.epoch_id = at; generation = at; irmin_commit = None; state_root = root;
      ledger_state_root = Some entry.post_state_root; ts = header.ts; txid_hi = header.txid_hi; commit_id;
      txlog_seg = Some segment; txlog_off = Some offset; epochlog_off = Some input.epoch_offset;
      quorum_cert_hash = None; epoch_index_hash; epoch_index_root} in
    (match stopped with
      | Some stop -> Opening_cut.run ~restore ~dir ~data ~store ~stop ~head ~extent ~header ~txs ~entry
      | None ->
        let _, finish = K.Recovery_index.inspect ~strict:true data (Some extent) in
        require "opening restart staged cursor differs" (D.next_txid data = Int64.succ header.txid_hi
          && (if txs = [] then head.txlog_seg = Some segment && head.txlog_off = Some offset else finish = Some input.tx_position));
        Opening_cut.ordered data head at txs;
        if restore then ignore (Lwt_main.run (K.Startup_recovery.recover_cut ~data_dir:dir ~chaindata:data ~store)));
    true
  | _ -> refuse "opening restart requires a complete signed write"

let cut ?(restore = false) dir head (header : Octra_consensus.C_types.epoch_header) txs data store =
  match Option.bind data.D.rules K.Rule_graph.stopped_parent with
  | Some stop when stop.head = head && K.Wal.read_pending dir = [] && Mark.read_marker dir = None
    && (stop.files <> None || D.get_meta data K.Stopped_cursor.key <> None) ->
    let pending = match D.get_meta data K.Stopped_cursor.key with
      | Some _ -> Lwt_main.run (K.Startup_recovery.inspect_received
          ~retired:(header.txid_hi, F.hex header.proposed_state_root, header.ts) stop ~data_dir:dir ~chaindata:data ~store)
      | None ->
        let input, plan, disk = Lwt_main.run (K.Startup_recovery.inspect_phase ~data_dir:dir ~chaindata:data ~store) in
        require "signed opening parent differs" (H.contents dir = stop.bytes && disk = Some head
          && input.head = disk && input.wal = [] && input.marker = None && D.history_floor data = Ok None
          && match plan with K.Recovery_phase.Stay (same, _) -> same = head | _ -> false);
        let attempts = get (K.Commit_attempt.read ~epoch:(head.epoch_id + 1) ~generation:head.generation input.journal) in
        require "opening restart has an unfinished attempt" (get (K.Commit_attempt.active attempts) = None);
        let range = get (K.Stopped_files.range (Option.get stop.files) head data.epochlog data.txlog) in
        ignore (K.Recovery_index.inspect ~range ~strict:true data (Some head));
        Lwt_main.run (K.Startup_recovery.check_tag store input.irmin_commit disk);
        K.Wal.read_pending_commits dir in
    require "opening restart journal differs" (List.for_all (fun (row : K.Wal.pending_commit) ->
      row.epoch_id = head.epoch_id + 1) pending && D.next_txid data = Int64.succ head.txid_hi);
    false
  | _ -> staged ~restore dir head header txs data store

let publication ~dir ~ledger ~trust ~head ~predecessor ~sha256 raw =
  let bytes = H.contents dir in
  let sealed, _ = get (Opening_release.sealed ~predecessor ~sha256 ~head:bytes raw) in
  let rules = get (Option.to_result ~none:"opening restart table missing" sealed.rules) in
  require "opening restart assignment differs"
    (sealed.chain = trust.Sync_cert.chain && sealed.config = trust.config && sealed.validators = trust.validators
      && Option.bind trust.rules K.Rule_graph.balance_record = K.Rule_graph.balance_record rules
      && Option.bind trust.rules K.Rule_graph.table_hash = K.Rule_graph.table_hash rules && H.of_json bytes = head);
  require "opening restart has other unfinished work" (not (List.exists Mark.file_exists
    [Sync_mark.path dir; Sync_mark.conflict_path dir; K.Fork_repair_log.path dir; Filename.concat dir "chaindata/.reindex_in_progress"]));
  let _, final, txs = signed_record dir rules sealed head predecessor in
  let header = final.header in
  let at = head.epoch_id + 1 in
  let data = D.open_chaindata ~readonly:true ~rules (Filename.concat dir "chaindata") in
  Fun.protect ~finally:(fun () -> D.close data) (fun () ->
    let store = Lwt_main.run (S.open_store ~readonly:true ledger) in
    Fun.protect ~finally:(fun () -> Lwt_main.run (S.close store)) (fun () ->
      let input, plan, pending, disk = Lwt_main.run (inspect_store ~strict:true ~data_dir:dir ~chaindata:data ~store) in
      let next = match plan with K.Recovery_phase.Publish next -> next | _ -> refuse "opening restart write is incomplete" in
      require "opening restart journal differs" (disk = Some head && Option.is_some head.irmin_commit
        && (match input.wal with [entry] -> entry.epoch_id = at && entry.irmin_parent = head.irmin_commit | _ -> false)
        && List.for_all (fun (row : K.Wal.pending_commit) -> row.epoch_id = at) pending);
      require "opening restart signed state differs"
        (next.epoch_id = at && next.state_root = F.hex header.proposed_state_root
          && next.ts = header.ts && next.txid_hi = header.txid_hi && Int64.sub next.txid_hi head.txid_hi = Int64.of_int (List.length txs));
      Opening_cut.ordered data head at txs;
      require "opening restart HEAD changed" (H.contents dir = bytes);
      next, final))

let inspect ~dir ~ledger ~trust ~head =
  let source = get (Opening_release.archive ()) in
  publication ~dir ~ledger ~trust ~head ~predecessor:source.predecessor ~sha256:source.sha256 source.raw

let first_certificate ?rules ?publishing ~chain_id ~validator_set ~epoch ~head dir =
  match J.read_committed_epoch_validated ?rules ~chain_id ~validator_set ~epoch dir with
  | J.Valid record ->
    require "published opening differs from saved certificate" (Option.fold ~none:true ~some:((=) record.finalize) publishing);
    record.finalize
  | J.Invalid why -> refuse why
  | J.Missing -> match rules, publishing with
    | Some graph, Some f when epoch = head && f.epoch_id = epoch ->
      let saved = get (Opening_parent.first_journal graph dir) in
      require "opening publication changed before restart" (saved.finalize = f && saved.bundle <> None);
      saved.finalize
    | _ -> refuse "received first certificate missing"