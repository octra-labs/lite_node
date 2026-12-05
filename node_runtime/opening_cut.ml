(* SPDX-License-Identifier: BSD-3-Clause *)
(* Copyright (c) 2023-2026 Octra Labs <dev@octra.org> *)

module K = Octra_core
module D = K.Store_chaindata
module H = K.Head_manifest
module R = K.Startup_recovery
module Cells = Map.Make (struct type t = K.Aux_delta.key let compare = compare end)

type origin = Archive of K.Stopped_files.range | Received of string

let require why value = if not value then R.refuse why

let origin data (stop : K.Rule_graph.stopped) =
  require "opening cut has a certified floor" (D.history_floor data = Ok None);
  match D.get_meta data K.Stopped_cursor.key with
  | Some digest ->
    require "opening cut received origin differs" (K.Opening_successor.received data.rules (Some digest) = Ok (Some stop));
    Received digest
  | None -> Archive (R.unwrap (K.Stopped_files.range (Option.get stop.files) stop.head data.epochlog data.txlog))

let start_of = function
  | Archive r -> r.tx, r.epochs
  | Received _ -> (0, K.Txlog.header_size), K.Epochlog.header_size

let ordered data (head : H.t) at txs =
  List.iteri (fun i tx ->
    let id = Int64.add (Int64.succ head.txid_hi) (Int64.of_int i) in
    require "opening restart transaction order differs" (D.read_tx_hash_at_txid data id = Some (K.Transaction.request_id tx, at))) txs

let projected (index : K.Chaindata_index.t) txn rows source (head : H.t) (extent : H.t) =
  let module A = K.Aux_index in
  let module Delta = K.Aux_delta in
  let prior = List.fold_left (fun map (r : Delta.row) -> Cells.add r.key r.prior map) Cells.empty rows in
  let old key cell = Option.value (Cells.find_opt key prior) ~default:cell in
  let meta key = old (Delta.Metadata key) (Delta.Value (try Some (Lmdb.Map.get index.meta ~txn key) with Not_found -> None)) in
  let next = Some (Int64.to_string (Int64.succ head.txid_hi)) in
  require "opening cut prior cursor differs" (meta "next_txid" = Delta.Value next
    && meta "history_floor" = Delta.Value None
    && meta (Printf.sprintf "eic_epoch_hash:%d" extent.epoch_id) = Delta.Value None
    && meta (Printf.sprintf "eic_epoch_root:%d" extent.epoch_id) = Delta.Value None);
  A.each index.addr_tx txn (fun _ id -> require "opening cut address index exceeds signed range"
    (id >= 0L && id <= extent.txid_hi && match source with Archive _ -> true | Received _ -> id > head.txid_hi));
  match source with
  | Archive _ -> require "opening cut archive marker differs" (meta K.Stopped_cursor.key = Delta.Value None)
  | Received digest ->
    let expected key = if key = K.Stopped_cursor.key then Some digest else if key = "next_txid" then next else None in
    let check key cell = match key, cell with
      | Delta.Metadata name, Delta.Value value -> require "opening cut retained metadata differs" (value = expected name)
      | _, Delta.Value None | _, Delta.Member false -> ()
      | _ -> R.refuse "opening cut received index is not empty" in
    Cells.iter check prior;
    let cell key value = check key (old key value) in
    A.each index.meta txn (fun key value -> if key <> A.pending_key then cell (Delta.Metadata key) (Delta.Value (Some value)));
    A.each index.receipts txn (fun key value -> cell (Delta.Receipt key) (Delta.Value (Some value)));
    A.each index.rejected txn (fun key value -> cell (Delta.Rejected key) (Delta.Value (Some value)));
    A.each index.rej_epoch txn (fun epoch key -> cell (Delta.Epoch (Int32.to_int epoch, key)) (Delta.Member true));
    A.each index.rej_addr txn (fun addr key -> cell (Delta.Address (addr, key)) (Delta.Member true));
    A.each index.addr_recent txn (fun addr _ -> require "opening cut recent address lacks transactions"
      (try ignore (Lmdb.Map.get index.addr_tx ~txn addr); true with Not_found -> false))

let inspect ~dir ~data ~store ~stop ~head ~extent ~header ~txs =
  require "opening cut parent differs" (H.contents dir = stop.K.Rule_graph.bytes && stop.head = head
    && Option.bind data.D.rules K.Rule_graph.stopped_parent = Some stop);
  let record = R.unwrap (Opening_parent.first_journal (Option.get data.rules) dir) in
  require "opening cut signed body differs" (record.finalize.header = header && record.finalize.parent_commit = None
    && Option.fold ~none:false ~some:(fun (b : Consensus_finality_journal.bundle) -> b.txs = txs) record.bundle);
  let source = origin data stop in
  let range = match source with Archive r -> Some r | Received _ -> None in
  let _, finish = K.Recovery_index.inspect ?range ~strict:true data (Some extent) in
  let previous = Some (D.head_anchor head) and target = D.head_anchor extent in
  let aux = K.Chaindata_index.auxiliary data.index in
  require "opening cut auxiliary record differs" (Lmdb.Txn.go Lmdb.Ro aux.env (fun txn ->
    match K.Aux_index.journal aux txn with
    | Some j when j.previous = previous && j.target = target && K.Aux_delta.decide ~head:previous j = Ok Restore ->
      projected data.index txn j.rows source head extent; true
    | Some _ -> false
    | None -> false) = Some true);
  Lwt_main.run (R.check_tag store head.irmin_commit (Some head));
  source, finish

let apply ~dir ~data ~store ~head ~extent ~entry source =
  let (seg_id, offset), epoch_offset = start_of source in
  let tx, epoch = match source with Archive r -> Some r.tx_prefix, Some r.epoch_prefix | Received _ -> None, None in
  require "opening cut requires a writer" (not data.D.index.readonly && data.index.batch = None
    && data.tx_writes = D.Pending [] && not (K.Store_irmin.batch_open store));
  Option.iter (fun proof -> require "opening cut epoch file changed" (K.Disk_read.Prefix.matches proof data.epochlog.fd epoch_offset)) epoch;
  let effects = R.effects in
  K.Epoch_commit_marker.require_recovery dir;
  K.Txlog.truncate_to ?prefix:tx data.txlog ~seg_id ~offset;
  K.Epochlog.truncate_to ?prefix:epoch data.epochlog ~offset:epoch_offset;
  ignore (K.Chaindata_index.cleanup_after_epoch ~keep_recent:true ~head:(D.head_anchor head) data.index
    ~max_epoch:head.epoch_id ~start_txid_inflight:entry.K.Wal.start_txid ~tx_count_inflight:entry.tx_count);
  D.reopen_cut data entry.start_txid;
  effects.sync_chain data;
  effects.sync_head dir;
  effects.append_journal dir (K.Commit_journal.Abort {commit_id = extent.H.commit_id; reason = "recovery_to_head"; ts = head.ts});
  K.Wal.delete dir entry.epoch_id;
  K.Epoch_commit_marker.clear_marker dir

let run ~restore ~dir ~data ~store ~stop ~head ~extent ~(header : Octra_consensus.C_types.epoch_header) ~txs ~entry =
  let module M = K.Epoch_commit_marker in
  R.unwrap (K.Recovery_phase.check_next head entry);
  require "opening cut write boundary differs" (head.H.irmin_commit <> None && entry.K.Wal.irmin_parent = head.irmin_commit
    && extent.H.epoch_id = entry.epoch_id && header.epoch_id = Int64.of_int entry.epoch_id
    && header.txid_hi = extent.txid_hi && Int64.sub extent.txid_hi head.txid_hi = Int64.of_int entry.tx_count
    && entry.tx_count = List.length txs && extent.state_root = Octra_consensus.Finality_log.hex header.proposed_state_root
    && K.Wal.read_pending dir = [entry] && Option.fold ~none:false ~some:(fun (m : M.marker) ->
      m.epoch_id = entry.epoch_id && (m.phase = "chaindata_committed" || m.phase = "irmin_begin")) (M.read_marker dir));
  let source, finish = inspect ~dir ~data ~store ~stop ~head ~extent ~header ~txs in
  let current = D.txlog_position data in
  require "opening restart staged cursor differs" (D.next_txid data = Int64.succ header.txid_hi
    && (if txs = [] then fst (start_of source) = current else finish = Some current));
  ordered data head extent.epoch_id txs;
  if restore then apply ~dir ~data ~store ~head ~extent ~entry source