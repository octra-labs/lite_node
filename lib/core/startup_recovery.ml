(* SPDX-License-Identifier: BSD-3-Clause *)
(* Copyright (c) 2023-2026 Octra Labs <dev@octra.org> *)

open Lwt.Syntax

module SC = Store_chaindata
module SI = Store_irmin
module Head = Head_manifest
module Phase = Recovery_phase

type result = {
  marker_phase : string option;
  marker_epoch : int option;
  txlog_last_epoch : int;
  irmin_last_epoch_before : int;
  irmin_last_epoch_after : int;
  index_repaired : int;
  index_errors : string list;
  boundary_ok : bool;
  full_repair_skipped : bool;
  eic_checked : bool;
  eic_ok : bool;
  eic_errors : string list;
}

exception Refused of string

let refuse reason = raise (Refused reason)
let unwrap = function Ok value -> value | Error reason -> refuse reason
let checked_cut f = try f () with
  | Failure reason -> refuse reason
  | Yojson.Json_error _ | Yojson.Safe.Util.Type_error _ -> refuse "recovery cut encoding differs"

type effects = {
  sync_chain : SC.t -> unit;
  sync_index : Chaindata_index.t -> unit;
  sync_irmin : SI.t -> unit;
  write_head : string -> Head.t -> unit;
  sync_head : string -> unit;
  append_journal : string -> Commit_journal.record -> unit;
}

let effects = {
  append_journal = Commit_journal.append;
  sync_chain = SC.fsync;
  sync_index = Chaindata_index.sync;
  sync_irmin = (fun store -> SI.Store.flush store.SI.repo; SI.sync_branches store.store_path);
  write_head = Head.atomic_write;
  sync_head = (fun dir ->
    let file = Unix.openfile (Head.path dir) [Unix.O_RDONLY] 0 in
    Fun.protect ~finally:(fun () -> Unix.close file) (fun () -> Unix.fsync file);
    Epoch_commit_marker.sync_directory dir);
}

let selected = function
  | Phase.Empty _ -> None
  | Phase.Stay (head, _) | Phase.Trim (head, _) | Phase.Publish head | Phase.Cut (head, _, _) -> Some head

let completed chaindata input head (entry : Wal.entry) =
  if entry.Wal.epoch_id <= head.Head.epoch_id then begin
    let header = match Epochlog.get chaindata.SC.epochlog entry.epoch_id with
      | Some header -> header
      | None -> refuse "completed WAL epoch header is missing" in
    if header.start_txid <> entry.start_txid || header.tx_count <> entry.tx_count
       || entry.tx_count < 0 || entry.start_txid < 0L then
      refuse "completed WAL transaction range differs";
    if header.parent_commit <> entry.parent_commit then
      refuse "completed WAL tree commit differs";
    let _, root = SC.get_epoch_index_commitment chaindata entry.epoch_id in
    let expected = match root with
      | None -> entry.post_state_root
      | Some root -> Epoch_index_commitment.folded_state_root
        ~ledger_state_root:entry.post_state_root ~epoch_index_root:root in
    if expected <> header.state_root then refuse "completed WAL post root differs";
    if entry.epoch_id = head.epoch_id
       && entry.post_state_root <> Head.ledger_state_root head then
      refuse "completed WAL post root differs from HEAD";
    if entry.epoch_id = head.epoch_id
       && not (match input.Phase.irmin_parent with
         | Some (hash, root) -> root = entry.pre_state_root
           && (match entry.irmin_parent with None -> true | Some expected -> hash = expected)
         | None -> false) then
      refuse "completed WAL predecessor differs from Irmin parent"
  end

let read_snapshot ~data_dir ~chaindata ~store =
  let disk_head = match Head.load_result data_dir with
    | Head.Present head -> Some head
    | Head.Missing -> None
    | Head.Corrupt reason -> refuse ("invalid HEAD: " ^ reason) in
  let head = Option.map (fun (head : Head.t) ->
    let hash, root = SC.get_epoch_index_commitment chaindata head.epoch_id in
    match head.epoch_index_hash, head.epoch_index_root, head.ledger_state_root, hash, root with
    | None, None, Some ledger, Some hash, Some root
      when Epoch_index_commitment.folded_state_root ~ledger_state_root:ledger ~epoch_index_root:root
        = head.state_root -> {head with epoch_index_hash = Some hash; epoch_index_root = Some root}
    | _ -> head) disk_head in
  let* irmin_meta = SI.get_meta store "last_epoch" in
  let irmin_epoch = match irmin_meta with None -> -1 | Some value -> int_of_string value in
  let* irmin_root = SI.get_head_hash store in
  let* irmin_commit = SI.get_commit_hash store in
  let* current = SI.Store.Head.find store.SI.store in
  let* irmin_parent = match current with
    | Some commit -> (match SI.Store.Commit.parents commit with
      | [key] ->
        let* parent = SI.Store.Commit.of_key store.repo key in
        Lwt.return (Option.map (fun parent ->
          Irmin.Type.to_string SI.Store.Hash.t (SI.Store.Commit.hash parent),
          Irmin.Type.to_string SI.Store.Hash.t (SI.Store.Tree.hash (SI.Store.Commit.tree parent))) parent)
      | _ -> Lwt.return_none)
    | None -> Lwt.return_none in
  let chain_epoch = match SC.last_epoch_id chaindata with
    | Ok (Some epoch) -> epoch | Ok None -> -1 | Error reason -> refuse reason in
  let epoch_hash, epoch_root = SC.get_epoch_index_commitment chaindata irmin_epoch in
  let input = Phase.{head; irmin_epoch; irmin_root; irmin_commit; irmin_parent; chain_epoch;
    marker = Epoch_commit_marker.read_marker data_dir;
    wal = Wal.read_pending data_dir; journal = Commit_journal.read_all data_dir;
    last = Epochlog.get chaindata.SC.epochlog irmin_epoch; epoch_hash; epoch_root;
    tx_position = SC.txlog_position chaindata; epoch_offset = SC.epochlog_offset chaindata} in
  Lwt.return (input, disk_head)

let inspect_phase ~data_dir ~chaindata ~store =
  let* input, disk_head = read_snapshot ~data_dir ~chaindata ~store in
  let plan = unwrap (Phase.decide input) in
  SC.verify_auxiliary chaindata (selected plan);
  (match plan with
  | Phase.Empty _ -> ()
  | Phase.Stay (head, _) | Phase.Trim (head, _) | Phase.Publish head | Phase.Cut (head, _, _) ->
    List.iter (completed chaindata input head) input.wal);
  Lwt.return (input, plan, disk_head)

let check_tag store irmin_commit head =
  match head with
  | None -> Lwt.return_unit
  | Some (head : Head.t) ->
    let* tag = SI.Store.Branch.find store.SI.repo (Printf.sprintf "epoch_%d" head.epoch_id) in
    (match tag with
    | None -> Lwt.return_unit
    | Some tag ->
      let commit = Irmin.Type.to_string SI.Store.Hash.t (SI.Store.Commit.hash tag) in
      if Some commit <> irmin_commit then Lwt.fail (Refused "epoch tag differs from current Irmin commit")
      else Lwt.return_unit)

let inspect_stopped proof ~data_dir ~chaindata ~store =
  let bytes = Head.contents data_dir in
  if not (Stopped_files.matches proof ~dir:data_dir ~head:bytes) then refuse "stopped archive identity differs";
  let head = Head.of_json bytes in
  let* input, plan, physical = inspect_phase ~data_dir ~chaindata ~store in
  if head.irmin_commit = None || head.quorum_cert_hash <> None || physical <> Some head
     || input.marker <> None || input.wal <> [] || plan <> Phase.Stay (head, [])
     || SC.history_floor chaindata <> Ok None then refuse "stopped archive requires exact clean HEAD";
  let* () = check_tag store input.irmin_commit (selected plan) in
  Lwt.return (input, plan, Wal.read_pending_commits data_dir, physical)

let closed_opening (head : Head.t) (hi, root, ts) journal =
  let at = head.epoch_id + 1 in
  let ids = List.filter_map (function Commit_journal.Prepare p when p.epoch_id = at
    && p.prev_generation = head.generation && p.planned_txid_hi = hi && p.planned_state_root = root && p.ts = ts ->
    Some p.commit_id | _ -> None) journal in
  List.for_all (function Commit_journal.Prepare p -> List.mem p.commit_id ids
    | Abort a -> a.reason = "recovery_to_head" && a.ts = head.ts && List.mem a.commit_id ids
    | Commit _ -> false) journal
  && Result.bind (Commit_attempt.read ~epoch:at ~generation:head.generation journal) Commit_attempt.active = Ok None

let inspect_received ?retired (stop : Rule_graph.stopped) ~data_dir ~chaindata ~store =
  if Head.contents data_dir <> stop.bytes then refuse "received HEAD bytes differ";
  let packet = unwrap (Option.to_result ~none:"stopped journal marker missing"
    (SC.get_meta chaindata Stopped_cursor.key)) in
  unwrap (Stopped_cursor.received chaindata stop packet);
  let* input, disk_head = read_snapshot ~data_dir ~chaindata ~store in
  if input.marker <> None || input.wal <> [] || (input.journal <> []
    && not (Option.fold ~none:false ~some:(fun sealed -> closed_opening stop.head sealed input.journal) retired))
  then refuse "received journal contains commit work";
  if disk_head <> Some stop.head || input.head <> disk_head || input.chain_epoch <> -1
    || input.last <> None || input.epoch_hash <> None || input.epoch_root <> None
  then refuse "received journal position differs";
  unwrap (Phase.check_binding input stop.head);
  SC.verify_auxiliary chaindata disk_head;
  let* () = check_tag store input.irmin_commit disk_head in
  Lwt.return (Wal.read_pending_commits data_dir)

let before_batch (input : Phase.snapshot) (head : Head.t) (entry : Wal.entry) =
  head.epochlog_off = Some input.epoch_offset && input.chain_epoch = head.epoch_id
  && (match input.marker with None -> true | Some mark -> mark.epoch_id = entry.epoch_id
    && List.mem mark.phase ["stage_batch_begin"; "wal_written"; "begin"; "chaindata_begin"])

let after_opening archive (chain : SC.t) (head : Head.t) =
  match Option.bind chain.rules Rule_graph.stopped_parent with
  | Some stop when head.epoch_id > stop.head.epoch_id && SC.history_floor chain = Ok None ->
    (match SC.get_meta chain Stopped_cursor.key with
     | None -> archive = Some stop
     | Some pin -> archive = None && Opening_successor.received chain.rules (Some pin) = Ok (Some stop))
  | _ -> false

let written_extent (chain : SC.t) (input : Phase.snapshot) (head : Head.t) (entry : Wal.entry) =
  let at = entry.epoch_id in
  if not (Option.fold ~none:false ~some:(fun (m : Epoch_commit_marker.marker) -> m.epoch_id = at
    && List.mem m.phase ["chaindata_begin"; "chaindata_committed"; "irmin_begin"]) input.marker)
  then refuse "written index phase differs";
  let row = match Option.bind (Chaindata_index.get_epoch_raw chain.index at) Epochlog.epoch_of_json,
      Epochlog.get chain.epochlog at with
    | Some indexed, Some physical when indexed = physical -> physical
    | _ -> refuse "written epoch row differs" in
  let hash, index = match SC.get_epoch_index_commitment chain at with
    | Some hash, Some index -> hash, index
    | _ -> refuse "written epoch index commitment missing" in
  let root = Epoch_index_commitment.folded_state_root ~ledger_state_root:entry.post_state_root
    ~epoch_index_root:index in
  if input.wal <> [entry] || head.irmin_commit = None || entry.irmin_parent <> head.irmin_commit
    || row.prev_state_root <> head.state_root || row.parent_commit <> entry.parent_commit
    || row.start_txid <> entry.start_txid || row.tx_count <> entry.tx_count || row.state_root <> root
    || row.finalized_by <> entry.finalized_by || row.finalized_at <> entry.finalized_at
  then refuse "written epoch differs from WAL";
  let hi = unwrap (SC.epoch_txid_hi row) in
  let seg, off = if row.tx_count <> 0 then unwrap (SC.txlog_end chain at row.tx_count hi)
    else match head.txlog_seg, head.txlog_off with Some seg, Some off -> seg, off
      | _ -> refuse "retained transaction cursor missing" in
  if (seg, off) <> input.tx_position || Epochlog.offset_after chain.epochlog at <> Some input.epoch_offset
    || hi = Int64.max_int || SC.next_txid chain <> Int64.succ hi
  then refuse "written index cursor differs";
  let id = unwrap (Phase.prepare input head at hi root) in
  if not (List.exists (function Commit_journal.Prepare p -> p.commit_id = id && p.ts = row.finalized_at
    | _ -> false) input.journal) then refuse "written epoch time differs from prepare";
  let target = Aux_delta.{epoch = at; root; commit_id = id} and previous = Some (SC.head_anchor head) in
  let aux = Chaindata_index.auxiliary chain.index in
  if Lmdb.Txn.go Lmdb.Ro aux.env (fun txn -> match Aux_index.journal aux txn with
    | Some j -> j.target = target && j.previous = previous && Aux_delta.decide ~head:previous j = Ok Restore
    | None -> false) <> Some true then refuse "written index attempt differs";
  {head with epoch_id = at; generation = at; commit_id = id; state_root = root;
    ledger_state_root = Some entry.post_state_root; irmin_commit = None; quorum_cert_hash = None;
    txid_hi = hi; txlog_seg = Some seg; txlog_off = Some off; epochlog_off = Some input.epoch_offset;
    epoch_index_hash = Some hash; epoch_index_root = Some index; ts = row.finalized_at}

let inspect_case archive ~strict ~data_dir ~chaindata ~store =
  let cut = checked_cut (fun () -> Recovery_cut.read data_dir) in
  let* input, plan, disk_head = inspect_phase ~data_dir ~chaindata ~store in
  let plan = match plan, disk_head with
    | Phase.Cut (head, entry, attempts), Some disk when disk = head && cut = None && before_batch input head entry
      && after_opening archive chaindata head ->
      if head.irmin_commit = None || entry.irmin_parent <> head.irmin_commit || input.wal <> [entry]
      then refuse "unfinished WAL parent differs";
      (match head.txlog_seg, head.txlog_off with
       | Some segment, Some offset when (segment, offset) <= input.tx_position -> ()
       | _ -> refuse "unfinished transaction cursor precedes HEAD");
      let last = List.fold_left (fun found -> function
        | Commit_journal.Prepare p when p.epoch_id = entry.epoch_id ->
          Some (p.prev_generation, p.planned_txid_hi, p.ts)
        | _ -> found) None input.journal in
      if last <> Some (head.generation, Int64.pred (Int64.add entry.start_txid (Int64.of_int entry.tx_count)),
          entry.finalized_at) then refuse "unfinished WAL differs from prepare";
      Phase.Trim (head, attempts)
    | _ -> plan in
  let partial = match cut, plan, disk_head with
    | Some intent, Phase.Cut (head, entry, _), Some disk when head = disk ->
      checked_cut (fun () -> Recovery_cut.check data_dir head entry intent);
      let old_tx = match head.txlog_seg, head.txlog_off with
        | Some seg, Some off -> seg, off
        | _ -> refuse "recovery cut retained transaction cursor missing" in
      let old_epoch = unwrap (Option.to_result ~none:"recovery cut retained epoch cursor missing" head.epochlog_off) in
      let tx, epoch = input.tx_position, input.epoch_offset in
      if not (List.mem (tx, epoch)
        [intent.tx_end, intent.epoch_end; old_tx, intent.epoch_end; old_tx, old_epoch])
        || entry.epoch_id <> intent.epoch
      then refuse "recovery cut journal cursor differs";
      tx <> intent.tx_end || epoch <> intent.epoch_end
    | Some intent, Phase.Stay (head, _), Some disk when head = disk && input.wal = [] && input.marker = None ->
      checked_cut (fun () -> Recovery_cut.check_head data_dir head intent);
      checked_cut (fun () -> Recovery_cut.check_index intent ~indexed:false
        (SC.get_meta chaindata Aux_index.pending_key));
      false
    | Some _, _, _ -> refuse "recovery cut phase differs"
    | None, _, _ -> false in
  let indexed = match plan with
    | Phase.Cut (_, entry, _) ->
      let row = Chaindata_index.get_epoch_raw chaindata.index entry.epoch_id in
      let hash, root = SC.get_epoch_index_commitment chaindata entry.epoch_id in
      if partial && not (match row, hash, root with
        | None, None, None | Some _, Some _, Some _ -> true
        | _ -> false) then refuse "recovery cut index phase differs";
      row <> None
    | _ -> false in
  (match cut, plan with
  | Some intent, Phase.Cut _ ->
    checked_cut (fun () -> Recovery_cut.check_index intent ~indexed
      (SC.get_meta chaindata Aux_index.pending_key))
  | _ -> ());
  if partial && not indexed then begin
    let head = Option.get (selected plan) in
    if SC.next_txid chaindata <> Int64.succ head.txid_hi
      || (input.tx_position, input.epoch_offset) <>
         ((Option.get head.txlog_seg, Option.get head.txlog_off), Option.get head.epochlog_off)
    then refuse "recovery cut index cursor differs"
  end;
  let written = match plan, disk_head with
    | Phase.Cut (head, entry, _), Some disk when head = disk && after_opening archive chaindata head
      && not partial
      && (Chaindata_index.get_epoch_raw chaindata.index entry.epoch_id <> None
        || SC.get_epoch_index_commitment chaindata entry.epoch_id <> (None, None)
        || Option.fold ~none:false
        ~some:(fun (m : Epoch_commit_marker.marker) -> m.epoch_id = entry.epoch_id
          && (m.phase = "chaindata_committed" || m.phase = "irmin_begin")) input.marker) ->
      if input.chain_epoch <> entry.epoch_id then refuse "written journal tip differs";
      Some (written_extent chaindata input head entry)
    | _ -> None in
  let archived (stop : Rule_graph.stopped) = match plan, disk_head with
    | Phase.Stay (head, _), Some disk -> disk = head && head.epoch_id > stop.head.epoch_id && input.wal = []
      && (match input.marker with None -> true | Some mark -> head.epoch_id < max_int
        && mark.epoch_id = head.epoch_id + 1 && mark.phase = "stage_batch_begin")
    | Phase.Publish next, Some disk -> input.head = Some disk && (disk = stop.head || disk.epoch_id > stop.head.epoch_id)
      && disk.epoch_id < max_int && next.epoch_id = disk.epoch_id + 1
    | Phase.Trim (head, _), Some disk -> disk = head && head.epoch_id > stop.head.epoch_id
    | Phase.Cut _, _ -> Option.is_some written || Option.is_some cut && partial
    | _ -> false in
  let range = match archive with
    | Some stop when archived stop ->
      if Option.bind chaindata.rules Rule_graph.stopped_parent <> Some stop
        || SC.get_meta chaindata Stopped_cursor.key <> None || SC.history_floor chaindata <> Ok None
      then refuse "archive recovery origin differs";
      let files = unwrap (Option.to_result ~none:"stopped archive digests missing" stop.files) in
      Some (unwrap (Stopped_files.range files stop.head chaindata.epochlog chaindata.txlog))
    | _ -> None in
  let extent = match written with None -> selected plan | Some _ -> written in
  let finish = if partial && indexed then None else
    let _, finish = Recovery_index.inspect ?range ~strict:(strict || range <> None || written <> None) chaindata extent in
    finish in
  Option.iter (Trim_index.verify chaindata) written;
  (match plan with
  | Phase.Cut (head, _, _) when partial && not indexed -> Trim_index.verify chaindata head
  | _ -> ());
  (match plan with
  | Phase.Publish head ->
    let previous = Option.get input.head in
    let expected = if head.txid_hi <> previous.txid_hi then finish else
      match unwrap (Opening_successor.received chaindata.rules (SC.get_meta chaindata Stopped_cursor.key)) with
      | Some stop when stop.head = previous -> Some (0, Txlog.header_size)
      | _ -> Option.bind previous.txlog_seg (fun segment -> Option.map (fun offset -> segment, offset) previous.txlog_off) in
    if expected <> Some input.tx_position then refuse "forward journal suffix exceeds committed transactions"
  | Phase.Trim (head, _) ->
    if range = None then
      unwrap (Head_cut.verify ~rules:chaindata.rules ~head ~index:chaindata.index ~txlog:chaindata.txlog
        ~epochlog:chaindata.epochlog);
    Trim_index.verify chaindata head
  | Phase.Cut (head, _, _) ->
    unwrap (Head_cut.inspect ~range ~rules:chaindata.rules ~head ~index:chaindata.index ~txlog:chaindata.txlog
      ~epochlog:chaindata.epochlog)
  | _ -> ());
  let* () = check_tag store input.irmin_commit (selected plan) in
  let pending = Wal.read_pending_commits data_dir in
  Lwt.return ((input, plan, pending, disk_head), range)

let inspect_store ~strict ~data_dir ~chaindata ~store =
  Lwt.map fst (inspect_case None ~strict ~data_dir ~chaindata ~store)

let inspect = inspect_store ~strict:false

let recover_using ?archive ?(request = Phase.Resume) effects ~data_dir ~chaindata ~store =
  Epoch_commit_marker.require_recovery data_dir;
  let* (input, plan, pending, disk_head), range = inspect_case archive ~strict:false ~data_dir ~chaindata ~store in
  let plan = unwrap (Phase.authorize request plan) in
  let head = selected plan in
  (match plan with
  | Phase.Trim (head, _) ->
    let seg_id = Option.get head.txlog_seg and offset = Option.get head.txlog_off in
    if input.tx_position <> (seg_id, offset) then Txlog.truncate_to chaindata.txlog ~seg_id ~offset
  | Phase.Cut (head, entry, _) ->
    let before_write () = match Recovery_cut.read data_dir with
      | None -> Recovery_cut.start data_dir head entry input.tx_position input.epoch_offset
          (SC.get_meta chaindata Aux_index.pending_key)
      | Some intent -> Recovery_cut.check data_dir head entry intent in
    ignore (SC.rollback_to_head ?range ~before_write chaindata ~head ~inflight_start_txid:entry.start_txid
      ~inflight_tx_count:entry.tx_count)
  | _ -> ());
  let _, repaired, legacy = match range with
    | None -> Recovery_index.commit chaindata head
    | Some _ -> 0, 0, 0 in
  if legacy > 0 then Octra_log.warn "recovery"
    "event = unproven_legacy_prefix epochs = %d checks = ranges_locations_frames eic = unavailable" legacy;
  effects.sync_chain chaindata;
  effects.sync_index chaindata.index;
  let* () = match head with
    | None -> Lwt.return_unit
    | Some head -> SI.tag_epoch store head.epoch_id in
  effects.sync_irmin store;
  (match plan with
  | Phase.Publish head -> effects.write_head data_dir head
  | Phase.Stay (head, _) when Some head <> disk_head -> effects.write_head data_dir head
  | _ -> ());
  (match head with Some _ -> effects.sync_head data_dir | None -> ());
  (match head with Some head -> Head.set_cached head | None -> ());
  (match plan with
  | Phase.Publish head ->
    effects.append_journal data_dir (Commit_journal.Commit {
      commit_id = head.commit_id; generation = head.generation; ts = head.ts })
  | Phase.Cut (head, _, attempts) | Phase.Trim (head, attempts) | Phase.Stay (head, attempts) ->
    List.iter (fun commit_id -> effects.append_journal data_dir (Commit_journal.Abort {
      commit_id; reason = "recovery_to_head"; ts = head.ts })) attempts
  | Phase.Empty attempts ->
    let ts = Unix.gettimeofday () in
    List.iter (fun commit_id -> effects.append_journal data_dir (Commit_journal.Abort {
      commit_id; reason = "recovery_before_head"; ts })) attempts);
  SC.retire_auxiliary chaindata head;
  Epoch_commit_marker.clear_marker data_dir;
  List.iter (fun (entry : Wal.entry) -> Wal.delete data_dir entry.epoch_id) input.wal;
  let cap = match head with None -> -1 | Some head -> head.epoch_id in
  List.iter (fun (entry : Wal.pending_commit) ->
    if entry.epoch_id <= cap then Wal.delete_pending_commit data_dir entry.epoch_id entry.round) pending;
  (match Recovery_cut.read data_dir with None -> () | Some _ -> Recovery_cut.clear data_dir);
  let eic_checked = match head with
    | Some head -> head.epoch_index_root <> None | None -> false in
  Lwt.return {
    marker_phase = Option.map (fun marker -> marker.Epoch_commit_marker.phase) input.marker;
    marker_epoch = Option.map (fun marker -> marker.Epoch_commit_marker.epoch_id) input.marker;
    txlog_last_epoch = input.chain_epoch;
    irmin_last_epoch_before = input.irmin_epoch;
    irmin_last_epoch_after = input.irmin_epoch;
    index_repaired = repaired; index_errors = []; boundary_ok = true;
    full_repair_skipped = Option.is_some range; eic_checked; eic_ok = true; eic_errors = [];
  }

let recover ~data_dir ~chaindata ~store =
  recover_using effects ~data_dir ~chaindata ~store

let recover_cut ~data_dir ~chaindata ~store =
  recover_using ~request:Phase.Rollback effects ~data_dir ~chaindata ~store

let previous_eic_root chaindata epoch_id =
  if epoch_id <= 0 then Epoch_index_commitment.genesis_root
  else
    match Store_chaindata.get_meta chaindata (Printf.sprintf "eic_epoch_root:%d" (epoch_id - 1)) with
    | Some root -> root
    | None -> Epoch_index_commitment.genesis_root