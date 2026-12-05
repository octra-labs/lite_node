(* SPDX-License-Identifier: BSD-3-Clause *)
(* Copyright (c) 2023-2026 Octra Labs <dev@octra.org> *)

module K = Octra_core
module N = Octra_node_runtime
module C = Octra_consensus.C_types
module F = Octra_consensus.Finality_log
module D = K.Store_chaindata
module S = K.Store_irmin
module H = K.Head_manifest
module I = K.Epoch_index_commitment

let run = Lwt_main.run
let get = function Ok x -> x | Error why -> failwith why
let need why v = if not v then failwith why
let read path = In_channel.with_open_bin path In_channel.input_all
let sha = Opening_chain.digest
let file dir name = Filename.concat dir name
let db ?rules dir f =
  let data = D.open_chaindata ?rules (file dir "chaindata") in
  Fun.protect ~finally:(fun () -> D.close data) (fun () -> f data)
let tree dir f =
  let store = run (S.open_store (file dir "irmin_store")) in
  Fun.protect ~finally:(fun () -> run (S.close store)) (fun () -> f store)

let receive_parent dir packet pin set =
  let head = H.of_json (H.contents dir) in
  let trust, _ = get (N.Opening_release.sealed ~predecessor:(`Stopped set) ~sha256:pin ~head:(H.contents dir) (read packet)) in
  let rules = Option.get trust.rules in
  let stop = Option.get (K.Rule_graph.stopped_parent rules) in
  need "expected an unused stopped parent" (head = stop.head && not (Sys.file_exists (file dir "chaindata")));
  let store = run (S.open_store ~readonly:true (file dir "irmin_store")) in
  Fun.protect ~finally:(fun () -> run (S.close store)) (fun () ->
    need "copied account tree differs" (run (S.get_commit_hash store) = head.irmin_commit
      && run (S.get_head_hash store) = Some head.state_root));
  db ~rules dir (fun d ->
    get (K.Stopped_cursor.empty d []);
    K.Chaindata_index.set_meta_many_direct d.index (K.Stopped_cursor.entries pin (Int64.succ head.txid_hi));
    K.Chaindata_index.sync d.index; D.fsync d);
  db ~rules dir (fun d -> get (K.Stopped_cursor.received d stop pin))

let parent ~rewind dir pin set =
  let raw = read (file dir "opening.json") and bytes = H.contents dir and predecessor = `Stopped set in
  let trust, _ = get (N.Opening_release.sealed ~predecessor ~sha256:pin ~head:bytes raw) in
  let rules = Option.get trust.rules and head = H.of_json bytes in
  let _, header, txs = N.Opening_forward.signed dir rules trust head predecessor in
  db ~rules dir (fun d -> tree dir (fun s ->
    let cut () = N.Opening_forward.cut dir head header txs d s in
    need "signed parent cut decision differs" (cut () = rewind);
    if rewind then begin
      need "signed rollback was not applied" (N.Opening_forward.cut ~restore:true dir head header txs d s);
      need "rollback did not restore the signed parent" (not (cut ()))
    end));
  need "signed parent changed HEAD" (H.contents dir = bytes)

let resume dir pin set =
  let raw = read (file dir "opening.json") and head = H.of_json (H.contents dir) and predecessor = `Stopped set in
  let trust, _ = get (N.Opening_release.sealed ~predecessor ~sha256:pin ~head:(H.contents dir) raw) in
  let rules = Option.get trust.rules in
  let next, final = N.Opening_forward.publication ~dir ~ledger:(file dir "irmin_store") ~trust ~head ~predecessor ~sha256:pin raw in
  let first ?publishing height = N.Opening_forward.first_certificate ~rules ?publishing ~chain_id:trust.chain
    ~validator_set:(Option.get (K.Rule_graph.stopped_parent rules)).voters ~epoch:final.epoch_id ~head:height dir in
  let missing f = match f () with
    | exception K.Startup_recovery.Refused "received first certificate missing" -> true | _ -> false in
  need "unpublished opening counted as a numbered certificate" (missing (fun () -> first final.epoch_id)
    && missing (fun () -> first ~publishing:final (Int64.succ final.epoch_id)));
  need "publication lost its verified certificate" (first ~publishing:final final.epoch_id = final);
  db ~rules dir (fun d -> tree dir (fun s ->
    let archive = if D.get_meta d K.Stopped_cursor.key = None then K.Rule_graph.stopped_parent rules else None in
    let bundle = (get (N.Opening_parent.first_journal rules dir)).bundle |> Option.get in
    need "complete write took the rollback path" (match N.Opening_forward.cut dir head final.header bundle.txs d s with
      | exception N.Opening_forward.Written -> true | _ -> false);
    ignore (run (K.Startup_recovery.recover_using ?archive K.Startup_recovery.effects ~data_dir:dir ~chaindata:d ~store:s))));
  need "published HEAD differs from read-only decision" (H.of_json (H.contents dir) = next)

let resume_next dir pin set =
  H.set_cached (H.of_json (H.contents dir));
  let raw = read (file dir "opening.json") in
  let head = Yojson.Safe.Util.(Yojson.Safe.from_string raw |> member "head" |> to_string) in
  let trust, _ = get (N.Opening_release.sealed ~predecessor:(`Stopped set) ~sha256:pin ~head raw) in
  let rules = Option.get trust.rules in
  db ~rules dir (fun d -> tree dir (fun s ->
    let archive = if D.get_meta d K.Stopped_cursor.key = None then K.Rule_graph.stopped_parent rules else None in
    ignore (run (K.Startup_recovery.recover_using ?archive K.Startup_recovery.effects ~data_dir:dir ~chaindata:d ~store:s))))

let write_frame dir epoch raw =
  let log = K.Txlog.open_log (file dir "chaindata/txlog") in
  ignore (K.Txlog.append log ~epoch_id:epoch ~payload:raw);
  K.Txlog.fsync log;
  Unix.kill (Unix.getpid ()) Sys.sigkill

let pending_write ~dir ~rules ~cold ~prepare ~tx (head : H.t) (entry : K.Wal.entry) =
  let txfile = file dir (Printf.sprintf "chaindata/txlog/seg%06d.dat" (Option.get head.txlog_seg)) in
  let epochs = file dir "chaindata/epochlog/epochs.dat" and pending = file dir "finality/pending_finalized.json" in
  let kept = read txfile and rows = read epochs and signed = read pending and bytes = H.contents dir in
  let address add = db ~rules dir (fun d -> ignore (Lmdb.Txn.go Lmdb.Rw d.index.env (fun txn ->
    if add then Lmdb.Map.add d.index.addr_tx ~txn "later" entry.start_txid
    else try Lmdb.Map.remove d.index.addr_tx ~txn ~value:entry.start_txid "later" with Not_found -> ()))) in
  List.iter (fun (id, mark, wal, torn) ->
    prepare id;
    K.Epoch_commit_marker.write_marker dir entry.epoch_id mark;
    if wal then K.Wal.write dir entry;
    if mark = "chaindata_begin" then begin
      let exe = Unix.realpath Sys.executable_name in
      let raw = K.Transaction.hash tx ^ Yojson.Safe.to_string (K.Transaction.to_yojson tx) in
      let code = run (Lwt_process.exec ~timeout:15. (exe, [|exe; "--wal-frame"; dir; string_of_int entry.epoch_id; raw|])) in
      need "writer did not stop after the frame" (code = Unix.WSIGNALED Sys.sigkill
        && K.Txlog.read_location ~dir:(file dir "chaindata/txlog") ~seg_id:(Option.get head.txlog_seg)
          ~offset:(String.length kept) ~len:(String.length raw + 8) = (entry.epoch_id, raw)
        && db ~rules dir (fun d -> not (K.Chaindata_index.txid_loc_present d.index entry.start_txid)))
    end else if torn then Out_channel.with_open_gen [Open_binary; Open_wronly; Open_append] 0 txfile
      (fun ch -> output_string ch "\x40\x00"; flush ch; Unix.fsync (Unix.descr_of_out_channel ch));
    if mark = "wal_written" then begin
      let saved = read txfile in
      Fun.protect ~finally:(fun () -> K.Wal.write dir entry) (fun () ->
        List.iter (fun (wrong, why) ->
          K.Wal.write dir wrong;
          let code, error = cold "--resume-next" in
          need ("different WAL: " ^ error) (code = Unix.WEXITED 2 && String.ends_with ~suffix:why error
            && read txfile = saved && H.contents dir = bytes && K.Wal.read_pending dir = [wrong]))
          [{entry with tx_count = entry.tx_count + 1}, "unfinished WAL differs from prepare";
           {entry with irmin_parent = None}, "unfinished WAL parent differs"])
    end;
    if mark = "begin" then begin
      address true;
      Fun.protect ~finally:(fun () -> address false) (fun () ->
        let saved = read txfile and journal = K.Commit_journal.read_all dir in
        let code, error = cold "--resume-next" in
        need ("future address: " ^ error) (code = Unix.WEXITED 2
          && String.ends_with ~suffix:"journal trim has future address reference: later" error
          && read txfile = saved && K.Wal.read_pending dir = [entry] && H.contents dir = bytes
          && K.Commit_journal.read_all dir = journal
          && db ~rules dir (fun d -> Lmdb.Map.get d.index.addr_tx "later" = entry.start_txid)))
    end;
    let code, error = cold "--resume-next" in
    need (id ^ ": " ^ error) (code = Unix.WEXITED 0);
    need "unfinished write changed the retained state" (read txfile = kept && read epochs = rows && read pending = signed
      && H.contents dir = bytes && K.Epoch_commit_marker.read_marker dir = None && K.Wal.read_pending dir = []
      && List.exists (function K.Commit_journal.Abort a -> a.commit_id = id && a.reason = "recovery_to_head"
        && a.ts = head.ts | _ -> false) (K.Commit_journal.read_all dir));
    db ~rules dir (fun d -> need "unfinished write changed the cursor" (D.next_txid d = entry.start_txid)))
    ["suffix-only", "stage_batch_begin", false, true; "wal-only", "stage_batch_begin", true, false;
     "first-marker", "wal_written", true, true; "before-rows", "begin", true, true;
     "before-index", "chaindata_begin", true, false];
  Printf.printf "event = early_write height = %d stops = 5 frame_writer = killed cursor = %Ld\n%!"
    entry.epoch_id entry.start_txid

let indexed_write ~dir ~full ~rules ~cold ~restart ~write ~hash ~receipt (head : H.t) (entry : K.Wal.entry) =
  let at = entry.epoch_id and start = entry.start_txid in
  let txfile = file dir (Printf.sprintf "chaindata/txlog/seg%06d.dat" (Option.get head.txlog_seg))
  and epochs = file dir "chaindata/epochlog/epochs.dat" and body = file dir "finality/pending_finalized.json" in
  let kept = read txfile, read epochs, read body, H.contents dir in
  let index name = db ~rules dir (fun d -> D.get_meta d name)
  and put name raw = db ~rules dir (fun d -> K.Chaindata_index.set_meta_direct d.index name raw) in
  List.iter (fun (mark, stage) ->
    let id = "indexed-" ^ stage in
    write id;
    K.Epoch_commit_marker.write_marker dir at mark;
    let before = read txfile, read epochs, read body, H.contents dir in
    let undo = K.Aux_index.pending_key in
    let saved = Option.get (index undo) in
    let journal = K.Commit_journal.read_all dir in
    let intact ?(files = before) ?(cut = false) why wal bytes =
      let marker = K.Epoch_commit_marker.read_marker dir in
      let code, message = cold "--resume-next" in
      let checks = [
        "status", code = Unix.WEXITED 2;
        "reason", String.ends_with ~suffix:why message;
        "files", (read txfile, read epochs, read body, H.contents dir) = files;
        "wal", K.Wal.read_pending dir = [wal];
        "undo", index undo = Some bytes;
        "journal", K.Commit_journal.read_all dir = journal;
        "marker", K.Epoch_commit_marker.read_marker dir = marker;
        "index", db ~rules dir (fun d ->
          (if cut then K.Chaindata_index.txid_loc_present d.index start
            && K.Chaindata_index.get_tx_loc_raw d.index hash <> None
           else D.read_tx_hash_at_txid d start = Some (hash, at))
          && D.get_program_receipt_raw d ~tx_hash:hash = Some receipt);
      ] in
      need (why ^ ": " ^ message ^ " checks = " ^
        String.concat "," (List.filter_map (fun (name, ok) -> if ok then None else Some name) checks))
        (List.for_all snd checks) in
    let wrong = {entry with tx_count = entry.tx_count + 1} in
    K.Wal.write dir wrong;
    Fun.protect ~finally:(fun () -> K.Wal.write dir entry)
      (fun () -> intact "written epoch differs from WAL" wrong saved);
    let j = get (K.Aux_delta.decode saved) in
    let cells f = List.map (fun (r : K.Aux_delta.row) -> r.key, f r) j.rows in
    let other = get (K.Aux_delta.seal ~previous:j.previous ~target:{j.target with commit_id = id ^ "-other"}
      ~before:(cells (fun r -> r.prior)) ~after:(cells (fun r -> r.next))) |> K.Aux_delta.encode in
    put undo other;
    Fun.protect ~finally:(fun () -> put undo saved)
      (fun () -> intact "written index attempt differs" entry other);
    if mark = "chaindata_begin" then begin
      let row = db ~rules dir (fun d -> Option.get (K.Chaindata_index.get_epoch_raw d.index at)) in
      let set value = db ~rules dir (fun d -> ignore (Lmdb.Txn.go Lmdb.Rw d.index.env (fun txn ->
        let key = Int32.of_int at in
        match value with None -> Lmdb.Map.remove d.index.epoch_meta ~txn key
        | Some raw -> Lmdb.Map.set d.index.epoch_meta ~txn key raw))) in
      set None;
      Fun.protect ~finally:(fun () -> set (Some row)) (fun () ->
        intact "written epoch row differs" entry saved;
        need "recovery replaced the absent epoch row"
          (db ~rules dir (fun d -> K.Chaindata_index.get_epoch_raw d.index at = None)))
    end;
    K.Epoch_commit_marker.write_marker dir at "wal_written";
    Fun.protect ~finally:(fun () -> K.Epoch_commit_marker.write_marker dir at mark) (fun () ->
      let code, message = cold "--resume-next" in
      need ("index phase: " ^ message) (code = Unix.WEXITED 2 && String.ends_with ~suffix:"written index phase differs" message
        && (read txfile, read epochs, read body, H.contents dir) = before && index undo = Some saved
        && K.Wal.read_pending dir = [entry] && K.Commit_journal.read_all dir = journal));
    if full && mark = "chaindata_committed" then begin
      let raw, rows, signed, h = before in
      let changed = Bytes.of_string raw and off = K.Txlog.header_size + 8 in
      Bytes.set changed off (Char.chr (Char.code (Bytes.get changed off) lxor 1));
      let changed = Bytes.to_string changed in
      let save bytes = Out_channel.with_open_bin txfile (fun stream -> output_string stream bytes) in
      save changed;
      Fun.protect ~finally:(fun () -> save raw) (fun () ->
        intact ~files:(changed, rows, signed, h) "stopped transaction prefix digest differs" entry saved)
    end;
    begin
      db ~rules dir (fun d ->
        let range = if full then
          let stop = Option.get (K.Rule_graph.stopped_parent rules) in
          Some (get (K.Stopped_files.range (Option.get stop.files) stop.head d.epochlog d.txlog))
        else None in
        let tx = Option.map (fun r -> r.K.Stopped_files.tx, r.tx_prefix) range in
        let epoch = Option.map (fun r -> r.K.Stopped_files.epochs, r.epoch_prefix) range in
        K.Recovery_cut.start dir head entry (D.txlog_position d) (D.epochlog_offset d)
          (D.get_meta d K.Aux_index.pending_key);
        K.Txlog.truncate_to ?after:tx d.txlog ~seg_id:(Option.get head.txlog_seg) ~offset:(Option.get head.txlog_off);
        if stage <> "after_tx" then
          K.Epochlog.truncate_to ?after:epoch d.epochlog ~offset:(Option.get head.epochlog_off);
        if List.mem stage ["after_index"; "after_marker"; "after_wal"] then begin
          ignore (K.Chaindata_index.cleanup_after_epoch d.index
            ~metadata:["repaired_upto_epoch", string_of_int head.epoch_id;
              "next_txid", Int64.to_string start]
            ~head:(D.head_anchor head) ~max_epoch:head.epoch_id
            ~start_txid_inflight:start ~tx_count_inflight:entry.tx_count);
          D.reopen_cut d start
        end);
      if List.mem stage ["after_marker"; "after_wal"] then K.Epoch_commit_marker.clear_marker dir;
      if stage = "after_wal" then K.Wal.delete dir at;
      let cut = file dir "recovery_cut.json" in
      let partial_files = read txfile, read epochs, read body, H.contents dir in
      let refused why =
        let stored () =
          read txfile, read epochs, read body, H.contents dir, read cut,
          K.Wal.read_pending dir, K.Epoch_commit_marker.read_marker dir,
          K.Commit_journal.read_all dir, index undo,
          db ~rules dir (fun d ->
            D.next_txid d, K.Chaindata_index.get_epoch_raw d.index at,
            D.get_program_receipt_raw d ~tx_hash:hash) in
        let before = stored () in
        let code, message = cold "--resume-next" in
        need (why ^ ": " ^ message)
          (code = Unix.WEXITED 2 && String.ends_with ~suffix:why message && stored () = before) in
      if List.mem stage ["after_tx"; "after_epoch"] then begin
        K.Wal.write dir wrong;
        Fun.protect ~finally:(fun () -> K.Wal.write dir entry)
          (fun () -> intact ~files:partial_files ~cut:true "recovery cut plan differs" wrong saved);
        let raw = read cut in
        let changed = Bytes.of_string raw in
        let pos = Bytes.length changed - 3 in
        Bytes.set changed pos (Char.chr (Char.code (Bytes.get changed pos) lxor 1));
        let save bytes = Out_channel.with_open_bin cut (fun stream -> output_string stream bytes) in
        save (Bytes.to_string changed);
        Fun.protect ~finally:(fun () -> save raw) (fun () ->
          intact ~files:partial_files ~cut:true "recovery cut digest differs" entry saved)
      end;
      if stage = "after_tx" then begin
        put undo other;
        Fun.protect ~finally:(fun () -> put undo saved) (fun () ->
          intact ~files:partial_files ~cut:true "recovery cut index attempt differs" entry other)
      end;
      if stage = "after_index" then begin
        K.Wal.write dir wrong;
        Fun.protect ~finally:(fun () -> K.Wal.write dir entry)
          (fun () -> refused "recovery cut plan differs")
      end;
      if List.mem stage ["after_index"; "after_wal"] then begin
        let raw = read cut in
        let changed = Bytes.of_string raw in
        let pos = Bytes.length changed - 3 in
        Bytes.set changed pos (Char.chr (Char.code (Bytes.get changed pos) lxor 1));
        let save bytes = Out_channel.with_open_bin cut (fun stream -> output_string stream bytes) in
        save (Bytes.to_string changed);
        Fun.protect ~finally:(fun () -> save raw) (fun () ->
          refused "recovery cut digest differs")
      end
    end;
    restart id;
    need "cut changed the retained journals" ((read txfile, read epochs, read body, H.contents dir) = kept
      && index undo = None && K.Wal.read_pending dir = [] && K.Epoch_commit_marker.read_marker dir = None
      && K.Recovery_cut.read dir = None
      && db ~rules dir (fun d -> D.next_txid d = start && K.Chaindata_index.get_epoch_raw d.index at = None
        && D.get_program_receipt_raw d ~tx_hash:hash = None
        && K.Chaindata_index.get_tx_loc_raw d.index hash = None
        && not (K.Chaindata_index.txid_loc_present d.index start)));
    restart "reopen after index cut";
    Printf.printf "event = cut_restart full = %b height = %d stage = %s cursor = %Ld\n%!" full at stage start)
    ["chaindata_begin", "after_index";
     "chaindata_committed", "after_tx";
     "irmin_begin", "after_epoch";
     "chaindata_begin", "after_marker";
     "chaindata_begin", "after_wal"];
  Printf.printf "event = indexed_restart full = %b height = %d stops = 5 cursor = %Ld\n%!" full at start

let next_write ~dir ~full ~cold ~rules ~txs voters keys (head : H.t) first =
  let module J = N.Consensus_finality_journal in
  let at = head.epoch_id + 1 and start = Int64.succ head.txid_hi in
  let parent = Option.get head.irmin_commit and prior = C.{validator_set = voters; certificate = certificate_of_finalize first} in
  let build s = run (S.begin_epoch_batch s); run (S.set_meta s "last_epoch" (string_of_int at)) in
  let ledger = tree dir (fun s -> build s;
    let root = Option.get (run (S.get_batch_tree_hash s)) in S.abort_epoch_batch s; root) in
  let hashes = List.map K.Transaction.hash txs in
  let hi = Int64.add head.txid_hi (Int64.of_int (List.length txs)) in
  let hash, index = I.next_root_from_hashes ~prev:(Option.get head.epoch_index_root) ~epoch_id:at ~start_txid:start hashes in
  let root = I.folded_state_root ~ledger_state_root:ledger ~epoch_index_root:index in
  let height = Int64.of_int at in
  let tx_hashes = List.map Snapshot_votes.raw hashes in
  let signed = Snapshot_votes.sign ~tx_hashes ~txid_hi:hi voters height head.state_root root
    (Some prior) (List.filteri (fun i _ -> i < 5) keys) in
  J.promote_applied ~rules dir ~epoch:first.epoch_id ~state_root:first.header.proposed_state_root;
  ignore (J.stage ~rules dir ~chain_id:signed.chain_id ~validator_set:voters
    ~bundle:{tx_hashes; txs = List.map (fun tx -> K.Transaction.Exact tx) txs; receipts_json = []} signed);
  let prepare commit_id = K.Commit_journal.append dir (K.Commit_journal.Prepare {
    commit_id; prev_generation = head.generation; epoch_id = at; planned_txid_hi = hi;
    planned_state_root = root; ts = signed.header.ts}) in
  let restart why = let status, err = cold "--resume-next" in need (why ^ ": " ^ err) (status = Unix.WEXITED 0) in
  List.iter (fun (id, marked) ->
    if marked then K.Epoch_commit_marker.write_marker dir at "stage_batch_begin";
    prepare id;
    restart id;
    need "early restart advanced the signed parent" (H.of_json (H.contents dir) = head
      && K.Epoch_commit_marker.read_marker dir = None && List.exists (function K.Commit_journal.Abort a ->
        a.commit_id = id && a.reason = "recovery_to_head" && a.ts = head.ts | _ -> false) (K.Commit_journal.read_all dir)))
    ["prepare-next", false; "stage-next", true];
  let entry = K.Wal.{epoch_id = at; pre_state_root = H.ledger_state_root head; post_state_root = ledger;
    parent_commit = parent; start_txid = start; tx_count = List.length txs; finalized_by = signed.header.creator_addr;
    finalized_at = signed.header.ts; irmin_last_epoch_before = head.epoch_id; irmin_parent = Some parent} in
  (match txs with tx :: _ -> pending_write ~dir ~rules ~cold ~prepare ~tx head entry | [] -> ());
  let receipt = Yojson.Safe.to_string (`Assoc ["epoch", `Int at]) in
  let write id =
    prepare id;
    K.Wal.write dir entry;
    db ~rules dir (fun d -> D.begin_batch d;
      List.iter (fun (tx : K.Transaction.t) -> D.save_tx d ~epoch_id:at ~hash:(K.Transaction.hash tx)
        ~from_addr:tx.from ~to_addr:tx.to_ ~tx_json:(Yojson.Safe.to_string (K.Transaction.to_yojson tx))
        ~op_type:"standard" ~encrypted_data:"" ~message:"") txs;
      List.iter (fun tx_hash -> D.save_receipt_raw d ~tx_hash ~json:receipt) hashes;
      D.set_epoch d {K.Epochlog.empty_epoch_header with id = at; start_txid = start; tx_count = entry.tx_count; state_root = root;
        prev_state_root = head.state_root; finalized_at = signed.header.ts; finalized_by = entry.finalized_by; parent_commit = parent};
      D.set_epoch_index_commitment d ~epoch_id:at ~epoch_hash:hash ~root:index;
      D.commit_batch ~anchor:(Some (D.head_anchor head), K.Aux_delta.{epoch = at; root; commit_id = id}) d;
      D.fsync d) in
  (match hashes with [] -> () | h :: _ -> indexed_write ~dir ~full ~rules ~cold ~restart ~write ~hash:h ~receipt head entry);
  write "written-next";
  tree dir (fun s -> build s; run (S.commit_epoch_batch s "next"));
  K.Epoch_commit_marker.write_marker dir at "irmin_committed";
  if full then begin
    let path = file dir "chaindata/txlog/seg000000.dat" in
    let bytes = read path in
    let changed = Bytes.of_string bytes in
    Bytes.set changed K.Txlog.header_size (Char.chr (Char.code (Bytes.get changed K.Txlog.header_size) lxor 1));
    let write value = Out_channel.with_open_bin path (fun out -> output_string out value) in
    let old = H.contents dir and wal = K.Wal.read_pending dir in
    write (Bytes.to_string changed);
    Fun.protect ~finally:(fun () -> write bytes) (fun () ->
      let status, err = cold "--resume-next" in
      need ("changed archive: " ^ err) (status = Unix.WEXITED 2 && String.ends_with ~suffix:"prefix digest differs" err
        && H.contents dir = old && K.Wal.read_pending dir = wal))
  end;
  restart "restart after successor Irmin write";
  let next = H.of_json (H.contents dir) in
  need "recovered successor differs from certificate" (next.epoch_id = at && next.commit_id = "written-next"
    && next.state_root = F.hex signed.header.proposed_state_root && next.ledger_state_root = Some ledger
    && next.epoch_index_root = Some index && next.txid_hi = hi && K.Wal.read_pending dir = []
    && K.Epoch_commit_marker.read_marker dir = None);
  J.promote_applied ~rules dir ~epoch:height ~state_root:signed.header.proposed_state_root;
  restart "restart on published successor";
  need "cold successor HEAD differs" (H.of_json (H.contents dir) = next);
  db ~rules dir (fun d -> need "cold successor transaction cursor differs" (D.next_txid d = Int64.succ hi);
    List.iteri (fun i tx -> need "cold successor transaction differs"
      (D.read_tx_hash_at_txid d (Int64.add start (Int64.of_int i)) = Some (K.Transaction.hash tx, at))) txs);
  let encode = Octra_consensus.C_parent_commit.encode in
  let seal f = encode C.{validator_set = voters; certificate = certificate_of_finalize f} in
  (match J.read_committed_epoch_validated ~rules ~chain_id:signed.chain_id ~validator_set:voters ~epoch:height dir with
   | J.Valid row -> need "cold signed successor differs" (seal row.finalize = seal signed
       && Option.map encode row.finalize.parent_commit = Some (encode prior))
   | J.Invalid why -> failwith ("cold successor certificate: " ^ why)
   | J.Missing -> failwith "cold successor certificate missing");
  root

let check ?(wal = false) ~nonempty pack (sample : H.t) voters keys =
  Test_workspace.with_dir "opening-publish" (fun work ->
    let full = file work "full" and compact = file work "compact" in
    List.iter (fun dir -> Unix.mkdir dir 0o700) [full; compact];
    let before, parent = tree full (fun s ->
      run (S.set_meta s "last_epoch" "10");
      let parent = Option.get (run (S.get_commit_hash s)) in
      ignore (get (run (S.create_compact_store s ~expected_commit:parent ~target:(file compact "irmin_store"))));
      Option.get (run (S.get_head_hash s)), parent) in
    let head = db full (fun d ->
      D.begin_batch d;
      let row = K.Epochlog.empty_epoch_header in
      List.iter (fun i -> D.set_epoch d {row with id = i; state_root = before}) [1; 1];
      D.save_tx d ~hash:(sha "retained payment") ~epoch_id:10 ~from_addr:"payer" ~to_addr:"owner"
        ~tx_json:(if wal then {|{"from":"payer","to_":"owner"}|} else "{}") ~op_type:"standard" ~encrypted_data:"" ~message:"";
      D.set_epoch d {row with id = 10; state_root = before; finalized_at = 10.; start_txid = 0L; tx_count = 1};
      D.commit_batch d; D.fsync d;
      let seg, off = D.txlog_position d in
      {sample with epoch_id = 10; generation = 10; state_root = before; ledger_state_root = Some before;
        irmin_commit = Some parent; txid_hi = 0L; ts = 10.; txlog_seg = Some seg; txlog_off = Some off;
        epochlog_off = Some (D.epochlog_offset d); epoch_index_hash = None; epoch_index_root = None; quorum_cert_hash = None}) in
    List.iter (fun dir -> H.atomic_write dir head) [full; compact];
    let sum name = sha (read (file full name)) in
    let epochs = "chaindata/epochlog/epochs.dat" and segment = "chaindata/txlog/seg000000.dat" and index = "chaindata/index/data.mdb" in
    let inventory = List.map (fun name -> sum name ^ "  ./" ^ name ^ "\n") ["HEAD.json"; epochs; segment; index] |> String.concat "" in
    Out_channel.with_open_bin (file full "opening_inventory.sha256") (fun out -> output_string out inventory);
    let prefix = `Assoc ["inventory", `String (sha inventory); "epochs", `String (sum epochs); "index", `String (sum index);
      "segments", `List [`String (sum segment)]] in
    let raw = Yojson.Safe.to_string (`Assoc (("archive_prefix", prefix) :: Yojson.Safe.Util.to_assoc (Yojson.Safe.from_string (pack head)))) in
    let pin = sha raw and predecessor = `Stopped (F.hex (Octra_consensus.C_config.validator_set_hash voters)) in
    let trust, _ = get (N.Opening_release.sealed ~predecessor ~sha256:pin ~head:(H.contents full) raw) in
    let rules = Option.get trust.rules in
    let stop = Option.get (K.Rule_graph.stopped_parent rules) in
    db ~rules compact (fun d -> K.Chaindata_index.set_meta_many_direct d.index (K.Stopped_cursor.entries pin 1L));
    let module T = K.Transaction in
    let (member : C.validator_info), secret = List.hd keys and (peer : C.validator_info), _ = List.nth keys 1 in
    let scope = get (K.Tx_signature.assigned (Some rules) ~chain_id:trust.chain ~epoch:11L) in
    let payment ?(nonce = 1) ?(timestamp = 10.5) ?(scope = scope) value =
      let tx = K.Tx_signature.sign scope T.{from = member.address; to_ = peer.address; amount = Z.of_int value;
        nonce; ou = Z.of_int 1000; timestamp; signature = ""; public_key = Some (Base64.encode_exn member.pubkey);
        message = None; op_type = Standard; encrypted_data = None} (Base64.encode_exn secret) in
      get (K.Tx_signature.check scope tx); tx in
    let txs = if nonempty then [payment 1] else [] in
    let ids txs = List.map (fun tx -> Snapshot_votes.raw (T.hash tx)) txs in
    let count = List.length txs and hi = Int64.of_int (List.length txs) in
    let items = List.mapi (fun i tx -> I.item ~txid:(Int64.of_int (i + 1)) ~hash:(T.hash tx)) txs in
    let epoch_hash, index_root = I.next_root ~prev:I.genesis_root ~epoch_id:11 items in
    let stage dir root txs =
      let tx_hashes = ids txs in
      let f = Snapshot_votes.sign ~tx_hashes ~txid_hi:hi voters 11L (F.hex stop.previous) root None
        (List.filteri (fun i _ -> i < 5) keys) in
      ignore (N.Consensus_finality_journal.stage ~rules dir ~chain_id:trust.chain ~validator_set:voters
        ~bundle:{tx_hashes; txs = List.map (fun tx -> T.Exact tx) txs; receipts_json = []} f); f in
    let inherited = read (file full epochs), read (file full segment) in
    let follow dir =
      let ledger = tree dir (fun s ->
        need "cold parent commit differs" (run (S.get_commit_hash s) = Some parent);
        run (S.begin_epoch_batch s); run (S.set_meta s "last_epoch" "11");
        let root = Option.get (run (S.get_batch_tree_hash s)) in
        S.abort_epoch_batch s; root) in
      let root = I.folded_state_root ~ledger_state_root:ledger ~epoch_index_root:index_root in
      let final = stage dir root txs in
      Out_channel.with_open_bin (file dir "opening.json") (fun out -> output_string out raw);
      let exe = Unix.realpath Sys.executable_name in
      let cold mode = run (Lwt_process.with_process_full ~timeout:20.
        (exe, [|exe; mode; dir; pin; F.hex (Octra_consensus.C_config.validator_set_hash voters)|]) (fun p ->
        let open Lwt.Syntax in
        let* _, err = Lwt.both (Lwt_io.read p#stdout) (Lwt_io.read p#stderr) in
        let+ status = p#status in status, String.trim err)) in
      let pending = file dir "finality/pending_finalized.json" in
      let signed = read pending and old = H.contents dir in
      let rejected why =
        let status, err = cold "--signed-parent" in
        need ("signed parent refusal: " ^ err) (status = Unix.WEXITED 2 && String.ends_with ~suffix:why err);
        need "refused parent advanced" (read pending = signed && H.contents dir = old) in
      if dir = full then begin
        let path = file dir segment and saved = read (file dir segment) in
        let put bytes = Out_channel.with_open_bin path (fun out -> output_string out bytes) in
        let different = Bytes.of_string saved in
        Bytes.set different (Bytes.length different - 1) (Char.chr (Char.code (Bytes.get different (Bytes.length different - 1)) lxor 1));
        put (Bytes.to_string different);
        Fun.protect ~finally:(fun () -> put saved) (fun () -> rejected "epoch transaction boundary cannot be read: Failure(\"txlog: checksum mismatch\")")
      end else begin
        let put digest = db ~rules dir (fun d -> K.Chaindata_index.set_meta_direct d.index K.Stopped_cursor.key digest) in
        put (sha "different opening");
        Fun.protect ~finally:(fun () -> put pin) (fun () -> rejected "received history origin differs")
      end;
      let journal = K.Commit_journal.path dir in
      need "new test parent already has an attempt" (not (Sys.file_exists journal));
      K.Commit_journal.append dir (K.Commit_journal.Prepare {commit_id = "unfinished"; prev_generation = 10;
        epoch_id = 11; planned_txid_hi = 0L; planned_state_root = root; ts = final.header.ts});
      Fun.protect ~finally:(fun () -> Unix.unlink journal) (fun () -> rejected
        (if dir = full then "opening restart has an unfinished attempt" else "received journal contains commit work"));
      let seg_id, offset = db ~rules dir (fun d ->
        let pos = D.txlog_position d in
        ignore (K.Txlog.append d.txlog ~epoch_id:11 ~payload:(sha "unindexed" ^ "{}")); pos) in
      Fun.protect ~finally:(fun () -> db ~rules dir (fun d -> K.Txlog.truncate_to d.txlog ~seg_id ~offset))
        (fun () -> rejected (if dir = full then "signed opening parent differs" else "stopped suffix is not empty"));
      let status, err = cold "--signed-parent" in
      need ("signed parent: " ^ err) (status = Unix.WEXITED 0);
      need "clean restart changed signed work" (read pending = signed && H.contents dir = old
        && K.Wal.read_pending dir = [] && K.Epoch_commit_marker.read_marker dir = None);
      let write commit_id = db ~rules dir (fun d ->
        D.begin_batch d;
        List.iter (fun (tx : T.t) -> D.save_tx d ~hash:(T.hash tx) ~epoch_id:11 ~from_addr:tx.from ~to_addr:tx.to_
          ~tx_json:(Yojson.Safe.to_string (T.to_yojson tx)) ~op_type:"standard" ~encrypted_data:"" ~message:"") txs;
        D.set_epoch d {K.Epochlog.empty_epoch_header with id = 11; start_txid = 1L; tx_count = count;
          state_root = root; prev_state_root = before; finalized_at = final.header.ts; parent_commit = parent};
        D.set_epoch_index_commitment d ~epoch_id:11 ~epoch_hash ~root:index_root;
        let target = K.Aux_delta.{epoch = 11; root; commit_id} in
        D.commit_batch ~anchor:(Some (D.head_anchor head), target) d; D.fsync d);
      K.Commit_journal.append dir (K.Commit_journal.Prepare {commit_id; prev_generation = 10;
        epoch_id = 11; planned_txid_hi = hi; planned_state_root = root; ts = final.header.ts});
      K.Wal.write dir K.Wal.{epoch_id = 11; pre_state_root = before; post_state_root = ledger; parent_commit = parent;
        start_txid = 1L; tx_count = count; finalized_by = final.header.creator_addr; finalized_at = final.header.ts;
        irmin_last_epoch_before = 10; irmin_parent = Some parent} in
      let kept = read (file dir epochs), read (file dir segment) in
      write "interrupted";
      K.Epoch_commit_marker.write_marker dir 11 (if nonempty then "chaindata_committed" else "irmin_begin");
      let staged () = read (file dir epochs), read (file dir segment), H.contents dir, K.Wal.read_pending dir,
        K.Commit_journal.read_all dir, K.Epoch_commit_marker.read_marker dir in
      let durable = staged () in
      let refuses why =
        let status, err = cold "--rewind" in
        need ("staged refusal: " ^ err) (status = Unix.WEXITED 2 && String.ends_with ~suffix:why err);
        need "refused rollback changed durable work" (staged () = durable) in
      if nonempty then begin
        let other = file dir "staged-other" in
        Unix.mkdir other 0o700;
        ignore (stage other root [payment 2]);
        let put value = Out_channel.with_open_bin pending (fun out -> output_string out value) in
        put (read (file other "finality/pending_finalized.json"));
        Fun.protect ~finally:(fun () -> put signed) (fun () -> refuses "opening restart transaction order differs")
      end;
      let aux = K.Aux_index.pending_key in
      let saved_aux = db ~rules dir (fun d -> Option.get (D.get_meta d aux)) in
      let set_aux value = db ~rules dir (fun d -> ignore (Lmdb.Txn.go Lmdb.Rw d.index.env (fun txn ->
        match value with Some raw -> Lmdb.Map.set d.index.meta ~txn aux raw | None -> Lmdb.Map.remove d.index.meta ~txn aux))) in
      set_aux None;
      Fun.protect ~finally:(fun () -> set_aux (Some saved_aux)) (fun () -> refuses "opening cut auxiliary record differs");
      if nonempty then begin
        let module A = K.Aux_delta in
        let j = get (A.decode saved_aux) in
        let before = List.map (fun (r : A.row) -> r.key,
          if r.key = A.Metadata "next_txid" then A.Value (Some "0") else r.prior) j.rows in
        let after = List.map (fun (r : A.row) -> r.key, r.next) j.rows in
        let other = get (A.seal ~previous:j.previous ~target:j.target ~before ~after) in
        set_aux (Some (A.encode other));
        Fun.protect ~finally:(fun () -> set_aux (Some saved_aux)) (fun () -> refuses "opening cut prior cursor differs");
        let key = A.Receipt "late" in
        let before = (key, A.Value (Some "{\"epoch\":11}")) :: List.map (fun (r : A.row) -> r.key, r.prior) j.rows in
        let other = get (A.seal ~previous:j.previous ~target:j.target ~before ~after:((key, A.Value None) :: after)) in
        set_aux (Some (A.encode other));
        Fun.protect ~finally:(fun () -> set_aux (Some saved_aux)) (fun () -> refuses "auxiliary receipt exceeds HEAD key = late epoch = 11 head = 10")
      end;
      let status, err = cold "--rewind" in
      need ("staged rollback: " ^ err) (status = Unix.WEXITED 0);
      need "rollback changed the parent or signed body" (H.contents dir = old && read pending = signed
        && kept = (read (file dir epochs), read (file dir segment)) && K.Wal.read_pending dir = []
        && K.Epoch_commit_marker.read_marker dir = None);
      tree dir (fun s -> need "rollback changed durable tree" (run (S.get_commit_hash s) = Some parent));
      db ~rules dir (fun d -> need "rollback retained successor index" (D.next_txid d = 1L
        && K.Chaindata_index.get_epoch d.index 11 = None && D.get_epoch_index_commitment d 11 = (None, None)
        && not (K.Chaindata_index.txid_loc_present d.index 1L)));
      let status, err = cold "--signed-parent" in
      need ("cold signed parent after rollback: " ^ err) (status = Unix.WEXITED 0);
      write "opening-publish";
      tree dir (fun s -> run (S.begin_epoch_batch s); run (S.set_meta s "last_epoch" "11");
        run (S.commit_epoch_batch s "first"); need "committed tree differs from preview" (run (S.get_head_hash s) = Some ledger));
      K.Epoch_commit_marker.write_marker dir 11 "irmin_committed";
      let before = H.contents dir, K.Wal.read_pending dir, K.Epoch_commit_marker.read_marker dir in
      let child expected =
        let code, error = cold "--publish" in
        match expected with
        | None -> need ("publication failed: " ^ error) (code = Unix.WEXITED 0)
        | Some why ->
          need ("unexpected publication refusal: " ^ error) (code = Unix.WEXITED 2 && String.ends_with ~suffix:why error);
          need "refusal changed the commit position"
            ((H.contents dir, K.Wal.read_pending dir, K.Epoch_commit_marker.read_marker dir) = before) in
      Unix.rename pending (pending ^ ".saved");
      Fun.protect ~finally:(fun () -> Unix.rename (pending ^ ".saved") pending)
        (fun () -> child (Some "opening successor certificate missing"));
      let saved = read pending in
      let different = file dir "other" in
      Unix.mkdir different 0o700;
      ignore (stage different (sha "another ledger") txs);
      let put raw = Out_channel.with_open_bin pending (fun out -> output_string out raw) in
      put (read (file different "finality/pending_finalized.json"));
      Fun.protect ~finally:(fun () -> put saved) (fun () -> child (Some (if dir = full
        then "opening restart signed state differs" else "opening restart received frame differs")));
      if nonempty then begin
        let changed = file dir "changed" in
        Unix.mkdir changed 0o700;
        ignore (stage changed root [payment 2]);
        put (read (file changed "finality/pending_finalized.json"));
        Fun.protect ~finally:(fun () -> put saved) (fun () -> child (Some "opening restart transaction order differs"))
      end;
      if dir = full then begin
        let path = file dir epochs in
        let bytes = read path in
        let buf = Bytes.of_string bytes and at = K.Epochlog.header_size in
        let len = Int32.to_int (Bytes.get_int32_le buf at) - 4 in
        need "missing first legacy row" (Bytes.sub_string buf (at + 4) 8 = "{\"id\":1,");
        Bytes.set buf (at + 10) '2';
        let sum = Digestif.SHA256.(to_raw_string (digest_string (Bytes.sub_string buf (at + 4) len))) in
        Bytes.blit_string sum 0 buf (at + 4 + len) 4;
        let put raw = Out_channel.with_open_bin path (fun out -> output_string out raw) in
        put (Bytes.to_string buf);
        Fun.protect ~finally:(fun () -> put bytes) (fun () -> child (Some "stopped epoch prefix digest differs"))
      end else begin
        let mark value = db ~rules dir (fun d -> K.Chaindata_index.set_meta_many_direct d.index [K.Stopped_cursor.key, value]) in
        mark (sha "another packet");
        Fun.protect ~finally:(fun () -> mark pin) (fun () -> child (Some "received history origin differs"))
      end;
      child None;
      let after = H.of_json (H.contents dir) in
      need "recovered successor differs from the signed ledger" (after.epoch_id = 11 && after.state_root = root
        && after.ledger_state_root = Some ledger && after.epoch_index_root = Some index_root && after.txid_hi = hi
        && K.Wal.read_pending dir = [] && K.Epoch_commit_marker.read_marker dir = None);
      db ~rules dir (fun d ->
        need "recovered physical cursor differs" (D.next_txid d = Int64.succ hi
          && D.txlog_position d = (Option.get after.txlog_seg, Option.get after.txlog_off));
        List.iteri (fun i tx -> need "recovered transaction differs" (D.read_tx_hash_at_txid d (Int64.of_int (i + 1))
          = Some (T.hash tx, 11))) txs);
      tree dir (fun s -> need "reopened ledger differs" (run (S.get_head_hash s) = Some ledger));
      let next = if not wal then [] else
        let scope = get (K.Tx_signature.assigned (Some rules) ~chain_id:trust.chain ~epoch:12L) in
        [payment ~nonce:(count + 1) ~timestamp:11.5 ~scope 2] in
      ledger, root, final, next_write ~dir ~full:(dir = full) ~cold ~rules ~txs:next voters keys after final in
    let attempt path = try Ok (follow path) with exn -> Error (Printexc.to_string exn) in
    let archived = attempt full in
    let received = attempt compact in
    let describe = function Ok _ -> "ok" | Error why -> why in
    need ("opening publication: archive = " ^ describe archived ^ "; received = " ^ describe received)
      (Result.is_ok archived && Result.is_ok received);
    let archived = Result.get_ok archived and received = Result.get_ok received in
    need "received and archive recovered different certificates" (archived = received);
    let old_epochs, old_segment = inherited in
    need "recovery changed inherited bytes" (String.starts_with ~prefix:old_epochs (read (file full epochs))
      && (if nonempty then String.starts_with ~prefix:old_segment (read (file full segment)) else read (file full segment) = old_segment));
    Printf.printf "event = opening_publish archived = 1 received = 1 height = 11 signers = 5 transfers = %d root = %s\n%!"
      count (let _, root, _, _ = archived in root);
    Printf.printf "event = successor_recovery height = 12 votes = 5 root = %s\n%!" (let _, _, _, root = archived in root))