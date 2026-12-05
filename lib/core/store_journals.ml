(* SPDX-License-Identifier: BSD-3-Clause *)
(* Copyright (c) 2023-2026 Octra Labs <dev@octra.org> *)

let file path read =
  let fd = Unix.openfile path [Unix.O_RDONLY; Unix.O_CLOEXEC; Unix.O_NONBLOCK] 0 in
  Fun.protect ~finally:(fun () -> Unix.close fd) (fun () ->
    let stat = Unix.fstat fd in
    if stat.st_kind <> Unix.S_REG then invalid_arg "not a regular file";
    read fd stat.st_size)

exception Unframed of int

let frames fd size ~start ~valid visit =
  let prefix = Bytes.create 4 in
  let rec loop offset =
    if offset <> size then begin
      if size - offset < 4 || not (Disk_read.exact fd offset prefix 0 4) then
        raise (Unframed (size - offset));
      let length = Txlog.read_u32_le prefix 0 in
      if not (valid ~remaining:(size - offset - 4) length) then
        raise (Unframed (size - offset));
      visit offset length;
      loop (offset + 4 + length)
    end in
  loop start

let epochs dir head origin note =
  file (Filename.concat dir "epochlog/epochs.dat") (fun fd size ->
    Epochlog.validate_file_header fd;
    let seen = Hashtbl.create 1024 in
    let high = ref origin in
    frames fd size ~start:Epochlog.header_size ~valid:Epochlog.record_length_valid (fun off len ->
      let bytes = Bytes.create len in
      if not (Disk_read.exact fd (off + 4) bytes 0 len) then invalid_arg "epoch frame missing";
      let body = Bytes.sub_string bytes 0 (len - 4) in
      if Epochlog.checksum body <> Bytes.sub_string bytes (len - 4) 4 then note "epoch_record"
      else match Epochlog.epoch_of_json body with
        | None -> note "epoch_record"
        | Some epoch when epoch.id < 0 -> note "epoch_record"
        | Some epoch when Hashtbl.mem seen epoch.id -> note "epoch_duplicate"
        | Some epoch ->
          Hashtbl.add seen epoch.id ();
          if Option.fold ~none:false ~some:(fun h -> epoch.id > h.Head_manifest.epoch_id) head then
            note "epoch_after_head";
          match !high with
          | Some prev when epoch.id <= prev -> note "epoch_order"
          | prev ->
            if Option.fold ~none:false ~some:(fun p ->
              epoch.id - 1 > p && not (p = -1 && epoch.id = 1)) prev then note "epoch_gap";
            high := Some epoch.id);
    match head, !high with
    | Some h, Some last when last < h.epoch_id -> note "epoch_short"
    | _ -> ())

let segment dir id index note =
  file (Txlog.seg_path dir id) (fun fd size ->
    if Txlog.validate_header fd <> id then invalid_arg "segment identity differs";
    frames fd size ~start:Txlog.header_size ~valid:Txlog.record_length_valid (fun offset len ->
      match Txlog.read_scan_record fd ~segment:id ~offset ~size ~check_checksum:true with
      | Error _ -> note "tx_frame"
      | Ok record ->
        match Committed_history.record_hash record.payload with
        | Error _ -> note "tx_frame"
        | Ok hash -> Option.iter (fun db ->
          let loc = Chaindata_index.read_tx_loc db hash in
          if loc <> Some (id, offset, len, record.epoch) then note "tx_hash_index") index))

let transactions dir index note protect =
  let dir = Filename.concat dir "txlog" in
  let ids = Sys.readdir dir |> Array.to_list |> List.filter_map (fun name ->
    match Txlog.parse_segment_id name with
    | Some id when Filename.basename (Txlog.seg_path dir id) = name -> Some id
    | _ -> if Txlog.looks_like_segment_filename name then note "tx_segment_name"; None)
    |> List.sort Int.compare in
  if ids = [] then note "tx_segments_unread";
  ignore (List.fold_left (fun next id ->
    if id <> next then note "tx_segment_gap";
    protect "tx_segment_unread" (fun () -> segment dir id index note);
    id + 1) 0 ids)

let txids map head note =
  let next = ref 0L in
  let item (id, raw) =
    if id < 0L || id = Int64.max_int then note "txid_invalid"
    else begin
      if id > !next then note "txid_gap";
      next := Int64.succ id;
      if String.length raw <> 16 then note "txid_location"
      else
        let seg, off, len = Chaindata_index.decode_txid_loc raw in
        if seg < 0 || off < Txlog.header_size || len < 8 || len > Txlog.max_record_len then
          note "txid_location"
    end in
  Lmdb.Cursor.go Lmdb.Ro map (fun cursor ->
    let rec walk = function
      | None -> ()
      | Some row -> item row; walk (try Some (Lmdb.Cursor.next cursor) with Not_found -> None) in
    walk (try Some (Lmdb.Cursor.first cursor) with Not_found -> None));
  Option.iter (fun head ->
    let high = head.Head_manifest.txid_hi in
    if high < -1L || high = Int64.max_int then note "txid_limit"
    else if !next < Int64.succ high then note "txid_gap"
    else if !next > Int64.succ high then note "txid_after_head") head

type event = Send of int | Claim of int * int * int

let reference dir index hash event =
  match Chaindata_index.read_tx_loc index hash with
  | None -> false
  | Some (seg_id, offset, len, height) ->
    let at, bytes = Txlog.read_location ~dir:(Filename.concat dir "txlog") ~seg_id ~offset ~len in
    at = height && Committed_history.record_hash bytes = Ok hash
    && (let json = Json_tree.read (String.sub bytes 64 (String.length bytes - 64)) in
      let open Yojson.Safe.Util in
      match event, member "op_type" json with
      | Send epoch, `String "stealth" -> at = epoch
      | Claim (id, first, last), `String "claim" ->
        at >= first && at <= last
        && member "output_id" (Json_tree.read (to_string (member "encrypted_data" json))) = `Int id
      | _ -> false)