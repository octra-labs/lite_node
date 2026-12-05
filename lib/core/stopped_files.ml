(* SPDX-License-Identifier: BSD-3-Clause *)
(* Copyright (c) 2023-2026 Octra Labs <dev@octra.org> *)

module Hash = Digestif.SHA256
module Stat = Unix.LargeFile

type t = {inventory : string; epochs : string; index : string; segments : string list}

type stamp = int * int * Unix.file_kind * int64 * float * float
type proof = {root : int * int; head : string; files : (string * stamp) list}

let require reason condition = if not condition then failwith reason

let digest = function
  | `String value when String.length value = 64 && String.for_all (function
      | '0' .. '9' | 'a' .. 'f' -> true | _ -> false) value -> value
  | _ -> failwith "invalid stopped file digest"

let read ~last = function
  | `Assoc rows ->
    require "stopped file fields differ"
      (List.sort String.compare (List.map fst rows) = ["epochs"; "index"; "inventory"; "segments"]);
    let segments = match List.assoc "segments" rows with
      | `List entries when last >= 0 && List.length entries - 1 = last -> List.map digest entries
      | _ -> failwith "stopped segment count differs" in
    {inventory = digest (List.assoc "inventory" rows); epochs = digest (List.assoc "epochs" rows);
     index = digest (List.assoc "index" rows); segments}
  | _ -> failwith "invalid stopped file record"

let identity stat =
  stat.Stat.st_dev, stat.st_ino, stat.st_kind, stat.st_size, stat.st_mtime, stat.st_ctime

let epoch_prefix fd ~end_at entry =
  if end_at < Epochlog.header_size then Error "stopped epoch prefix cursor differs"
  else Disk_read.Prefix.check (Bytes.create (min end_at (1024 * 1024))) fd ~end_at ~expected:entry.epochs ~label:"epoch"

let check_epoch fd ~end_at entry = Result.map ignore (epoch_prefix fd ~end_at entry)

type range = {head : Head_record.t; epochs : int; tx : int * int; epoch_prefix : Disk_read.Prefix.t; tx_prefix : Disk_read.Prefix.t}

let range entry head epochlog txlog =
  let ( let* ) = Result.bind in
  match head.Head_record.epochlog_off, head.txlog_seg, head.txlog_off with
  | Some epochs, Some last, Some limit when List.length entry.segments - 1 = last
    && limit >= Txlog.header_size && (last, limit) <= Txlog.current_position txlog
    && head.epoch_id >= 0 && head.epoch_id < max_int && head.txid_hi >= -1L && head.txid_hi < Int64.max_int
    && head.epoch_index_root = None && head.epoch_index_hash = None && Head_record.ledger_state_root head = head.state_root ->
    let* epoch_prefix = epoch_prefix epochlog.Epochlog.fd ~end_at:epochs entry in
    let buffer = Bytes.create (1024 * 1024) in
    let rec segments i = function
      | [] -> Error "no stopped segments"
      | expected :: rest ->
        let path = Txlog.seg_path txlog.dir i in
        let before = identity (Stat.lstat path) in
        let fd = Unix.openfile path [Unix.O_RDONLY; Unix.O_NONBLOCK; Unix.O_CLOEXEC] 0 in
        let* tx_prefix = Fun.protect ~finally:(fun () -> Unix.close fd) (fun () ->
          let stat = Stat.fstat fd in
          if identity stat <> before || stat.st_kind <> Unix.S_REG || stat.st_size > Int64.of_int max_int
            || stat.st_size < Int64.of_int Txlog.header_size then Error "stopped segment identity differs"
          else
            let end_at = if i = last then limit else Int64.to_int stat.st_size in
            let* proof = Disk_read.Prefix.check buffer fd ~end_at ~expected ~label:"transaction" in
            if identity (Stat.lstat path) = before then Ok proof else Error "stopped segment changed") in
        if rest = [] then Ok {head; epochs; tx = last, limit; epoch_prefix; tx_prefix} else segments (i + 1) rest in
    segments 0 entry.segments
  | _ -> Error "stopped archive journal positions differ"

let bytes buffer ?size ?readback path expected =
  let before = Stat.lstat path in
  require "stopped path is not a regular file" (before.st_kind = Unix.S_REG);
  require "stopped file cursor differs" (Option.fold ~none:true ~some:((=) before.st_size) size);
  let stream = open_in_bin path in
  Fun.protect ~finally:(fun () -> close_in_noerr stream) (fun () ->
    let opened () = identity (Stat.fstat (Unix.descr_of_in_channel stream)) in
    require "stopped file changed" (identity before = opened ());
    let rec loop ctx =
      match input stream buffer 0 (Bytes.length buffer) with
      | 0 -> Hash.(to_hex (get ctx))
      | len -> loop (Hash.feed_bytes ctx ~len buffer) in
    let actual = loop Hash.empty in
    if actual <> expected then failwith ("stopped file digest differs: " ^ Filename.basename path);
    Option.iter (fun read -> seek_in stream 0; read stream) readback;
    require "stopped file changed" (identity before = opened () && opened () = identity (Stat.lstat path));
    path, identity before)

let unchanged = List.for_all (fun (path, stamp) -> identity (Stat.lstat path) = stamp)

let inventory expected stream =
  let listed = Hashtbl.of_seq (List.to_seq expected) in
  let need = Hashtbl.copy listed in
  let rec rows () = match input_line stream with
    | line ->
      require "invalid stopped inventory row" (String.length line > 68 && String.sub line 64 4 = "  ./");
      let path = String.sub line 68 (String.length line - 68) in
      (match Hashtbl.find_opt need path with
       | Some hash ->
         require "stopped inventory hash differs" (String.sub line 0 64 = hash);
         Hashtbl.remove need path
       | None -> require "unexpected stopped inventory path"
         (not (Hashtbl.mem listed path || String.starts_with ~prefix:"chaindata/txlog/" path)));
      rows ()
    | exception End_of_file -> require "stopped inventory files missing" (Hashtbl.length need = 0) in
  rows ()

let verify ~dir ~head_hash ~epoch_end ~tx_end entry =
  let file = Filename.concat in
  let chain = file dir "chaindata" in
  let journal = file chain "epochlog" and index = file chain "index" and tx = file chain "txlog" in
  let roots = [dir; chain; journal; index; tx] in
  let directory path =
    let stat = Stat.lstat path in
    require "stopped path is not a directory" (stat.st_kind = Unix.S_DIR);
    stat.st_dev, stat.st_ino in
  let identities = List.map directory roots in
  let paths = List.mapi (fun i hash -> Printf.sprintf "seg%06d.dat" i, hash) entry.segments in
  let names () = Array.to_list (Sys.readdir tx) |> List.sort String.compare in
  let expected = List.sort String.compare (List.map fst paths) in
  require "stopped segment names differ" (names () = expected);
  let buffer = Bytes.create (1024 * 1024) in
  let rows = ["HEAD.json", head_hash; "chaindata/epochlog/epochs.dat", entry.epochs;
    "chaindata/index/data.mdb", entry.index] @ List.map (fun (name, hash) -> "chaindata/txlog/" ^ name, hash) paths in
  let manifest = bytes buffer ~readback:(inventory rows) (file dir "opening_inventory.sha256") entry.inventory in
  let head = bytes buffer (file dir "HEAD.json") head_hash in
  let epochs = bytes buffer ~size:epoch_end (file journal "epochs.dat") entry.epochs in
  let rec segments previous = function
    | [] -> failwith "no stopped segments"
    | [name, hash] -> bytes buffer ~size:tx_end (file tx name) hash :: previous
    | (name, hash) :: rest -> segments (bytes buffer (file tx name) hash :: previous) rest in
  let logs = segments [manifest; head; epochs] paths in
  let files = bytes buffer (file index "data.mdb") entry.index :: logs in
  require "stopped file changed" (unchanged files);
  require "stopped directories changed" (identities = List.map directory roots && names () = expected);
  {root = List.hd identities; head = head_hash; files}

let matches proof ~dir ~head =
  let stat = Stat.lstat dir in
  stat.st_kind = Unix.S_DIR && (stat.st_dev, stat.st_ino) = proof.root
  && Hash.(to_hex (digest_string head)) = proof.head && unchanged proof.files