(* SPDX-License-Identifier: BSD-3-Clause *)
(* Copyright (c) 2023-2026 Octra Labs <dev@octra.org> *)

module Head = Octra_core.Head_manifest
module Irmin = Octra_core.Store_irmin
module Image = Octra_core.Ledger_image
module Migration = Octra_core.Pvac_migration_check
module Roots = Root_win
module Txlog = Octra_core.Txlog
module Epochlog = Octra_core.Epochlog

open Lwt.Infix

type opening = Octra_core.Rule_graph.t * Octra_core.Rule_graph.activation * Sync_anchor.t *
  (int64 -> (Octra_consensus.C_types.parent_commit, string) result)

type source = {
  data_dir : string;
  head : Head.t;
  store : Irmin.t;
  roots : Octra_consensus.C_types.finalize list;
}

type report = {
  epoch : int;
  state_root : string;
  ledger_root : string;
  irmin_commit : string;
  files : int;
  bytes : int64;
}

type point = {
  commit : string;
}

let point head =
  match head.Head.irmin_commit with
  | Some commit when commit <> "" -> Ok { commit }
  | _ -> Error "state sync head commit is missing"

let reference_head head =
  Head.{
    head with
    irmin_commit = None;
    txlog_seg = Some 0;
    txlog_off = Some Txlog.header_size;
    epochlog_off = Some Epochlog.header_size;
  }

let rec mkdir_p path =
  if path = "" || path = "." || Sys.file_exists path then ()
  else begin
    mkdir_p (Filename.dirname path);
    Unix.mkdir path 0o750
  end

let rec write_all descriptor bytes offset length =
  if length > 0 then
    let count = Unix.write descriptor bytes offset length in
    if count = 0 then failwith "state sync write returned zero"
    else write_all descriptor bytes (offset + count) (length - count)

let write_file path body =
  mkdir_p (Filename.dirname path);
  let descriptor =
    Unix.openfile path [Unix.O_WRONLY; Unix.O_CREAT; Unix.O_EXCL] 0o640
  in
  Fun.protect
    ~finally:(fun () -> Unix.close descriptor)
    (fun () ->
      let bytes = Bytes.of_string body in
      write_all descriptor bytes 0 (Bytes.length bytes);
      Unix.fsync descriptor)

let copy_exact source target size =
  if Int64.compare size 0L < 0 then failwith "state sync copy size is negative";
  let before = Unix.LargeFile.stat source in
  if before.Unix.LargeFile.st_kind <> Unix.S_REG then
    failwith "state sync source is not a regular file";
  if Int64.compare before.st_size size < 0 then
    failwith "state sync source is shorter than checkpoint end";
  mkdir_p (Filename.dirname target);
  let input = Unix.openfile source [Unix.O_RDONLY] 0 in
  let output =
    Unix.openfile target [Unix.O_WRONLY; Unix.O_CREAT; Unix.O_EXCL] 0o640
  in
  Fun.protect
    ~finally:(fun () ->
      Unix.close input;
      Unix.close output)
    (fun () ->
      let buffer = Bytes.create (1024 * 1024) in
      let rec loop remaining =
        if Int64.compare remaining 0L > 0 then begin
          let count =
            min
              (Bytes.length buffer)
              (Int64.to_int (Int64.min remaining (Int64.of_int (Bytes.length buffer))))
          in
          let read = Unix.read input buffer 0 count in
          if read = 0 then failwith "state sync source ended before checkpoint end";
          write_all output buffer 0 read;
          loop (Int64.sub remaining (Int64.of_int read))
        end
      in
      loop size;
      Unix.LargeFile.ftruncate output size;
      Unix.fsync output)

let check_clone target size =
  let copied = Unix.LargeFile.lstat target in
  if copied.Unix.LargeFile.st_kind <> Unix.S_REG then
    failwith "state sync clone is not a regular file"
  else if copied.st_size <> size then
    failwith "state sync clone size differs"

let copy_whole clone source target =
  let before = Unix.LargeFile.stat source in
  if before.Unix.LargeFile.st_kind <> Unix.S_REG then
    failwith "state sync source is not a regular file";
  mkdir_p (Filename.dirname target);
  if clone source target then check_clone target before.st_size
  else copy_exact source target before.st_size;
  let after = Unix.LargeFile.stat source in
  if before.st_size <> after.st_size then
    failwith "state sync source changed during copy"

let file_hash path =
  let channel = open_in_bin path in
  let buffer = Bytes.create (1024 * 1024) in
  Fun.protect
    ~finally:(fun () -> close_in_noerr channel)
    (fun () ->
      let rec loop digest =
        match input channel buffer 0 (Bytes.length buffer) with
        | 0 -> Digestif.SHA256.get digest |> Digestif.SHA256.to_hex
        | count ->
            loop (Digestif.SHA256.feed_bytes digest ~off:0 ~len:count buffer)
      in
      loop (Digestif.SHA256.init ()))

let blob_dir = "pvac/blobs"

let copy_pvac clone source target hashes =
  List.iter (fun hash ->
    copy_whole clone
      (Irmin.pvac_blob_path source.store hash)
      (Filename.concat (Filename.concat target blob_dir) (hash ^ ".pk"))) hashes

let check_blobs stage =
  let dir = Filename.concat stage blob_dir in
  (if Sys.file_exists dir then Sys.readdir dir else [||])
  |> Array.iter (fun name ->
    if file_hash (Filename.concat dir name) ^ ".pk" <> name then
      failwith "state sync PVAC blob hash mismatch")

let write_records migration source target =
  Option.iter (fun (chain_id, expected_root) ->
    match Migration.read_state ~chain_id ~expected_root ~data_dir:source.data_dir with
    | Error reason -> failwith reason
    | Ok (_, body) -> write_file (Migration.state_path target) body) migration

let snapshot_shape root =
  State_sync.list_files root
  |> List.fold_left (fun (files, bytes) path ->
    let size =
      (Unix.LargeFile.stat (Filename.concat root path)).Unix.LargeFile.st_size
    in
    files + 1, Int64.add bytes size) (0, 0L)

let remove_stage archive target =
  try
    if Sync_archive.marked_stage archive (Filename.basename target) then
      Sync_archive.remove_stage archive (Filename.basename target)
  with _ -> ()

let format ~chain_id ~epoch =
  match Octra_core.Rule_graph.vm_bytes_at ~chain_id ~epoch with
  | Octra_core.Rule_graph.Active -> Image.Shared
  | Octra_core.Rule_graph.Prior -> Image.Flat

let stage_owned ?(clone = Octra_core.File_clone.clone) ?opening ?migration ?(format = Image.Flat) archive source ~target =
  match Sync_archive.owns archive target, point source.head with
  | false, _ -> Lwt.return_error "state sync target differs from archive"
  | true, (Error _ as error) -> Lwt.return error
  | true, Ok point ->
      let reference = reference_head source.head in
      if Sys.file_exists target then
        Lwt.return_error "state sync target already exists"
      else
        let stage = target ^ ".next" in
        if Sys.file_exists stage then
          Lwt.return_error "state sync staged target already exists"
        else
          Lwt.catch
            (fun () ->
              Lwt_preemptive.detach (fun () ->
                mkdir_p (Filename.dirname target);
                Unix.mkdir stage 0o750;
                Sync_archive.mark_stage archive (Filename.basename target);
                Option.iter (fun (rules, plan, anchor, read) ->
                  match Roots.write_opening ~rules ~plan ~anchor ~values:source.roots ~read stage with
                  | Ok () -> () | Error reason -> failwith reason) opening) ()
              >>= fun () ->
              Image.write
                ~format
                source.store
                ~commit:point.commit
                ~path:(Filename.concat stage "ledger.dat")
              >>= function
              | Error reason -> Lwt.fail_with reason
              | Ok image when image.root <> Head.ledger_state_root source.head ->
                  Lwt.fail_with "state sync ledger image root mismatch"
              | Ok image ->
                  Lwt_preemptive.detach (fun () ->
                    copy_pvac clone source stage image.pvac_hashes;
                    write_records migration source stage;
                    write_file
                      (Filename.concat stage "HEAD.json")
                      (Head.to_json reference);
                    write_file
                      (Filename.concat stage "state_root")
                      reference.state_root;
                    write_file
                      (Filename.concat stage Roots.name)
                      (Roots.encode source.roots);
                    State_sync.write_ready stage reference;
                    let files, bytes = snapshot_shape stage in
                    {
                      epoch = source.head.epoch_id;
                      state_root = source.head.state_root;
                      ledger_root = Head.ledger_state_root source.head;
                      irmin_commit = point.commit;
                      files;
                      bytes;
                    }) () >>= fun report ->
                  Lwt.return_ok report)
            (fun exn ->
              let reason = Printexc.to_string exn in
              Lwt_preemptive.detach
                (fun () -> remove_stage archive target)
                () >>= fun () ->
              Lwt.return_error reason)

let build_owned ?clone ?opening ?migration ?format archive source ~target =
  Lwt.catch
    (fun () ->
      stage_owned ?clone ?opening ?migration ?format archive source ~target >>= function
      | Error _ as error -> Lwt.return error
      | Ok report ->
          Lwt_preemptive.detach (fun () ->
            check_blobs (target ^ ".next");
            Sync_archive.publish_stage archive (Filename.basename target);
            Ok report) ())
    (fun exn ->
      Lwt_preemptive.detach (fun () -> remove_stage archive target) () >>= fun () ->
      Lwt.return_error (Printexc.to_string exn))

let build ?clone ?opening ?migration ?format source ~target =
  Sync_archive.run_lwt (Filename.dirname target)
    (fun archive -> build_owned ?clone ?opening ?migration ?format archive source ~target)