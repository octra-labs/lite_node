(* SPDX-License-Identifier: BSD-3-Clause *)
(* Copyright (c) 2023-2026 Octra Labs <dev@octra.org> *)

module J = State_sync_journal
module M = State_sync_manifest
module Stat = Unix.LargeFile

let ( let* ) = Result.bind

let io f =
  try Ok (f ()) with
  | (Unix.Unix_error _ | Sys_error _ | Failure _) as error -> Error (Printexc.to_string error)

let existing path =
  try Some (Stat.lstat path) with Unix.Unix_error (Unix.ENOENT, _, _) -> None

let rec check_dirs stage path =
  if path <> stage then begin
    let parent = Filename.dirname path in
    if parent = path then failwith "sync path is outside the stage";
    check_dirs stage parent
  end;
  match existing path with
  | None -> ()
  | Some stat when stat.st_kind = Unix.S_DIR -> ()
  | Some _ -> failwith "sync parent is not a directory"

let linked (a : Stat.stats) (b : Stat.stats) =
  a.st_kind = Unix.S_REG && b.st_kind = Unix.S_REG && a.st_dev = b.st_dev && a.st_ino = b.st_ino

let repair ~journal ~stage ~destination ~partial (file : M.file) =
  let inspect () =
    check_dirs stage (Filename.dirname destination);
    let current = Stat.lstat destination in
    let paired = match existing partial with
      | None when current.st_nlink = 1 -> false
      | Some other when current.st_nlink = 2 && linked current other -> true
      | _ -> failwith "sync repair paths are not private" in
    if current.st_kind <> Unix.S_REG || current.st_uid <> Unix.geteuid () then
      failwith "sync repair needs an owned regular file";
    current, paired in
  let* original, paired = io inspect in
  let check acc (chunk : M.chunk) =
    let* missing = acc in
    let* valid =
      if Int64.sub original.st_size chunk.offset < Int64.of_int chunk.size then Ok false
      else J.verify_completed_chunk ~partial:destination chunk in
    if valid then
      let* () = io (fun () -> J.record_completed journal file.path chunk) in Ok missing
    else
      let* () = io (fun () -> J.record_invalid journal file.path chunk) in Ok (chunk :: missing) in
  let* missing = List.fold_left check (Ok []) file.chunks in
  if missing = [] && original.st_size = file.size then Error "sync file and chunk hashes disagree"
  else
    let* () = io (fun () ->
      let current, present = inspect () in
      if not (linked original current) || current.st_size <> original.st_size
         || current.st_mtime <> original.st_mtime || current.st_ctime <> original.st_ctime || paired <> present
      then failwith "sync file changed during repair";
      if not paired then Unix.link destination partial;
      J.fsync_parent partial;
      Unix.unlink destination;
      J.fsync_parent destination) in
    let* _, _, state = J.prepare_file ~stage file in
    if state <> `Partial then Error "sync repair did not return to partial state"
    else Ok (List.rev missing)

let pending ~journal ~stage (file : M.file) =
  let* path = J.safe_child stage file.path in
  let* () = io (fun () ->
    check_dirs stage (Filename.dirname path);
    match existing path with
    | Some stat when stat.st_kind = Unix.S_REG -> ()
    | Some _ -> failwith "sync file is not a regular file"
    | None ->
        match existing (J.part_path path) with
        | None -> ()
        | Some stat when stat.st_kind = Unix.S_REG && stat.st_nlink = 1
            && stat.st_uid = Unix.geteuid () -> ()
        | Some _ -> failwith "sync partial is not a private file") in
  let* destination, partial, state = J.prepare_file ~stage file in
  let* missing = match state with
    | `Final ->
        let* hash = J.hash_file destination in
        if hash = file.sha256 then Ok []
        else repair ~journal ~stage ~destination ~partial file
    | `Partial ->
        let check acc chunk =
          let* missing = acc in
          if not (J.is_completed journal file.path chunk) then Ok (chunk :: missing)
          else
            let* valid = J.verify_completed_chunk ~partial chunk in
            if valid then Ok missing
            else let* () = io (fun () -> J.record_invalid journal file.path chunk) in Ok (chunk :: missing) in
        Result.map List.rev (List.fold_left check (Ok []) file.chunks) in
  Ok (partial, missing)

let clear_verified root =
  let path = Filename.concat root "snapshot_verified.json" in
  io (fun () -> match existing path with
    | None -> ()
    | Some info when info.st_kind = Unix.S_REG -> Unix.unlink path; J.fsync_parent path
    | Some _ -> failwith "sync verification marker is not a regular file")