(* SPDX-License-Identifier: BSD-3-Clause *)
(* Copyright (c) 2023-2026 Octra Labs <dev@octra.org> *)

let without_table check inputs = Result.map (fun () -> None) (check inputs)

let no_duty_read ~epoch:_ _ = failwith "unexpected duty history read"

let absolute path =
  if Filename.is_relative path then Filename.concat (Sys.getcwd ()) path else path

let source_root =
  let dir = Filename.dirname (Unix.realpath Sys.executable_name) in
  if Filename.basename dir <> "test" then invalid_arg "test executable directory differs";
  Filename.dirname dir

let source path =
  Filename.concat source_root path

let root =
  Filename.concat (Filename.concat source_root "runtime_data") "tests"

let ensure_dir path =
  try Unix.mkdir path 0o700 with
  | Unix.Unix_error (Unix.EEXIST, _, _) ->
    if (Unix.lstat path).st_kind <> Unix.S_DIR then invalid_arg "test storage requires a directory"

let ensure_root () =
  ensure_dir (Filename.dirname root);
  ensure_dir root

let path name =
  ensure_root ();
  Filename.concat root name

let sequence = ref 0

let unique_name prefix suffix =
  incr sequence;
  Printf.sprintf "%s-%d-%d%s" prefix (Unix.getpid ()) !sequence suffix

let rec unique_path prefix =
  ensure_root ();
  let target = Filename.concat root (unique_name prefix "") in
  if Sys.file_exists target then unique_path prefix else target

let rec unique_dir prefix =
  ensure_root ();
  let target = Filename.concat root (unique_name prefix "") in
  try
    Unix.mkdir target 0o700;
    target
  with
  | Unix.Unix_error (Unix.EEXIST, _, _) -> unique_dir prefix

let rec remove path =
  match Unix.lstat path with
  | { Unix.st_kind = Unix.S_DIR; _ } ->
    Sys.readdir path |> Array.iter (fun name -> remove (Filename.concat path name));
    Unix.rmdir path
  | _ -> Unix.unlink path
  | exception Unix.Unix_error (Unix.ENOENT, _, _) -> ()

let with_dir prefix action =
  let directory = unique_dir prefix in
  Fun.protect ~finally:(fun () -> remove directory) (fun () -> action directory)

let unique_file prefix suffix =
  ensure_root ();
  Filename.temp_file ~temp_dir:root prefix suffix

let rec wait pid =
  try snd (Unix.waitpid [] pid) with
  | Unix.Unix_error (Unix.EINTR, _, _) -> wait pid