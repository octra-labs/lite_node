(* SPDX-License-Identifier: BSD-3-Clause *)
(* Copyright (c) 2023-2026 Octra Labs <dev@octra.org> *)

external build : int -> unit = "octra_ready_build"
external check : unit -> bool = "octra_ready_check"
external gates : unit -> int = "octra_ready_gates"
external sums : unit -> int = "octra_ready_sums"
external rejected : unit -> int = "octra_ready_rejected"
external capacity : unit -> int = "octra_ready_capacity"
external read : Unix.file_descr -> unit = "octra_ready_read"
external write : Unix.file_descr -> unit = "octra_ready_write"

let emit () =
  build (capacity ());
  write Unix.stdout

let prepare () =
  let dir = Filename.dirname (Unix.realpath Sys.executable_name) in
  let path = Filename.concat dir "proof_points.img" in
  match Unix.lstat path with
  | exception Unix.Unix_error (Unix.ENOENT, _, _) ->
    build (capacity ());
    if not (check ()) then failwith "proof prepared image"
  | stat when stat.st_kind = Unix.S_REG ->
    let fd = Unix.openfile path [Unix.O_RDONLY; Unix.O_NONBLOCK; Unix.O_CLOEXEC] 0 in
    Fun.protect ~finally:(fun () -> Unix.close fd) (fun () ->
      let found = Unix.fstat fd in
      if found.st_dev <> stat.st_dev || found.st_ino <> stat.st_ino then
        failwith "proof point file changed";
      read fd)
  | _ -> failwith "proof point file type"