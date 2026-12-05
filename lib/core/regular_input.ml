(* SPDX-License-Identifier: BSD-3-Clause *)
(* Copyright (c) 2023-2026 Octra Labs <dev@octra.org> *)

let read name limit path =
  let prior = Unix.lstat path in
  if prior.Unix.st_kind <> Unix.S_REG then invalid_arg (name ^ " is not a regular file");
  let fd = Unix.openfile path [Unix.O_RDONLY; Unix.O_CLOEXEC; Unix.O_NONBLOCK] 0 in
  let input = Unix.in_channel_of_descr fd in
  Fun.protect ~finally:(fun () -> close_in_noerr input) (fun () ->
    let stat = Unix.fstat fd in
    if stat.Unix.st_kind <> Unix.S_REG || stat.st_dev <> prior.st_dev
       || stat.st_ino <> prior.st_ino then failwith (name ^ " file identity changed");
    if stat.st_size > limit then failwith (name ^ " exceeds size limit");
    let bytes = really_input_string input stat.st_size in
    (match input_char input with
     | _ -> failwith (name ^ " grew during read")
     | exception End_of_file -> ());
    bytes)