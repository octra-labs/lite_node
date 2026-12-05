(* SPDX-License-Identifier: BSD-3-Clause *)
(* Copyright (c) 2023-2026 Octra Labs <dev@octra.org> *)

external suppress : Unix.file_descr -> bool = "octra_suppress_pipe_signal"

let part fd raw offset length =
  let write () = Unix.single_write_substring fd raw offset length in
  if suppress fd then write () else
  let previous = Thread.sigmask Unix.SIG_BLOCK [Sys.sigpipe] in
  Fun.protect ~finally:(fun () -> ignore (Thread.sigmask Unix.SIG_SETMASK previous)) (fun () ->
    let pending = List.mem Sys.sigpipe (Unix.sigpending ()) in
    try write () with
    | Unix.Unix_error (Unix.EPIPE, _, _) as error ->
      if not pending && List.mem Sys.sigpipe (Unix.sigpending ()) then
        ignore (Thread.wait_signal [Sys.sigpipe]);
      raise error)