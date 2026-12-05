(* SPDX-License-Identifier: BSD-3-Clause *)
(* Copyright (c) 2023-2026 Octra Labs <dev@octra.org> *)

let () =
  if Array.length Sys.argv > 1 then begin
    if Array.to_list Sys.argv <> [Sys.argv.(0); "--restart"; Sys.getenv "OCTRA_DATA_DIR"] then exit 2;
    if Sys.file_exists "wait.check" then begin
      Printf.printf "checking = %d\n%!" (Unix.getpid ());
      Unix.sleep 8
    end;
    Printf.printf "checked = %d\n%!" (Unix.getpid ());
    exit 0
  end;
  Printf.printf "pid = %d\n%!" (Unix.getpid ());
  Array.iter print_endline (Unix.environment ());
  flush stdout;
  ignore (In_channel.input_line stdin)