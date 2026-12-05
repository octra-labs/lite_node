(* SPDX-License-Identifier: BSD-3-Clause *)
(* Copyright (c) 2023-2026 Octra Labs <dev@octra.org> *)

let () =
  let path = Filename.concat (Filename.dirname Sys.argv.(0)) in
  let worker = path "native" in
  let args = Array.copy Sys.argv in
  args.(0) <- worker;
  let observe = Filename.basename Sys.argv.(0) = "observe" in
  if Array.length args <> 1 || not observe && Sys.file_exists (path "release") then Unix.execv worker args;
  let module P = Octra_core.Pvac_verify_protocol in
  let ok = function Ok value -> value | Error why -> failwith why in
  let request = In_channel.input_all stdin in
  let hash = P.request_hash (P.request_of_string request |> ok) in
  let input, output = Unix.open_process_args worker args in
  let result = Fun.protect ~finally:(fun () ->
    if Unix.close_process (input, output) <> Unix.WEXITED 0 then failwith "native verifier failed") (fun () ->
    output_string output request;
    close_out output;
    In_channel.input_all input) in
  let reply = P.response_of_string result |> ok in
  if reply.request_hash <> hash then failwith "native proof reply differs";
  if not (Sys.file_exists (path "awaited")) || In_channel.with_open_bin (path "awaited") In_channel.input_all = hash then begin
    let saved = path (string_of_int (Unix.getpid ())) in
    Out_channel.with_open_bin saved (fun out -> output_string out result);
    Unix.rename saved (path (if observe then hash else "waiting"));
    let start = Mtime_clock.counter () in
    while not observe && not (Sys.file_exists (path "release")) do
      if Mtime.Span.to_float_ns (Mtime_clock.count start) > 60e9 then failwith "verified reply not released";
      ignore (Unix.select [] [] [] 0.01)
    done
  end;
  print_string result