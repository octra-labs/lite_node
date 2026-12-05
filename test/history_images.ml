(* SPDX-License-Identifier: BSD-3-Clause *)
(* Copyright (c) 2023-2026 Octra Labs <dev@octra.org> *)

let read tool option =
  let channel = Unix.open_process_args_in tool [|tool; option|] in
  Fun.protect ~finally:(fun () ->
    if Unix.close_process_in channel <> Unix.WEXITED 0 then failwith "history image generator failed") (fun () ->
    let image () =
      let hex = input_line channel in
      if String.length hex mod 2 <> 0 then failwith "incomplete history image";
      let bytes = String.init (String.length hex / 2) (fun i ->
        Char.chr (int_of_string ("0x" ^ String.sub hex (2 * i) 2))) in
      Octra_core.Crypto.FheBalance.prefix ^ Base64.encode_exn bytes in
    let first = image () in
    let second = image () in
    match input_line channel with
    | _ -> failwith "unexpected history image"
    | exception End_of_file -> [first; second])