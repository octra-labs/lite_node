(* SPDX-License-Identifier: BSD-3-Clause *)
(* Copyright (c) 2023-2026 Octra Labs <dev@octra.org> *)

module S = Octra_core.Store_irmin
module V = Octra_vm
module Link = Octra_node_runtime.Program_link

let require yes reason = if not yes then failwith reason

let names = function "-" -> [] | value -> String.split_on_char ',' value

let read_file limit path =
  In_channel.with_open_bin path (fun ch ->
    let n = in_channel_length ch in
    require (Z.leq (V.Scalar_work.load n) limit) "source package exceeds requested work";
    really_input_string ch n)

let check ~compiler lookup root addr name inputs output allowed file limit =
  require (Octra_core.Crypto.is_octra_address addr) "invalid target address";
  let stored = match lookup addr with Ok code -> code | Error reason -> failwith reason in
  let remaining = Z.sub limit (V.Scalar_work.load (String.length stored)) in
  let package = String.trim (read_file remaining file) in
  let link = match Link.prepare ~compiler ~target:addr ~name ~inputs ~output ~allowed ~limit:remaining ~package with
    | Ok link -> link | Error reason -> failwith reason in
  require (Link.matches link stored) "installed image differs from source package";
  Yojson.Safe.to_string (Link.report link ~root)

let with_store dir root work f =
  let limit = Z.of_string work in
  require (Z.sign limit > 0) "positive work limit required";
  let store = Lwt_main.run (S.open_store ~readonly:true dir) in
  Fun.protect ~finally:(fun () -> Lwt_main.run (S.close store)) (fun () ->
    let snapshot = match Lwt_main.run (S.capture_read_snapshot store) with Ok s -> s | Error e -> failwith e in
    require (snapshot.state_root = root) "ledger root differs";
    let lookup addr = match Lwt_main.run (S.get_program_meta ~snapshot store addr) with
      | Some info when info.check = "source" ->
        Option.to_result ~none:"source Program missing at target" (Lwt_main.run (S.load_bytecode ~snapshot store addr))
      | _ -> Error "source Program missing at target" in
    f lookup limit)

let () =
  try
    let compiler, args = match Array.to_list Sys.argv with
      | _ :: "--target-compiler" :: "source" :: rest -> V.Program_package.Source, rest
      | _ :: "--target-compiler" :: "preview" :: rest -> V.Program_package.Preview, rest
      | _ :: "--target-compiler" :: _ -> failwith "expected source or preview target compiler"
      | _ :: rest -> V.Program_package.Preview, rest
      | [] -> failwith "missing arguments" in
    match args with
    | [("--build-link" | "--check-link" as mode); dir; root; file; work] ->
      let module Input = Octra_node_runtime.Program_link_input in
      with_store dir root work (fun lookup limit ->
        let raw = read_file limit file in
        let result = if mode = "--build-link" then Input.build ~compiler ~lookup ~limit raw
          else Result.map (Input.report ~root) (Input.check ~compiler ~lookup ~limit raw) in
        match result with
        | Ok result -> print_endline (Yojson.Safe.to_string result) | Error reason -> failwith reason)
    | [dir; root; addr; name; args; output; effects; file; work] ->
      with_store dir root work (fun lookup limit ->
        print_endline (check ~compiler lookup root addr name (names args) output (names effects) file limit))
    | _ -> failwith "expected target arguments or --build-link/--check-link STORE LEDGER_ROOT INPUT WORK"
  with Failure reason -> prerr_endline reason; exit 1