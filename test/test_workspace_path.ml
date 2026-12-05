(* SPDX-License-Identifier: BSD-3-Clause *)
(* Copyright (c) 2023-2026 Octra Labs <dev@octra.org> *)

module W = Test_workspace

let path = Filename.concat
let write file value = Out_channel.with_open_bin file (fun out -> output_string out value)
let check why yes = if not yes then failwith why

let probe expected =
  W.with_dir "ledger" (fun dir ->
    check "temporary ledger selected another project" (Filename.dirname dir = expected);
    write (path dir "row") "closed")

let run dir =
  let project = path dir "external" in
  let tests = path project "test" and data = path project "runtime_data" in
  let scratch = path data "tests" and neighbor = path dir "other" in
  List.iter (fun p -> Unix.mkdir p 0o700) [project; tests; neighbor];
  write (path dir "dune-project") "(lang dune 3.0)";
  let kept = path neighbor "record" in
  write kept "keep";
  let image = path tests "check" in
  Unix.link (Unix.realpath Sys.executable_name) image;
  let launch mode =
    let args = [|image; mode; scratch|] in
    let pid = Unix.create_process image args Unix.stdin Unix.stdout Unix.stderr in
    check "workspace child refused" (W.wait pid = Unix.WEXITED 0) in
  launch "local";
  check "workspace cleanup crossed the project" (Sys.readdir scratch = [||] && not (Sys.file_exists (path dir "runtime_data")));
  Unix.rmdir scratch;
  Unix.symlink neighbor scratch;
  launch "alias";
  Unix.unlink scratch;
  Unix.rmdir data;
  Unix.symlink neighbor data;
  launch "alias";
  check "neighbor files changed" (Sys.readdir neighbor = [|"record"|] && In_channel.with_open_bin kept In_channel.input_all = "keep")

let () = match Array.to_list Sys.argv with
  | [_] -> W.with_dir "workspace-check" run
  | [_; "local"; expected] -> probe expected
  | [_; "alias"; expected] ->
    (match probe expected with
     | () -> failwith "workspace accepted directory alias"
     | exception Invalid_argument reason when reason = "test storage requires a directory" -> ())
  | _ -> failwith "unexpected workspace check"