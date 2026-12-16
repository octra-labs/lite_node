(* SPDX-License-Identifier: BSD-3-Clause *)
(* Copyright (c) 2023-2026 Octra Labs <dev@octra.org> *)

module R = Join_rules

let names = ["OCTRA_JOIN_IDENTITY"; "OCTRA_JOIN_RULES"; "OCTRA_JOIN_DIGEST"]

let present env = List.exists (fun name -> Option.is_some (env name)) names

let content path expected =
  let max_bytes = 6 * 1024 * 1024 in
  R.demand (not (Filename.is_relative path)) "absolute rules path required";
  let initial = Unix.lstat path in
  R.demand (initial.st_kind = Unix.S_REG) "expected rules file";
  let fd = Unix.openfile path [Unix.O_RDONLY; Unix.O_NONBLOCK; Unix.O_CLOEXEC] 0 in
  let input = Unix.in_channel_of_descr fd in
  Fun.protect ~finally:(fun () -> close_in_noerr input) (fun () ->
    let info = Unix.fstat fd in
    R.demand (info.st_kind = Unix.S_REG && info.st_dev = initial.st_dev && info.st_ino = initial.st_ino)
      "rules file changed";
    R.demand (info.st_size > 0 && info.st_size <= max_bytes) "rules size";
    let raw = really_input_string input info.st_size in
    R.demand (In_channel.input_char input = None) "rules length differs";
    let digest = Digestif.SHA256.(to_hex (digest_string raw)) in
    R.demand (digest = expected) "local rules digest differs";
    Yojson.Safe.from_string raw)

let load env =
  try
    let field name = R.get (Option.to_result ~none:"incomplete join inputs" (env name)) in
    let identity = field "OCTRA_JOIN_IDENTITY" in
    let path = field "OCTRA_JOIN_RULES" in
    let digest = field "OCTRA_JOIN_DIGEST" in
    R.demand (String.length identity <= 65536) "network identity size";
    let local = Yojson.Safe.from_string identity in
    let evidence = content path digest in
    Ok (R.verify local evidence)
  with
  | Failure reason -> Error reason
  | Unix.Unix_error _ | Sys_error _ | End_of_file -> Error "rules file unreadable"
  | Invalid_argument _ | Yojson.Json_error _ | Yojson.Safe.Util.Type_error _ -> Error "invalid join inputs"

let select env ~empty ~archive =
  if not (present env) then Ok None
  else if archive || not empty then Error "assigned release forbids join inputs"
  else Result.map Option.some (load env)