(* SPDX-License-Identifier: BSD-3-Clause *)
(* Copyright (c) 2023-2026 Octra Labs <dev@octra.org> *)

open Lwt.Syntax

module S = Octra_core.Store_irmin
module A = Octra_core.Tx_archive

let hashes path =
  if (Unix.stat path).Unix.st_size > 1_048_576 then
    invalid_arg "hash list exceeds size limit";
  let values = Yojson.Safe.from_file path |> Yojson.Safe.Util.to_list in
  if List.length values > 4096 then invalid_arg "hash list exceeds count limit";
  List.map (function
    | `String hash when String.length hash = 64
        && String.for_all (function '0' .. '9' | 'a' .. 'f' -> true | _ -> false) hash -> hash
    | _ -> invalid_arg "hash is invalid") values
  |> List.sort_uniq String.compare

let read store hash =
  let* bytes = S.read store ["txs"; hash] in
  let fields = match bytes with
    | None -> ["status", `String "missing"]
    | Some bytes -> match A.decode ~hash ~json:bytes with
      | Error reason -> ["status", `String "invalid"; "reason", `String reason]
      | Ok value ->
        let tx = A.tx value in
        let proof = match A.proof value with
          | Exact -> "encoding"
          | Signed -> "signed_fields"
          | Signed_operation -> "operation_fields" in
        ["status", `String "found"; "check", `String proof;
         "bytes", `Int (String.length bytes);
         "from", `String tx.from; "nonce", `Int tx.nonce] in
  Lwt.return (`Assoc (("hash", `String hash) :: fields))

let run path requested =
  let* store = S.open_store ~readonly:true path in
  Lwt.finalize (fun () ->
    let* before = S.get_commit_hash store in
    let* rows = Lwt_list.map_s (read store) requested in
    let* after = S.get_commit_hash store in
    if before <> after then Lwt.fail_with "archive head changed"
    else Lwt.return (`Assoc [
      "readonly", `Bool true;
      "commit", (match before with None -> `Null | Some hash -> `String hash);
      "records", `List rows]))
    (fun () -> S.close store)

let sha256 value = Digestif.SHA256.(digest_string value |> to_hex)

exception Inventory_error of string

let refuse reason = raise (Inventory_error reason)

let hex lengths value =
  List.mem (String.length value) lengths
  && String.for_all (function '0' .. '9' | 'a' .. 'f' -> true | _ -> false) value

let required snapshot path =
  let* value = S.read_snapshot snapshot path in
  match value with
  | Some value -> Lwt.return value
  | None -> refuse "inventory field is missing"

let metadata_hash path value =
  `Assoc ["path", `List (List.map (fun part -> `String part) path);
    "sha256", `String (sha256 value); "bytes", `Int (String.length value)]

let text fields name =
  match List.assoc_opt name fields with
  | Some (`String value) when value <> "" -> value
  | _ -> refuse "inventory metadata field is invalid"

let program_metadata id raw =
  let fields = match (try Some (Yojson.Safe.from_string raw) with _ -> None) with
    | Some (`Assoc fields) -> fields
    | _ -> refuse "inventory metadata JSON is invalid" in
  let names = List.map fst fields in
  if List.length names <> List.length (List.sort_uniq String.compare names) then
    refuse "inventory metadata has duplicate fields";
  if text fields "address" <> id then refuse "inventory metadata address differs";
  if not (Octra_core.Crypto.Address.is_valid_address (text fields "owner")) then
    refuse "inventory owner is invalid";
  ignore (text fields "version");
  text fields "code_hash"

let code_fields expected encoded =
  if not (hex [64] expected) then refuse "inventory code hash is invalid";
  let raw = match Base64.decode encoded with
    | Ok raw when raw <> "" -> raw
    | _ -> refuse "inventory bytecode encoding is invalid" in
  let actual = sha256 raw in
  if actual <> expected then refuse "inventory bytecode hash differs";
  ["code_hash", `String actual; "bytecode_b64", `String encoded;
   "bytecode_b64_sha256", `String (sha256 encoded);
   "bytecode_bytes", `Int (String.length raw)]

let program_row snapshot id =
  let root = ["contracts"; id] in
  let* meta = required snapshot (root @ ["meta"]) in
  let hash = program_metadata id meta in
  let* encoded = required snapshot (root @ ["bytecode"]) in
  let format = if Octra_core.Crypto.Address.is_valid_address id then "base58"
    else if Octra_core.Crypto.is_octra_address id then "legacy" else "opaque" in
  Lwt.return (`Assoc (["kind", `String "program"; "address", `String id;
    "address_format", `String format; "metadata_hashes", `List [metadata_hash ["meta"] meta]]
    @ code_fields hash encoded))

let circle_row snapshot id =
  if not (Octra_core.Crypto.Address.is_valid_address id) then
    refuse "inventory Circle address is invalid";
  let root = ["circles"; id] in
  let* fields = Lwt_list.map_s (fun name ->
    let* value = required snapshot (root @ [name]) in
    Lwt.return (name, value)) ["runtime"; "version"; "owner"; "code_hash"] in
  let field name = List.assoc name fields in
  let runtime = match Octra_core.Circles.runtime_of_string (field "runtime") with
    | Ok runtime -> runtime
    | Error _ -> refuse "inventory Circle runtime is invalid" in
  (match Int64.of_string_opt (field "version") with
   | Some version when version >= 0L -> ()
   | _ -> refuse "inventory Circle version is invalid");
  if not (Octra_core.Crypto.Address.is_valid_address (field "owner")) then
    refuse "inventory owner is invalid";
  let code_path = root @ ["program"; "code_b64"] in
  let* kind = S.Store.Tree.kind snapshot.S.tree code_path in
  if kind = Some `Node then refuse "inventory Circle bytecode is not a value";
  let* encoded = S.read_snapshot snapshot code_path in
  let code = match encoded with
    | Some encoded when runtime = Octra_core.Circles.Octb
        && field "code_hash" = Octra_core.Circles.zero_hash_hex
        && Base64.decode encoded = Ok "" ->
      ["has_program", `Bool false; "code_hash", `String (field "code_hash");
       "bytecode_b64", `String encoded; "bytecode_b64_sha256", `String (sha256 encoded);
       "bytecode_bytes", `Int 0]
    | Some encoded -> ("has_program", `Bool true) :: code_fields (field "code_hash") encoded
    | None when runtime = Octra_core.Circles.Octb
        && field "code_hash" = Octra_core.Circles.zero_hash_hex ->
      ["has_program", `Bool false; "code_hash", `String (field "code_hash");
       "bytecode_b64", `Null; "bytecode_b64_sha256", `Null; "bytecode_bytes", `Int 0]
    | None -> refuse "inventory Circle program is missing" in
  Lwt.return (`Assoc (["kind", `String "circle"; "circle_id", `String id;
    "runtime", `String (field "runtime");
    "metadata_hashes", `List (List.map (fun (name, value) ->
      metadata_hash [name] value) fields)] @ code))

let walk snapshot namespace row consume =
  let tree = snapshot.S.tree in
  let* kind = S.Store.Tree.kind tree [namespace] in
  match kind with
  | None -> Lwt.return_unit
  | Some `Contents -> refuse "inventory namespace is not a directory"
  | Some `Node ->
    let* entries = S.Store.Tree.seq tree [namespace] in
    let rec visit entries = match entries () with
      | Seq.Nil -> Lwt.return_unit
      | Seq.Cons ((id, child), rest) ->
        let* kind = S.Store.Tree.kind child [] in
        if kind <> Some `Node then refuse "inventory entry is not a directory"
        else
          let* value = row snapshot id in
          consume value;
          visit rest in
    visit entries

let inventory path epoch root index_root =
  let output = Unix.out_channel_of_descr (Unix.dup Unix.stdout) in
  Unix.dup2 Unix.stderr Unix.stdout;
  let emit value =
    output_string output (Yojson.Safe.to_string value ^ "\n");
    flush output in
  let programs = ref 0 and circles = ref 0 in
  let circle_programs = ref 0 and circles_without_program = ref 0 in
  let result complete reason =
    emit (`Assoc (["kind", `String "inventory_result";
      "traversal_complete", `Bool complete; "programs", `Int !programs;
      "circles", `Int !circles; "circle_programs", `Int !circle_programs;
      "circles_without_program", `Int !circles_without_program;
      "entries", `Int (!programs + !circles)]
      @ (match reason with None -> [] | Some value -> ["reason", `String value]))) in
  Lwt.finalize (fun () -> Lwt.catch (fun () ->
    if not (hex [64; 128] root) then refuse "inventory expected root is invalid";
    (match index_root with
     | Some index when not (hex [64] index && hex [64] root) ->
       refuse "inventory index root is invalid"
     | _ -> ());
    let epoch_id = match Int64.of_string_opt epoch with
      | Some value when value >= 0L && value <= Int64.of_int max_int -> value
      | _ -> refuse "inventory epoch is invalid" in
    if (Unix.lstat path).Unix.st_kind <> Unix.S_DIR then
      refuse "inventory store is not a directory";
    let* store = S.open_store ~readonly:true path in
    let* () = Lwt.finalize (fun () ->
      let* captured = S.capture_read_snapshot_at ?index_root store ~epoch_id ~state_root:root in
      let* captured = match captured with
        | Error "store snapshot branch missing" ->
          let* head = S.capture_read_snapshot store in
          Lwt.return (match head with
            | Ok snapshot when snapshot.epoch_id = epoch_id ->
              (match S.snapshot_matches ?index_root ~state_root:root snapshot.state_root with
               | Ok () -> Ok snapshot | Error reason -> Error reason)
            | _ -> captured)
        | _ -> Lwt.return captured in
      let snapshot = match captured with
        | Ok snapshot -> snapshot | Error reason -> refuse reason in
      emit (`Assoc ["kind", `String "inventory_start"; "readonly", `Bool true;
        "epoch", `String (Int64.to_string epoch_id); "expected_root", `String root;
        "index_root", (match index_root with None -> `Null | Some value -> `String value);
        "ledger_root", `String snapshot.state_root; "commit", `String snapshot.commit_hash;
        "root_authentication", `String "external"]);
      let* () = walk snapshot "contracts" program_row (fun row -> emit row; incr programs) in
      walk snapshot "circles" circle_row (fun row ->
        emit row;
        incr circles;
        if Yojson.Safe.Util.member "has_program" row = `Bool true then incr circle_programs
        else incr circles_without_program))
      (fun () -> S.close store) in
    result true None;
    Lwt.return_unit)
    (fun error ->
      let reason = match error with
        | Inventory_error reason -> reason
        | _ -> "inventory read failed" in
      result false (Some reason);
      Lwt.fail_with reason))
    (fun () -> close_out output; Lwt.return_unit)

let () =
  try
    match Array.to_list Sys.argv with
    | [_; "--inventory"; path; epoch; root] ->
      Lwt_main.run (inventory path epoch root None)
    | [_; "--inventory"; path; epoch; root; "--index-root"; index] ->
      Lwt_main.run (inventory path epoch root (Some index))
    | [_; path; input] ->
      let requested = hashes input in
      let result = Lwt_main.run (run path requested) in
      print_endline (Yojson.Safe.to_string result)
    | _ -> invalid_arg
      "usage: history_read <offline_irmin> <hash_list> | --inventory <offline_irmin> <epoch> <expected_root> [--index-root ROOT]"
  with error ->
    Printf.eprintf "event = history_read status = refused reason = %S\n%!"
      (Printexc.to_string error);
    exit 2