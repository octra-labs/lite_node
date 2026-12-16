(* SPDX-License-Identifier: BSD-3-Clause *)
(* Copyright (c) 2023-2026 Octra Labs <dev@octra.org> *)

module S = Octra_core.Store_irmin
module Tx = Octra_core.Transaction
module J = Yojson.Safe.Util

let expect label value = if not value then failwith label

let rec wait pid =
  try snd (Unix.waitpid [] pid)
  with Unix.Unix_error (Unix.EINTR, _, _) -> wait pid

let rec files path =
  match (Unix.lstat path).Unix.st_kind with
  | Unix.S_REG -> [path, Digest.file path]
  | Unix.S_DIR ->
    Sys.readdir path |> Array.to_list |> List.sort String.compare
    |> List.concat_map (fun name -> files (Filename.concat path name))
  | _ -> failwith "unexpected store file"

let invoke binary root path value =
  let input = Filename.concat root "hashes.json" in
  let output = Filename.concat root "read.json" in
  let errors = Filename.concat root "read.log" in
  Yojson.Safe.to_file input value;
  let out = Unix.openfile output [Unix.O_WRONLY; Unix.O_CREAT; Unix.O_TRUNC] 0o600 in
  let err = Unix.openfile errors [Unix.O_WRONLY; Unix.O_CREAT; Unix.O_TRUNC] 0o600 in
  let pid = Fun.protect ~finally:(fun () -> Unix.close out; Unix.close err)
    (fun () -> Unix.create_process binary [|binary; path; input|] Unix.stdin out err) in
  let status = wait pid in
  let result = if status = Unix.WEXITED 0 then Some (Yojson.Safe.from_file output) else None in
  status, result

let run binary root =
  let path = Filename.concat root "irmin" in
  let tx = Tx.{
    from = "oct5TWVJk7LZmzEeU73KAwd8HRuQjt2sdBiagm3rxcWDzYH";
    to_ = "octCixRsEcmuMHP1SHc4MMVJUSJZbUeQq9kBpNFNj1WKqeB";
    amount = Z.one; nonce = 17; ou = Z.of_int 1000; timestamp = 1.;
    signature = ""; public_key = None; message = None;
    op_type = Standard; encrypted_data = None;
  } in
  let hash = Tx.hash tx in
  let missing = String.make 64 '0' in
  let wrong = String.make 64 '1' in
  let broken = String.make 64 '2' in
  let raw = Tx.to_yojson tx |> Yojson.Safe.to_string in
  let store = Lwt_main.run (S.open_store path) in
  Lwt_main.run (S.write store ["txs"; hash] raw);
  Lwt_main.run (S.write store ["txs"; wrong] raw);
  Lwt_main.run (S.write store ["txs"; broken] "{");
  let commit = Lwt_main.run (S.get_commit_hash store) in
  Lwt_main.run (S.close store);
  let before = files path in
  let hashes = `List (List.map (fun value -> `String value) [hash; missing; wrong; broken; hash]) in
  let status, result = invoke binary root path hashes in
  expect "read failed" (status = Unix.WEXITED 0);
  let result = Option.get result in
  expect "readonly mode missing" (J.member "readonly" result = `Bool true);
  expect "commit differs" (J.member "commit" result = `String (Option.get commit));
  let rows = J.member "records" result |> J.to_list in
  expect "duplicate hash retained" (List.length rows = 4);
  let row hash = List.find (fun row -> J.member "hash" row = `String hash) rows in
  expect "valid encoding missing" (J.member "status" (row hash) = `String "found");
  expect "encoding check mislabeled" (J.member "check" (row hash) = `String "encoding");
  expect "missing record invented" (J.member "status" (row missing) = `String "missing");
  expect "wrong hash accepted" (J.member "status" (row wrong) = `String "invalid");
  expect "broken json accepted" (J.member "status" (row broken) = `String "invalid");
  expect "store bytes changed" (files path = before);
  List.iter (fun value ->
    let status, _ = invoke binary root path value in
    expect "invalid hash list accepted" (status = Unix.WEXITED 2);
    expect "invalid input changed store" (files path = before))
    [`Assoc []; `List [`String "short"]; `List [`String (String.make 64 'G')];
     `List [`Int 1]; `List (List.init 4097 (fun _ -> `String hash));
     `String (String.make 1_048_577 'a')];
  let absent = Filename.concat root "absent" in
  let status, _ = invoke binary root absent (`List [`String hash]) in
  expect "missing store accepted" (status = Unix.WEXITED 2);
  expect "missing store created" (not (Sys.file_exists absent));
  Printf.printf "event = history_read status = pass\n%!"

let sha256 value = Digestif.SHA256.(digest_string value |> to_hex)
let await = Lwt_main.run

let address index =
  let alphabet = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz" in
  let weights = [|1; 58; 3364; 195112|] in
  "oct" ^ String.make 40 '1'
  ^ String.init 4 (fun position -> alphabet.[index / weights.(position) mod 58])

let metadata id code =
  S.program_meta_json { address = id; owner = address 0; code_hash = sha256 code;
    version = "1.0.0"; ctype = "CUSTOM"; check = "binary" }

let put_program store index code =
  let id = address index in
  await (S.deploy_program store ~address:id ~code_hash:(sha256 code)
    ~version:"1.0.0" ~owner:(address 0) ~ctype:"CUSTOM" ~check:"binary"
    ~bytecode_b64:(Base64.encode_exn code))

let put_circle store index runtime code =
  let module C = Octra_core.Circles in
  let runtime = match C.runtime_of_string runtime with Ok value -> value | Error e -> failwith e in
  let info = C.{ circle_id = address index; runtime; version = 1L; owner = address 0;
    code_hash = C.sha256_hex code; stable_root = C.zero_hash_hex; assets_root = C.zero_hash_hex;
    privacy_class = Public; browser_mode = Native_sealed; resource_mode = Public_resources;
    policy_hash = None; members_root = None; export_policy = None; limits = C.default_limits } in
  await (S.deploy_circle store info);
  await (S.save_circle_program_code_b64 store info.circle_id (Base64.encode_exn code))

let seal store epoch =
  await (S.write store ["meta"; "last_epoch"] (string_of_int epoch));
  await (S.commit_epoch_batch store "inventory sample");
  await (S.tag_epoch store epoch);
  Option.get (await (S.get_head_hash store))

let read_text path =
  let input = open_in_bin path in
  Fun.protect ~finally:(fun () -> close_in_noerr input) (fun () ->
    really_input_string input (in_channel_length input))

let call_inventory binary root path epoch expected extra =
  let output = Filename.concat root "inventory.jsonl" in
  let errors = Filename.concat root "inventory.log" in
  let out = Unix.openfile output [Unix.O_WRONLY; Unix.O_CREAT; Unix.O_TRUNC] 0o600 in
  let err = Unix.openfile errors [Unix.O_WRONLY; Unix.O_CREAT; Unix.O_TRUNC] 0o600 in
  let args = [binary; "--inventory"; path; epoch; expected] @ extra |> Array.of_list in
  let pid = Fun.protect ~finally:(fun () -> Unix.close out; Unix.close err)
    (fun () -> Unix.create_process binary args Unix.stdin out err) in
  let status = wait pid in
  let raw = read_text output in
  let rows = String.split_on_char '\n' raw |> List.filter ((<>) "")
    |> List.map Yojson.Safe.from_string in
  let contains text fragment =
    let rec scan index = index + String.length fragment <= String.length text
      && (String.sub text index (String.length fragment) = fragment || scan (index + 1)) in
    scan 0 in
  expect "private state printed"
    (not (contains (raw ^ read_text errors) "PRIVATE_RECORD_MARKER"));
  status, rows

let finish rows =
  expect "inventory output is empty" (rows <> []);
  let result = List.hd (List.rev rows) in
  expect "inventory terminal marker missing"
    (J.member "kind" result = `String "inventory_result");
  expect "inventory has multiple terminal markers"
    (List.length (List.filter (fun row ->
      J.member "kind" row = `String "inventory_result") rows) = 1);
  result

let check_refused reason (status, rows) =
  expect "inventory refusal status differs" (status = Unix.WEXITED 2);
  let result = finish rows in
  expect "incomplete inventory marked complete"
    (J.member "traversal_complete" result = `Bool false);
  expect "inventory refusal reason differs" (J.member "reason" result = `String reason);
  List.iter (fun row -> expect "failed inventory included completion"
    (J.member "traversal_complete" row <> `Bool true)) rows

let check_inventory binary root =
  let path = Filename.concat root "catalog" in
  let code = "OCTB\001\000\000\000\001\000\000\000\023" in
  let next = "OCTB\001\000\000\000\002\000\000\000\043\023" in
  let circle_code = code and wasm = "\000asm\001\000\000\000" in
  let module C = Octra_core.Circles in
  let module D = Octra_core.Circle_deploy in
  let source = D.Direct { deployer = address 0; nonce = 9 } in
  let payload = C.{ runtime = Octb; privacy_class = Public; browser_mode = Native_sealed;
    resource_mode = Public_resources; code_b64 = None; policy_hash = None; members_root = None;
    export_policy = None; limits = default_limits } in
  let prepared = match D.prepare source payload with
    | Ok value -> value | Error (_, reason) -> failwith reason in
  let no_code = prepared.circle_id in
  let empty_source = D.Direct { deployer = address 0; nonce = 10 } in
  let empty_payload = {payload with code_b64 = Some ""} in
  let empty_prepared = match D.prepare empty_source empty_payload with
    | Ok value -> value | Error (_, reason) -> failwith reason in
  let store = await (S.open_store path) in
  let prior, current, commit = Fun.protect ~finally:(fun () -> await (S.close store)) (fun () ->
    await (S.begin_epoch_batch store);
    for index = 1 to 1153 do put_program store index code done;
    put_circle store 2000 "octb" circle_code;
    put_circle store 2001 "wasm_v1" wasm;
    (match await (D.write_prepared store source prepared payload) with
     | Ok id -> expect "Circle creation address differs" (id = no_code)
     | Error (_, reason) -> failwith reason);
    expect "new OCTB deployment accepted an empty image" (await
      (D.write_prepared store empty_source empty_prepared empty_payload) =
      Error ("circle_program_invalid", "verified Circle image required"));
    await (S.deploy_circle store empty_prepared.info);
    await (S.save_circle_program_code_b64 store empty_prepared.circle_id "");
    await (S.write store ["contracts"; address 1; "storage"; "secret"] "PRIVATE_RECORD_MARKER");
    await (S.write store ["circles"; address 2000; "stable"; "secret"] "PRIVATE_RECORD_MARKER");
    let prior = seal store 41 in
    let commit = Option.get (await (S.get_commit_hash store)) in
    await (S.begin_epoch_batch store);
    put_program store 1 next;
    let current = seal store 42 in
    prior, current, commit) in
  let before = files path in
  let status, rows = call_inventory binary root path "41" prior [] in
  expect "inventory failed" (status = Unix.WEXITED 0);
  expect "inventory changed store files" (files path = before);
  let header = List.hd rows in
  expect "inventory selected current head" (J.member "commit" header = `String commit);
  expect "inventory root differs" (J.member "ledger_root" header = `String prior);
  expect "inventory epoch differs" (J.member "epoch" header = `String "41");
  expect "inventory claims root authentication"
    (J.member "root_authentication" header = `String "external");
  let result = finish rows in
  expect "inventory traversal incomplete" (J.member "traversal_complete" result = `Bool true);
  expect "inventory program count differs" (J.member "programs" result = `Int 1153);
  expect "inventory Circle count differs" (J.member "circles" result = `Int 4);
  expect "inventory Circle program count differs" (J.member "circle_programs" result = `Int 2);
  expect "inventory no-code count differs" (J.member "circles_without_program" result = `Int 2);
  expect "inventory total count differs" (J.member "entries" result = `Int 1157);
  let programs = List.filter (fun row -> J.member "kind" row = `String "program") rows in
  let ids = List.map (fun row -> J.member "address" row |> J.to_string) programs in
  expect "inventory skipped or duplicated a program"
    (List.sort String.compare ids =
      List.sort String.compare (List.init 1153 (fun index -> address (index + 1))));
  List.iter (fun row ->
    let id = J.member "address" row |> J.to_string in
    expect "inventory code bytes differ" (J.member "bytecode_b64" row = `String (Base64.encode_exn code));
    expect "inventory code hash differs" (J.member "code_hash" row = `String (sha256 code));
    expect "inventory encoded hash differs"
      (J.member "bytecode_b64_sha256" row = `String (sha256 (Base64.encode_exn code)));
    expect "inventory metadata hash differs"
      (J.member "metadata_hashes" row = `List [`Assoc ["path", `List [`String "meta"];
        "sha256", `String (sha256 (metadata id code));
        "bytes", `Int (String.length (metadata id code))]])) programs;
  List.iter (fun (index, runtime, bytes) ->
    let row = List.find (fun row -> J.member "circle_id" row = `String (address index)) rows in
    expect "Circle program absent" (J.member "has_program" row = `Bool true);
    expect "Circle runtime differs" (J.member "runtime" row = `String runtime);
    expect "Circle bytecode differs" (J.member "bytecode_b64" row = `String (Base64.encode_exn bytes));
    expect "Circle code hash differs" (J.member "code_hash" row = `String (sha256 bytes));
    let hashes = J.member "metadata_hashes" row |> J.to_list in
    List.iter (fun (name, value) ->
      let field = List.find (fun item -> J.member "path" item = `List [`String name]) hashes in
      expect "Circle metadata hash differs" (J.member "sha256" field = `String (sha256 value)))
      ["runtime", runtime; "version", "1"; "owner", address 0; "code_hash", sha256 bytes])
    [2000, "octb", circle_code; 2001, "wasm_v1", wasm];
  let row = List.find (fun row -> J.member "circle_id" row = `String no_code) rows in
  expect "no-code Circle misclassified" (J.member "has_program" row = `Bool false);
  expect "no-code Circle bytes invented" (J.member "bytecode_b64" row = `Null);
  expect "no-code Circle hash invented" (J.member "bytecode_b64_sha256" row = `Null);
  expect "no-code Circle size differs" (J.member "bytecode_bytes" row = `Int 0);
  expect "no-code Circle stored hash differs" (J.member "code_hash" row = `String C.zero_hash_hex);
  expect "no-code Circle metadata omitted"
    (List.length (J.member "metadata_hashes" row |> J.to_list) = 4);
  let empty_row = List.find (fun row -> J.member "circle_id" row = `String empty_prepared.circle_id) rows in
  expect "empty Circle misclassified" (J.member "has_program" empty_row = `Bool false);
  expect "empty Circle bytes lost" (J.member "bytecode_b64" empty_row = `String "");
  expect "empty Circle encoded hash differs"
    (J.member "bytecode_b64_sha256" empty_row = `String (sha256 ""));
  List.iter (fun (name, value) ->
    let field = List.find (fun item -> J.member "path" item = `List [`String name])
      (J.member "metadata_hashes" row |> J.to_list) in
    expect "no-code Circle metadata hash differs" (J.member "sha256" field = `String (sha256 value)))
    ["runtime", "octb"; "version", "1"; "owner", address 0; "code_hash", C.zero_hash_hex];
  let index = sha256 "inventory index" in
  let folded = Octra_core.Epoch_index_commitment.folded_state_root
    ~ledger_state_root:prior ~epoch_index_root:index in
  let status, folded_rows = call_inventory binary root path "41" folded ["--index-root"; index] in
  expect "folded inventory failed" (status = Unix.WEXITED 0);
  expect "folded inventory changed records" (List.tl folded_rows = List.tl rows);
  let status, current_rows = call_inventory binary root path "42" current [] in
  expect "current inventory failed" (status = Unix.WEXITED 0);
  let changed = List.find (fun row -> J.member "address" row = `String (address 1)) current_rows in
  expect "current inventory used prior code"
    (J.member "bytecode_b64" changed = `String (Base64.encode_exn next));
  List.iter (fun (epoch, expected, extra, reason) ->
    check_refused reason (call_inventory binary root path epoch expected extra);
    expect "refused inventory changed store" (files path = before))
    ["41", current, [], "store snapshot root differs";
     "40", prior, [], "store snapshot branch missing";
     "41", folded, ["--index-root"; sha256 "other index"], "store snapshot root differs";
     "41", folded, [], "store snapshot root differs";
     "-1", prior, [], "inventory epoch is invalid";
     "41", "wrong", [], "inventory expected root is invalid";
     "41", folded, ["--index-root"; "wrong"], "inventory index root is invalid"];
  expect "inventory changed source" (files path = before)

let check_inventory_errors binary root =
  let program = ["contracts"; address 1] and circle = ["circles"; address 2000] in
  let put path value store = await (S.write store path value) in
  let remove path store = await (S.remove_path store path) in
  let cases = [
    "json", put (program @ ["meta"]) "{PRIVATE_RECORD_MARKER", "inventory metadata JSON is invalid";
    "duplicate", put (program @ ["meta"]) "{\"address\":\"a\",\"address\":\"b\"}",
      "inventory metadata has duplicate fields";
    "address", put (program @ ["meta"]) (metadata (address 2) "program"),
      "inventory metadata address differs";
    "meta_missing", remove (program @ ["meta"]), "inventory field is missing";
    "code_missing", remove (program @ ["bytecode"]), "inventory field is missing";
    "encoded", put (program @ ["bytecode"]) "!", "inventory bytecode encoding is invalid";
    "hash", put (program @ ["bytecode"]) (Base64.encode_exn "other"), "inventory bytecode hash differs";
    "circle_missing", remove (circle @ ["program"; "code_b64"]), "inventory Circle program is missing";
    "circle_wasm_missing", (fun store ->
      put (circle @ ["runtime"]) "wasm_v1" store;
      put (circle @ ["code_hash"]) Octra_core.Circles.zero_hash_hex store;
      remove (circle @ ["program"; "code_b64"]) store), "inventory Circle program is missing";
    "circle_encoded", put (circle @ ["program"; "code_b64"]) "!", "inventory bytecode encoding is invalid";
    "circle_code_node", (fun store ->
      put (circle @ ["code_hash"]) Octra_core.Circles.zero_hash_hex store;
      put (circle @ ["program"; "code_b64"; "unexpected"]) "PRIVATE_RECORD_MARKER" store),
      "inventory Circle bytecode is not a value";
    "circle_runtime", put (circle @ ["runtime"]) "PRIVATE_RECORD_MARKER", "inventory Circle runtime is invalid";
    "circle_hash", put (circle @ ["code_hash"]) (String.make 64 '0'), "inventory bytecode hash differs";
    "scalar", put program "PRIVATE_RECORD_MARKER", "inventory entry is not a directory";
    "namespace", put ["contracts"] "PRIVATE_RECORD_MARKER", "inventory namespace is not a directory";
    "epoch", (fun store -> await (S.write store ["meta"; "last_epoch"] "8")), "store snapshot epoch differs";
  ] in
  List.iter (fun (name, change, reason) ->
    let path = Filename.concat root name in
    let store = await (S.open_store path) in
    let expected = Fun.protect ~finally:(fun () -> await (S.close store)) (fun () ->
      await (S.begin_epoch_batch store);
      put_program store 1 "program";
      put_circle store 2000 "octb" "circle";
      await (S.write store ["meta"; "last_epoch"] "7");
      change store;
      await (S.commit_epoch_batch store "invalid inventory sample");
      await (S.tag_epoch store 7);
      Option.get (await (S.get_head_hash store))) in
    let before = files path in
    let response = call_inventory binary root path "7" expected [] in
    check_refused reason response;
    let _, rows = response in
    if String.starts_with ~prefix:"circle_" name then
      expect "partial program count differs" (J.member "programs" (finish rows) = `Int 1);
    expect "invalid inventory changed source" (files path = before)) cases;
  let path = Filename.concat root "empty_catalog" in
  let store = await (S.open_store path) in
  await (S.begin_epoch_batch store);
  let expected = seal store 9 in
  await (S.close store);
  let before = files path in
  let status, rows = call_inventory binary root path "9" expected [] in
  expect "empty inventory failed" (status = Unix.WEXITED 0);
  expect "empty inventory incomplete" (J.member "traversal_complete" (finish rows) = `Bool true);
  expect "empty inventory invented records" (J.member "entries" (finish rows) = `Int 0);
  expect "empty inventory changed source" (files path = before);
  let absent = Filename.concat root "absent_inventory" in
  check_refused "inventory read failed" (call_inventory binary root absent "9" expected []);
  expect "inventory created missing store" (not (Sys.file_exists absent));
  let path = Filename.concat root "imported_catalog" in
  let store = await (S.open_store path) in
  await (S.begin_epoch_batch store);
  put_program store 1 "OCTB\001\000\000\000\001\000\000\000\023";
  await (S.write store ["meta"; "last_epoch"] "10");
  await (S.commit_epoch_batch store "imported inventory sample");
  let expected = Option.get (await (S.get_head_hash store)) in
  await (S.close store);
  let before = files path in
  let status, rows = call_inventory binary root path "10" expected [] in
  expect "untagged inventory failed" (status = Unix.WEXITED 0);
  expect "untagged inventory incomplete" (J.member "traversal_complete" (finish rows) = `Bool true);
  expect "untagged inventory count differs" (J.member "programs" (finish rows) = `Int 1);
  check_refused "store snapshot branch missing" (call_inventory binary root path "9" expected []);
  check_refused "store snapshot root differs"
    (call_inventory binary root path "10" (String.make 128 '0') []);
  expect "untagged inventory changed source" (files path = before)

let check_inventory_records binary root =
  List.iter (fun (name, id, format, warning) ->
    let path = Filename.concat root name in
    let code = "OCTB\001\000\000\000\001\000\000\000\023" in
    let store = await (S.open_store path) in
    let expected = Fun.protect ~finally:(fun () -> await (S.close store)) (fun () ->
      await (S.begin_epoch_batch store);
      await (S.deploy_program store ~address:id ~code_hash:(sha256 code) ~version:"1.0.0"
        ~owner:(address 0) ~ctype:"CUSTOM" ~check:"binary" ~bytecode_b64:(Base64.encode_exn code));
      let expected = seal store 10 in
      if warning then begin
        let prior = await (S.Store.Head.get store.S.store) in
        await (S.begin_epoch_batch store);
        await (S.set_meta store "last_epoch" "11");
        await (S.commit_epoch_batch store "unverified split sample");
        let split = await (S.Store.Head.get store.S.store) in
        await (S.Store.Branch.set store.S.repo "pack_split_11" split);
        await (S.Store.Head.set store.S.store prior)
      end;
      expected) in
    let before = files path in
    let status, rows = call_inventory binary root path "10" expected [] in
    expect (name ^ " inventory failed") (status = Unix.WEXITED 0);
    expect (name ^ " inventory incomplete") (J.member "traversal_complete" (finish rows) = `Bool true);
    expect (name ^ " inventory count differs") (J.member "programs" (finish rows) = `Int 1);
    let row = List.find (fun row -> J.member "kind" row = `String "program") rows in
    expect (name ^ " inventory address differs") (J.member "address" row = `String id);
    expect (name ^ " inventory address format differs") (J.member "address_format" row = `String format);
    expect (name ^ " inventory hash differs") (J.member "code_hash" row = `String (sha256 code));
    if warning then
      expect "inventory storage warning disappeared"
        (read_text (Filename.concat root "inventory.log") |> String.split_on_char '\n'
         |> List.exists (String.ends_with ~suffix:"event = split_unverified action = retained"));
    expect (name ^ " inventory changed source") (files path = before))
    ["legacy_catalog", "oct" ^ String.make 44 '0', "legacy", false;
     "opaque_catalog", "stored-program", "opaque", false;
     "logged_catalog", address 1, "base58", true]

let () =
  if Array.length Sys.argv <> 2 then failwith "expected reader path";
  Test_workspace.with_dir "history_read" (fun root ->
    run Sys.argv.(1) root;
    check_inventory Sys.argv.(1) root;
    check_inventory_errors Sys.argv.(1) root;
    check_inventory_records Sys.argv.(1) root);
  Printf.printf "event = inventory status = pass\n%!"