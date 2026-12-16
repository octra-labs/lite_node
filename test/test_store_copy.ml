(* SPDX-License-Identifier: BSD-3-Clause *)
(* Copyright (c) 2023-2026 Octra Labs <dev@octra.org> *)

module S = Octra_core.Store_irmin
module Head = Octra_core.Head_manifest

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

let invoke_args binary root arguments =
  let rec output index =
    let path = Filename.concat root (Printf.sprintf "copy-%d.log" index) in
    try Unix.openfile path [Unix.O_WRONLY; Unix.O_CREAT; Unix.O_EXCL] 0o600 with
    | Unix.Unix_error (Unix.EEXIST, _, _) -> output (index + 1) in
  let out = output 0 in
  let pid = Fun.protect ~finally:(fun () -> Unix.close out)
    (fun () -> Unix.create_process binary
      (Array.of_list (binary :: arguments)) Unix.stdin out out) in
  wait pid

let invoke binary root source target commit hash =
  invoke_args binary root [source; target; commit; hash]

let rec chmod path writable =
  if Sys.is_directory path then begin
    if writable then Unix.chmod path 0o700;
    Sys.readdir path |> Array.iter (fun name -> chmod (Filename.concat path name) writable);
    if not writable then Unix.chmod path 0o500
  end else Unix.chmod path (if writable then 0o600 else 0o400)

let run binary root =
  let path = Filename.concat root "source" in
  let store = Lwt_main.run (S.open_store path) in
  Lwt_main.run (S.write store ["meta"; "epoch"] "41");
  Lwt_main.run (S.write store ["sample"; "binary"] "\000\255value");
  for index = 0 to 299 do
    Lwt_main.run (S.write store ["wide"; string_of_int index] "same value")
  done;
  let commit = Lwt_main.run (S.get_commit_hash store) |> Option.get in
  let hash = Lwt_main.run (S.get_head_hash store) |> Option.get in
  Lwt_main.run (S.close store);
  let before = files path in
  let target = Filename.concat root "copy" in
  let refused source target commit hash =
    expect "invalid copy accepted"
      (invoke binary root source target commit hash = Unix.WEXITED 2);
    expect "source bytes changed" (files path = before) in
  refused path target commit (String.make (String.length hash) '0');
  expect "wrong root created target" (not (Sys.file_exists target));
  refused path target (String.make (String.length commit) '0') hash;
  expect "wrong commit created target" (not (Sys.file_exists target));
  refused path (Filename.concat path "copy") commit hash;
  refused path path commit hash;
  let link = Filename.concat root "link" in
  Unix.symlink path link;
  refused link (Filename.concat path "copy") commit hash;
  let dangling = Filename.concat root "dangling" in
  Unix.symlink (Filename.concat root "missing") dangling;
  refused path dangling commit hash;
  let absent = Filename.concat root "absent" in
  refused absent target commit hash;
  expect "missing source created" (not (Sys.file_exists absent));
  let interrupted = target ^ ".next" in
  Unix.mkdir interrupted 0o700;
  let retained = Filename.concat interrupted "evidence" in
  let channel = open_out_bin retained in
  output_string channel "interrupted";
  close_out channel;
  let saved_work = files interrupted in
  chmod path false;
  Fun.protect ~finally:(fun () -> chmod path true) (fun () ->
    expect "copy failed" (invoke binary root path target commit hash = Unix.WEXITED 0));
  expect "source changed after copy" (files path = before);
  expect "retry changed interrupted copy" (files interrupted = saved_work);
  let restored = Lwt_main.run (S.open_store ~readonly:true target) in
  expect "copied commit differs" (Lwt_main.run (S.get_commit_hash restored) = Some commit);
  expect "copied root differs" (Lwt_main.run (S.get_head_hash restored) = Some hash);
  expect "copied epoch differs" (Lwt_main.run (S.read restored ["meta"; "epoch"]) = Some "41");
  expect "copied bytes differ"
    (Lwt_main.run (S.read restored ["sample"; "binary"]) = Some "\000\255value");
  for index = 0 to 299 do
    expect "copied wide tree differs"
      (Lwt_main.run (S.read restored ["wide"; string_of_int index]) = Some "same value")
  done;
  Lwt_main.run (S.close restored);
  let saved = files target in
  refused path target commit hash;
  expect "existing target changed" (files target = saved);
  Printf.printf "event = store_copy status = pass\n%!"

let write path bytes =
  let channel = open_out_bin path in
  Fun.protect ~finally:(fun () -> close_out_noerr channel)
    (fun () -> output_string channel bytes)

let digest bytes = Digestif.SHA256.(digest_string bytes |> to_hex)

let test_profile binary source (head : Head.t) =
  let file = Head.path source and path = Filename.concat source "irmin_store" in
  let profile = digest "historical execution" in
  let other = String.sub profile 0 63 ^ "7" in
  let check point ?pin expected reason =
    let bytes = Head.to_json point in
    let pin = Option.value pin ~default:(digest bytes) in
    write file bytes;
    let args, status = match expected with
      | None -> ["--read-profile"; source; pin], "observed"
      | Some wanted -> ["--check-profile"; source; pin; wanted], "matched" in
    let before = files source in
    let code, line = Lwt_main.run (Lwt_process.with_process_full ~timeout:20.
      (binary, Array.of_list (binary :: args)) (fun child ->
        let open Lwt.Syntax in
        let* out, err = Lwt.both (Lwt_io.read child#stdout) (Lwt_io.read child#stderr) in
        let+ code = child#status in code, out ^ err)) in
    let result, text = match reason with
      | Ok seen -> 0, Printf.sprintf "event = historical_profile status = %s epoch = %d head = %s profile = %s readonly = true"
          status point.epoch_id pin seen
      | Error why -> 2, Printf.sprintf "event = store_copy status = refused reason = %S" (Printexc.to_string (Failure why)) in
    expect ("historical profile result differs: " ^ text ^ " received " ^ line)
      (code = Unix.WEXITED result && line = text ^ "\n");
    expect "profile inspection changed source" (files source = before) in
  let saved = Ok profile and absent = Ok "absent" and different = Error "historical profile differs" in
  check head None absent;
  check head (Some "absent") absent;
  check head (Some profile) different;
  check head ~pin:other None (Error "HEAD digest differs");
  let change f =
    let store = Lwt_main.run (S.open_store path) in
    Fun.protect ~finally:(fun () -> Lwt_main.run (S.close store)) (fun () ->
      f store;
      let commit = Lwt_main.run (S.get_commit_hash store) |> Option.get in
      let ledger = Lwt_main.run (S.get_head_hash store) |> Option.get in
      let index = digest "historical epoch index" in
      let state_root = Octra_core.Epoch_index_commitment.folded_state_root ~ledger_state_root:ledger ~epoch_index_root:index in
      {head with irmin_commit = Some commit; ledger_state_root = Some ledger; epoch_index_root = Some index;
        epoch_index_hash = Some (digest "historical epoch"); state_root}) in
  let marker = ["meta"; "execution_profile"] in
  let put store key value = Lwt_main.run (S.write store key value) in
  let set epoch store = put store marker (Printf.sprintf "{\"epoch\":%d,\"profile\":\"%s\"}" epoch profile) in
  let first = change (fun store -> set head.epoch_id store; put store ["meta"; "current_epoch"] "42") in
  check first None saved;
  check first (Some profile) saved;
  check first (Some other) different;
  check first (Some "absent") different;
  check {first with irmin_commit = head.irmin_commit} None (Error "historical profile snapshot differs");
  let ledger = Option.get first.ledger_state_root in
  let moved = String.sub ledger 0 (String.length ledger - 1) ^ (if String.ends_with ~suffix:"0" ledger then "1" else "0") in
  let state_root = Octra_core.Epoch_index_commitment.folded_state_root
    ~ledger_state_root:moved ~epoch_index_root:(Option.get first.epoch_index_root) in
  check {first with ledger_state_root = Some moved; state_root} (Some profile) (Error "historical profile snapshot differs");
  check {first with epoch_id = head.epoch_id + 1} (Some profile) (Error "historical profile snapshot differs");
  check head None (Error "historical profile snapshot differs");
  check (change (set 40)) None (Error "execution profile epoch differs");
  check (change (fun store -> put store marker "{}")) None (Error "execution profile marker is invalid");
  check (change (fun store -> set 41 store; put store ["meta"; "current_epoch"] "43")) (Some profile)
    (Error "execution profile current epoch differs");
  check (change (fun store ->
    put store ["meta"; "current_epoch"] "42";
    Lwt_main.run (S.remove_path store marker); put store (marker @ ["row"]) profile))
    (Some "absent") (Error "expected metadata value: execution_profile")

let test_head binary root =
  let source = Filename.concat root "head_source" in
  Unix.mkdir source 0o700;
  let path = Filename.concat source "irmin_store" in
  let store = Lwt_main.run (S.open_store path) in
  Lwt_main.run (S.set_meta store "last_epoch" "41");
  Lwt_main.run (S.write store ["accounts"; "test"; "cipher"] "0");
  Lwt_main.run (S.write store ["index"; "by_epoch"; "31"] "unknown history bytes");
  Lwt_main.run (S.write store ["sample"; "binary"] "\000\255cipher");
  let commit = Lwt_main.run (S.get_commit_hash store) |> Option.get in
  let ledger = Lwt_main.run (S.get_head_hash store) |> Option.get in
  Lwt_main.run (S.close store);
  let head = Head.{schema_version = 3; generation = 41; epoch_id = 41;
    state_root = ledger; ledger_state_root = None; irmin_commit = Some commit;
    txid_hi = 400L; txlog_seg = Some 7; txlog_off = Some 901;
    epochlog_off = Some 180; commit_id = "copy-test-41"; ts = 100.;
    quorum_cert_hash = None; epoch_index_hash = None; epoch_index_root = None} in
  let head_path = Head.path source in
  let raw = match Yojson.Safe.from_string (Head.to_json head) with
    | `Assoc fields -> `Assoc (List.filter (fun (name, _) ->
        not (List.mem name ["ledger_state_root"; "epoch_index_hash"; "epoch_index_root"])) fields)
      |> Yojson.Safe.to_string
    | _ -> failwith "HEAD encoding differs" in
  write head_path raw;
  let pinned = digest raw in
  let target = Filename.concat root "head_copy" in
  let refused ?(identity = pinned) label target =
    let before = files source in
    expect (label ^ " accepted")
      (invoke_args binary root ["--head"; source; target; identity] = Unix.WEXITED 2);
    expect "refused HEAD copy changed source" (files source = before);
    expect "refused HEAD copy created target" (not (Sys.file_exists target)) in
  refused ~identity:(String.make 64 '0') "wrong digest" target;
  refused ~identity:"wrong" "invalid digest" target;
  let alter label value =
    let bytes = Head.to_json value in
    write head_path bytes;
    refused ~identity:(digest bytes) label target;
    write head_path raw in
  alter "missing commit" {head with irmin_commit = None};
  alter "wrong commit" {head with irmin_commit = Some (String.make (String.length commit) '0')};
  alter "wrong root" {head with state_root = String.make (String.length ledger) '0'};
  alter "wrong epoch" {head with epoch_id = 42};
  alter "wrong ledger" {head with state_root = String.make (String.length ledger) '0';
    ledger_state_root = Some ledger};
  alter "wrong folded root" {head with ledger_state_root = Some ledger;
    epoch_index_hash = Some (digest "epoch"); epoch_index_root = Some (digest "index")};
  alter "missing ledger" {head with epoch_index_hash = Some (digest "epoch"); epoch_index_root = Some (digest "index")};
  refused "target inside source" (Filename.concat source "copy");
  let absent = Filename.concat root "no_data" in
  expect "absent source accepted"
    (invoke_args binary root ["--head"; absent; target; pinned] = Unix.WEXITED 2);
  expect "absent source created" (not (Sys.file_exists absent));
  let saved = Filename.concat root "saved_head" in
  Unix.rename head_path saved;
  expect "missing HEAD accepted"
    (invoke_args binary root ["--head"; source; target; pinned] = Unix.WEXITED 2);
  expect "missing HEAD created target" (not (Sys.file_exists target));
  Unix.symlink saved head_path;
  expect "HEAD link accepted"
    (invoke_args binary root ["--head"; source; target; pinned] = Unix.WEXITED 2);
  Unix.unlink head_path;
  Unix.mkfifo head_path 0o600;
  expect "HEAD pipe accepted"
    (invoke_args binary root ["--head"; source; target; pinned] = Unix.WEXITED 2);
  Unix.unlink head_path;
  Unix.rename saved head_path;
  write head_path (String.make (Head.max_record_bytes + 1) ' ');
  refused "oversized HEAD" target;
  write head_path "{}";
  refused ~identity:(digest "{}") "empty HEAD" target;
  write head_path raw;
  let moved = Filename.concat root "moved_irmin" in
  Unix.rename path moved;
  expect "missing Irmin accepted"
    (invoke_args binary root ["--head"; source; target; pinned] = Unix.WEXITED 2);
  expect "missing Irmin created source" (not (Sys.file_exists path));
  Unix.symlink moved path;
  expect "Irmin link accepted"
    (invoke_args binary root ["--head"; source; target; pinned] = Unix.WEXITED 2);
  Unix.unlink path;
  Unix.rename moved path;
  let pvac = Filename.concat source "pvac" in
  Unix.mkdir pvac 0o700;
  write (Filename.concat pvac "sample.pk") "test-public-key-bytes";
  write (Filename.concat pvac "sample.kat") "test-kat-bytes";
  let copied label target =
    let before = files source in
    expect label
      (invoke_args binary root ["--head"; source; target; pinned] = Unix.WEXITED 0);
    expect "HEAD copy changed source" (files source = before);
    expect "HEAD copy became node data" (not (Sys.file_exists (Head.path target)));
    let restored = Lwt_main.run (S.open_store ~readonly:true target) in
    Fun.protect ~finally:(fun () -> Lwt_main.run (S.close restored)) (fun () ->
      expect "HEAD copy commit differs" (Lwt_main.run (S.get_commit_hash restored) = Some commit);
      expect "HEAD copy ledger differs" (Lwt_main.run (S.get_head_hash restored) = Some ledger);
      expect "HEAD copy epoch differs" (Lwt_main.run (S.get_meta restored "last_epoch") = Some "41");
      expect "HEAD copy normalized cipher"
        (Lwt_main.run (S.read restored ["accounts"; "test"; "cipher"]) = Some "0");
      expect "HEAD copy dropped history subtree"
        (Lwt_main.run (S.read restored ["index"; "by_epoch"; "31"]) = Some "unknown history bytes");
      expect "HEAD copy altered bytes"
        (Lwt_main.run (S.read restored ["sample"; "binary"]) = Some "\000\255cipher")) in
  chmod source false;
  Fun.protect ~finally:(fun () -> chmod source true) (fun () ->
    copied "copy without history failed" target);
  let history = Filename.concat source "chaindata" in
  Unix.mkdir history 0o700;
  List.iter (fun name -> write (Filename.concat history name) "invalid-history")
    ["epoch_meta"; "epochlog"; "txlog"; "tx_loc"; "txid_loc"; "addr_tx"];
  let before = files source in
  Unix.chmod history 0;
  let second = Filename.concat root "head_copy_corrupt" in
  Fun.protect ~finally:(fun () -> Unix.chmod history 0o700) (fun () ->
    expect "copy inspected unreadable history"
      (invoke_args binary root ["--head"; source; second; pinned] = Unix.WEXITED 0));
  expect "copy changed source with unreadable history" (files source = before);
  let restored = Lwt_main.run (S.open_store ~readonly:true second) in
  expect "corrupt history changed copy root" (Lwt_main.run (S.get_head_hash restored) = Some ledger);
  expect "corrupt history changed copy commit" (Lwt_main.run (S.get_commit_hash restored) = Some commit);
  Lwt_main.run (S.close restored);
  let index = digest "index" in
  let folded = Octra_core.Epoch_index_commitment.folded_state_root
    ~ledger_state_root:ledger ~epoch_index_root:index in
  let modern = {head with state_root = folded; ledger_state_root = Some ledger;
    epoch_index_hash = Some (digest "epoch"); epoch_index_root = Some index} in
  let bytes = Head.to_json modern in
  write head_path bytes;
  let third = Filename.concat root "head_copy_folded" in
  expect "folded HEAD refused"
    (invoke_args binary root ["--head"; source; third; digest bytes] = Unix.WEXITED 0);
  let restored = Lwt_main.run (S.open_store ~readonly:true third) in
  expect "folded HEAD copied wrong ledger" (Lwt_main.run (S.get_head_hash restored) = Some ledger);
  Lwt_main.run (S.close restored);
  let bytes = Head.to_json {head with ledger_state_root = Some ledger} in
  write head_path bytes;
  let fourth = Filename.concat root "head_copy_ledger" in
  expect "explicit ledger HEAD refused"
    (invoke_args binary root ["--head"; source; fourth; digest bytes] = Unix.WEXITED 0);
  let restored = Lwt_main.run (S.open_store ~readonly:true fourth) in
  expect "explicit ledger HEAD copied wrong root" (Lwt_main.run (S.get_head_hash restored) = Some ledger);
  Lwt_main.run (S.close restored);
  test_profile binary source head;
  Printf.printf "event = store_copy_head status = pass\n%!"

let test_programs binary root =
  let dir = Filename.concat root "programs" in
  Unix.mkdir dir 0o700;
  let path = Filename.concat dir "irmin_store" in
  let run = Lwt_main.run in
  let address c = Octra_core.Crypto.Address.address_from_pubkey (Base64.encode_exn (String.make 32 c)) in
  let left, right = match List.sort String.compare [address 'A'; address 'B'] with
    | [a; b] -> a, b | _ -> failwith "missing test addresses" in
  let image = Octra_vm.Bytecode.encode [|Octra_vm.Program_vm.STOP|] in
  let save edit =
    let store = run (S.open_store path) in
    Fun.protect ~finally:(fun () -> run (S.close store)) (fun () ->
      edit store;
      let state_root = Option.get (run (S.get_head_hash store)) in
      let head = Head.{schema_version = 3; generation = 41; epoch_id = 41; state_root;
        ledger_state_root = None; irmin_commit = run (S.get_commit_hash store); txid_hi = 400L;
        txlog_seg = Some 2; txlog_off = Some 100; epochlog_off = Some 80; commit_id = "programs-41";
        ts = 100.; quorum_cert_hash = None; epoch_index_hash = None; epoch_index_root = None} in
      let raw = Head.to_json head in write (Head.path dir) raw; digest raw) in
  let pin = save (fun store ->
    run (S.set_meta store "last_epoch" "41");
    let install address bytes =
      run (S.deploy_program store ~address ~code_hash:(digest bytes) ~version:"old" ~owner:left
        ~ctype:"CUSTOM" ~check:"binary" ~bytecode_b64:(Base64.encode_exn bytes)) in
    install right "other image"; install left image;
    run (S.write store ["contracts"; left; "storage"; "item"] "saved");
    run (S.write store (S.account_data_path left)
      (Octra_core.Account_pack.old {Octra_core.Ledger_types.empty_account with balance = Z.of_int 701}))) in
  let inspect pin =
    let before = files dir in
    let cmd = binary, [|binary; "--program-inventory"; dir; pin|] in
    let status, out, err = run (Lwt_process.with_process_full ~timeout:20. cmd (fun p ->
      let open Lwt.Syntax in
      let* out, err = Lwt.both (Lwt_io.read p#stdout) (Lwt_io.read p#stderr) in
      let+ code = p#status in code, out, err)) in
    expect "program inspection changed source" (files dir = before);
    status, out, err in
  let status, out, err = inspect pin in
  expect ("program inventory did not return its report: " ^ err) (status = Unix.WEXITED 0);
  let open Yojson.Safe.Util in
  let report = Yojson.Safe.from_string out in
  let rows = report |> member "programs" |> to_list in
  expect "program inventory skipped or reordered an address" (List.map (fun row -> row |> member "address" |> to_string) rows = [left; right]);
  let a = List.hd rows and b = List.nth rows 1 in
  expect "program identity, state or balance differs" (member "head_sha256" report = `String pin
    && member "code_sha256" a = `String (digest image) && member "format" a = `String "OCTB"
    && member "owner" a = `String left && member "code_check" a = `String "binary"
    && member "balance_raw" a = `String "701" && member "storage_root" a <> `Null
    && member "format" b = `String "unknown" && member "balance_raw" b = `String "0" && member "storage_root" b = `Null);
  let refused pin error =
    let code, out, err = inspect pin in
    let msg = Printf.sprintf "event = store_copy status = refused reason = %S\n" (Printexc.to_string error) in
    expect ("program inventory refusal differs: " ^ err) (code = Unix.WEXITED 2 && out = "" && err = msg) in
  refused (digest "another HEAD") (Failure "HEAD digest differs");
  let changed = save (fun store -> run (S.write store ["contracts"; right; "bytecode"] (Base64.encode_exn image))) in
  refused changed (Failure "program bytecode digest differs");
  let unreadable = save (fun store -> run (S.write store ["contracts"; right; "meta"] "{}")) in
  refused unreadable (Failure "program metadata missing or unreadable");
  let missing = save (fun store -> run (S.remove_path store ["contracts"; right; "meta"])) in
  refused missing (Invalid_argument "program origin record missing")

let () =
  if Array.length Sys.argv <> 2 then failwith "expected copy tool path";
  Test_workspace.with_dir "store_copy" (fun root ->
    run Sys.argv.(1) root;
    test_head Sys.argv.(1) root;
    test_programs Sys.argv.(1) root;
    Store_circle_pin.check Sys.argv.(1) root ~write ~files)