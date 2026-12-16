(* SPDX-License-Identifier: BSD-3-Clause *)
(* Copyright (c) 2023-2026 Octra Labs <dev@octra.org> *)

open Lwt.Infix

module Archive = Octra_bootstrap.Sync_archive
module Capture = Octra_bootstrap.Sync_capture
module Checkpoint = Octra_bootstrap.State_sync_checkpoint
module Clone = Octra_core.File_clone
module Head = Octra_core.Head_manifest
module Manifest = Octra_bootstrap.State_sync_manifest
module Store = Octra_core.Store_irmin
module Sync = Octra_bootstrap.State_sync

let expect reason value =
  if not value then failwith reason

let get = function
  | Ok value -> value
  | Error reason -> failwith reason

let read path = In_channel.with_open_bin path In_channel.input_all

let write path body =
  Out_channel.with_open_bin path (fun channel -> output_string channel body)

let sha body = Digestif.SHA256.(digest_string body |> to_hex)

let darwin = Sys.file_exists "/System/Library/CoreServices/SystemVersion.plist"

let can_clone source target =
  let cp = "/usr/bin/cp" in
  if darwin then true
  else if not (Sys.file_exists cp && Sys.file_exists "/proc/sys/kernel/ostype") then false
  else
    let args = [|cp; "--reflink=always"; "--"; source; target|] in
    let pid = Unix.create_process cp args Unix.stdin Unix.stdout Unix.stderr in
    snd (Unix.waitpid [] pid) = Unix.WEXITED 0

let pattern size seed = String.init size (fun index -> Char.chr ((index * seed + seed) land 255))

let blobs = [pattern 1 3; pattern 70_000 5; pattern 1_100_000 7; pattern 2_300_000 11]

let blob_path dir body = Filename.concat dir ("pvac/blobs/" ^ sha body ^ ".pk")

let test_clone () = Test_workspace.with_dir "file_clone" (fun root ->
  let path name = Filename.concat root name in
  let body = pattern 1_500_000 13 in
  write (path "source") body;
  Unix.chmod (path "source") 0o600;
  let required = can_clone (path "source") (path "probe") in
  let cloned = Clone.clone (path "source") (path "target") in
  expect "clone refused on a cloning file system" (cloned || not required);
  if cloned then begin
    let source = Unix.stat (path "source") in
    let target = Unix.lstat (path "target") in
    expect "clone shares the source inode" (source.st_ino <> target.st_ino);
    expect "clone is not a regular file" (target.st_kind = Unix.S_REG);
    expect "clone content differs" (read (path "target") = body);
    expect "clone mode differs" (not darwin || target.st_perm = 0o640)
  end
  else expect "refused clone left a target" (not (Sys.file_exists (path "target")));
  write (path "existing") "kept";
  Unix.symlink (path "existing") (path "pointer");
  expect "clone replaced a file" (not (Clone.clone (path "source") (path "existing")));
  expect "clone followed a target link" (not (Clone.clone (path "source") (path "pointer")));
  expect "refused clone changed a file" (read (path "existing") = "kept");
  expect "clone accepted a missing source" (not (Clone.clone (path "missing") (path "absent")));
  expect "missing source left a target" (not (Sys.file_exists (path "absent")));
  Unix.mkdir (path "folder") 0o700;
  expect "clone accepted a directory" (not (Clone.clone (path "folder") (path "tree")));
  expect "directory clone left a target" (not (Sys.file_exists (path "tree")));
  expect "clone created a parent" (not (Clone.clone (path "source") (path "none/target")));
  expect "clone accepted a zero byte" (not (Clone.clone (path "source\000x") (path "zero")));
  Unix.symlink (path "source") (path "link");
  if Clone.clone (path "link") (path "followed") then
    expect "linked source gave a link"
      ((Unix.lstat (path "followed")).st_kind = Unix.S_REG && read (path "followed") = body)
  else expect "linked source refused on a cloning file system" (not required))

let with_source root items action =
  let run = Lwt_main.run in
  let data_dir = Filename.concat root "origin" in
  let store = run (Store.open_store data_dir) in
  Fun.protect ~finally:(fun () -> run (Store.close store)) (fun () ->
    let tree = run (Store.begin_bulk store) in
    let tree = List.fold_left (fun tree (key, name, body) ->
      Store.write_blob store name body;
      run (Store.bulk_add tree ["pvac_hashes"; key] name)) tree items in
    let tree = run (Store.bulk_add tree ["programs"; "state"] "preserved") in
    run (Store.commit_bulk store tree "clone input");
    let commit = Option.get (run (Store.get_commit_hash store)) in
    let ledger = Option.get (run (Store.get_head_hash store)) in
    let head = Head.{ (Sync_archive_case.head 42) with state_root = sha "state";
      ledger_state_root = Some ledger; irmin_commit = Some commit;
      epoch_index_hash = Some (sha "index"); epoch_index_root = Some (sha "root") } in
    action store Capture.{ data_dir; store; head; roots = [] })

let named = List.mapi (fun index body -> "key" ^ string_of_int index, sha body, body) blobs

let checkpoint dir =
  Checkpoint.of_head ~chain_id:"octra-clone-test" ~config_hash:(sha "config")
    ~validator_set_hash:(sha "voters") ~created_at:1L ~valid_until:2L
    (Option.get (Head.load dir))

let draft dir =
  let total = ref 0 in
  let draft = Manifest.build_paced ~yield:(fun count -> total := !total + count)
    ~checkpoint:(checkpoint dir) ~source_dir:dir ~chunk_size:Manifest.chunk_size_min |> get in
  expect "manifest read count differs from set size"
    (Int64.of_int !total = draft.Manifest.manifest.total_size);
  draft

let test_blobs () = Test_workspace.with_dir "sync_clone" (fun root ->
  with_source root named (fun store source ->
    let calls = ref 0 in
    let clones = ref 0 in
    let counted origin target =
      incr calls;
      let cloned = Clone.clone origin target in
      if cloned then incr clones;
      cloned
    in
    let cloned = Filename.concat root "cloned" in
    let copied = Filename.concat root "copied" in
    let probe = Store.pvac_blob_path store (sha (List.hd blobs)) in
    let required = can_clone probe (Filename.concat root "probe") in
    let run = Lwt_main.run in
    let first = run (Capture.build ~clone:counted source ~target:cloned) |> get in
    let second = run (Capture.build ~clone:(fun _ _ -> false) source ~target:copied) |> get in
    expect "capture skipped a blob" (!calls = List.length blobs);
    expect "capture copied on a cloning file system" (not required || !clones = !calls);
    Printf.printf "event = sync_clone required = %b cloned = %d files = %d\n%!" required !clones !calls;
    expect "capture shapes differ" (first.files = second.files && first.bytes = second.bytes);
    let files = Sync.list_files cloned in
    expect "capture file lists differ" (files = Sync.list_files copied);
    List.iter (fun path ->
      let left = Filename.concat cloned path and right = Filename.concat copied path in
      expect "capture sizes differ"
        ((Unix.LargeFile.stat left).st_size = (Unix.LargeFile.stat right).st_size);
      expect "capture contents differ" (read left = read right)) files;
    List.iter (fun body ->
      let origin = (Unix.stat (Store.pvac_blob_path store (sha body))).st_ino in
      List.iter (fun dir ->
        let target = Unix.lstat (blob_path dir body) in
        expect "captured blob shares the store inode" (target.st_ino <> origin);
        expect "captured blob is not a regular file" (target.st_kind = Unix.S_REG);
        expect "captured blob differs" (read (blob_path dir body) = body)) [cloned; copied]) blobs;
    let left = draft cloned in
    let right = draft copied in
    expect "clone manifest differs" (left.manifest = right.manifest && left.manifest_hash = right.manifest_hash);
    expect "clone manifest rejected blob names" (Manifest.check_blob_names left.manifest = Ok ());
    List.iter (fun body ->
      let path = "pvac/blobs/" ^ sha body ^ ".pk" in
      expect "manifest blob entry differs"
        (List.exists (fun (file : Manifest.file) ->
          file.path = path && file.sha256 = sha body
          && file.size = Int64.of_int (String.length body)) left.manifest.files)) blobs;
    let short = Filename.concat root "short" in
    let refused = run (Capture.build ~clone:(fun _ target -> write target "short"; true) source ~target:short) in
    expect "short clone accepted" (refused = Error "Failure(\"state sync clone size differs\")");
    expect "short clone became visible" (not (Sys.file_exists short));
    expect "short clone stage remains" (not (Sys.file_exists (short ^ ".next")))))

let test_names () = Test_workspace.with_dir "sync_names" (fun root ->
  let items = ("key", sha "named", "other content") :: named in
  with_source root items (fun _ source ->
    let run = Lwt_main.run in
    let rejected = Filename.concat root "rejected" in
    let result = run (Capture.build source ~target:rejected) in
    expect "mismatched blob published"
      (result = Error "Failure(\"state sync PVAC blob hash mismatch\")");
    expect "mismatched blob became visible" (not (Sys.file_exists rejected));
    expect "mismatched blob stage remains" (not (Sys.file_exists (rejected ^ ".next")));
    let archive = Filename.concat root "archive" in
    Unix.mkdir archive 0o750;
    let checked = run (Archive.run_lwt archive (fun owner ->
      let target = Archive.path owner "unchecked" in
      let stage = target ^ ".next" in
      Capture.stage_owned owner source ~target >>= fun staged ->
      Lwt_preemptive.detach (fun () ->
        expect "capture hashed staged blobs" (Result.is_ok staged);
        let unchecked = draft stage in
        let result = Manifest.check_blob_names unchecked.manifest in
        Archive.remove_stage owner "unchecked";
        expect "removed stage remains" (not (Sys.file_exists stage));
        Ok result) ())) |> get in
    expect "manifest accepted mismatched blob"
      (checked = Error "state sync PVAC blob hash mismatch")))

let run () =
  test_clone ();
  test_blobs ();
  test_names ();
  print_endline "status = pass test = sync_clone"