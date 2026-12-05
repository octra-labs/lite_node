(* SPDX-License-Identifier: BSD-3-Clause *)
(* Copyright (c) 2023-2026 Octra Labs <dev@octra.org> *)

open Lwt.Syntax

module S = Octra_core.Store_irmin
module J = Octra_node_runtime.Consensus_finality_journal
module R = Octra_core.Fork_head_repair
module B = Octra_node_runtime.Fork_repair_boot
module F = Octra_consensus.Finality_log

let expect name value = if not value then failwith name

let ok = function
  | Ok value -> value
  | Error error -> failwith error

let gc_keep_case () =
  let proof_window = Int64.to_int J.history_limit in
  let read value name =
    if name = "OCTRA_GC_KEEP_EPOCHS" then value else None
  in
  expect "GC keep default differs"
    (S.gc_keep_epochs_of (read None) = Ok (Some 8192));
  expect "archive retention rejected" (S.gc_keep_epochs_of (read (Some "all")) = Ok None);
  expect "GC keep proof window rejected"
    (S.gc_keep_epochs_of (read (Some (string_of_int proof_window)))
     = Ok (Some proof_window));
  expect "GC keep below proof window accepted"
    (Result.is_error
       (S.gc_keep_epochs_of
          (read (Some (string_of_int (proof_window - 1))))));
  expect "GC keep above maximum accepted"
    (Result.is_error (S.gc_keep_epochs_of (read (Some "65537"))));
  expect "GC keep text accepted"
    (Result.is_error (S.gc_keep_epochs_of (read (Some "many"))))

let repair_source_case () =
  let source = Octra_core.Head_manifest.{
    schema_version;
    generation = 12;
    epoch_id = 12;
    state_root = "state";
    ledger_state_root = Some "ledger";
    irmin_commit = Some "first";
    txid_hi = 13L;
    txlog_seg = Some 1;
    txlog_off = Some 2;
    epochlog_off = Some 3;
    commit_id = "first";
    ts = 4.;
    quorum_cert_hash = Some "qc";
    epoch_index_hash = Some "index";
    epoch_index_root = Some "root";
  } in
  let rewritten = {
    source with
    irmin_commit = Some "second";
    commit_id = "second";
  } in
  expect "equivalent repair source rejected" (R.same_source source rewritten);
  expect "different repair root accepted"
    (not (R.same_source source { rewritten with state_root = "other" }))

let boot_head epoch root txid =
  Octra_core.Head_manifest.{
    schema_version;
    generation = epoch;
    epoch_id = epoch;
    state_root = root;
    ledger_state_root = Some root;
    irmin_commit = Some root;
    txid_hi = txid;
    txlog_seg = Some 0;
    txlog_off = Some 0;
    epochlog_off = Some 0;
    commit_id = root;
    ts = 0.;
    quorum_cert_hash = None;
    epoch_index_hash = Some root;
    epoch_index_root = Some root;
  }

let final_entry epoch root txid =
  F.{
    height = epoch;
    round = 0;
    proposal_id = root;
    tx_list_hash = root;
    state_root = root;
    creator_addr = root;
    txid_hi = txid;
    qc_hash = None;
    ts = 0.;
  }

let repair_boot_case () =
  let source = boot_head 12 "source" 13L in
  let target = boot_head 11 "target" 12L in
  let current = boot_head 14 "current" 15L in
  let plan = Octra_core.Fork_repair_log.{
    source;
    target_root = target.state_root;
    next_txid = 13L;
    head = target;
  } in
  let cleared = ref false in
  let rewound = ref false in
  let dropped = ref false in
  let deps head = B.{
    read_plan = (fun () -> Ok (Some plan));
    head = (fun () -> Some head);
    finality_at = (function
      | 11 -> Some (final_entry 11 "target" 12L)
      | 14 -> Some (final_entry 14 "current" 15L)
      | _ -> None);
    journal_committed = (fun () -> true);
    committed_for = (fun entry ->
      if entry.F.height = 14 then Ok () else Error "wrong current entry");
    rewind_journal = (fun _ -> rewound := true; Ok ());
    drop_after = (fun _ -> dropped := true; 3);
    clear = (fun () -> cleared := true);
  } in
  let advanced = B.run (deps current) in
  expect "advanced repair did not finish"
    (advanced = Ok (B.Resumed { target = 11; head = 14; dropped = 0 }));
  expect "advanced repair rewound journal" (not !rewound);
  expect "advanced repair dropped finality" (not !dropped);
  expect "advanced repair log survived" !cleared;
  cleared := false;
  let exact = B.run (deps target) in
  expect "target repair did not finish"
    (exact = Ok (B.Resumed { target = 11; head = 11; dropped = 3 }));
  expect "target repair did not rewind journal" !rewound;
  expect "target repair did not drop finality" !dropped;
  expect "target repair log survived" !cleared;
  cleared := false;
  let mismatched = B.run (deps { current with state_root = "other" }) in
  expect "advanced repair accepted mismatched HEAD" (Result.is_error mismatched);
  expect "mismatched repair cleared log" (not !cleared)

let rec remove path =
  match Unix.lstat path with
  | exception Unix.Unix_error (Unix.ENOENT, _, _) -> ()
  | stat when stat.Unix.st_kind = Unix.S_DIR ->
    Sys.readdir path |> Array.iter (fun name -> remove (Filename.concat path name));
    Unix.rmdir path
  | _ -> Unix.unlink path

let head store =
  let* commit = S.Store.Head.find store.S.store in
  match commit with
  | None -> failwith "head missing"
  | Some commit -> Lwt.return commit

let value store expected =
  let* actual = S.read store ["value"] in
  expect "restored contents differ" (actual = Some expected);
  Lwt.return_unit

let epoch store number contents =
  let* () = S.write store ["value"] contents in
  S.tag_epoch store number

let no_split store =
  let* branches = S.Store.Branch.list store.S.repo in
  expect "split branch survived rollback"
    (List.for_all (fun branch -> S.split_id branch = None) branches);
  expect "split epoch survived rollback" (store.S.split_epoch = None);
  Lwt.return_unit

let run path =
  let* store = S.open_store ~fresh:true path in
  let* () = Lwt.finalize (fun () ->
    let* () = epoch store 1 "restored" in
    let* () = epoch store 2 "discarded" in
    let* split = S.collect_pack_at store ~keep:1 2 in
    expect "initial split missing" (split = S.Gc_split 2);
    let* () = epoch store 3 "tip" in
    let* plan = S.collect_plan store ~keep:1 3 in
    expect "plan not reserved" (match plan with `Measure _ -> true | _ -> false);
    let* saved = head store in
    let* refused = S.rollback_to_epoch store 1 in
    expect "rollback entered collection plan" (Result.is_error refused);
    let* current = head store in
    expect "refused rollback changed head" (S.Store.Commit.hash current = S.Store.Commit.hash saved);
    let* () = S.clear_gc_plan store in
    let* result = S.rollback_to_epoch store 1 in
    ignore (ok result);
    let* () = no_split store in
    let* () = value store "restored" in
    let* repeated = S.rollback_to_epoch store 1 in
    ignore (ok repeated);
    no_split store
  ) (fun () -> S.close store) in
  let* store = S.open_store path in
  let* () = Lwt.finalize (fun () ->
    let* () = no_split store in
    let* () = value store "restored" in
    let* _ = S.drop_epoch_tags_after store 1 in
    let* () = S.write store ["kept"] "old-tree-value" in
    let* () = epoch store 2 "new-branch" in
    let* split = S.collect_pack_at store ~keep:1 2 in
    expect "replacement split missing" (split = S.Gc_split 2);
    let* () = epoch store 3 "new-tip" in
    let* plan = S.collect_plan store ~keep:1 3 in
    let floor, commit = match plan with
      | `Measure value -> value
      | `Done _ -> failwith "second plan missing"
    in
    let* tip = head store in
    let branch = Printf.sprintf "pack_split_%d" floor in
    let* () = S.Store.Branch.set store.S.repo branch tip in
    let _, _, generation = S.gc_measure_key store floor commit in
    let* rejected = S.start_pack_gc store ~keep:1 ~floor ~commit ~generation 3 in
    expect "same epoch replacement entered GC" (rejected = S.Gc_missing floor);
    let* () = S.Store.Branch.set store.S.repo branch commit in
    let* () = S.clear_gc_plan store in
    let* started = S.collect_pack_at ~free:Int64.max_int store ~keep:1 3 in
    expect "collection did not start" (match started with S.Gc_started _ -> true | _ -> false);
    if not (S.Store.Gc.is_finished store.S.repo) then begin
      let* refused = S.rollback_to_epoch store 2 in
      expect "rollback entered active GC" (Result.is_error refused);
      Lwt.return_unit
    end else Lwt.return_unit
  ) (fun () ->
    let* result = S.wait_pack_gc store in
    ignore (ok result);
    S.close store) in
  let* store = S.open_store path in
  Lwt.finalize (fun () ->
    let* () = value store "new-tip" in
    let* retained = S.read store ["kept"] in
    expect "GC removed restored tree value" (retained = Some "old-tree-value");
    let* old = S.read_at_epoch store 2 ["value"] in
    expect "GC removed retained epoch" (old = Some "new-branch");
    Lwt.return_unit
  ) (fun () -> S.close store)

let old_anchor path =
  let* store = S.open_store ~fresh:true path in
  let* () = Lwt.finalize (fun () ->
    let* () = epoch store 1 "old-head" in
    let* restored = head store in
    let* () = epoch store 2 "other-branch" in
    let* split = S.collect_pack_at store ~keep:1 2 in
    expect "old split missing" (split = S.Gc_split 2);
    S.Store.Head.set store.S.store restored
  ) (fun () -> S.close store) in
  let* store = S.open_store path in
  Lwt.finalize (fun () ->
    let* branches = S.Store.Branch.list store.S.repo in
    expect "opening the store removed the old split"
      (List.mem "pack_split_2" branches);
    expect "unverified split entered the GC plan" (store.S.split_epoch = None);
    let* () = value store "old-head" in
    let* restored = head store in
    let* split = S.collect_pack_at store ~keep:1 1 in
    (match split with
    | S.Gc_error reason -> Printf.printf "event = empty_split status = refused reason = %S\n%!" reason
    | _ -> failwith "empty repeated split was not refused");
    let* current = head store in
    let* unchanged = S.Store.Branch.list store.repo in
    expect "refused collection changed HEAD"
      (S.Store.Commit.hash current = S.Store.Commit.hash restored);
    expect "refused collection changed saved branches"
      (List.sort String.compare branches = List.sort String.compare unchanged);
    let* () = epoch store 3 "resumed" in
    let* resumed = head store in
    let* split = S.collect_pack_at store ~keep:1 3 in
    expect "explicit collection did not create a new split" (split = S.Gc_split 3);
    let* selected = S.Store.Branch.find store.repo "pack_split_3" in
    expect "new split does not name the resumed commit"
      (Option.fold ~none:false ~some:(fun commit ->
        S.Store.Commit.hash commit = S.Store.Commit.hash resumed) selected);
    let* branches = S.Store.Branch.list store.repo in
    expect "explicit collection retained the old split"
      (not (List.mem "pack_split_2" branches));
    value store "resumed"
  ) (fun () -> S.close store)

let test_space_retry path =
  let* store = S.open_store ~fresh:true path in
  Lwt.finalize (fun () ->
    let* () = epoch store 1 "one" in
    let* () = epoch store 2 "two" in
    let* _ = S.collect_pack_at store ~keep:1 2 in
    let* () = epoch store 3 "three" in
    let reads = ref 0 in
    let measure ~free store commit = incr reads; S.measure_pack ~free store commit in
    let collect free = S.collect_pack_at ~free ~measure store ~keep:1 3 in
    let* empty = collect 0L in
    expect "empty disk did not defer GC"
      (empty = S.Gc_space {free = 0L; need = S.gc_reserve});
    expect "empty disk scanned the pack" (!reads = 0);
    let* first = collect S.gc_reserve in
    let need = match first with S.Gc_space value -> value.need
      | _ -> failwith "space estimate did not defer" in
    expect "pack was not measured once" (!reads = 1);
    let* again = collect S.gc_reserve in
    expect "repeat changed space decision" (again = first);
    expect "space refusal rescanned the same commit" (!reads = 1);
    let* () = epoch store 4 "four" in
    let* appended = collect S.gc_reserve in
    expect "append changed fixed target estimate" (appended = first);
    expect "append rescanned fixed target" (!reads = 1);
    let* tip = head store in
    let* () = S.Store.Branch.set store.repo "pack_split_2" tip in
    let* _ = collect S.gc_reserve in
    expect "changed commit reused space estimate" (!reads = 2);
    let* unchanged = head store in
    expect "space checks changed committed head"
      (S.Store.Commit.hash tip = S.Store.Commit.hash unchanged);
    let* started = collect (Int64.add need 1_000_000L) in
    expect "space recovery did not start GC"
      (match started with S.Gc_started _ -> true | _ -> false);
    expect "space recovery rescanned checked commit" (!reads = 2);
    let* result = S.wait_pack_gc store in
    ignore (ok result);
    Lwt.return_unit
  ) (fun () -> S.close store)

let test_need_limit path =
  let* store = S.open_store ~fresh:true path in
  Lwt.finalize (fun () ->
    let* () = epoch store 1 "one" in
    let* () = epoch store 2 "two" in
    let* split = S.collect_pack_at store ~keep:1 2 in
    expect "GC limit split missing" (split = S.Gc_split 2);
    let* () = epoch store 3 "three" in
    let measure ~free:_ _ _ = Lwt.return (S.{bytes = Int64.max_int; records = 1L}, true) in
    let* result = S.collect_pack_at ~free:Int64.max_int ~measure store ~keep:1 3 in
    (match result with S.Gc_error reason -> failwith reason | _ -> ());
    expect "GC saturated need accepted"
      (result = S.Gc_space {free = Int64.max_int; need = Int64.max_int});
    expect "GC saturated need retained planning" (not store.gc_planning);
    expect "GC saturated need started collection"
      (S.Store.Gc.is_finished store.repo && store.split_epoch = Some 2
       && not (Sys.file_exists (Filename.concat path "store.1.prefix"))
       && not (Sys.file_exists (Filename.concat path "store.1.mapping")));
    value store "three"
  ) (fun () -> S.close store)

let test_measure_child () =
  let reaped () =
    match Unix.waitpid [Unix.WNOHANG] (-1) with
    | exception Unix.Unix_error (Unix.ECHILD, _, _) -> ()
    | _ -> failwith "GC measure child survived" in
  let size = S.{ records = 1L; bytes = 33L } in
  let files = List.init 8 (fun _ -> Unix.openfile "/dev/null" [Unix.O_RDONLY] 0) in
  let inherited = List.hd (List.rev files) in
  let* () = Lwt.finalize (fun () ->
    let* _ = S.gc_pack_child (fun () ->
      match Unix.fstat inherited with
      | exception Unix.Unix_error (Unix.EBADF, _, _) -> size
      | _ -> failwith "GC child inherited descriptor") in
    ignore (Unix.fstat inherited);
    Lwt.return_unit
  ) (fun () -> List.iter Unix.close files; Lwt.return_unit) in
  reaped ();
  let* actual = S.gc_pack_child (fun () -> size) in
  expect "GC measure result changed" (actual = size);
  reaped ();
  let* failed = Lwt.catch
    (fun () -> let* _ = S.gc_pack_child (fun () -> failwith "measure failure") in
      Lwt.return_false)
    (fun error -> Lwt.return (error = Failure "Failure(\"measure failure\")")) in
  expect "GC measure failure lost" failed;
  reaped ();
  let* expired = Lwt.catch
    (fun () -> let* _ = S.gc_pack_child ~timeout:0.02
      (fun () -> Unix.sleepf 1.; size) in Lwt.return_false)
    (fun error -> Lwt.return (error = Failure "GC measure timed out")) in
  expect "GC measure deadline ignored" expired;
  reaped ();
  let task = S.gc_pack_child (fun () -> Unix.sleepf 1.; size) in
  Lwt.cancel task;
  let* cancelled = Lwt.catch
    (fun () -> let* _ = task in Lwt.return_false)
    (fun error -> Lwt.return (error = Lwt.Canceled)) in
  expect "GC measure cancellation lost" cancelled;
  reaped ();
  Lwt.return_unit

let test_measure_append path =
  let* store = S.open_store ~fresh:true path in
  Lwt.finalize (fun () ->
    let* () = epoch store 1 "one" in
    let* () = epoch store 2 "two" in
    let* _ = S.collect_pack_at store ~keep:1 2 in
    let* () = epoch store 3 "three" in
    let measure ~free store commit =
      let work = S.measure_pack ~free store commit in
      let* () = epoch store 4 "four" in
      work in
    let* result = S.collect_pack_at ~free:S.gc_reserve ~measure store ~keep:1 3 in
    (match result with S.Gc_error reason -> failwith reason | _ -> ());
    expect "append invalidated physical measure"
      (match result with S.Gc_space {need; _} -> need > S.gc_reserve | _ -> false);
    value store "four"
  ) (fun () -> S.close store)

let test_measure_close path =
  let* store = S.open_store ~fresh:true path in
  let release = Filename.concat path "release" in
  let work = S.run_gc_measure store (fun () ->
    while not (Sys.file_exists release) do Unix.sleepf 0.01 done;
    S.{records = 1L; bytes = 33L}) in
  expect "GC child not owned" (Option.is_some store.gc_job);
  let caught = Lwt.catch (fun () -> let* _ = work in Lwt.return_false)
    (fun error -> Lwt.return (error = Lwt.Canceled)) in
  Lwt.finalize (fun () ->
    let* () = S.close store in
    expect "GC close retained child" (store.gc_job = None);
    let* cancelled = caught in
    expect "GC close left measure running" cancelled;
    let* refused = S.collect_pack_at store ~keep:1 2 in
    expect "GC entered closed store"
      (refused = S.Gc_error "GC store is closed");
    Lwt.return_unit
  ) (fun () -> Lwt.cancel work; let* _ = caught in Lwt.return_unit)

let test_measure_wait path =
  let* store = S.open_store ~fresh:true path in
  Lwt.finalize (fun () ->
    let release = Filename.concat path "release" in
    let work = S.run_gc_measure store (fun () ->
      while not (Sys.file_exists release) do Unix.sleepf 0.01 done;
      S.{records = 1L; bytes = 33L}) in
    let waiting = S.wait_pack_gc store in
    expect "GC wait skipped child" (Lwt.is_sleeping waiting);
    let file = open_out_gen [Open_wronly; Open_creat; Open_excl] 0o600 release in
    close_out file;
    let* _ = work in
    let* result = waiting in
    expect "GC wait failed" (result = Ok () && store.gc_job = None);
    Lwt.return_unit
  ) (fun () -> S.close store)

let test_plan_cancel path =
  let* store = S.open_store ~fresh:true path in
  Lwt.finalize (fun () ->
    store.gc_planning <- true;
    let* () = Lwt_mutex.lock store.tag_lock in
    let cleared = S.clear_gc_plan store in
    expect "GC plan cleanup did not wait" (Lwt.is_sleeping cleared);
    Lwt.cancel cleared;
    Lwt_mutex.unlock store.tag_lock;
    let* () = cleared in
    expect "GC cancelled cleanup retained plan" (not store.gc_planning);
    Lwt.return_unit
  ) (fun () -> S.close store)

let test_close_tags path =
  let* store = S.open_store ~fresh:true path in
  let* () = S.write store ["value"] "one" in
  let* () = Lwt_list.iter_s (S.tag_epoch store) (List.init 300 (fun index -> index + 1)) in
  let* split = S.collect_pack_at store ~keep:1 300 in
  expect "GC tag split missing" (split = S.Gc_split 300);
  let* () = epoch store 301 "two" in
  let work = S.collect_pack_at ~free:Int64.max_int store ~keep:1 301 in
  expect "GC tag removal did not yield" (Lwt.is_sleeping work);
  let closing = S.close store in
  expect "GC close skipped active tag operation" (Lwt.is_sleeping closing);
  let* () = closing in
  let* result = work in
  expect "GC worker started while closing" (match result with
    | S.Gc_error reason -> reason = "GC store closed before worker start"
    | _ -> false);
  expect "GC closing retained plan" (not store.gc_planning);
  expect "GC closing created output"
    (not (Sys.file_exists (Filename.concat path "store.1.prefix")));
  Lwt.return_unit

let test_debt_reopen path =
  let module Debt = Irmin_pack_unix.Gc_debt in
  let* store = S.open_store ~fresh:true path in
  let* () = S.write store ["value"] "before" in
  let* () = S.close store in
  let retained = Filename.concat path "store.99.prefix" in
  let channel = open_out_bin retained in
  output_string channel "retained evidence";
  close_out channel;
  Debt.save path { blocked = false; entries = [
    { path = retained; generation = 99; reason = "unlink refused" } ] };
  let* store = S.open_store path in
  expect "GC retired debt remained after node reopen"
    (S.Store.Gc.cleanup_debt store.repo = []);
  expect "GC retired file survived node reopen" (not (Sys.file_exists retained));
  let* () = S.write store ["value"] "after" in
  let* () = S.close store in
  let* store = S.open_store path in
  let* value = S.read store ["value"] in
  expect "GC debt blocked committed writes" (value = Some "after");
  expect "GC debt returned on second node reopen"
    (S.Store.Gc.cleanup_debt store.repo = []);
  S.close store

let test_open_lease path =
  let* store = S.open_store ~fresh:true path in
  let* () = S.write store ["value"] "lease" in
  let* () = S.close store in
  let lease = Irmin_pack_unix.Gc_debt.acquire path in
  let closed = ref false in
  let release () = if not !closed then (closed := true; Unix.close lease) in
  Lwt.finalize (fun () ->
    let* reader = S.open_store ~readonly:true path in
    let* () = value reader "lease" in
    let* () = S.close reader in
    let* refused = Lwt.catch
      (fun () -> Lwt_unix.with_timeout 1. (fun () ->
        let* store = S.open_store ~gc_wait_seconds:0.02 path in
        let+ () = S.close store in false))
      (function Unix.Unix_error ((Unix.EAGAIN | Unix.EWOULDBLOCK), "flock GC", _) -> Lwt.return_true
        | error -> Lwt.fail error) in
    expect "GC lease timeout was ignored" refused;
    let waiting = S.open_store path in
    expect "GC lease open did not wait" (Lwt.is_sleeping waiting);
    release ();
    let* store = Lwt_unix.with_timeout 1. (fun () -> waiting) in
    let* () = value store "lease" in
    let* () = S.close store in
    let output = open_out_bin (Irmin_pack_unix.Gc_debt.path path) in
    output_string output "broken";
    close_out output;
    let* corrupt = Lwt.catch
      (fun () -> Lwt_unix.with_timeout 1. (fun () ->
        let* store = S.open_store path in let+ () = S.close store in false))
      (function Failure reason when reason = "GC debt record invalid" -> Lwt.return_true
        | error -> Lwt.fail error) in
    expect "GC corrupt journal was retried or ignored" corrupt;
    Lwt.return_unit)
    (fun () -> release (); Lwt.return_unit)

let () =
  gc_keep_case ();
  repair_source_case ();
  repair_boot_case ();
  Lwt_main.run (test_measure_child ());
  Test_workspace.with_dir "gc-need-limit" (fun path -> Lwt_main.run (test_need_limit path));
  Test_workspace.with_dir "gc-append" (fun path -> Lwt_main.run (test_measure_append path));
  Test_workspace.with_dir "gc-close" (fun path -> Lwt_main.run (test_measure_close path));
  Test_workspace.with_dir "gc-wait" (fun path -> Lwt_main.run (test_measure_wait path));
  Test_workspace.with_dir "gc-cancel" (fun path -> Lwt_main.run (test_plan_cancel path));
  Test_workspace.with_dir "gc-tags" (fun path -> Lwt_main.run (test_close_tags path));
  Test_workspace.with_dir "gc-space" (fun path -> Lwt_main.run (test_space_retry path));
  Test_workspace.with_dir "gc-debt" (fun path -> Lwt_main.run (test_debt_reopen path));
  Test_workspace.with_dir "gc-lease" (fun path -> Lwt_main.run (test_open_lease path));
  let data = Filename.concat (Sys.getcwd ()) "runtime_data" in
  if not (Sys.file_exists data) then Unix.mkdir data 0o700;
  let path = Filename.concat data (Printf.sprintf "gc-head-%d" (Unix.getpid ())) in
  expect "test directory exists" (not (Sys.file_exists path));
  let old_path = path ^ "-old" in
  expect "old test directory exists" (not (Sys.file_exists old_path));
  Fun.protect ~finally:(fun () -> remove path; remove old_path) (fun () ->
    Lwt_main.run (let* () = run path in old_anchor old_path));
  Printf.printf "event = gc_head status = pass reopen = 3\n"