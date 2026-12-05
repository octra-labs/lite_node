(* SPDX-License-Identifier: BSD-3-Clause *)
(* Copyright (c) 2023-2026 Octra Labs <dev@octra.org> *)

module Index = Octra_core.Chaindata_index
module Chain = Octra_core.Store_chaindata
module Sync = Octra_node_runtime.Sync_probe
module Rpc = Octra_node_runtime.Status_read_rpc

let require reason ok = if not ok then failwith reason

let reader base action =
  let index = Index.open_index ~readonly:true ~reader_lock:true (Filename.concat base "index") in
  Fun.protect ~finally:(fun () -> Index.close index) (fun () ->
    match Lmdb.Txn.go Lmdb.Ro index.env (fun txn ->
      ignore (Lmdb.Map.stat index.meta ~txn);
      action ()) with
    | Some value -> value | None -> failwith "reader aborted")

let child () = match Array.to_list Sys.argv with
  | [_; "--reader"; base] ->
    reader base (fun () -> print_endline "status = ready"; ignore (input_char stdin)); exit 0
  | [_; "--sync-head"; parent; kind; _; base; _; _] ->
    Sync.child (int_of_string parent) (fun () -> match kind with
      | "wait" -> reader base (fun () -> Unix.pause (); failwith "reader interrupted")
      | _ -> Yojson.Safe.to_string (`String "complete"))
  | _ -> ()

let with_reader base action =
  let input, send = Unix.pipe ~cloexec:true () in
  let recv, output = Unix.pipe ~cloexec:true () in
  let prog = Sys.executable_name in
  let pid = Unix.create_process prog [|prog; "--reader"; base|] input output Unix.stderr in
  Unix.close input; Unix.close output;
  let ch = Unix.in_channel_of_descr recv in
  let waited = ref None in
  let wait () = match !waited with
    | Some status -> status
    | None -> let status = Test_workspace.wait pid in waited := Some status; status in
  Fun.protect ~finally:(fun () ->
    Unix.close send; close_in_noerr ch;
    if !waited = None then Octra_core.Proof_frame.signal pid;
    ignore (wait ())) (fun () ->
    let ready, _, _ = Unix.select [recv] [] [] 5. in
    require "reader did not enter transaction" (ready <> [] && input_line ch = "status = ready");
    action pid (fun () ->
      Unix.kill pid Sys.sigkill;
      require "reader was not killed" (wait () = Unix.WSIGNALED Sys.sigkill)))

let pids index = Lmdb.Env.reader_list index.Index.env |> List.filter_map (fun line ->
  match String.split_on_char ' ' (String.trim line) with
  | pid :: _ -> int_of_string_opt pid | [] -> None)

let during dir chain live cancel =
  let open Lwt.Syntax in
  let work = Rpc.sync_head_read ~chain_id:"wait" ~data_dir:dir ~chaindata:chain ~epoch_id:0L () in
  let rec entered () =
    match List.filter (fun pid -> pid <> live && pid <> Unix.getpid ()) (pids chain.index) with
    | [pid] -> Lwt.return pid
    | [] when Lwt.is_sleeping work -> let* () = Lwt_unix.sleep 0.005 in entered ()
    | _ -> Lwt.fail_with "unexpected reader set" in
  Lwt.finalize (fun () ->
    let* pid = Lwt_unix.with_timeout 2. entered in
    if cancel then Lwt.cancel work else Unix.kill pid Sys.sigkill;
    let* stopped = Lwt.catch (fun () -> let+ _ = work in false)
      (function Lwt.Canceled -> Lwt.return cancel | End_of_file -> Lwt.return (not cancel)
        | error -> Lwt.fail error) in
    require "reader exit accepted" stopped;
    let rows = pids chain.index in
    require "dead reader retained after child exit" (not (List.mem pid rows));
    require "live reader lost after child exit" (List.mem live rows);
    Lwt.return_unit) (fun () ->
      Lwt.cancel work; Lwt.catch (fun () -> Lwt.map ignore work) (fun _ -> Lwt.return_unit))

let check dir =
  let base = Filename.concat dir "chaindata" in
  let chain = Chain.open_chaindata base in
  Fun.protect ~finally:(fun () -> if not chain.closed then Chain.close chain) (fun () ->
    with_reader base (fun live _ ->
      Lwt_main.run (Lwt_list.iter_s (during dir chain live) [false; true]);
      with_reader base (fun dead kill ->
        require "reader absent before kill" (List.mem dead (pids chain.index));
        kill ();
        let answer = Lwt_main.run (Rpc.sync_head_read ~chain_id:"done" ~data_dir:dir
          ~chaindata:chain ~epoch_id:0L ()) in
        require "completed child failed" (answer = Error "complete");
        require "successful child changed reader table" (List.mem dead (pids chain.index));
        Chain.close chain;
        let path = Filename.concat base "index" in
        let ro = Index.open_index ~readonly:true ~reader_lock:true path in
        Fun.protect ~finally:(fun () -> Index.close ro) (fun () ->
          require "read-only open cleared reader slot" (List.mem dead (pids ro)));
        let next = Chain.open_chaindata base in
        Fun.protect ~finally:(fun () -> Chain.close next) (fun () ->
          let rows = pids next.index in
          require "dead reader retained on restart" (not (List.mem dead rows));
          require "live reader lost on restart" (List.mem live rows)))))

let () =
  child ();
  Test_workspace.with_dir "reader_exit" check;
  print_endline "status = pass test = reader_exit"