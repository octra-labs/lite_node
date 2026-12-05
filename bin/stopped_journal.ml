(* SPDX-License-Identifier: BSD-3-Clause *)
(* Copyright (c) 2023-2026 Octra Labs <dev@octra.org> *)

module K = Octra_core
module N = Octra_node_runtime
module D = K.Store_chaindata
module I = K.Chaindata_index
module H = K.Head_manifest
module S = K.Store_irmin

let get = function Ok value -> value | Error why -> failwith why
let require reason value = if not value then failwith reason

let run ~source ~target ~head_pin ~sha256 ~signers =
  let module R = N.Opening_release in
  let release = get (R.pinned_stopped ~head:head_pin ~sha256 ~signers) in
  let raw = H.contents source in
  let (trust, prepare), _ = get (R.sealed_files ~predecessor:release.predecessor ~sha256 ~head:raw release.raw) in
  let rules = get (Option.to_result ~none:"stopped rule table missing" trust.rules) in
  let stop = get (Option.to_result ~none:"stopped parent missing" (K.Rule_graph.stopped_parent rules)) in
  let head = stop.head in
  require "stopped suffix cursor exceeds range" (head.txid_hi >= -1L && head.txid_hi < Int64.max_int
    && head.epoch_id < max_int);
  require "stopped suffix requires a legacy index boundary" (head.epoch_index_hash = None
    && head.epoch_index_root = None && H.ledger_state_root head = head.state_root);
  let next = Int64.succ head.txid_hi in
  let entries = K.Stopped_cursor.entries sha256 next in
  let inspect dir =
    let open Lwt.Syntax in
    let* store = S.open_store ~readonly:true (Filename.concat dir "irmin_store") in
    Lwt.finalize (fun () ->
      let* commit = S.get_commit_hash store in
      let* root = S.get_head_hash store in
      require "stopped suffix Irmin parent differs" (commit = head.irmin_commit && root = Some head.state_root);
      let* prepared = prepare store in
      let frame = get prepared in
      let* joined = N.Opening_frame.inspect frame ~rules ~epoch:(head.epoch_id + 1) ~head:(fun () -> H.load dir)
        store (N.Startup_epoch_shell.committed head) in
      require "stopped suffix height differs" (get joined = head.epoch_id + 1);
      Lwt.return (N.Opening_frame.root frame)) (fun () -> S.close store) in
  let dir = match target with
    | None -> source
    | Some (path, copy) ->
      let old = Unix.realpath source in
      let path = Filename.concat (Unix.realpath (Filename.dirname path)) (Filename.basename path) in
      require "stopped suffix target is inside source" (path <> old && not (String.starts_with ~prefix:(old ^ "/") path));
      Unix.mkdir path 0o700;
      copy (Filename.concat path "irmin_store") head;
      let fd = Unix.openfile (H.path path) [Unix.O_WRONLY; Unix.O_CREAT; Unix.O_EXCL; Unix.O_CLOEXEC] 0o600 in
      let channel = Unix.out_channel_of_descr fd in
      Fun.protect ~finally:(fun () -> close_out_noerr channel) (fun () ->
        output_string channel raw; flush channel; Unix.fsync fd);
      path in
  require "stopped suffix HEAD differs" (H.contents dir = stop.bytes);
  let root = Lwt_main.run (inspect dir) in
  let path = Filename.concat dir "chaindata" in
  let with_store readonly f =
    let chain = D.open_chaindata ~rules ~readonly path in
    Fun.protect ~finally:(fun () -> D.close chain) (fun () -> f chain) in
  (if Option.is_some target then begin
    Unix.mkdir path 0o700;
    with_store false (fun chain ->
      get (K.Stopped_cursor.empty chain []);
      D.fsync chain;
      I.set_meta_many_direct chain.index entries;
      I.sync chain.index);
    List.iter S.fsync_dir [Filename.concat path "txlog"; Filename.concat path "epochlog";
      Filename.concat path "index"; path; dir; Filename.dirname dir]
  end);
  with_store true (fun chain ->
    require "stopped journal marker missing" (Option.is_some (D.get_meta chain K.Stopped_cursor.key));
    let module P = N.Consensus_parent_commit in
    let source = get (P.create ~rules ~chain_id:trust.chain ~data_dir:dir ~chaindata:chain (fun _ -> None)) in
    require "stopped proposal requires an unsigned parent"
      (get (P.proposal source ~epoch_id:(Int64.of_int (head.epoch_id + 1))) = None));
  require "stopped suffix HEAD changed" (H.contents dir = raw && H.contents source = raw);
  Printf.printf "event = stopped_journal status = checked parent = %d next_txid = %Ld prepared = %s certified = false\n%!"
    head.epoch_id next root