(* SPDX-License-Identifier: BSD-3-Clause *)
(* Copyright (c) 2023-2026 Octra Labs <dev@octra.org> *)

module K = Octra_core
module N = Octra_node_runtime
module D = K.Store_chaindata
module H = K.Head_manifest
module J = N.Consensus_finality_journal
module F = Octra_consensus.Finality_log
module C = Octra_consensus.C_types

let ok = Opening_chain.get
let need = Opening_chain.require
let digest = Opening_chain.digest
let chain_id = Opening_pair.chain

let inspect ?(extra = []) node dir file sha256 signers expected =
  let args = Array.of_list ([node; "--check-archive"; dir; file; sha256; signers] @ extra) in
  let env = Unix.environment () |> Array.to_list |> List.filter (fun v -> not (String.starts_with ~prefix:"OCTRA_" v)) in
  let env = Array.of_list (("OCTRA_CHAIN_ID=" ^ chain_id) :: env) in
  let before = Opening_pair.files dir in
  let status, out, err = Lwt_main.run (Lwt_process.with_process_full ~env ~timeout:30. (node, args) (fun child ->
    let open Lwt.Syntax in
    let* out, err = Lwt.both (Lwt_io.read child#stdout) (Lwt_io.read child#stderr) in
    let+ status = child#status in status, String.trim out, String.trim err)) in
  let code, text, observed = match expected with
    | Ok (height, epoch, parent, funded) ->
      0, Printf.sprintf "event = archive_check status = checked height = %d epoch = %d parent = %s funded = %s" height epoch parent funded, out
    | Error why -> 2, Printf.sprintf "event = archive_check status = refused reason = %S" why, err in
  need ("archive binary result differs: expected " ^ text ^ " got " ^ out ^ " / " ^ err)
    (status = Unix.WEXITED code && List.mem text (String.split_on_char '\n' observed));
  need "archive binary changed files" (Opening_pair.files dir = before)

let load rules dir (head : H.t) =
  let db = D.open_chaindata ~readonly:true (Filename.concat dir "chaindata") in
  Fun.protect ~finally:(fun () -> D.close db) (fun () ->
    let source = N.Consensus_parent_commit.create ~rules ~chain_id ~data_dir:dir ~chaindata:db (fun _ -> None) |> ok in
    N.Consensus_parent_commit.proposal source ~epoch_id:(Int64.succ (Int64.of_int head.epoch_id))
    |> ok |> Option.get)

let prepare tool dir (head : H.t) members (parent : C.parent_commit) =
  let cert = parent.certificate in
  let finalize = C.{chain_id; epoch_id = cert.epoch_id; commit_round = cert.commit_round; header = cert.header;
    proposal_id = cert.proposal_id; precommits = cert.precommits; parent_commit = None} in
  let set_hash = F.hex (Octra_consensus.C_config.validator_set_hash members) in
  let pin () = In_channel.with_open_bin (H.path dir) In_channel.input_all |> digest in
  let check hash signers why =
    let args = [|tool; "--check-parent"; dir; hash; signers|] in
    let before = Opening_pair.files dir in
    let status, line = Lwt_main.run (Lwt_process.with_process_full ~timeout:30. (tool, args) (fun child ->
      let open Lwt.Syntax in
      let* out, err = Lwt.both (Lwt_io.read child#stdout) (Lwt_io.read child#stderr) in
      let+ status = child#status in status, String.trim (out ^ err))) in
    let code, expected = match why with
      | Some why -> 2, Printf.sprintf "event = store_copy status = refused reason = %S" (Printexc.to_string (Failure why))
      | None -> 0, Printf.sprintf "event = opening_parent status = witnessed epoch = %d head = %s signers = %s proposal = %s readonly = true"
        head.epoch_id hash signers (F.hex cert.proposal_id) in
    need ("opening evidence differs: expected " ^ expected ^ " received " ^ line) (status = Unix.WEXITED code && line = expected);
    need "parent inspection changed source" (Opening_pair.files dir = before) in
  let previous = F.hex cert.header.prev_state_root in
  let row ?(prev = previous) ?(at = head.ts) root =
    let db = D.open_chaindata (Filename.concat dir "chaindata") in
    Fun.protect ~finally:(fun () -> D.close db) (fun () ->
      D.begin_batch db;
      D.set_epoch db {K.Epochlog.empty_epoch_header with id = head.epoch_id; state_root = root;
        start_txid = Int64.succ head.txid_hi; prev_state_root = prev; finalized_at = at};
      D.commit_batch db) in
  let original = pin () in
  let inspect why = check (pin ()) set_hash why in
  inspect (Some "parent finality entry is missing");
  if head.epochlog_off = None then row (digest "different epoch row");
  let entry = F.of_finalize finalize in
  F.ensure_dir dir;
  Unix.mkdir (F.path dir) 0o700;
  Fun.protect ~finally:(fun () -> Unix.rmdir (F.path dir)) (fun () -> inspect (Some "opening finality path differs"));
  F.write dir entry;
  ignore (J.stage dir ~chain_id ~validator_set:members ~bundle:{tx_hashes = []; txs = []; receipts_json = []} finalize);
  inspect (Some "parent commit journal is missing");
  J.promote_applied dir ~epoch:cert.epoch_id ~state_root:cert.header.proposed_state_root;
  if head.epochlog_off = None then begin
    inspect (Some "opening parent epoch row differs");
    let move name = Unix.rename (Filename.concat dir "chaindata") (Filename.concat (Filename.dirname dir) name) in
    move "other-epoch-row";
    row ~prev:(digest "other parent") head.state_root;
    inspect (Some "opening parent previous root differs");
    move "other-parent-row";
    row ~prev:(previous ^ digest "other bytes") head.state_root;
    inspect (Some "opening parent previous root differs");
    move "extended-parent-row";
    row ~at:(head.ts +. 0.001) head.state_root;
    inspect (Some "opening parent journal time differs");
    move "other-clock-row";
    row head.state_root
  end;
  inspect None;
  check (digest "different HEAD") set_hash (Some "HEAD digest differs");
  check original (digest "different signing set") (Some "opening parent signer set differs");
  let changed value why =
    H.atomic_write dir value;
    Fun.protect ~finally:(fun () -> H.atomic_write dir head) (fun () -> inspect (Some why)) in
  changed {head with ts = head.ts +. 1.} "opening parent HEAD differs";
  changed {head with txid_hi = Int64.succ head.txid_hi} "opening parent HEAD differs";
  changed {head with state_root = head.state_root ^ digest "additional root bytes"} "opening parent HEAD differs";
  H.atomic_write dir {head with quorum_cert_hash = entry.qc_hash};
  Fun.protect ~finally:(fun () -> H.atomic_write dir head) (fun () -> inspect None);
  changed {head with quorum_cert_hash = Some (digest "other certificate")} "opening parent finality differs";
  F.replace dir [{entry with round = entry.round + 1}];
  Fun.protect ~finally:(fun () -> F.replace dir [entry]) (fun () -> inspect (Some "opening parent finality differs"));
  inspect None