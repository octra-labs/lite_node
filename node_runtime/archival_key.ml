(* SPDX-License-Identifier: BSD-3-Clause *)
(* Copyright (c) 2023-2026 Octra Labs <dev@octra.org> *)

module S = Octra_core.Store_irmin
module Rpc = Octra_core.Rpc
open Lwt.Syntax

let unavailable reason = Rpc.err (-32012) reason None
let slot = Lwt_mutex.create ()

let request = function
  | `List [`String addr; `Int height; `String root]
    when Octra_core.Crypto.Address.is_valid_address addr && height >= 0
      && String.length root = 2 * S.Store.Hash.hash_size
      && String.for_all (function '0'..'9' | 'a'..'f' -> true | _ -> false) root ->
    Ok (addr, height, root)
  | _ -> Error (Rpc.invalid_params "expected address, height and ledger root")

let key_ref store snapshot addr =
  let* wallet = S.key_leaf ~snapshot store (S.pvac_hash_path addr) in
  match wallet with
  | Some "none" -> Lwt.return_error (unavailable "archived wallet key removed")
  | Some digest -> Lwt.return_ok ("wallet_leaf", digest)
  | None ->
    let+ opening = S.key_leaf ~snapshot store (S.opening_key_path addr) in
    match opening with
    | Some digest -> Ok ("opening_leaf", digest)
    | None -> Error (unavailable "no archived key reference")

let read_blob path digest =
  let missing = unavailable "archived key file unavailable" in
  try
    let entry = Unix.lstat path in
    if entry.st_kind <> Unix.S_REG then Error missing else
    let fd = Unix.openfile path [Unix.O_RDONLY; Unix.O_CLOEXEC; Unix.O_NONBLOCK] 0 in
    let ch = Unix.in_channel_of_descr fd in
    Fun.protect ~finally:(fun () -> close_in_noerr ch) (fun () ->
      let file = Unix.fstat fd in
      if file.st_kind <> Unix.S_REG || entry.st_dev <> file.st_dev || entry.st_ino <> file.st_ino then Error missing
      else if file.st_size <= 0 || file.st_size > Octra_core.Pvac_registry.max_pubkey_bytes then
        Error (unavailable "archived key file size refused")
      else
        let raw = really_input_string ch file.st_size in
        if In_channel.input_char ch <> None || S.pvac_hash raw <> digest then
          Error (unavailable "archived key digest differs")
        else Ok (String.length raw, Base64.encode_exn raw))
  with Unix.Unix_error _ | Sys_error _ | End_of_file -> Error missing

let stopped_snapshot store (head : Octra_core.Head_record.t) root =
  let refuse message = Lwt.return_error message in
  match Octra_core.Head_record.checked_ledger_root head, head.irmin_commit with
  | Ok expected, Some pin when expected = root ->
    let hex = Irmin.Type.to_string S.Store.Hash.t in
    (match Irmin.Type.of_string S.Store.Hash.t pin with
     | Ok hash when hex hash = pin ->
       let* found = S.Store.Commit.of_hash store.S.repo hash in
       (match found with
        | None -> refuse "stopped parent commit unavailable"
        | Some commit ->
          let tree = S.Store.Commit.tree commit in
          let* epoch = S.Store.Tree.find tree ["meta"; "last_epoch"] in
          if hex (S.Store.Commit.hash commit) <> pin || hex (S.Store.Tree.hash tree) <> root
            || epoch <> Some (string_of_int head.epoch_id) then refuse "stopped parent tree differs"
          else
            let* tag = S.Store.Branch.find store.repo (Printf.sprintf "epoch_%d" head.epoch_id) in
            if Option.fold ~none:false ~some:(fun c -> hex (S.Store.Commit.hash c) <> pin) tag then
              refuse "stopped parent tag differs"
            else Lwt.return_ok S.{read_repo = store.repo; tree; state_root = root; commit_hash = pin;
              epoch_id = Int64.of_int head.epoch_id})
     | _ -> refuse "stopped parent commit invalid")
  | Ok expected, _ when expected <> root -> refuse "store snapshot root differs"
  | _ -> refuse "stopped parent pin unavailable"

let lookup stopped store (addr, height, root) =
  let source, read = match stopped with
    | Some (head : Octra_core.Head_record.t) when height = head.epoch_id ->
      "stopped_commit", stopped_snapshot store head root
    | _ -> "epoch_tag", S.capture_read_snapshot_at store ~epoch_id:(Int64.of_int height) ~state_root:root in
  let snapshot_source = source in
  let* capture = read in
  match capture with
  | Error reason -> Lwt.return_error (unavailable reason)
  | Ok snapshot ->
    let* reference = key_ref store snapshot addr in
    match reference with
    | Error e -> Lwt.return_error e
    | Ok (_, digest) when not (S.key_digest digest) ->
      Lwt.return_error (unavailable "invalid archived key reference")
    | Ok (source, digest) ->
      let+ blob = Lwt_preemptive.detach (read_blob (S.pvac_blob_path store digest)) digest in
      Result.map (fun (size, encoded) -> `Assoc [
        "address", `String addr; "height", `Int height; "ledger_root", `String snapshot.state_root;
        "commit", `String snapshot.commit_hash; "snapshot_source", `String snapshot_source;
        "source", `String source; "sha256", `String digest;
        "bytes", `Int size; "pvac_pubkey", `String encoded]) blob

let read ?stopped store ~params =
  match request params with
  | Error e -> Lwt.return_error e
  | Ok _ when Lwt_mutex.is_locked slot -> Lwt.return_error Rpc.service_unavailable
  | Ok pin ->
    Lwt.protected (Lwt_mutex.with_lock slot (fun () ->
      Lwt.catch (fun () -> lookup stopped store pin) (function
        | (Out_of_memory | Stack_overflow | Lwt.Canceled) as exn -> Lwt.fail exn
        | _ -> Lwt.return_error (unavailable "archived key tree unavailable"))))