(* SPDX-License-Identifier: BSD-3-Clause *)
(* Copyright (c) 2023-2026 Octra Labs <dev@octra.org> *)

module S = Store_irmin
module H = Digestif.SHA256

type t = S.t

let consensus_id () =
  let terms = H.digest_bytes (Pvac_ffi.wallet_key_terms ()) in
  "stored_digest:monetary_parameters:derived_key_fields:vm_key_bytes:" ^ H.to_hex terms

let vm_keys graph ~epoch =
  Rule_graph.chain_id graph = "octra-mainnet" && Rule_graph.table_started graph ~epoch:(Int64.of_int epoch)
  && Option.is_some (Rule_graph.balance_profile graph)

let reader rules ~epoch store =
  match rules with
  | Some graph when Rule_graph.chain_id graph = "octra-mainnet"
      && Rule_graph.table_started graph ~epoch:(Int64.of_int epoch) ->
    Some store
  | _ -> None

let payment = function
  | Transaction.EncryptOp | Transaction.DecryptOp | Transaction.StealthOp | Transaction.ClaimOp -> true
  | _ -> false

let unavailable () = raise (Exec_resource.Unavailable Host)
let absent = "pvac_key_unlinked", "pvac public key is not linked to consensus state"
let refused = "wallet_key_refused", "wallet public key profile differs"
let chunk = 65536

let file_hash channel size =
  let bytes = Bytes.create chunk in
  let rec next state left =
    if left = 0 then match In_channel.input_char channel with
      | None -> H.to_hex (H.get state) | Some _ -> unavailable ()
    else match input channel bytes 0 (min left chunk) with
      | 0 -> unavailable ()
      | count -> next (H.feed_bytes state ~len:count bytes) (left - count) in
  next H.empty size

let size_of = function
  | `View (Some bytes) -> Lwt.return (String.length bytes)
  | `View None -> unavailable ()
  | `Disk path ->
    let open Lwt.Syntax in
    Lwt.catch (fun () ->
      let+ info = Lwt_unix.lstat path in
      if info.Unix.st_kind <> Unix.S_REG then unavailable ();
      info.st_size) (function Unix.Unix_error _ -> unavailable () | error -> Lwt.fail error)

let material ~known size limit digest source =
  let large = Error ("wallet_key_refused", "wallet key exceeds stored monetary formats") in
  let read bytes =
    if Pvac_registry.full_key_hash bytes <> digest then unavailable ();
    if size > limit then large else if known then Ok () else
    try if Pvac_ffi.wallet_key_material bytes then Ok () else Error refused
    with Failure _ -> unavailable () in
  match source with
  | `View (Some bytes) -> read bytes
  | `View None -> unavailable ()
  | `Disk path ->
    try
      let fd = Unix.openfile path [Unix.O_RDONLY; Unix.O_NONBLOCK; Unix.O_CLOEXEC] 0 in
      let channel = Unix.in_channel_of_descr fd in
      Fun.protect ~finally:(fun () -> close_in_noerr channel) (fun () ->
        let info = Unix.fstat fd in
        if info.st_kind <> Unix.S_REG || info.st_size <> size then unavailable ();
        if size > limit || known then begin
          if file_hash channel size <> digest then unavailable ();
          if size > limit then large else Ok ()
        end else
          let bytes = really_input_string channel size in
          match In_channel.input_char channel with None -> read bytes | Some _ -> unavailable ())
    with Sys_error _ | End_of_file | Unix.Unix_error _ -> unavailable ()

let check ?tree ?(priority = Proof_pool.Required) store address =
  let open Lwt.Syntax in
  let* found = S.get_pvac_hash ?tree store address in
  match found with
  | None -> Lwt.return_error absent
  | Some digest when String.length digest <> 64 || not (String.for_all (function
    | '0'..'9' | 'a'..'f' -> true | _ -> false) digest) ->
    Lwt.return_error ("wallet_key_refused", "wallet key reference is invalid")
  | Some digest ->
    let limit = Pvac_registry.stored_key_limit () in
    let source = S.file_source store (S.pvac_blob_path store digest) in
    let* size = size_of source in
    let slot = Key_checks.slot Material ~address ~digest in
    let known = Key_checks.known slot in
    let bytes = if size > limit || known then chunk else Pvac_registry.wallet_work size in
    let* result = Proof_pool.run ~priority ~bytes (fun () -> material ~known size limit digest source) in
    let+ current = S.get_pvac_hash ?tree store address in
    if current <> found then unavailable ();
    match result with
    | Error _ -> result
    | Ok () -> Key_checks.keep slot; Ok ()