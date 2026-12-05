(* SPDX-License-Identifier: BSD-3-Clause *)
(* Copyright (c) 2023-2026 Octra Labs <dev@octra.org> *)

module S = Store_irmin

type t = (string * string) list

let read = function
  | `List [`String pin; `String raw] when S.pvac_hash raw = pin ->
    let row prior line = match String.split_on_char '\t' line with
      | [address; hash] when Crypto.Address.is_valid_address address && S.key_digest hash && address > prior ->
        Ok (address, hash)
      | _ -> Error "invalid opening public key row" in
    let rec rows prior acc = function
      | [""] when acc <> [] -> Ok (List.rev acc)
      | [] -> Error "incomplete opening public key list"
      | text :: rest ->
        Result.bind (row prior text) (fun ((address, _) as entry) -> rows address (entry :: acc) rest) in
    rows "" [] (String.split_on_char '\n' raw)
  | _ -> Error "opening public key list digest differs"

let blob store hash =
  let file = S.pvac_blob_path store hash in
  let valid stat = stat.Unix.st_kind = Unix.S_REG && stat.st_size > 0 && stat.st_size <= Pvac_registry.max_pubkey_bytes in
  let before = Unix.lstat file in
  if not (valid before) then failwith "invalid opening public key file";
  let fd = Unix.openfile file [Unix.O_RDONLY; Unix.O_NONBLOCK; Unix.O_CLOEXEC] 0 in
  let input = Unix.in_channel_of_descr fd in
  Fun.protect ~finally:(fun () -> close_in_noerr input) (fun () ->
    let current = Unix.fstat fd in
    if not (valid current && before.st_dev = current.st_dev && before.st_ino = current.st_ino) then
      failwith "opening public key file changed";
    let bytes = really_input_string input current.st_size in
    if In_channel.input_char input <> None then failwith "opening public key file changed";
    bytes)

let install store rows =
  if not (S.batch_open store) then failwith "opening public keys require a state batch";
  Lwt_list.iter_s (fun (address, digest) ->
    let bytes = try blob store digest with
      | Sys_error _ | End_of_file | Unix.Unix_error _ -> failwith "opening public key file unavailable" in
    S.store_opening_key store ~address ~digest bytes) rows