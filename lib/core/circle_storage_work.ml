(* SPDX-License-Identifier: BSD-3-Clause *)
(* Copyright (c) 2023-2026 Octra Labs <dev@octra.org> *)

let entry_work = 640

let byte_work = 3

let byte_chunk = 16

let bytes_work bytes =
  Z.cdiv (Z.mul bytes (Z.of_int byte_work)) (Z.of_int byte_chunk)

let entry_cost entries =
  Z.mul (Z.of_int entry_work) (Z.of_int entries)

let cost ~entries ~bytes =
  Z.add (entry_cost entries) (bytes_work bytes)

let table_bytes storage =
  let bytes = Hashtbl.fold (fun key value total ->
    Z.add total (Z.add (Z.of_int (String.length key))
      (Z.of_int (String.length value)))) storage Z.zero in
  bytes_work bytes

let table storage =
  Z.add (entry_cost (Hashtbl.length storage)) (table_bytes storage)

let encoded_size = function
  | `String value ->
    let size = String.length value in
    if size mod 4 <> 0 then Error "circle storage encoding invalid"
    else
      let padding = (if size > 0 && value.[size - 1] = '=' then 1 else 0)
        + (if size > 1 && value.[size - 2] = '=' then 1 else 0) in
      Ok ((size / 4 * 3) - padding)
  | _ -> Error "circle storage encoding invalid"

let encoded = function
  | `List entries ->
    let ( let* ) = Result.bind in
    let* bytes = List.fold_left (fun total entry ->
      let* total = total in
      match entry with
      | `Assoc fields ->
        let* key = encoded_size (Option.value
          (List.assoc_opt "key_b64" fields) ~default:`Null) in
        let* value = encoded_size (Option.value
          (List.assoc_opt "value_b64" fields) ~default:`Null) in
        Ok (Z.add total (Z.add (Z.of_int key) (Z.of_int value)))
      | _ -> Error "invalid wasm storage pair")
      (Ok Z.zero) entries in
    Ok (cost ~entries:(List.length entries) ~bytes)
  | _ -> Error "invalid wasm storage table"