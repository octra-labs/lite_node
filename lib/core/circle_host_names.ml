(* SPDX-License-Identifier: BSD-3-Clause *)
(* Copyright (c) 2023-2026 Octra Labs <dev@octra.org> *)

module W = Octra_net.Oce1

type row = {address : string; image : string; wire : string; host : string}
type t = row list

let keyed_method = "fhe_verify_keyed"

let read bytes =
  let read_row c =
    let address = W.get_string_limited ~max:64 c in
    let image = W.get_string_limited ~max:64 c in
    let wire = W.get_string_limited ~max:64 c in
    let host = W.get_string_limited ~max:64 c in
    {address; image; wire; host} in
  let ( let* ) = Result.bind in
  let* rows = try Ok (W.decode (W.get_list_limited ~max:64 read_row) bytes)
    with Failure _ | Invalid_argument _ -> Error "Circle host rows unreadable" in
  let valid row = String.length row.address = 47 && Crypto.Address.is_valid_address row.address
    && String.length row.image = 64
    && String.for_all (function '0'..'9' | 'a'..'f' -> true | _ -> false) row.image
    && String.starts_with ~prefix:"fhe_verify_" row.wire && String.length row.wire > 11
    && String.for_all (function 'a'..'z' | '_' -> true | _ -> false) row.wire
    && row.host = keyed_method && not (List.mem row.wire [row.host; "fhe_verify_zero"; "fhe_verify_range"]) in
  let addresses = List.map (fun row -> row.address) rows in
  if rows = [] || not (List.for_all valid rows)
    || addresses <> List.sort_uniq String.compare addresses
  then Error "Circle host names differ" else Ok rows

let rows t = t

let find t ~address ~image = List.find_opt (fun row -> row.address = address && row.image = image) t

let method_for entry ~address ~image = match entry with
  | Some row when row.address = address && row.image = image -> Some (row.wire, row.host)
  | _ -> None

let encode t = W.encode (fun buf -> W.put_list (fun b row ->
  List.iter (W.put_string b) [row.address; row.image; row.wire; row.host]) buf t)

let at t ~address ~code =
  match List.find_opt (fun row -> row.address = address) t with
  | Some row ->
    begin match Base64.decode code with
    | Ok raw when Digestif.SHA256.(to_hex (digest_string raw)) = row.image -> Some (row.wire, row.host)
    | _ -> None
    end
  | _ -> None