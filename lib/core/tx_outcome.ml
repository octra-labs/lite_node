(* SPDX-License-Identifier: BSD-3-Clause *)
(* Copyright (c) 2023-2026 Octra Labs <dev@octra.org> *)

type 'a refused = {
  position : int;
  tx : 'a;
  error_type : string;
  reason : string;
  charged : bool;
}

type rejection = Transaction.t refused

type 'a rows = {
  preverify : string list;
  rejections : 'a refused list;
}

type partition = Transaction.t rows

type 'a note =
  | Preverify of string
  | Rejection of 'a refused

type item = Transaction.t note

let schema = "octra_epoch_rejection"
let max_rejections = 2_048
let max_error_type_bytes = 128
let max_reason_bytes = 512

let text_ok max_bytes value =
  let length = String.length value in
  length > 0
  && length <= max_bytes
  && String.for_all
       (fun char ->
          let code = Char.code char in
          code >= 0x20 && code <= 0x7e)
       value

let digest value =
  Digestif.SHA256.(digest_string value |> to_hex)

let printable value =
  String.map
    (fun char ->
       let code = Char.code char in
       if code >= 0x20 && code <= 0x7e then char else '?')
    value

let normalize_text ~default ~max_bytes value =
  let safe = printable value in
  if value <> "" && value = safe && String.length value <= max_bytes then
    value
  else
    let suffix = " [sha256=" ^ digest value ^ "]" in
    let source = if safe = "" then default else safe in
    let available = max 0 (max_bytes - String.length suffix) in
    let length = min available (String.length source) in
    String.sub source 0 length ^ suffix

let normalize_error_type value =
  normalize_text
    ~default:"execution_failed"
    ~max_bytes:max_error_type_bytes
    value

let normalize_reason ~error_type value =
  if String.ends_with ~suffix:"_exception" error_type then
    "execution exception"
  else
    normalize_text
      ~default:"execution rejected"
      ~max_bytes:max_reason_bytes
      value

type 'a format = {id : 'a -> string; wire : 'a -> Yojson.Safe.t; order : 'a list -> 'a list}
let exact = {id = Transaction.hash; wire = Transaction.to_yojson; order = Transaction.consensus_order}
let member = {id = Transaction.request_id; wire = Transaction.request_wire; order = Transaction.request_order}

let encode_row format rejection =
  `Assoc ([
    "schema", `String schema;
    "position", `Int rejection.position;
    "hash", `String (format.id rejection.tx);
    "tx", format.wire rejection.tx;
    "error_type", `String rejection.error_type;
    "reason", `String rejection.reason;
  ] @ if rejection.charged then ["charged", `Bool true] else [])
  |> Yojson.Safe.to_string

let assoc name fields =
  List.assoc_opt name fields

let encode_rejection = encode_row exact

let parse_rejection format decode_tx raw fields =
  match
    assoc "position" fields,
    assoc "hash" fields,
    assoc "tx" fields,
    assoc "error_type" fields,
    assoc "reason" fields
  with
  | Some (`Int position), Some (`String hash), Some tx_json,
    Some (`String error_type), Some (`String reason) ->
    begin
      match decode_tx tx_json with
      | Error error -> Error ("rejection_tx_invalid:" ^ error)
      | Ok tx ->
        let charged = assoc "charged" fields = Some (`Bool true) in
        let rejection = { position; tx; error_type; reason; charged } in
        if position < 0 || position >= max_rejections then
          Error "rejection_position_invalid"
        else if format.id tx <> hash then
          Error "rejection_hash_mismatch"
        else if not (text_ok max_error_type_bytes error_type) then
          Error "rejection_error_type_invalid"
        else if not (text_ok max_reason_bytes reason) then
          Error "rejection_reason_invalid"
        else if encode_row format rejection <> raw then
          Error "rejection_encoding_mismatch"
        else
          Ok (Rejection rejection)
    end
  | _ -> Error "rejection_fields_invalid"

let parse_with format decode_tx raw =
  try
    match Octra_net.Json_depth.read raw with
    | `Assoc fields ->
      begin
        match assoc "schema" fields with
        | Some (`String value) when value = schema ->
          parse_rejection format decode_tx raw fields
        | _ -> Ok (Preverify raw)
      end
    | _ -> Ok (Preverify raw)
  with exn ->
    Error ("outcome_json_invalid:" ^ Printexc.to_string exn)

let parse raw =
  parse_with exact Transaction.of_yojson raw

let strictly_ordered rejections =
  let rec loop prior = function
    | [] -> true
    | rejection :: rest ->
      rejection.position > prior
      && loop rejection.position rest
  in
  loop (-1) rejections

let distinct_hashes format rejections =
  let hashes = List.map (fun rejection -> format.id rejection.tx) rejections in
  List.length hashes = List.length (List.sort_uniq String.compare hashes)

let split_with format decode_tx raws =
  let rec loop seen_rejection preverify rejections = function
    | [] ->
      let rejections = List.rev rejections in
      if List.length rejections > max_rejections then
        Error "rejection_count_exceeded"
      else if not (strictly_ordered rejections) then
        Error "rejection_positions_not_ordered"
      else if not (distinct_hashes format rejections) then
        Error "rejection_hash_duplicate"
      else
        Ok {
          preverify = List.rev preverify;
          rejections;
        }
    | raw :: rest ->
      begin
        match parse_with format decode_tx raw with
        | Error _ as error -> error
        | Ok (Preverify _) when seen_rejection ->
          Error "preverify_after_rejection"
        | Ok (Preverify value) ->
          loop false (value :: preverify) rejections rest
        | Ok (Rejection rejection) ->
          loop true preverify (rejection :: rejections) rest
      end
  in
  loop false [] [] raws

let split raws =
  split_with exact Transaction.of_yojson raws

let split_admit raws =
  split_with exact Tx_payload.decode_admit raws

let find_position format hash txs =
  let rec loop position = function
    | [] -> None
    | tx :: rest ->
      if format.id tx = hash then Some position
      else loop (position + 1) rest
  in
  loop 0 txs

let build_with format ?(charged = []) ~inputs rejected =
  let inputs = format.order inputs in
  let hashes = List.map format.id inputs in
  if
    List.length hashes
    <> List.length (List.sort_uniq String.compare hashes)
  then
    Error "candidate_hash_duplicate"
  else
    let rec loop acc = function
      | [] ->
        let rejections =
          List.sort
            (fun left right -> compare left.position right.position)
            acc
        in
        if distinct_hashes format rejections then Ok rejections
        else Error "rejection_hash_duplicate"
      | (tx, error_type, reason) :: rest ->
        let hash = format.id tx in
        begin
          match find_position format hash inputs with
          | None -> Error "rejection_not_in_candidates"
          | Some position ->
            let reason = normalize_reason ~error_type reason in
            let error_type = normalize_error_type error_type in
            let charged = List.exists (fun item -> format.id item = hash) charged in
            let rejection = { position; tx; error_type; reason; charged } in
            loop (rejection :: acc) rest
        end
    in
    loop [] rejected

let build = build_with exact

let merge_with format ~confirmed ~rejections =
  let total = List.length confirmed + List.length rejections in
  if total > max_rejections then
    Error "outcome_count_exceeded"
  else
    let rec loop position confirmed rejections acc =
      if position = total then
        match confirmed, rejections with
        | [], [] ->
          let inputs = List.rev acc in
          if format.order inputs <> inputs then
            Error "outcome_order_invalid"
          else
            let hashes = List.map format.id inputs in
            if List.length hashes <> List.length (List.sort_uniq String.compare hashes) then
              Error "outcome_hash_duplicate"
            else
              Ok inputs
        | _ -> Error "outcome_partition_incomplete"
      else
        match rejections with
        | rejection :: rest when rejection.position = position ->
          loop (position + 1) confirmed rest (rejection.tx :: acc)
        | rejection :: _ when rejection.position < position ->
          Error "rejection_position_duplicate"
        | _ ->
          begin
            match confirmed with
            | [] -> Error "rejection_position_missing"
            | tx :: rest ->
              loop (position + 1) rest rejections (tx :: acc)
          end
    in
    if not (strictly_ordered rejections) then
      Error "rejection_positions_not_ordered"
    else
      loop 0 confirmed rejections []

let merge = merge_with exact

let executed ~confirmed rejections =
  Transaction.consensus_order (confirmed @ List.filter_map
    (fun item -> if item.charged then Some item.tx else None) rejections)

let decode_with decode_tx ~confirmed raws =
  match split_with exact decode_tx raws with
  | Error _ as error -> error
  | Ok partition ->
    match merge ~confirmed ~rejections:partition.rejections with
    | Error _ as error -> error
    | Ok _ -> Ok partition

let decode ~confirmed raws =
  decode_with Transaction.of_yojson ~confirmed raws

let decode_admit ~confirmed raws =
  decode_with Tx_payload.decode_admit ~confirmed raws

let decode_final ~confirmed raws =
  decode_with Tx_payload.decode_final ~confirmed raws

let encode preverify rejections =
  preverify @ List.map encode_rejection rejections

let equal left right =
  List.map encode_rejection left = List.map encode_rejection right

let verify_with format ~inputs ~confirmed ~rejections ~observed ~charged rejected =
  if List.map format.id observed <> List.map format.id confirmed then Error "preview_confirmed_mismatch" else
  match build_with format ~charged ~inputs rejected with
  | Error why -> Error ("preview_outcome_invalid:" ^ why)
  | Ok actual when List.map (encode_row format) actual = List.map (encode_row format) rejections -> Ok ()
  | Ok _ -> Error "preview_rejection_mismatch"

let verify_replay = verify_with exact

module Signed = struct
  let build = build_with member
  let encode preverify rows = preverify @ List.map (encode_row member) rows
  let split = split_with member (Tx_payload.read_request ~exact:Tx_payload.decode_final)
  let merge = merge_with member
  let verify_replay = verify_with member
end