(* SPDX-License-Identifier: BSD-3-Clause *)
(* Copyright (c) 2023-2026 Octra Labs <dev@octra.org> *)

type t = {
  epoch : int;
  head : string;
  wal : string;
  signed : string option;
  aux : string option;
  tx_end : int * int;
  epoch_end : int;
}

let path dir = Filename.concat dir "recovery_cut.json"

let hash bytes =
  Digestif.SHA256.(digest_string bytes |> to_hex)

let read_file path limit =
  match Unix.lstat path with
  | stat when stat.Unix.st_kind = Unix.S_REG && stat.st_size <= limit ->
    Some (In_channel.with_open_bin path In_channel.input_all)
  | _ -> failwith "recovery cut file kind or size differs"
  | exception Unix.Unix_error (Unix.ENOENT, _, _) -> None

let signed dir =
  Option.map hash (read_file (Filename.concat dir "finality/pending_finalized.json") (16 * 1024 * 1024))

let payload value =
  let segment, offset = value.tx_end in
  `Assoc [
    "epoch", `Int value.epoch;
    "head", `String value.head;
    "wal", `String value.wal;
    "signed", (match value.signed with None -> `Null | Some digest -> `String digest);
    "aux", (match value.aux with None -> `Null | Some digest -> `String digest);
    "tx_segment", `Int segment;
    "tx_offset", `Int offset;
    "epoch_offset", `Int value.epoch_end;
  ]

let encode value =
  let data = payload value in
  Yojson.Safe.to_string (`List [data; `String (hash (Yojson.Safe.to_string data))])

let decode bytes =
  let open Yojson.Safe.Util in
  match Yojson.Safe.from_string bytes with
  | `List [data; `String checksum] when checksum = hash (Yojson.Safe.to_string data) ->
    let field key = member key data in
    let signed = match field "signed" with
      | `Null -> None
      | `String digest -> Some digest
      | _ -> failwith "recovery cut signed digest differs" in
    let aux = match field "aux" with
      | `Null -> None
      | `String digest -> Some digest
      | _ -> failwith "recovery cut index digest differs" in
    let value = {
      epoch = field "epoch" |> to_int;
      head = field "head" |> to_string;
      wal = field "wal" |> to_string;
      signed;
      aux;
      tx_end = field "tx_segment" |> to_int, field "tx_offset" |> to_int;
      epoch_end = field "epoch_offset" |> to_int;
    } in
    if value.epoch < 0 || fst value.tx_end < 0 || snd value.tx_end < Txlog.header_size
      || value.epoch_end < Epochlog.header_size || encode value <> bytes
    then failwith "recovery cut encoding differs";
    value
  | _ -> failwith "recovery cut digest differs"

let read dir =
  Option.map decode (read_file (path dir) 4096)

let current dir (head : Head_manifest.t) (entry : Wal.entry) tx_end epoch_end aux =
  let bytes = Head_manifest.contents dir in
  let disk = Head_manifest.of_json bytes in
  if disk.epoch_id <> head.epoch_id || disk.state_root <> head.state_root
    || disk.commit_id <> head.commit_id || disk.irmin_commit <> head.irmin_commit
    || not (List.mem entry (Wal.read_pending dir))
  then failwith "recovery cut HEAD or WAL differs";
  {epoch = entry.epoch_id; head = hash bytes; wal = hash (Wal.to_json entry);
   signed = signed dir; aux; tx_end; epoch_end}

let start dir head entry tx_end epoch_end aux =
  let value = current dir head entry tx_end epoch_end (Option.map hash aux) in
  match read dir with
  | None -> Epoch_commit_marker.write_file dir (path dir) (encode value)
  | Some old when old = value -> ()
  | Some _ -> failwith "recovery cut plan differs"

let check dir head entry value =
  let actual = current dir head entry value.tx_end value.epoch_end value.aux in
  if value <> actual then failwith "recovery cut plan differs"

let check_index value ~indexed aux =
  let actual = Option.map hash aux in
  if (if indexed then actual <> value.aux else actual <> None)
  then failwith "recovery cut index attempt differs"

let check_head dir (head : Head_manifest.t) value =
  if value.head <> hash (Head_manifest.contents dir)
    || value.epoch <> head.epoch_id + 1 || value.signed <> signed dir
  then failwith "recovery cut HEAD or signed body differs"

let clear dir =
  Epoch_commit_marker.clear_file dir (path dir)