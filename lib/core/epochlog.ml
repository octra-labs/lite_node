(* SPDX-License-Identifier: BSD-3-Clause *)
(* Copyright (c) 2023-2026 Octra Labs <dev@octra.org> *)

let magic = "OEPL"
let version = 2
let header_size = 16
let max_record_len = 16 * 1024 * 1024

type proposer_info = {
  creator_addr : string;
  commit_round : int;
}

let empty_proposer_info = { creator_addr = ""; commit_round = 0 }

type reward_recipient = {
  reward_addr : string;
  reward_role : string;
  reward_amount : string;
}

type epoch_header = {
  id : int;
  state_root : string;
  prev_state_root : string;
  parent_commit : string;
  start_txid : int64;
  tx_count : int;
  finalized_by : string;
  finalized_at : float;
  proposer : proposer_info;
  fees_total : string;
  fees_burned : string;
  coins_burned : string;
  base_reward : string;
  total_reward : string;
  proposer_reward : string;
  validator_reward_each : string;
  reward_recipients : reward_recipient list;
  reward_source : Octra_consensus.C_types.reward_source option;
}

let empty_epoch_header = {
  id = 0;
  state_root = "";
  prev_state_root = "";
  parent_commit = "";
  start_txid = 0L;
  tx_count = 0;
  finalized_by = "";
  finalized_at = 0.0;
  proposer = empty_proposer_info;
  fees_total = "0";
  fees_burned = "0";
  coins_burned = "0";
  base_reward = "0";
  total_reward = "0";
  proposer_reward = "0";
  validator_reward_each = "0";
  reward_recipients = [];
  reward_source = None;
}

type t = {
  fd : Unix.file_descr;
  dir : string;
  readonly : bool;
  mutable offsets : (int, int) Hashtbl.t;
  mutable tip : epoch_header option;
  mutable cut : int option;
}

type read_error =
  | Log_header_truncated
  | Log_header_marker
  | Log_header_version of int
  | Log_prefix_truncated of int
  | Log_length_invalid of int * int
  | Log_record_truncated of int
  | Log_checksum_mismatch of int
  | Log_payload_invalid of int
  | Log_epoch_missing of int
  | Log_epoch_identity of int * int * int
  | Log_epoch_duplicate of int
  | Log_record_rejected of int * string
  | Log_io of string

let write_u32_le buf off v =
  Bytes.set_uint8 buf off (v land 0xFF);
  Bytes.set_uint8 buf (off+1) ((v lsr 8) land 0xFF);
  Bytes.set_uint8 buf (off+2) ((v lsr 16) land 0xFF);
  Bytes.set_uint8 buf (off+3) ((v lsr 24) land 0xFF)

let read_u32_le buf off =
  Bytes.get_uint8 buf off
  lor (Bytes.get_uint8 buf (off+1) lsl 8)
  lor (Bytes.get_uint8 buf (off+2) lsl 16)
  lor (Bytes.get_uint8 buf (off+3) lsl 24)

let record_length_valid ~remaining record_len =
  record_len >= 4
  && record_len <= max_record_len
  && record_len <= remaining

let read_exact_at = Disk_read.exact

let checksum payload =
  let d = Digestif.SHA256.digest_string payload in
  String.sub (Digestif.SHA256.to_raw_string d) 0 4

let read_error_message = function
  | Log_header_truncated -> "epochlog header is truncated"
  | Log_header_marker -> "epochlog header marker is invalid"
  | Log_header_version actual ->
      Printf.sprintf "epochlog header format is invalid: %d" actual
  | Log_prefix_truncated offset ->
      Printf.sprintf "epochlog record prefix is truncated: offset = %d" offset
  | Log_length_invalid (offset, length) ->
      Printf.sprintf
        "epochlog record length is invalid: offset = %d length = %d"
        offset
        length
  | Log_record_truncated offset ->
      Printf.sprintf "epochlog record is truncated: offset = %d" offset
  | Log_checksum_mismatch offset ->
      Printf.sprintf "epochlog checksum mismatch: offset = %d" offset
  | Log_payload_invalid offset ->
      Printf.sprintf "epochlog payload is invalid: offset = %d" offset
  | Log_epoch_missing epoch ->
      Printf.sprintf "epochlog offset is missing: epoch = %d" epoch
  | Log_epoch_identity (offset, expected, actual) ->
      Printf.sprintf "epochlog record identity differs: offset = %d expected = %d actual = %d"
        offset expected actual
  | Log_epoch_duplicate epoch ->
      Printf.sprintf "epochlog contains duplicate epoch: %d" epoch
  | Log_record_rejected (offset, reason) ->
      Printf.sprintf
        "epochlog record rejected: offset = %d reason = %s"
        offset
        reason
  | Log_io reason -> "epochlog scan failed: " ^ reason

let read_exact fd buffer offset length =
  let rec loop position remaining =
    if remaining = 0 then true
    else
      let count = Unix.read fd buffer position remaining in
      count > 0 && loop (position + count) (remaining - count)
  in
  loop offset length

let epoch_to_json h =
  let rewards_json =
    `List (List.map (fun r ->
      `Assoc [
        "address", `String r.reward_addr;
        "role", `String r.reward_role;
        "amount", `String r.reward_amount;
      ]) h.reward_recipients)
  in
  let reward_source_json =
    match h.reward_source with
    | None -> `Null
    | Some source -> Octra_consensus.C_reward_source.to_yojson source
  in
  Yojson.Safe.to_string (`Assoc ([
    "id", `Int h.id;
    "state_root", `String h.state_root;
    "prev_state_root", `String h.prev_state_root;
    "parent_commit", `String h.parent_commit;
    "start_txid", `String (Int64.to_string h.start_txid);
    "tx_count", `Int h.tx_count;
    "finalized_by", `String h.finalized_by;
    "finalized_at", `Float h.finalized_at;
    "creator_addr", `String h.proposer.creator_addr;
    "commit_round", `Int h.proposer.commit_round;
    "fees_total", `String h.fees_total;
    "fees_burned", `String h.fees_burned;
  ] @ (if h.coins_burned = "0" then [] else ["coins_burned", `String h.coins_burned]) @ [
    "base_reward", `String h.base_reward;
    "total_reward", `String h.total_reward;
    "proposer_reward", `String h.proposer_reward;
    "validator_reward_each", `String h.validator_reward_each;
    "reward_recipients", rewards_json;
    "reward_source", reward_source_json;
  ]))

let epoch_of_json s =
  try
    let j = Yojson.Safe.from_string s in
    let open Yojson.Safe.Util in
    let opt_string k =
      try j |> member k |> to_string with _ -> "" in
    let opt_amount k =
      try j |> member k |> to_string with _ -> "0" in
    let opt_int k =
      try j |> member k |> to_int with _ -> 0 in
    let reward_recipients =
      try
        j |> member "reward_recipients" |> to_list
        |> List.filter_map (fun row ->
          try
            Some {
              reward_addr = row |> member "address" |> to_string;
              reward_role = row |> member "role" |> to_string;
              reward_amount = row |> member "amount" |> to_string;
            }
          with _ -> None)
      with _ -> []
    in
    let reward_source =
      match j |> member "reward_source" with
      | `Null -> None
      | value ->
        begin
          match Octra_consensus.C_reward_source.of_yojson value with
          | Ok source -> Some source
          | Error error -> failwith error
        end
    in
    Some {
      id = j |> member "id" |> to_int;
      state_root = j |> member "state_root" |> to_string;
      prev_state_root = j |> member "prev_state_root" |> to_string;
      parent_commit = j |> member "parent_commit" |> to_string;
      start_txid = Int64.of_string (j |> member "start_txid" |> to_string);
      tx_count = j |> member "tx_count" |> to_int;
      finalized_by = j |> member "finalized_by" |> to_string;
      finalized_at = j |> member "finalized_at" |> to_number;
      proposer = {
        creator_addr = opt_string "creator_addr";
        commit_round = opt_int "commit_round";
      };
      fees_total = opt_amount "fees_total";
      fees_burned = opt_amount "fees_burned";
      coins_burned = opt_amount "coins_burned";
      base_reward = opt_amount "base_reward";
      total_reward = opt_amount "total_reward";
      proposer_reward = opt_amount "proposer_reward";
      validator_reward_each = opt_amount "validator_reward_each";
      reward_recipients;
      reward_source;
    }
  with _ -> None

let write_file_header fd =
  let buf = Bytes.make header_size '\000' in
  Bytes.blit_string magic 0 buf 0 4;
  Bytes.set_uint8 buf 4 (version land 0xFF);
  Bytes.set_uint8 buf 5 ((version lsr 8) land 0xFF);
  let _ = Unix.write fd buf 0 header_size in
  ()

let validate_file_header fd =
  let buf = Bytes.create header_size in
  if not (read_exact_at fd 0 buf 0 header_size) then
    failwith "epochlog: truncated header";
  if Bytes.sub_string buf 0 4 <> magic then failwith "epochlog: bad magic";
  let v = Bytes.get_uint8 buf 4 lor (Bytes.get_uint8 buf 5 lsl 8) in
  if v <> 1 && v <> version then failwith (Printf.sprintf "epochlog: version %d not in [1,%d]" v version)

let scan_records fd =
  let offsets = Hashtbl.create 1024 in
  let tip = ref None in
  let file_size = (Unix.fstat fd).Unix.st_size in
  let pos = ref header_size in
  (try while !pos < file_size do
    let hdr = Bytes.create 4 in
    if not (read_exact_at fd !pos hdr 0 4) then raise Exit;
    let record_len = read_u32_le hdr 0 in
    let remaining = file_size - !pos - 4 in
    if not (record_length_valid ~remaining record_len) then raise Exit;
    let payload_len = record_len - 4 in
    let record_buf = Bytes.create record_len in
    if not (read_exact_at fd (!pos + 4) record_buf 0 record_len) then raise Exit;
    let payload = Bytes.sub_string record_buf 0 payload_len in
    let stored_chk = Bytes.sub_string record_buf payload_len 4 in
    let expected_chk = checksum payload in
    if stored_chk = expected_chk then begin
      match epoch_of_json payload with
      | Some h ->
        Hashtbl.replace offsets h.id !pos;
        tip := Some h
      | None -> ()
    end;
    pos := !pos + 4 + record_len
  done with Exit -> ());
  (offsets, !tip)

let open_log ?(readonly=false) path =
  let dir = Filename.dirname path in
  if not (Sys.file_exists dir) && readonly then
    failwith "epochlog: read-only directory is missing"
  else if not (Sys.file_exists dir) then
    Unix.mkdir dir 0o755;
  let exists = Sys.file_exists path in
  if not exists && readonly then failwith "epochlog: read-only file is missing";
  let flags =
    if not exists then [Unix.O_RDWR; Unix.O_CREAT; Unix.O_TRUNC; Unix.O_APPEND]
    else if readonly then [Unix.O_RDONLY]
    else [Unix.O_RDWR; Unix.O_APPEND] in
  let fd = Unix.openfile path (Unix.O_CLOEXEC :: flags) 0o644 in
  Store_scope.protect ~close:(fun () -> Unix.close fd) (fun () ->
    if exists then begin
      validate_file_header fd;
      let offsets, tip = scan_records fd in
      { fd; dir; readonly; offsets; tip; cut = None }
    end else begin
      write_file_header fd;
      { fd; dir; readonly; offsets = Hashtbl.create 64; tip = None; cut = None }
    end)

let close t =
  Unix.close t.fd

let append t h =
  if t.readonly then failwith "epochlog: append on read-only log";
  if t.cut <> None then failwith "epochlog: cut is incomplete";
  let payload = epoch_to_json h in
  let payload_len = String.length payload in
  let record_len = payload_len + 4 in
  if record_len > max_record_len then failwith "epochlog: record exceeds size limit";
  let chk = checksum payload in
  let buf = Bytes.create (4 + record_len) in
  write_u32_le buf 0 record_len;
  Bytes.blit_string payload 0 buf 4 payload_len;
  Bytes.blit_string chk 0 buf (4 + payload_len) 4;
  let pos = (Unix.fstat t.fd).Unix.st_size in
  let total = 4 + record_len in
  let written = ref 0 in
  while !written < total do
    let n = Unix.write t.fd buf !written (total - !written) in
    written := !written + n
  done;
  Hashtbl.replace t.offsets h.id pos;
  t.tip <- Some h

let read_all t =
  let file_size = (Unix.fstat t.fd).Unix.st_size in
  let pos = ref header_size in
  let results = ref [] in
  (try while !pos < file_size do
    let hdr = Bytes.create 4 in
    if not (read_exact_at t.fd !pos hdr 0 4) then raise Exit;
    let record_len = read_u32_le hdr 0 in
    let remaining = file_size - !pos - 4 in
    if not (record_length_valid ~remaining record_len) then raise Exit;
    let record_buf = Bytes.create record_len in
    if not (read_exact_at t.fd (!pos + 4) record_buf 0 record_len) then raise Exit;
    let payload_len = record_len - 4 in
    let payload = Bytes.sub_string record_buf 0 payload_len in
    (match epoch_of_json payload with
     | Some h -> results := h :: !results
     | None -> ());
    pos := !pos + 4 + record_len
  done with Exit -> ());
  List.rev !results

let fold_strict ?(start_at = header_size) ?end_at t ~init ~f =
  let inspect () =
    let physical = (Unix.fstat t.fd).Unix.st_size in
    let size = Option.value ~default:physical end_at in
    let header = Bytes.create header_size in
    if start_at < header_size || (start_at <> header_size && start_at > size) then Error (Log_io "invalid epoch start")
    else if size > physical then Error (Log_io "epoch cut exceeds file length")
    else if size < header_size || not (read_exact_at t.fd 0 header 0 header_size) then
      Error Log_header_truncated
    else if Bytes.sub_string header 0 4 <> magic then
      Error Log_header_marker
    else
      let actual_version =
        Bytes.get_uint8 header 4 lor (Bytes.get_uint8 header 5 lsl 8)
      in
      if actual_version <> 1 && actual_version <> version then
        Error (Log_header_version actual_version)
      else
        let seen = Hashtbl.create 1024 in
        let rec records state offset =
          if offset = size then Ok state
          else if size - offset < 4 then
            Error (Log_prefix_truncated offset)
          else
            let prefix = Bytes.create 4 in
            if not (read_exact_at t.fd offset prefix 0 4) then
              Error (Log_prefix_truncated offset)
            else
              let length = read_u32_le prefix 0 in
              let remaining = size - offset - 4 in
              if not (record_length_valid ~remaining length) then
                Error (Log_length_invalid (offset, length))
              else
                let bytes = Bytes.create length in
                if not (read_exact_at t.fd (offset + 4) bytes 0 length) then
                  Error (Log_record_truncated offset)
                else
                  let payload_length = length - 4 in
                  let payload = Bytes.sub_string bytes 0 payload_length in
                  let stored = Bytes.sub_string bytes payload_length 4 in
                  if stored <> checksum payload then
                    Error (Log_checksum_mismatch offset)
                  else
                    match epoch_of_json payload with
                    | None -> Error (Log_payload_invalid offset)
                    | Some epoch when Hashtbl.mem seen epoch.id ->
                        Error (Log_epoch_duplicate epoch.id)
                    | Some epoch ->
                        Hashtbl.add seen epoch.id ();
                        match f state epoch with
                        | Error reason -> Error (Log_record_rejected (offset, reason))
                        | Ok state -> records state (offset + 4 + length)
        in
        records init start_at
  in
  try inspect () with
  | Unix.Unix_error (error, call, path) ->
      Error (Log_io (Printf.sprintf "%s: %s: %s" call path (Unix.error_message error)))
  | Sys_error reason -> Error (Log_io reason)

let read_all_strict ?start_at ?end_at t =
  match fold_strict ?start_at ?end_at t ~init:[] ~f:(fun items epoch -> Ok (epoch :: items)) with
  | Error _ as error -> error
  | Ok items -> Ok (List.rev items)

let last t = t.tip

let current_offset t =
  try (Unix.fstat t.fd).Unix.st_size
  with _ -> 0

let fsync ?(sync = Unix.fsync) t =
  if not t.readonly then begin
    sync t.fd;
    List.iter (fun path ->
      let fd = Unix.openfile path [Unix.O_RDONLY; Unix.O_CLOEXEC] 0 in
      Fun.protect ~finally:(fun () -> Unix.close fd) (fun () -> sync fd))
      [t.dir; Filename.dirname t.dir]
  end

let truncate_to ?prefix ?after ?(sync = Unix.fsync) t ~offset =
  if t.readonly then failwith "epochlog: truncate on read-only log";
  if Option.fold ~none:false ~some:((<>) offset) t.cut then
    failwith "epochlog: a different cut is incomplete";
  (match prefix, after with
   | Some _, Some _ -> invalid_arg "epochlog: two retained cursors"
   | Some proof, None -> if not (Disk_read.Prefix.matches proof t.fd offset) then failwith "epochlog: retained prefix changed"
   | None, inherited ->
     let start_at = Option.map (fun (pos, proof) ->
       if pos > offset || not (Disk_read.Prefix.matches proof t.fd pos) then failwith "epochlog: retained prefix changed";
       pos) inherited in
     match fold_strict ?start_at ~end_at:offset t ~init:() ~f:(fun () _ -> Ok ()) with
   | Ok () -> ()
   | Error reason -> failwith (read_error_message reason));
  t.cut <- Some offset;
  Unix.ftruncate t.fd offset;
  fsync ~sync t;
  let (offsets, tip) = scan_records t.fd in
  t.offsets <- offsets;
  t.tip <- tip;
  t.cut <- None

let read_record_at ?expected ~on_error fd epoch_id off =
  let refuse reason = on_error reason; None in
  try
    let hdr = Bytes.create 4 in
    if not (read_exact_at fd off hdr 0 4) then refuse (Log_prefix_truncated off)
    else begin
      let record_len = read_u32_le hdr 0 in
      let file_size = (Unix.fstat fd).Unix.st_size in
      let remaining = file_size - off - 4 in
      if not (record_length_valid ~remaining record_len) then refuse (Log_length_invalid (off, record_len))
      else
        let payload_len = record_len - 4 in
        let record_buf = Bytes.create record_len in
        if not (read_exact_at fd (off + 4) record_buf 0 record_len) then refuse (Log_record_truncated off)
        else
          let payload = Bytes.sub_string record_buf 0 payload_len in
          if checksum payload <> Bytes.sub_string record_buf payload_len 4 then refuse (Log_checksum_mismatch off)
          else if Option.fold ~none:false ~some:((<>) payload) expected then
            refuse (Log_record_rejected (off, "epoch index bytes differ from journal"))
          else match epoch_of_json payload with
            | None -> refuse (Log_payload_invalid off)
            | Some header when header.id = epoch_id -> Some (off, record_len, header)
            | Some header -> refuse (Log_epoch_identity (off, epoch_id, header.id))
    end
  with Unix.Unix_error (error, call, path) as exn ->
    on_error (Log_io (Printf.sprintf "%s: %s: %s" call path (Unix.error_message error)));
    raise exn

let read_record ~on_error t epoch_id =
  match Hashtbl.find_opt t.offsets epoch_id with
  | Some offset -> read_record_at ~on_error t.fd epoch_id offset
  | None -> on_error (Log_epoch_missing epoch_id); None

let read_location ~path ~epoch_id ~offset =
  if epoch_id < 0 || offset < header_size then Error "epoch location is invalid" else
  try
    let fd = Unix.openfile path [Unix.O_RDONLY; Unix.O_CLOEXEC; Unix.O_NONBLOCK] 0 in
    Fun.protect ~finally:(fun () -> Unix.close fd) (fun () ->
      let stat = Unix.fstat fd in
      if stat.st_kind <> Unix.S_REG || offset > stat.st_size - 4 then
        Error "epoch location exceeds file" else begin
        validate_file_header fd;
        match read_record_at ~on_error:ignore fd epoch_id offset with
        | None -> Error "epoch record is invalid"
        | Some (_, length, header) -> Ok (header, offset + 4 + length)
      end)
  with Unix.Unix_error _ | Failure _ -> Error "epoch file read failed"

let get ?(on_error = fun _ -> ()) t epoch_id =
  Option.map (fun (_, _, header) -> header) (read_record ~on_error t epoch_id)

let contains_epoch t epoch_id = Hashtbl.mem t.offsets epoch_id

let offset_after t epoch_id =
  if epoch_id < 0 then Some header_size
  else Option.map (fun (off, length, _) -> off + 4 + length)
    (read_record ~on_error:ignore t epoch_id)

let read_entry t ~max_bytes epoch_id =
  if max_bytes < 0 then Error `Limit
  else
    match Hashtbl.find_opt t.offsets epoch_id with
    | None -> Ok None
    | Some offset ->
      try
        let prefix = Bytes.create 4 in
        if not (read_exact_at t.fd offset prefix 0 4) then Error `Invalid
        else
          let length = read_u32_le prefix 0 in
          let remaining = (Unix.fstat t.fd).Unix.st_size - offset - 4 in
          if not (record_length_valid ~remaining length) then Error `Invalid
          else if length - 4 > max_bytes then Error `Limit
          else
            let bytes = Bytes.create length in
            if not (read_exact_at t.fd (offset + 4) bytes 0 length) then Error `Invalid
            else
              let payload = Bytes.sub_string bytes 0 (length - 4) in
              if checksum payload <> Bytes.sub_string bytes (length - 4) 4 then Error `Invalid
              else match epoch_of_json payload with
                | Some header when header.id = epoch_id -> Ok (Some payload)
                | _ -> Error `Invalid
      with Unix.Unix_error _ -> Error `Io