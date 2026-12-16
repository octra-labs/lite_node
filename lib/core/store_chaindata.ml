(* SPDX-License-Identifier: BSD-3-Clause *)
(* Copyright (c) 2023-2026 Octra Labs <dev@octra.org> *)

type rows_status = {
  total : int;
  rows : Yojson.Safe.t list;
  missing : int;
  incomplete : bool;
}

type token_rows_page = {
  total : int;
  rows : Yojson.Safe.t list;
  incoming : int;
  outgoing : int;
  has_more : bool;
  missing : int;
  incomplete : bool;
}

type program_record = {
  source : string;
  abi : string;
  report : string option;
  certificate : string option;
  code_hash : string;
}

type program_record_save_error =
  | Program_record_conflict
  | Program_record_store_error of string

let max_txlog_record_len = 128_000_000
let rebuild_tx_batch = 50_000
let rebuild_epoch_batch = 10_000

module String_set = Set.Make (String)

type rebuild_report = {
  transactions : int64;
  epochs : int;
  last_epoch : int;
  epoch_index_root : string;
}

type rebuild_tx_state = {
  tx_next : int64;
  tx_batch : int;
  tx_hashes : String_set.t;
  tx_phase : rebuild_tx_phase;
}

and rebuild_tx_phase = Initial | Indexed

type rebuild_epoch_state = {
  epoch_next : int;
  epoch_txid : int64;
  epoch_batch : int;
  epoch_root : string;
  prior_state_root : string option;
}

type page_profile = {
  fetched : int;
  selected : int;
  rows : int;
  fetch_ms : float;
  resolve_ms : float;
  sort_ms : float;
  page_ms : float;
  total_ms : float;
}

type epoch_index_status = {
  epoch_id : int;
  expected_start_txid : int64;
  expected_tx_count : int;
  checked : int;
  missing_epoch_meta : bool;
  missing_txid_loc : int;
  missing_tx_loc : int;
  missing_addr_refs : int;
  malformed_records : int;
  errors : string list;
}

let epoch_index_status_ok s =
  (not s.missing_epoch_meta)
  && s.missing_txid_loc = 0
  && s.missing_tx_loc = 0
  && s.missing_addr_refs = 0
  && s.malformed_records = 0
  && s.errors = []

let epoch_index_status_issue_count s =
  (if s.missing_epoch_meta then 1 else 0)
  + s.missing_txid_loc
  + s.missing_tx_loc
  + s.missing_addr_refs
  + s.malformed_records
  + List.length s.errors

let history_profile_enabled =
  match Sys.getenv_opt "OCTRA_PROFILE_HISTORY_READS" with
  | Some raw ->
      let value = String.lowercase_ascii raw in
      value = "1" || value = "true" || value = "yes"
  | None -> false

let emit_history_profile ~tag ~cache ~addr ~limit ~offset ~total ~missing profile =
  if history_profile_enabled then
    Octra_log.trace "history"
      "event = read_profile tag = %s cache = %s addr = %s limit = %d offset = %d total = %d fetched = %d selected = %d rows = %d missing = %d fetch_ms = %.2f resolve_ms = %.2f sort_ms = %.2f page_ms = %.2f total_ms = %.2f"
      tag
      cache
      addr
      limit
      offset
      total
      profile.fetched
      profile.selected
      profile.rows
      missing
      profile.fetch_ms
      profile.resolve_ms
      profile.sort_ms
      profile.page_ms
      profile.total_ms

type tx_write = {
  hash : string;
  epoch : int;
  txid : int64;
  payload : string;
  sender : string;
  recipient : string;
  addrs : string list;
}

type tx_writes = Pending of tx_write list | Write_failed

type public_mark = { after : int64 option; seen : int }

type public_page = {
  first : int;
  last : int;
  cursor : public_mark;
  rows : Yojson.Safe.t list;
}

type public_index = {
  raw_count : int;
  total : int;
  after : int64 option;
  stride : int;
  marks : public_mark list;
  mutable used : float;
  mutable page : public_page option;
}

type public_reader = {
  lock : Lwt_mutex.t;
  mutable waiters : int;
}

type t = {
  resources : Store_scope.t;
  rules : Rule_graph.t option;
  origin : Store_origin.t option;
  txlog : Txlog.t;
  epochlog : Epochlog.t;
  index : Chaindata_index.t;
  mutable next_txid : int64;
  mutable tx_writes : tx_writes;
  epoch_status_cache : (int, epoch_index_status) Hashtbl.t;
  epoch_rows_page_cache : (string, rows_status) Hashtbl.t;
  addr_rows_page_cache : (string, rows_status) Hashtbl.t;
  rejected_rows_page_cache : (string, Yojson.Safe.t list) Hashtbl.t;
  token_rows_page_cache : (string, token_rows_page) Hashtbl.t;
  public_cache : (string, public_index) Hashtbl.t;
  public_readers : (string, public_reader) Hashtbl.t;
  mutable public_waiters : int;
  mutable public_epoch : int;
  mutable closed : bool;
}

let rec mkdir_p path =
  if Sys.file_exists path then ()
  else begin
    mkdir_p (Filename.dirname path);
    (try Unix.mkdir path 0o755 with Unix.Unix_error (Unix.EEXIST, _, _) -> ())
  end

let open_chaindata ?rules ?(readonly = false) ?(lock_wait = 0.) ?owner base_dir =
  let owner = match owner with
    | Some _ when readonly -> invalid_arg "read-only open cannot take writer ownership"
    | Some owner -> Some (Store_lock.take owner base_dir)
    | None when readonly -> None
    | None ->
      mkdir_p base_dir;
      Some (Store_lock.acquire ~wait_seconds:lock_wait base_dir) in
  let resources = Store_scope.create ~release:(fun () -> Option.iter Store_lock.release owner) in
  Store_scope.guard resources (fun () ->
  let origin = Store_scope.acquire resources
    (fun () -> if readonly then None else Store_origin.capture base_dir)
    (Option.iter Store_origin.close) in
  let txlog_dir = Filename.concat base_dir "txlog" in
  let epochlog_path = Filename.concat (Filename.concat base_dir "epochlog") "epochs.dat" in
  let index_dir = Filename.concat base_dir "index" in
  let retained = match Head_manifest.load_result (Filename.dirname base_dir) with
    | Head_manifest.Present head ->
      Option.bind head.txlog_seg (fun segment -> Option.map (fun offset -> segment, offset) head.txlog_off)
    | Head_manifest.Missing | Head_manifest.Corrupt _ -> None in
  let txlog = Store_scope.acquire resources (fun () -> Txlog.open_log ?retained ~readonly txlog_dir) Txlog.close in
  let epochlog = Store_scope.acquire resources (fun () -> Epochlog.open_log ~readonly epochlog_path) Epochlog.close in
  let index = Store_scope.acquire resources (fun () -> Chaindata_index.open_index ~readonly index_dir) Chaindata_index.close in
  let next_txid = match Chaindata_index.get_meta index "next_txid" with
    | Some s -> (try Int64.of_string s with _ -> 0L)
    | None -> 0L in
  {
    resources;
    rules;
    origin;
    txlog;
    epochlog;
    index;
    next_txid;
    tx_writes = Pending [];
    epoch_status_cache = Hashtbl.create 256;
    epoch_rows_page_cache = Hashtbl.create 256;
    addr_rows_page_cache = Hashtbl.create 256;
    rejected_rows_page_cache = Hashtbl.create 128;
    token_rows_page_cache = Hashtbl.create 128;
    public_cache = Hashtbl.create 64;
    public_readers = Hashtbl.create 8;
    public_waiters = 0;
    public_epoch = 0;
    closed = false;
  })

let program_record_legacy_key address =
  "program_record:" ^ address

let program_record_key address code_hash =
  program_record_legacy_key address ^ ":" ^ code_hash

let program_record_json record =
  Yojson.Safe.to_string
    (`Assoc [
      "version", `Int 1;
      "source", `String record.source;
      "abi", `String record.abi;
      "report",
        (match record.report with
         | Some value -> `String value
         | None -> `Null);
      "certificate",
        (match record.certificate with
         | Some value -> `String value
         | None -> `Null);
      "code_hash", `String record.code_hash;
    ])

let record_text fields name =
  match List.assoc_opt name fields with
  | Some (`String value) -> value
  | _ -> invalid_arg ("program record field is invalid name = " ^ name)

let record_text_opt fields name =
  match List.assoc_opt name fields with
  | Some (`String value) -> Some value
  | Some `Null -> None
  | _ -> invalid_arg ("program record field is invalid name = " ^ name)

let valid_program_hash code_hash =
  String.length code_hash = 64
  && String.for_all Circles.is_hex_char code_hash

let program_record_of_json raw =
  try
    match Yojson.Safe.from_string raw with
    | `Assoc fields ->
      begin
        match List.assoc_opt "version" fields with
        | Some (`Int 1) ->
          let code_hash = record_text fields "code_hash" in
          if not (valid_program_hash code_hash) then
            Error "program record hash is invalid"
          else
            Ok {
              source = record_text fields "source";
              abi = record_text fields "abi";
              report = record_text_opt fields "report";
              certificate = record_text_opt fields "certificate";
              code_hash;
            }
        | _ -> Error "program record version is invalid"
      end
    | _ -> Error "program record is invalid"
  with
  | Invalid_argument reason -> Error reason
  | Yojson.Json_error _ -> Error "program record JSON is invalid"

let matching_program_record code_hash raw =
  match program_record_of_json raw with
  | Error reason -> Error reason
  | Ok record when String.equal record.code_hash code_hash -> Ok (Some record)
  | Ok _ -> Ok None

let get_program_record t ~address ~code_hash =
  match
    Chaindata_index.get_meta t.index (program_record_key address code_hash)
  with
  | Some raw -> matching_program_record code_hash raw
  | None ->
    begin
      match
        Chaindata_index.get_meta t.index (program_record_legacy_key address)
      with
      | None -> Ok None
      | Some raw -> matching_program_record code_hash raw
    end

let same_program_record left right =
  String.equal left.source right.source
  && String.equal left.abi right.abi
  && Option.equal String.equal left.report right.report
  && Option.equal String.equal left.certificate right.certificate
  && String.equal left.code_hash right.code_hash

let save_program_record t address record =
  if not (Crypto.is_octra_address address) then
    Error (Program_record_store_error "program record address is invalid")
  else if not (valid_program_hash record.code_hash) then
    Error (Program_record_store_error "program record hash is invalid")
  else
    try
      let key = program_record_key address record.code_hash in
      let existing =
        match Chaindata_index.get_meta t.index key with
        | None ->
          begin
            match get_program_record t ~address ~code_hash:record.code_hash with
            | Ok stored -> Ok stored
            | Error reason -> Error (Program_record_store_error reason)
          end
        | Some raw ->
          begin
            match program_record_of_json raw with
            | Error reason -> Error (Program_record_store_error reason)
            | Ok stored when String.equal stored.code_hash record.code_hash ->
              Ok (Some stored)
            | Ok _ ->
              Error (Program_record_store_error "program record hash differs")
          end
      in
      match existing with
      | Error error -> Error error
      | Ok (Some stored) when same_program_record stored record -> Ok stored
      | Ok (Some _) -> Error Program_record_conflict
      | Ok None ->
        Chaindata_index.set_meta_direct
          t.index
          key
          (program_record_json record);
        match get_program_record t ~address ~code_hash:record.code_hash with
        | Ok (Some stored) when same_program_record stored record -> Ok stored
        | Ok (Some _) ->
          Error (Program_record_store_error "program record read differs")
        | Ok None ->
          Error
            (Program_record_store_error
               "program record is absent after write")
        | Error reason -> Error (Program_record_store_error reason)
    with exn ->
      Error
        (Program_record_store_error
           ("program record write failed reason = " ^ Printexc.to_string exn))

let close t =
  t.closed <- true;
  t.public_epoch <- t.public_epoch + 1;
  Store_scope.close t.resources

let begin_batch t =
  if t.tx_writes <> Pending [] || t.index.Chaindata_index.batch <> None then
    invalid_arg "chaindata batch is already active";
  Chaindata_index.begin_write t.index

let flush_txs t =
  match t.tx_writes with
  | Write_failed -> failwith "chaindata transaction write requires recovery"
  | Pending rows ->
    t.tx_writes <- Write_failed;
    List.rev rows |> List.iter (fun row ->
      let seg_id, offset, len = Txlog.append t.txlog ~epoch_id:row.epoch ~payload:row.payload in
      Chaindata_index.buffer_tx t.index ~hash:row.hash ~seg_id ~offset ~len
        ~epoch_id:row.epoch ~txid:row.txid ~from_addr:row.sender
        ~to_addr:row.recipient ~addrs:row.addrs);
    t.tx_writes <- Pending []

let commit_batch ?anchor t =
  flush_txs t;
  Chaindata_index.buffer_meta t.index "next_txid" (Int64.to_string t.next_txid);
  Chaindata_index.commit_write ?anchor t.index

let head_anchor (head : Head_manifest.t) =
  Aux_delta.{epoch = head.epoch_id; root = head.state_root; commit_id = head.commit_id}

let verify_auxiliary t head =
  Aux_index.inspect (Chaindata_index.auxiliary t.index) ~head:(Option.map head_anchor head)

let retire_auxiliary t head =
  (match Lmdb.Txn.go Lmdb.Rw t.index.env (fun txn ->
    Aux_index.retire (Chaindata_index.auxiliary t.index) txn ~head:(Option.map head_anchor head)) with
  | Some () -> ()
  | None -> raise (Chaindata_index.Index_commit_failed "auxiliary journal retirement aborted"));
  Chaindata_index.sync t.index

let abort_batch t =
  Chaindata_index.abort_write t.index;
  (match t.tx_writes with Pending _ -> t.tx_writes <- Pending [] | Write_failed -> ());
  t.next_txid <- (match Chaindata_index.get_meta t.index "next_txid" with
    | Some value -> Int64.of_string value
    | None -> 0L)

let extract_call_recipient ~op_type ~encrypted_data ~message ~from_addr ~to_addr =
  if op_type = "call" && encrypted_data <> "" && message <> "" then
    try
      match Yojson.Safe.from_string message with
      | `List (`String recipient :: _)
        when Crypto.is_octra_address recipient
             && recipient <> from_addr
             && recipient <> to_addr ->
        [recipient]
      | _ -> []
    with _ -> []
  else []

let save_tx t ~hash ~epoch_id ~from_addr ~to_addr ~tx_json
    ~op_type ~encrypted_data ~message =
  if t.index.Chaindata_index.batch = None then
    invalid_arg "chaindata transaction requires a batch";
  if t.next_txid < 0L || t.next_txid = Int64.max_int then
    invalid_arg "chaindata transaction identifier exceeds range";
  match t.tx_writes with
  | Write_failed -> failwith "chaindata transaction write requires recovery"
  | Pending rows ->
    let row = {hash; epoch = epoch_id; txid = t.next_txid; payload = hash ^ tx_json;
      sender = from_addr; recipient = to_addr;
      addrs = extract_call_recipient ~op_type ~encrypted_data ~message ~from_addr ~to_addr} in
    t.tx_writes <- Pending (row :: rows);
    t.next_txid <- Int64.succ t.next_txid

let refusal_price op_type (limits : Transaction.limits) charged =
  if not (Resource_lanes.direct_program op_type || Transaction.compiles_program op_type)
     || Z.sign charged < 0 || Z.gt charged limits.max_fee || Z.sign limits.vm_budget < 0
  then invalid_arg "invalid rejected Program price";
  ("op_type", `String (Transaction.op_type_to_string op_type)) ::
    Transaction.limit_fields limits @ ["fee_charged_raw", `String (Z.to_string charged)]

let charged_field fee =
  if Z.sign fee < 0 then invalid_arg "invalid rejected fee";
  ["fee_charged_raw", `String (Z.to_string fee)]

let save_rejected ?price ?charged ?(op_type = Transaction.Standard) t ~hash ~from_addr ~to_addr ~amount ~nonce
    ~error_type ~reason ~epoch_id ~ts =
  let private_row = op_type = Transaction.StealthOp || op_type = Transaction.ClaimOp in
  let from_addr = if private_row then "-" else from_addr in
  let to_addr = if op_type = Transaction.ClaimOp then "-" else to_addr in
  let nonce = if private_row then 0 else nonce in
  let fields = [
    "hash", `String hash;
    "from_addr", `String from_addr;
    "to_addr", `String to_addr;
    "amount", `String amount;
    "nonce", `Int nonce;
    "error_type", `String error_type;
    "reason", `String reason;
    "epoch_id", `Int epoch_id;
    "ts", `Float ts;
  ] in
  let fields = if private_row then
    ("op_type", `String (Transaction.op_type_to_string op_type)) :: fields else fields in
  let fields = match price, charged with
    | None, None -> fields
    | Some (limits, charged), None -> refusal_price op_type limits charged @ fields
    | None, Some fee -> charged_field fee @ fields
    | Some _, Some _ -> invalid_arg "rejected fee recorded twice" in
  let rj = Yojson.Safe.to_string (`Assoc fields) in
  if private_row then
    Chaindata_index.buffer_rejected t.index ~hash ~json:rj ~epoch_id
  else begin
    Chaindata_index.buffer_rejected t.index ~hash ~addr:from_addr ~json:rj ~epoch_id;
    if to_addr <> from_addr then
    Chaindata_index.buffer_rejected t.index ~hash ~addr:to_addr ~json:rj ~epoch_id
  end

let save_receipt t ~tx_hash ~program_addr ~method_name
    ~success ~effort_used ~events_json ~error ~epoch_id =
  let json = Yojson.Safe.to_string (`Assoc [
    "contract", `String program_addr;
    "method", `String method_name;
    "success", `Bool success;
    "effort", `Int effort_used;
    "events", events_json;
    "error", (match error with Some e -> `String e | None -> `Null);
    "epoch", `Int epoch_id;
    "ts", `Float (Unix.gettimeofday ());
  ]) in
  Chaindata_index.buffer_receipt t.index tx_hash json

let save_receipt_raw t ~tx_hash ~json =
  Chaindata_index.buffer_receipt t.index tx_hash json

let set_epoch t (h : Epochlog.epoch_header) =
  flush_txs t;
  Epochlog.append t.epochlog h;
  Chaindata_index.buffer_epoch t.index h.id (Epochlog.epoch_to_json h);

  Chaindata_index.buffer_meta t.index "repaired_upto_epoch" (string_of_int h.id);
  Chaindata_index.buffer_meta t.index "index_schema_version" "v2_ascii64_int32be"

let set_epoch_index_commitment t ~epoch_id ~epoch_hash ~root =
  Chaindata_index.buffer_meta t.index
    (Printf.sprintf "eic_epoch_hash:%d" epoch_id)
    epoch_hash;
  Chaindata_index.buffer_meta t.index
    (Printf.sprintf "eic_epoch_root:%d" epoch_id)
    root;
  Chaindata_index.buffer_meta t.index "eic_latest_epoch" (string_of_int epoch_id);
  Chaindata_index.buffer_meta t.index "eic_latest_root" root

let set_epoch_index_commitment_direct t ~epoch_id ~epoch_hash ~root =
  Chaindata_index.set_meta_direct t.index
    (Printf.sprintf "eic_epoch_hash:%d" epoch_id)
    epoch_hash;
  Chaindata_index.set_meta_direct t.index
    (Printf.sprintf "eic_epoch_root:%d" epoch_id)
    root;
  Chaindata_index.set_meta_direct t.index "eic_latest_epoch" (string_of_int epoch_id);
  Chaindata_index.set_meta_direct t.index "eic_latest_root" root

type epoch_index_commitment_status = {
  eic_epoch_id : int;
  eic_stored_hash : string option;
  eic_stored_root : string option;
  eic_actual_hash : string option;
  eic_actual_root : string option;
  eic_ok : bool;
  eic_errors : string list;
}

let epoch_index_hash_key epoch_id =
  Printf.sprintf "eic_epoch_hash:%d" epoch_id

let epoch_index_root_key epoch_id =
  Printf.sprintf "eic_epoch_root:%d" epoch_id

let get_epoch_index_commitment t epoch_id =
  (Chaindata_index.get_meta t.index (epoch_index_hash_key epoch_id),
   Chaindata_index.get_meta t.index (epoch_index_root_key epoch_id))

let fsync t =
  Txlog.fsync t.txlog;
  Epochlog.fsync t.epochlog

let history_floor_key = "history_floor"

let history_floor t =
  match Chaindata_index.get_meta t.index history_floor_key with
  | None -> Ok None
  | Some encoded -> Result.map Option.some (History_floor.of_string ?rules:t.rules encoded)

let first_history_epoch t =
  match history_floor t with
  | Error reason -> Error reason
  | Ok (Some floor) ->
      let epoch = History_floor.epoch floor in
      if epoch = max_int then Error "history floor epoch exceeds range"
      else Ok (epoch + 1)
  | Ok None ->
      if Epochlog.get t.epochlog 0 = None && Epochlog.get t.epochlog 1 <> None
      then Ok 1 else Ok 0

let validate_history_floor t floor =
  let epoch = History_floor.epoch floor in
  let stored_hash, stored_root = get_epoch_index_commitment t epoch in
  if t.next_txid <> History_floor.next_txid floor then
    Error "history floor transaction high-water differs from index"
  else if stored_hash <> Some (History_floor.epoch_index_hash floor) then
    Error "history floor epoch hash differs from index"
  else if stored_root <> Some (History_floor.epoch_index_root floor) then
    Error "history floor epoch root differs from index"
  else
    Ok ()

let seed_history_floor t floor =
  let encoded = History_floor.to_string floor in
  let ( let* ) = Result.bind in
  let* floor = History_floor.of_string ?rules:t.rules encoded in
  match history_floor t with
  | Error _ as error -> error
  | Ok (Some current) when History_floor.to_string current <> encoded ->
      Error "history floor already differs"
  | Ok (Some current) -> validate_history_floor t current
  | Ok None ->
      let segment, offset = Txlog.current_position t.txlog in
      let epoch_offset = Epochlog.current_offset t.epochlog in
      if segment <> 0
         || offset <> Txlog.header_size
         || epoch_offset <> Epochlog.header_size
         || t.next_txid <> 0L
         || Chaindata_index.list_epoch_ids t.index <> [] then
        Error "history floor requires empty chaindata"
      else
        try
          let next_txid = History_floor.next_txid floor in
          Chaindata_index.begin_write t.index;
          Chaindata_index.buffer_meta t.index history_floor_key encoded;
          set_epoch_index_commitment
            t
            ~epoch_id:(History_floor.epoch floor)
            ~epoch_hash:(History_floor.epoch_index_hash floor)
            ~root:(History_floor.epoch_index_root floor);
          Chaindata_index.buffer_meta
            t.index
            "repaired_upto_epoch"
            (string_of_int (History_floor.epoch floor));
          Chaindata_index.buffer_meta
            t.index
            "index_schema_version"
            "v2_ascii64_int32be";
          Chaindata_index.buffer_meta
            t.index
            "next_txid"
            (Int64.to_string next_txid);
          Chaindata_index.commit_write t.index;
          t.next_txid <- next_txid;
          fsync t;
          Ok ()
        with exn ->
          (try Chaindata_index.abort_write t.index with _ -> ());
          Error (Printexc.to_string exn)

let last_epoch_id t =
  match history_floor t with
  | Error _ as error -> error
  | Ok floor ->
      let durable = Option.map (fun item -> item.Epochlog.id) (Epochlog.last t.epochlog) in
      let floor = Option.map History_floor.epoch floor in
      Ok
        (match durable, floor with
         | None, None -> None
         | Some value, None
         | None, Some value -> Some value
         | Some left, Some right -> Some (max left right))

type repair_result = {
  checked : int;
  repaired : int;
  errors : string list;
}

let split_payload payload =
  if String.length payload < 64 then ("", payload)
  else (String.sub payload 0 64, String.sub payload 64 (String.length payload - 64))

let visible_tx_json hash tx_json =
  match Tx_archive.decode ~hash ~json:tx_json with
  | Ok value -> Tx_archive.visible_json value
  | Error _ -> tx_json

let find_sub_from s sub start =
  let sl = String.length s in
  let nl = String.length sub in
  let rec matches i j =
    if j = nl then true
    else if s.[i + j] = sub.[j] then matches i (j + 1)
    else false
  in
  let rec loop i =
    if nl = 0 then Some i
    else if i + nl > sl then None
    else if matches i 0 then Some i
    else loop (i + 1)
  in
  loop (max 0 start)

let skip_json_ws s i =
  let len = String.length s in
  let rec loop j =
    if j >= len then j
    else match s.[j] with
      | ' ' | '\n' | '\r' | '\t' -> loop (j + 1)
      | _ -> j
  in
  loop i

let json_field_value_start s key =
  match find_sub_from s ("\"" ^ key ^ "\"") 0 with
  | None -> None
  | Some key_pos ->
    match find_sub_from s ":" (key_pos + String.length key + 2) with
    | None -> None
    | Some colon -> Some (skip_json_ws s (colon + 1))

let json_string_field_prefix s key =
  match json_field_value_start s key with
  | Some start when start < String.length s && s.[start] = '"' ->
    let buf = Buffer.create 64 in
    let rec loop i escaped =
      if i >= String.length s then ""
      else
        let c = s.[i] in
        if escaped then begin
          Buffer.add_char buf c;
          loop (i + 1) false
        end else if c = '\\' then
          loop (i + 1) true
        else if c = '"' then
          Buffer.contents buf
        else begin
          Buffer.add_char buf c;
          loop (i + 1) false
        end
    in
    loop (start + 1) false
  | _ -> ""

let json_number_field_prefix s key =
  match json_field_value_start s key with
  | None -> ""
  | Some start ->
    let len = String.length s in
    let rec loop i =
      if i >= len then i
      else match s.[i] with
        | ',' | '}' | ' ' | '\n' | '\r' | '\t' -> i
        | _ -> loop (i + 1)
    in
    let stop = loop start in
    if stop <= start then "" else String.sub s start (stop - start)

let summary_price = function
  | `Assoc fields ->
      let term k = List.assoc_opt k fields in
      let decimal s = String.length s > 0 && String.length s <= Transaction.network_number_chars
        && (String.length s = 1 || s.[0] <> '0') && String.for_all (function '0'..'9' -> true | _ -> false) s in
      (match term "ou", term "max_fee", term "vm_budget" with
       | Some (`String s), None, None -> ["ou", `String s]
       | None, Some (`String fee), Some (`String work) when decimal fee && decimal work ->
           ["max_fee", `String fee; "vm_budget", `String work]
       | _ -> [])
  | _ -> []

let prefix_price prefix =
  let read raw = try summary_price (Yojson.Safe.from_string raw) with Yojson.Json_error _ -> [] in
  match find_sub_from prefix ",\"timestamp\":" 0 with
  | Some n -> (match read (String.sub prefix 0 n ^ "}") with [] -> read prefix | fields -> fields)
  | None -> read prefix

let tx_prefix_to_summary_row hash epoch_id tx_prefix =
  let tx_json_prefix =
    if String.length tx_prefix <= 64 then ""
    else String.sub tx_prefix 64 (String.length tx_prefix - 64)
  in
  let ts =
    match json_number_field_prefix tx_json_prefix "timestamp" with
    | "" -> `Float 0.0
    | raw ->
      try `Float (float_of_string raw)
      with _ -> `Float 0.0
  in
  Some (`Assoc ([
    "hash", `String hash;
    "epoch", `Int epoch_id;
    "from", `String (json_string_field_prefix tx_json_prefix "from");
    "to", `String (json_string_field_prefix tx_json_prefix "to_");
    "amount", `String (match json_string_field_prefix tx_json_prefix "amount" with "" -> "0" | s -> s);
  ] @ prefix_price tx_json_prefix @ [
    "timestamp", ts;
    "op_type", `String (match json_string_field_prefix tx_json_prefix "op_type" with "" -> "standard" | s -> s);
    "summary_truncated", `Bool true;
  ]))

let compute_epoch_index_hash_raw t ~epoch_id ~start_txid ~tx_count =
  let items = ref [] in
  let errors = ref [] in
  for i = 0 to tx_count - 1 do
    let txid = Int64.add start_txid (Int64.of_int i) in
    match Chaindata_index.get_txid_loc_raw t.index txid with
    | None ->
        errors := Printf.sprintf "missing txid_loc txid = %Ld" txid :: !errors
    | Some (seg_id, offset, len) ->
        try
          let record_epoch_id, payload =
            Txlog.read_record t.txlog ~seg_id ~offset ~len
          in
          if record_epoch_id <> epoch_id then
            errors := Printf.sprintf
              "txid = %Ld epoch mismatch expected = %d actual = %d"
              txid epoch_id record_epoch_id :: !errors;
          let hash, _tx_json = split_payload payload in
          try
            items := Epoch_index_commitment.item ~txid ~hash :: !items
          with Invalid_argument msg ->
            errors := Printf.sprintf "txid = %Ld %s" txid msg :: !errors
        with e ->
          errors := Printf.sprintf "txid = %Ld %s" txid (Printexc.to_string e) :: !errors
  done;
  match !errors with
  | [] ->
      Some (Epoch_index_commitment.epoch_hash ~epoch_id !items), []
  | xs -> None, List.rev xs

let verify_epoch_index_commitment_raw t ~epoch_id ~start_txid ~tx_count ~prev_root =
  let stored_epoch_hash, stored_root = get_epoch_index_commitment t epoch_id in
  let actual_epoch_hash, compute_errors =
    compute_epoch_index_hash_raw t ~epoch_id ~start_txid ~tx_count
  in
  let actual_root =
    match actual_epoch_hash with
    | Some h -> Some (Epoch_index_commitment.root_hash ~prev:prev_root ~epoch_hash:h)
    | None -> None
  in
  let errors =
    compute_errors
    @ (match stored_epoch_hash, actual_epoch_hash with
       | Some a, Some b when a = b -> []
       | Some a, Some b ->
           [Printf.sprintf "epoch hash mismatch stored = %s actual = %s" a b]
       | None, _ -> ["stored epoch hash missing"]
       | _, None -> [])
    @ (match stored_root, actual_root with
       | Some a, Some b when a = b -> []
       | Some a, Some b ->
           [Printf.sprintf "epoch root mismatch stored = %s actual = %s" a b]
       | None, _ -> ["stored epoch root missing"]
       | _, None -> [])
  in
  {
    eic_epoch_id = epoch_id;
    eic_stored_hash = stored_epoch_hash;
    eic_stored_root = stored_root;
    eic_actual_hash = actual_epoch_hash;
    eic_actual_root = actual_root;
    eic_ok = errors = [];
    eic_errors = errors;
  }

let get_tx_by_hash t hash =
  match Chaindata_index.get_tx_loc t.index hash with
  | None -> None
  | Some (seg_id, offset, len, epoch_id) ->
    if seg_id < 0 || offset < 0 || len <= 8 || len > max_txlog_record_len then None
    else
      (try
         let (stored_epoch, payload) = Txlog.read_record t.txlog ~seg_id ~offset ~len in
         let (stored_hash, tx_json) = split_payload payload in
         if stored_epoch <> epoch_id || not (String.equal stored_hash hash) then None
         else Some (epoch_id, visible_tx_json stored_hash tx_json)
       with _ -> None)

let capped_replace cache key value =
  if Hashtbl.length cache >= 256 && not (Hashtbl.mem cache key) then
    Hashtbl.clear cache;
  Hashtbl.replace cache key value

let cached_epoch_status_ok t ~epoch_id ~start_txid ~tx_count =
  match Hashtbl.find_opt t.epoch_status_cache epoch_id with
  | Some status
    when status.expected_start_txid = start_txid
      && status.expected_tx_count = tx_count
      && epoch_index_status_ok status ->
      Some status
  | _ -> None

let cache_epoch_status_if_ok t status =
  if epoch_index_status_ok status then
    capped_replace t.epoch_status_cache status.epoch_id status

let addr_rows_page_cache_key t addr ~limit ~offset =
  let total = Chaindata_index.addr_tx_count t.index addr in
  Printf.sprintf "%s|%d|%d|%d" addr total limit offset

let token_rows_page_cache_key t addr ~limit ~offset =
  let total = Chaindata_index.addr_tx_count t.index addr in
  Printf.sprintf "%s|%d|%d|%d" addr total limit offset

let rejected_rows_page_cache_key addr ~total ~limit ~offset =
  Printf.sprintf "%s|%d|%d|%d" addr total limit offset

let epoch_rows_page_cache_key ~epoch_id ~start_txid ~tx_count ~limit ~offset =
  Printf.sprintf "%d|%Ld|%d|%d|%d"
    epoch_id start_txid tx_count limit offset

let read_tx_record_at_txid t txid =
  match Chaindata_index.get_txid_loc t.index txid with
  | None -> None
  | Some (seg_id, offset, len) ->
    if seg_id < 0 || offset < 0 || len <= 8 || len > max_txlog_record_len then None
    else
      (try
         let (epoch_id, payload) = Txlog.read_record t.txlog ~seg_id ~offset ~len in
         let (hash, tx_json) = split_payload payload in
         Some
           (hash, epoch_id, visible_tx_json hash tx_json, seg_id, offset, len)
       with _ -> None)

let get_tx_by_txid t txid =
  match Chaindata_index.get_txid_loc t.index txid with
  | None -> None
  | Some (seg_id, offset, len) ->
    (try
       let (_eid, payload) = Txlog.read_record t.txlog ~seg_id ~offset ~len in
       let (h, tx_json) = split_payload payload in
       Some (h, visible_tx_json h tx_json)
     with _ -> None)

let tx_count t = Int64.to_int t.next_txid

let next_txid t = t.next_txid

type repair_stats = {
  checked : int;
  repaired : int;
  errors : string list;
}

let parse_tx_identity tx_json =
  let j = Yojson.Safe.from_string tx_json in
  let open Yojson.Safe.Util in
  let from_addr = j |> member "from" |> to_string in
  let to_addr = j |> member "to_" |> to_string in
  let op_type = try j |> member "op_type" |> to_string with _ -> "" in
  let encrypted_data = try j |> member "encrypted_data" |> to_string with _ -> "" in
  let message = try j |> member "message" |> to_string with _ -> "" in
  let addrs =
    extract_call_recipient ~op_type ~encrypted_data ~message ~from_addr ~to_addr
  in
  (from_addr, to_addr, addrs)

let dedupe_addrs addrs =
  let seen = Hashtbl.create (List.length addrs) in
  let acc = ref [] in
  List.iter (fun addr ->
    if String.length addr > 0 && not (Hashtbl.mem seen addr) then begin
      Hashtbl.add seen addr ();
      acc := addr :: !acc
    end
  ) addrs;
  List.rev !acc

let verify_epoch_index_complete_raw t ~epoch_id ~start_txid ~tx_count =
  match cached_epoch_status_ok t ~epoch_id ~start_txid ~tx_count with
  | Some status -> status
  | None ->
      let missing_epoch_meta = ref false in
      let checked = ref 0 in
      let missing_txid_loc = ref 0 in
      let missing_tx_loc = ref 0 in
      let missing_addr_refs = ref 0 in
      let malformed_records = ref 0 in
      let errors = ref [] in
      begin
        match Chaindata_index.get_epoch_raw t.index epoch_id with
        | None ->
            missing_epoch_meta := true;
            errors := "epoch_meta missing" :: !errors
        | Some epoch_json ->
            (match Epochlog.epoch_of_json epoch_json with
             | None ->
                 errors := "epoch_meta malformed" :: !errors
             | Some h ->
                 if h.Epochlog.start_txid <> start_txid then
                   errors := (Printf.sprintf
                     "epoch_meta start_txid mismatch expected = %Ld actual = %Ld"
                     start_txid h.Epochlog.start_txid) :: !errors;
                 if h.Epochlog.tx_count <> tx_count then
                   errors := (Printf.sprintf
                     "epoch_meta tx_count mismatch expected = %d actual = %d"
                     tx_count h.Epochlog.tx_count) :: !errors)
      end;
      for i = 0 to tx_count - 1 do
        incr checked;
        let txid = Int64.add start_txid (Int64.of_int i) in
        match Chaindata_index.get_txid_loc_raw t.index txid with
        | None -> incr missing_txid_loc
        | Some (seg_id, offset, len) ->
            (try
               let (stored_epoch_id, payload) =
                 Txlog.read_record t.txlog ~seg_id ~offset ~len
               in
               if stored_epoch_id <> epoch_id then
                 errors := (Printf.sprintf
                   "txid_loc points to wrong epoch txid = %Ld expected = %d actual = %d"
                   txid epoch_id stored_epoch_id) :: !errors;
               let (hash, tx_json) = split_payload payload in
               if String.length hash <> 64 then begin
                 incr malformed_records;
                 errors := (Printf.sprintf "payload hash malformed txid = %Ld" txid) :: !errors
               end else begin
                 (match Chaindata_index.get_tx_loc_raw t.index hash with
                  | Some (seg2, off2, len2, epoch2)
                    when seg2 = seg_id && off2 = offset && len2 = len && epoch2 = epoch_id -> ()
                  | Some (seg2, off2, len2, epoch2) ->
                      incr missing_tx_loc;
                      errors := (Printf.sprintf
                        "tx_loc mismatch hash = %s txid = %Ld expected = (%d,%d,%d,%d) actual = (%d,%d,%d,%d)"
                        (String.sub hash 0 (min 16 (String.length hash)))
                        txid seg_id offset len epoch_id seg2 off2 len2 epoch2) :: !errors
                  | None ->
                      incr missing_tx_loc);
                 let (from_addr, to_addr, extra_addrs) = parse_tx_identity tx_json in
                 let addrs = dedupe_addrs (from_addr :: to_addr :: extra_addrs) in
                 List.iter (fun addr ->
                   if not (Chaindata_index.addr_has_txid_raw t.index addr txid) then
                     incr missing_addr_refs
                 ) addrs
               end
             with e ->
               incr malformed_records;
               errors := (Printf.sprintf "txid = %Ld: %s" txid (Printexc.to_string e)) :: !errors)
      done;
      let status = {
        epoch_id;
        expected_start_txid = start_txid;
        expected_tx_count = tx_count;
        checked = !checked;
        missing_epoch_meta = !missing_epoch_meta;
        missing_txid_loc = !missing_txid_loc;
        missing_tx_loc = !missing_tx_loc;
        missing_addr_refs = !missing_addr_refs;
        malformed_records = !malformed_records;
        errors = List.rev !errors;
      } in
      cache_epoch_status_if_ok t status;
      status

let get_visible_epoch_index_status t epoch_id =
  match Chaindata_index.get_epoch t.index epoch_id with
  | None -> None
  | Some epoch_json ->
      (match Epochlog.epoch_of_json epoch_json with
       | None -> Some {
           epoch_id;
           expected_start_txid = 0L;
           expected_tx_count = 0;
           checked = 0;
           missing_epoch_meta = false;
           missing_txid_loc = 0;
           missing_tx_loc = 0;
           missing_addr_refs = 0;
           malformed_records = 1;
           errors = [ "visible epoch_meta malformed" ];
         }
       | Some h ->
           Some (verify_epoch_index_complete_raw t
             ~epoch_id
             ~start_txid:h.Epochlog.start_txid
             ~tx_count:h.Epochlog.tx_count))

let get_epoch_index_status t epoch_id =
  match Epochlog.get t.epochlog epoch_id with
  | None -> None
  | Some header ->
      Some (verify_epoch_index_complete_raw t ~epoch_id
        ~start_txid:header.Epochlog.start_txid ~tx_count:header.Epochlog.tx_count)

exception Tx_location_invalid of string

let repair_committed_history t ~max_epoch =
  try
    let checked, repaired, epochs, legacy_epochs = Chaindata_index.with_tx_loc_write t.index (fun io ->
      match Committed_history.verify ?rules:t.rules io ~head:(Head_manifest.get_cached ()) ~max_epoch
        ~txlog:t.txlog ~epochlog:t.epochlog with
      | Ok result -> result
      | Error reason -> raise (Tx_location_invalid reason)) in
    if legacy_epochs > 0 then
      Octra_log.warn "recovery" "event = unproven_legacy_prefix epochs = %d checks = ranges_locations_frames eic = unavailable"
        legacy_epochs;
    { checked; repaired; errors = [] }, epochs
  with Tx_location_invalid reason ->
    { checked = 0; repaired = 0; errors = [reason] }, []

let verify_and_repair_tx_loc_only t ~max_epoch =
  fst (repair_committed_history t ~max_epoch)

let read_tx_hash_at_txid t txid =
  match Chaindata_index.get_txid_loc t.index txid with
  | None -> None
  | Some (seg_id, offset, len) ->
    if seg_id < 0 || offset < 0 || len <= 8 || len > max_txlog_record_len then None
    else
      try
        let epoch_id, prefix =
          Txlog.read_record_prefix t.txlog ~seg_id ~offset ~len ~prefix_len:64
        in
        if String.length prefix <> 64 then None
        else Some (prefix, epoch_id)
      with _ -> None

let find_tx_by_hash_recent t ~hash ~recent_epochs ~max_records =
  match Epochlog.last t.epochlog with
  | None -> None
  | Some tip ->
    let window = max 1 recent_epochs in
    let limit = max 0 max_records in
    let from_epoch = max 0 (tip.Epochlog.id - window + 1) in
    let found = ref None in
    let epoch_id = ref tip.Epochlog.id in
    let checked = ref 0 in
    while !epoch_id >= from_epoch && !found = None && !checked < limit do
      match Epochlog.get t.epochlog !epoch_id with
      | None -> decr epoch_id
      | Some h ->
        let i = ref (h.Epochlog.tx_count - 1) in
        while !i >= 0 && !found = None && !checked < limit do
          let txid = Int64.add h.Epochlog.start_txid (Int64.of_int !i) in
          incr checked;
          begin
            match read_tx_hash_at_txid t txid with
            | Some (tx_hash, record_epoch_id) when tx_hash = hash ->
              begin
                match read_tx_record_at_txid t txid with
                | Some (stored_hash, stored_epoch, tx_json, _, _, _)
                  when stored_hash = hash && stored_epoch = h.Epochlog.id
                    && record_epoch_id = stored_epoch ->
                  found := Some (stored_epoch, visible_tx_json stored_hash tx_json)
                | Some _ -> ()
                | None -> ()
              end
            | _ -> ()
          end;
          decr i
        done;
        decr epoch_id
    done;
    !found

let tx_json_to_summary_row hash epoch_id tx_json =
  try
    let j = Yojson.Safe.from_string tx_json in
    let open Yojson.Safe.Util in
    let from_f = try j |> member "from" |> to_string with _ -> "" in
    let to_f = try j |> member "to_" |> to_string with _ -> "" in
    let amount = try j |> member "amount" |> to_string with _ -> "0" in
    let ts = try j |> member "timestamp" with _ -> `Float 0.0 in
    let op = try j |> member "op_type" |> to_string with _ -> "standard" in
    let ed = try j |> member "encrypted_data" |> to_string with _ -> "" in
    let msg = try j |> member "message" |> to_string with _ -> "" in
    let base = [
      "hash", `String hash;
      "epoch", `Int epoch_id;
      "from", `String from_f;
      "to", `String to_f;
      "amount", `String amount;
    ] @ summary_price j @ [
      "timestamp", ts;
      "op_type", `String op;
    ] in
    let base =
      if ed <> "" then
        base @ [
          "has_encrypted_data", `Bool true;
          "encrypted_data_len", `Int (String.length ed);
        ]
      else base
    in
    let base =
      if msg <> "" then
        base @ [
          "has_message", `Bool true;
          "message_len", `Int (String.length msg);
        ]
      else base
    in
    Some (`Assoc base)
  with _ -> None

let receipt_charge raw =
  match Yojson.Safe.from_string raw with
  | `Assoc fields ->
    (match List.assoc_opt "fee_charged_raw" fields, List.assoc_opt "fee_limit_raw" fields with
     | Some (`String fee), Some (`String _) ->
       let amount = match List.assoc_opt "burned_raw" fields with
         | Some (`String raw) -> ["burned_raw", `String raw]
         | _ -> [] in
       ("fee_charged_raw", `String fee) :: amount
     | _ -> [])
  | _ -> []
  | exception Yojson.Json_error _ -> []

let charged_fields t hash = Option.fold ~none:[] ~some:receipt_charge (Chaindata_index.get_receipt t.index hash)

let charged_row t hash = function
  | Some (`Assoc fields) -> Some (`Assoc (fields @ charged_fields t hash))
  | row -> row

let summary_row t hash epoch_id tx_json = charged_row t hash (tx_json_to_summary_row hash epoch_id tx_json)

let summary_row_mentions_addr addr = function
  | `Assoc fields ->
      (match List.assoc_opt "from" fields with Some (`String s) -> s = addr | _ -> false)
      || (match List.assoc_opt "to" fields with Some (`String s) -> s = addr | _ -> false)
  | _ -> false

let read_tx_at_txid t txid =
  match read_tx_record_at_txid t txid with
  | Some (hash, epoch_id, tx_json, _seg_id, _offset, _len) ->
    Some (hash, epoch_id, tx_json)
  | None -> None

let read_tx_summary_at_txid t txid =
  match Chaindata_index.get_txid_loc t.index txid with
  | None -> None
  | Some (seg_id, offset, len) ->
    if seg_id < 0 || offset < 0 || len <= 8 || len > max_txlog_record_len then None
    else
      try
        let prefix_len = min (len - 8) (64 + 16_384) in
        let (epoch_id, prefix) =
          Txlog.read_record_prefix t.txlog ~seg_id ~offset ~len ~prefix_len
        in
        if String.length prefix < 64 then None
        else
          let hash = String.sub prefix 0 64 in
          charged_row t hash (tx_prefix_to_summary_row hash epoch_id prefix)
      with _ -> None

type token_transfer_match =
  | Token_transfer_absent
  | Token_transfer_present of bool * bool * Yojson.Safe.t
  | Token_transfer_malformed

let token_transfer_row_for_addr addr hash epoch_id tx_json =
  try
    let json = Yojson.Safe.from_string tx_json in
    let open Yojson.Safe.Util in
    let op_type = try json |> member "op_type" |> to_string with _ -> "" in
    let encrypted_data = try json |> member "encrypted_data" |> to_string with _ -> "" in
    if op_type <> "call" || encrypted_data <> "transfer" then Token_transfer_absent
    else
      let from_addr = try json |> member "from" |> to_string with _ -> "" in
      let recipient_matches =
        try
          match json |> member "message" with
          | `String msg ->
              (match Yojson.Safe.from_string msg with
               | `List (`String recipient :: _) -> recipient = addr
               | _ -> false)
          | _ -> false
        with _ -> false
      in
      match tx_json_to_summary_row hash epoch_id tx_json with
      | Some row ->
          let incoming = recipient_matches in
          let outgoing = from_addr = addr in
          Token_transfer_present (incoming, outgoing, row)
      | None -> Token_transfer_malformed
  with _ -> Token_transfer_malformed

let recent_txs_rows_status t ~limit ~offset =
  let total = Int64.to_int t.next_txid in
  let results = ref [] in
  let i = ref 0 in
  let collected = ref 0 in
  let missing = ref 0 in
  let scan_limit = max 512 (limit * 32) in
  while !collected < limit && !i < scan_limit && (total - 1 - offset - !i) >= 0 do
    let txid = Int64.of_int (total - 1 - offset - !i) in
    (match read_tx_summary_at_txid t txid with
     | Some row -> results := row :: !results; incr collected
     | None -> incr missing);
    incr i
  done;
  {
    total;
    rows = List.rev !results;
    missing = !missing;
    incomplete = !missing > 0 || (!collected < limit && (total - 1 - offset - !i) >= 0);
  }

let recent_txs_rows t ~limit ~offset =
  let status = recent_txs_rows_status t ~limit ~offset in
  (status.total, status.rows)

let recent_txs_by_addr_rows_status t addr ~limit =
  let total = Chaindata_index.addr_tx_count t.index addr in
  let scan_limit = min total (max 64 (limit * 4)) in
  let (_sample_total, sample_txids) =
    Chaindata_index.addr_txids_rev t.index addr ~limit:scan_limit ~offset:0
  in
  let missing = ref 0 in
  let resolved = List.filter_map (fun txid ->
    match read_tx_at_txid t txid with
    | Some (hash, epoch_id, tx_json) ->
        (match summary_row t hash epoch_id tx_json with
         | Some row -> Some (epoch_id, txid, row)
         | None -> incr missing; None)
    | None -> incr missing; None
  ) sample_txids in
  let sorted = List.sort (fun (e1, t1, _) (e2, t2, _) ->
    if e1 <> e2 then compare e2 e1 else compare t2 t1
  ) resolved in
  let rec take n = function
    | _ when n <= 0 -> []
    | [] -> []
    | h :: tl -> h :: take (n - 1) tl
  in
  {
    total;
    rows = List.map (fun (_, _, row) -> row) (take limit sorted);
    missing = !missing;
    incomplete = !missing > 0;
  }

let materialized_txs_by_addr_rows_status_profile t addr ~limit ~offset =
  let t0 = Unix.gettimeofday () in
  let total = Chaindata_index.addr_tx_count t.index addr in
  let remaining = max 0 (total - offset) in
  let rows_needed = min limit remaining in
  let page_stop = offset + rows_needed in
  match Chaindata_index.get_addr_recent t.index addr with
  | None -> None
  | Some _ when rows_needed = 0 ->
      let t1 = Unix.gettimeofday () in
      Some ({
        total;
        rows = [];
        missing = 0;
        incomplete = false;
      }, {
        fetched = 0;
        selected = 0;
        rows = 0;
        fetch_ms = (t1 -. t0) *. 1000.0;
        resolve_ms = 0.0;
        sort_ms = 0.0;
        page_ms = 0.0;
        total_ms = (t1 -. t0) *. 1000.0;
      })
  | Some refs ->
      let t1 = Unix.gettimeofday () in
      if List.length refs < page_stop then None
      else
        let missing = ref 0 in
        let rec drop n = function
          | l when n <= 0 -> l
          | [] -> []
          | _ :: tl -> drop (n - 1) tl
        in
        let rec take n xs =
          match n, xs with
          | n, _ when n <= 0 -> []
          | _, [] -> []
          | n, x :: tl -> x :: take (n - 1) tl
        in
        let selected_refs = take rows_needed (drop offset refs) in
        let rows = List.filter_map (fun (expected_epoch_id, txid) ->
          match read_tx_at_txid t txid with
          | Some (hash, actual_epoch_id, tx_json) when actual_epoch_id = expected_epoch_id ->
              (match summary_row t hash actual_epoch_id tx_json with
               | Some row -> Some row
               | None -> incr missing; None)
          | Some _ ->
              incr missing;
              None
          | None ->
              incr missing;
              None
        ) selected_refs in
        let t2 = Unix.gettimeofday () in
        if !missing > 0 || List.length rows <> rows_needed then None
        else
          Some ({
            total;
            rows;
            missing = 0;
            incomplete = false;
          }, {
            fetched = List.length refs;
            selected = List.length selected_refs;
            rows = List.length rows;
            fetch_ms = (t1 -. t0) *. 1000.0;
            resolve_ms = (t2 -. t1) *. 1000.0;
            sort_ms = 0.0;
            page_ms = 0.0;
            total_ms = (t2 -. t0) *. 1000.0;
          })

let compute_txs_by_addr_rows_status_profile t addr ~limit ~offset =
  let t0 = Unix.gettimeofday () in
  let (_raw_total, all_txids) = Chaindata_index.addr_txids_rev t.index addr ~limit:max_int ~offset:0 in
  let t1 = Unix.gettimeofday () in
  let missing = ref 0 in
  let resolved = List.filter_map (fun txid ->
    match read_tx_at_txid t txid with
    | Some (hash, epoch_id, tx_json) ->
        (match summary_row t hash epoch_id tx_json with
         | Some row when summary_row_mentions_addr addr row -> Some (epoch_id, txid, row)
         | Some _ -> None
         | None -> incr missing; None)
    | None -> incr missing; None
  ) all_txids in
  let total = List.length resolved in
  let t2 = Unix.gettimeofday () in
  let sorted = List.sort (fun (e1, t1, _) (e2, t2, _) ->
    if e1 <> e2 then compare e2 e1 else compare t2 t1
  ) resolved in
  let t3 = Unix.gettimeofday () in
  let rec drop n = function
    | l when n <= 0 -> l
    | [] -> []
    | _ :: tl -> drop (n - 1) tl
  in
  let rec take n = function
    | _ when n <= 0 -> []
    | [] -> []
    | h :: tl -> h :: take (n - 1) tl
  in
  let page = take limit (drop offset sorted) in
  let t4 = Unix.gettimeofday () in
  ({
    total;
    rows = List.map (fun (_, _, row) -> row) page;
    missing = !missing;
    incomplete = !missing > 0;
  }, {
    fetched = List.length all_txids;
    selected = List.length resolved;
    rows = List.length page;
    fetch_ms = (t1 -. t0) *. 1000.0;
    resolve_ms = (t2 -. t1) *. 1000.0;
    sort_ms = (t3 -. t2) *. 1000.0;
    page_ms = (t4 -. t3) *. 1000.0;
    total_ms = (t4 -. t0) *. 1000.0;
  })

let compute_txs_by_addr_rows_status t addr ~limit ~offset =
  fst (compute_txs_by_addr_rows_status_profile t addr ~limit ~offset)

let limited_txs_by_addr_rows_status_profile t addr ~limit ~offset =
  let t0 = Unix.gettimeofday () in
  let indexed_total = Chaindata_index.addr_tx_count t.index addr in
  let remaining = max 0 (indexed_total - offset) in
  let scan_limit = min remaining (max 64 (limit * 4)) in
  let (_raw_total, txids) =
    Chaindata_index.addr_txids_rev t.index addr ~limit:scan_limit ~offset
  in
  let t1 = Unix.gettimeofday () in
  let missing = ref 0 in
  let rows =
    List.filter_map
      (fun txid ->
        match read_tx_at_txid t txid with
        | Some (hash, epoch_id, tx_json) ->
          begin
            match summary_row t hash epoch_id tx_json with
            | Some row when summary_row_mentions_addr addr row -> Some row
            | Some _ -> None
            | None ->
              incr missing;
              None
          end
        | None ->
          incr missing;
          None)
      txids
  in
  let scanned_all = offset = 0 && scan_limit = indexed_total in
  let total = if scanned_all then List.length rows else indexed_total in
  let rows_needed = min limit (max 0 (total - offset)) in
  let rec take n = function
    | _ when n <= 0 -> []
    | [] -> []
    | row :: rest -> row :: take (n - 1) rest
  in
  let page = take rows_needed rows in
  let t2 = Unix.gettimeofday () in
  ({
    total;
    rows = page;
    missing = !missing;
    incomplete = !missing > 0 || List.length page <> rows_needed;
  }, {
    fetched = List.length txids;
    selected = List.length rows;
    rows = List.length page;
    fetch_ms = (t1 -. t0) *. 1000.0;
    resolve_ms = (t2 -. t1) *. 1000.0;
    sort_ms = 0.0;
    page_ms = 0.0;
    total_ms = (t2 -. t0) *. 1000.0;
  })

let txs_by_addr_rows_status ?(profile_tag = "") t addr ~limit ~offset =
  let use_cache = limit <= 100 in
  if not use_cache then
    let (status, profile) =
      limited_txs_by_addr_rows_status_profile t addr ~limit ~offset
    in
    emit_history_profile
      ~tag:profile_tag
      ~cache:"bypass"
      ~addr
      ~limit
      ~offset
      ~total:status.total
      ~missing:status.missing
      profile;
    status
  else
    let key = addr_rows_page_cache_key t addr ~limit ~offset in
    match Hashtbl.find_opt t.addr_rows_page_cache key with
    | Some status ->
        emit_history_profile
          ~tag:profile_tag
          ~cache:"hit"
          ~addr
          ~limit
          ~offset
          ~total:status.total
          ~missing:status.missing
          {
            fetched = 0;
            selected = 0;
            rows = List.length status.rows;
            fetch_ms = 0.0;
            resolve_ms = 0.0;
            sort_ms = 0.0;
            page_ms = 0.0;
            total_ms = 0.0;
          };
        status
    | None ->
        let (status, profile) =
          limited_txs_by_addr_rows_status_profile t addr ~limit ~offset
        in
        if not status.incomplete then
          capped_replace t.addr_rows_page_cache key status;
        emit_history_profile
          ~tag:profile_tag
          ~cache:"miss"
          ~addr
          ~limit
          ~offset
          ~total:status.total
          ~missing:status.missing
          profile;
        status

let txs_by_addr_rows t addr ~limit ~offset =
  let status = txs_by_addr_rows_status t addr ~limit ~offset in
  (status.total, status.rows)

exception Public_read of string

let cache_public_index t addr index =
  if Hashtbl.length t.public_cache >= 64 && not (Hashtbl.mem t.public_cache addr) then begin
    let oldest = Hashtbl.fold (fun key entry oldest ->
      if Hashtbl.mem t.public_readers key then oldest
      else match oldest with
        | Some (_, used) when used <= entry.used -> oldest
        | _ -> Some (key, entry.used)) t.public_cache None in
    Option.iter (fun (key, _) -> Hashtbl.remove t.public_cache key) oldest
  end;
  Hashtbl.replace t.public_cache addr index

let public_addr_rows t addr ~limit ~offset =
  let open Lwt.Syntax in
  let limit = max 0 (min 1000 limit) and offset = max 0 offset in
  let epoch = t.public_epoch in
  let now () = Mtime.Span.to_float_ns (Mtime_clock.elapsed ()) /. 1e9 in
  let deadline = now () +. 15. in
  let remaining = ref 1024 in
  let check () =
    if t.closed || epoch <> t.public_epoch then raise (Public_read "address history changed");
    if now () >= deadline then raise (Public_read "address history deadline") in
  let row txid =
    check ();
    decr remaining;
    let location = match Chaindata_index.get_txid_loc t.index txid with
      | Some value -> value
      | None -> raise (Public_read "address history record missing") in
    let dir = t.txlog.Txlog.dir in
    let* result = Lwt_preemptive.detach (fun () ->
      let seg_id, offset, len = location in
      let epoch_id, raw = Txlog.read_location ~dir ~seg_id ~offset ~len in
      let hash, json = split_payload raw in
      match tx_json_to_summary_row hash epoch_id (visible_tx_json hash json) with
      | Some (`Assoc fields as row) ->
        begin match List.assoc_opt "op_type" fields with
        | Some (`String ("stealth" | "claim")) -> None
        | _ when summary_row_mentions_addr addr row -> Some (hash, row)
        | _ -> None
        end
      | _ -> raise (Public_read "address history record invalid")) () in
    check ();
    Lwt.return (Option.bind result (fun (hash, row) -> charged_row t hash (Some row))) in
  let rec count goal (index : public_index) =
    check ();
    if index.raw_count = goal then Lwt.return index
    else if !remaining = 0 then Lwt.fail (Public_read "address history pending")
    else match Chaindata_index.addr_chunk t.index addr ~after:index.after
      ~limit:(min !remaining (min 64 (goal - index.raw_count))) with
    | [] -> Lwt.fail (Public_read "address history index incomplete")
    | txids ->
      let* total = Lwt_list.fold_left_s (fun total txid ->
        let* item = row txid in Lwt.return (total + (if Option.is_some item then 1 else 0))) index.total txids in
      let raw_count = index.raw_count + List.length txids in
      let after = Some (List.hd (List.rev txids)) in
      let stride = index.stride in
      let marks = if raw_count / stride > index.raw_count / stride then
        {after; seen = total} :: index.marks else index.marks in
      let stride, marks = if List.length marks > 4096 then
        stride * 2, List.filteri (fun i _ -> i mod 2 = 0) marks else stride, marks in
      let index = {raw_count; total; after; stride; marks; used = now (); page = None} in
      cache_public_index t addr index;
      count goal index in
  let rec page index progress =
    check ();
    if progress.cursor.seen >= progress.last then Lwt.return progress.rows
    else if !remaining = 0 then Lwt.fail (Public_read "address history pending")
    else match Chaindata_index.addr_chunk t.index addr ~after:progress.cursor.after
      ~limit:(min 64 !remaining) with
    | [] -> Lwt.fail (Public_read "address history index incomplete")
    | txids ->
      let* seen, rows = Lwt_list.fold_left_s (fun (seen, rows) txid ->
        if seen >= progress.last then Lwt.return (seen, rows)
        else let* item = row txid in
          match item with
          | None -> Lwt.return (seen, rows)
          | Some _ when seen < progress.first -> Lwt.return (seen + 1, rows)
          | Some item -> Lwt.return (seen + 1, item :: rows))
        (progress.cursor.seen, progress.rows) txids in
      let cursor = {after = Some (List.hd (List.rev txids)); seen} in
      let progress = {progress with cursor; rows} in
      index.page <- Some progress;
      page index progress in
  let run () =
    check ();
    let raw_count = Chaindata_index.addr_tx_count t.index addr in
    let empty = {raw_count = 0; total = 0; after = None; stride = 64;
      marks = [{after = None; seen = 0}]; used = now (); page = None} in
    let start = match Hashtbl.find_opt t.public_cache addr with
      | Some cached when cached.raw_count <= raw_count -> cached
      | _ -> empty in
    start.used <- now ();
    cache_public_index t addr start;
    let* index = count raw_count start in
    let last = max 0 (index.total - offset) in
    let first = max 0 (last - limit) in
    let progress = match index.page with
      | Some progress when progress.first = first && progress.last = last -> progress
      | _ -> {first; last; cursor = List.find (fun mark -> mark.seen <= first) index.marks;
          rows = []} in
    index.page <- Some progress;
    let* rows = if offset >= index.total || limit = 0 then Lwt.return []
      else page index progress in
    check ();
    if Chaindata_index.addr_tx_count t.index addr < raw_count then
      raise (Public_read "address history changed");
    Lwt.return_ok {total = index.total; rows; missing = 0; incomplete = false} in
  if t.public_waiters >= 8 then Lwt.return_error "address history busy"
  else begin
    let reader = match Hashtbl.find_opt t.public_readers addr with
      | Some reader -> reader
      | None ->
        let reader = {lock = Lwt_mutex.create (); waiters = 0} in
        Hashtbl.add t.public_readers addr reader;
        reader in
    reader.waiters <- reader.waiters + 1;
    t.public_waiters <- t.public_waiters + 1;
    Lwt.no_cancel (Lwt.finalize
      (fun () -> Lwt.catch (fun () -> Lwt_mutex.with_lock reader.lock run)
        (function Public_read reason -> Lwt.return_error reason
          | _ -> Lwt.return_error "address history unavailable"))
      (fun () ->
        reader.waiters <- reader.waiters - 1;
        if reader.waiters = 0 then Hashtbl.remove t.public_readers addr;
        t.public_waiters <- t.public_waiters - 1;
        Lwt.return_unit))
  end

let token_history_scan_limit = 4096

let compute_token_txs_by_addr_page_profile t addr ~limit ~offset =
  let open Lwt.Syntax in
  let t0 = Unix.gettimeofday () in
  let epoch = t.public_epoch in
  let deadline = Mtime.Span.to_float_ns (Mtime_clock.elapsed ()) /. 1e9 +. 15. in
  let check () =
    if t.closed || epoch <> t.public_epoch then raise (Public_read "token history changed");
    if Mtime.Span.to_float_ns (Mtime_clock.elapsed ()) /. 1e9 >= deadline then
      raise (Public_read "token history deadline") in
  let addr_total = Chaindata_index.addr_tx_count t.index addr in
  let scan_limit = min addr_total token_history_scan_limit in
  let (_total, txids) =
    Chaindata_index.addr_txids_rev t.index addr ~limit:scan_limit ~offset:0
  in
  let t1 = Unix.gettimeofday () in
  let dir = t.txlog.Txlog.dir in
  let rec chunks acc count rest = match count, rest with
    | 0, _ | _, [] -> List.rev acc, rest
    | _, txid :: remainder -> chunks ((txid, Chaindata_index.get_txid_loc t.index txid) :: acc)
        (count - 1) remainder in
  let read totals (txid, location) =
    let incoming, outgoing, missing, rows = totals in
    let item = try match location with
      | None -> None
      | Some (seg_id, offset, len) ->
        let epoch_id, raw = Txlog.read_location ~dir ~seg_id ~offset ~len in
        let hash, json = split_payload raw in
        Some (epoch_id, token_transfer_row_for_addr addr hash epoch_id
          (visible_tx_json hash json))
      with _ -> None in
    match item with
    | Some (epoch_id, Token_transfer_present (is_incoming, is_outgoing, row)) ->
      incoming + (if is_incoming then 1 else 0),
      outgoing + (if is_outgoing then 1 else 0), missing, (epoch_id, txid, row) :: rows
    | Some (_, Token_transfer_absent) -> totals
    | Some (_, Token_transfer_malformed) | None -> incoming, outgoing, missing + 1, rows in
  let rec resolve totals rest =
    check ();
    match rest with
    | [] -> Lwt.return totals
    | _ ->
      let batch, rest = chunks [] 64 rest in
      let* totals = Lwt_preemptive.detach (fun () -> List.fold_left read totals batch) () in
      resolve totals rest in
  let* incoming, outgoing, missing, reversed = resolve (0, 0, 0, []) txids in
  let token_rows = List.rev reversed in
  let t2 = Unix.gettimeofday () in
  let rec drop n = function
    | l when n <= 0 -> l
    | [] -> []
    | _ :: tl -> drop (n - 1) tl
  in
  let rec take n = function
    | _ when n <= 0 -> []
    | [] -> []
    | h :: tl -> h :: take (n - 1) tl
  in
  let total = List.length token_rows in
  let page_rows = take limit (drop offset token_rows) in
  let t3 = Unix.gettimeofday () in
  Lwt.return ({
    total;
    rows = List.map (fun (_, _, row) -> row) page_rows;
    incoming;
    outgoing;
    has_more = offset + List.length page_rows < total;
    missing;
    incomplete = missing > 0 || scan_limit < addr_total;
  }, {
    fetched = List.length txids;
    selected = List.length token_rows;
    rows = List.length page_rows;
    fetch_ms = (t1 -. t0) *. 1000.0;
    resolve_ms = (t2 -. t1) *. 1000.0;
    sort_ms = 0.0;
    page_ms = (t3 -. t2) *. 1000.0;
    total_ms = (t3 -. t0) *. 1000.0;
  })

let token_txs_by_addr_page ?(profile_tag = "") t addr ~limit ~offset =
  let open Lwt.Syntax in
  let run () =
  let use_cache = offset = 0 && limit <= 100 in
  if use_cache then
    let key = token_rows_page_cache_key t addr ~limit ~offset in
    match Hashtbl.find_opt t.token_rows_page_cache key with
    | Some page ->
        emit_history_profile
          ~tag:profile_tag
          ~cache:"hit"
          ~addr
          ~limit
          ~offset
          ~total:page.total
          ~missing:page.missing
          {
            fetched = 0;
            selected = 0;
            rows = List.length page.rows;
            fetch_ms = 0.0;
            resolve_ms = 0.0;
            sort_ms = 0.0;
            page_ms = 0.0;
            total_ms = 0.0;
          };
        Lwt.return page
    | None ->
        let* (page, profile) =
          compute_token_txs_by_addr_page_profile t addr ~limit ~offset
        in
        if not page.incomplete then
          capped_replace t.token_rows_page_cache key page;
        emit_history_profile
          ~tag:profile_tag
          ~cache:"miss"
          ~addr
          ~limit
          ~offset
          ~total:page.total
          ~missing:page.missing
          profile;
        Lwt.return page
  else
    let* (page, profile) =
      compute_token_txs_by_addr_page_profile t addr ~limit ~offset
    in
    emit_history_profile
      ~tag:profile_tag
      ~cache:"bypass"
      ~addr
      ~limit
      ~offset
      ~total:page.total
      ~missing:page.missing
      profile;
    Lwt.return page in
  if t.public_waiters >= 8 then Lwt.return_error "token history busy"
  else begin
    t.public_waiters <- t.public_waiters + 1;
    Lwt.no_cancel (Lwt.finalize
      (fun () -> Lwt.catch (fun () -> let* page = run () in Lwt.return_ok page)
        (function Public_read reason -> Lwt.return_error reason
          | _ -> Lwt.return_error "token history unavailable"))
      (fun () -> t.public_waiters <- t.public_waiters - 1; Lwt.return_unit))
  end

let txs_by_epoch_rows_status t epoch_id ~limit ~offset =
  let empty = { total = 0; rows = []; missing = 0; incomplete = false } in
  let absent total = { total; rows = []; missing = 1; incomplete = true } in
  let head = Head_manifest.get_cached () in
  if not (Head_manifest.is_epoch_visible head epoch_id) then empty
  else match Chaindata_index.get_epoch_raw t.index epoch_id, Epochlog.get t.epochlog epoch_id with
  | None, None ->
      (match head with
       | Some head when epoch_id >= 0 && epoch_id <= head.Head_manifest.epoch_id -> absent 0
       | _ -> empty)
  | None, Some durable -> absent durable.Epochlog.tx_count
  | Some _, None -> absent 0
  | Some epoch_json, Some durable ->
    (match Epochlog.epoch_of_json epoch_json with
     | None -> absent durable.Epochlog.tx_count
     | Some h when h <> durable -> absent durable.Epochlog.tx_count
     | Some h ->
       let total = h.Epochlog.tx_count in
       let key =
         epoch_rows_page_cache_key
           ~epoch_id
           ~start_txid:h.Epochlog.start_txid
           ~tx_count:total
           ~limit
           ~offset
       in
       match Hashtbl.find_opt t.epoch_rows_page_cache key with
       | Some status -> status
       | None ->
           let results = ref [] in
           let missing_txid_loc = ref 0 in
           let missing_tx_loc = ref 0 in
           let missing_addr_refs = ref 0 in
           let malformed_records = ref 0 in
           let stop = min (offset + limit) total in
           for i = offset to stop - 1 do
             let txid = Int64.add h.Epochlog.start_txid (Int64.of_int i) in
             match Chaindata_index.get_txid_loc_raw t.index txid with
             | None -> incr missing_txid_loc
             | Some (seg_id, offset, len) ->
                 (try
                    let (stored_epoch_id, payload) =
                      Txlog.read_record t.txlog ~seg_id ~offset ~len
                    in
                    if stored_epoch_id <> epoch_id then
                      incr missing_tx_loc
                    else
                      let (hash, tx_json) = split_payload payload in
                      let tx_json = visible_tx_json hash tx_json in
                      if String.length hash <> 64 then
                        incr malformed_records
                      else begin
                        (match Chaindata_index.get_tx_loc_raw t.index hash with
                         | Some (seg2, off2, len2, epoch2)
                           when seg2 = seg_id && off2 = offset && len2 = len && epoch2 = epoch_id -> ()
                         | _ ->
                             incr missing_tx_loc);
                        let (from_addr, to_addr, extra_addrs) = parse_tx_identity tx_json in
                        let addrs = dedupe_addrs (from_addr :: to_addr :: extra_addrs) in
                        List.iter (fun addr ->
                          if not (Chaindata_index.addr_has_txid_raw t.index addr txid) then
                            incr missing_addr_refs
                        ) addrs;
                        (match summary_row t hash epoch_id tx_json with
                         | Some row -> results := row :: !results
                         | None -> incr malformed_records)
                      end
                  with _ ->
                    incr malformed_records)
           done;
           let missing =
             !missing_txid_loc + !missing_tx_loc + !missing_addr_refs + !malformed_records
           in
           let status = {
             total;
             rows = List.rev !results;
             missing;
             incomplete = missing > 0;
           } in
           if not status.incomplete then
             capped_replace t.epoch_rows_page_cache key status;
           status)

let txs_by_epoch_rows t epoch_id ~limit ~offset =
  let status = txs_by_epoch_rows_status t epoch_id ~limit ~offset in
  (status.total, status.rows)

let txs_by_epoch_full t epoch_id =
  match Chaindata_index.get_epoch t.index epoch_id with
  | None -> Seq.empty
  | Some epoch_json ->
    (match Epochlog.epoch_of_json epoch_json with
     | None -> Seq.empty
     | Some h ->
       Seq.init (max 0 h.Epochlog.tx_count) Fun.id
       |> Seq.filter_map (fun i ->
         let txid = Int64.add h.Epochlog.start_txid (Int64.of_int i) in
         read_tx_at_txid t txid
         |> Option.map (fun (hash, _, tx_json) -> hash, tx_json)))

let txs_by_address t addr ~limit ~offset =
  let limit = max 0 limit in
  let offset = max 0 offset in
  let page_txids =
    if limit = 0 then
      []
    else
      snd (Chaindata_index.addr_txids_rev t.index addr ~limit ~offset)
  in
  let resolved = List.filter_map (fun txid ->
    match read_tx_at_txid t txid with
    | Some (hash, epoch_id, tx_json) -> Some (epoch_id, txid, hash, tx_json)
    | None -> None
  ) page_txids in
  let page = List.sort (fun (e1, t1, _, _) (e2, t2, _, _) ->
    if e1 <> e2 then compare e2 e1 else compare t2 t1
  ) resolved in
  List.filter_map (fun (epoch_id, _txid, hash, tx_json) ->
    (try
       let j = Yojson.Safe.from_string tx_json in
       Some (`Assoc [
         "hash", `String hash;
         "epoch_id", `Int epoch_id;
         "tx_json", j;
       ])
     with _ -> None)
  ) page

type pvac_legacy_public_replay_status = {
  total : int;
  scanned : int;
  complete : bool;
  decision : Pvac_legacy_public_replay.decision;
}

let pvac_legacy_public_replay_blocked reason =
  {
    Pvac_legacy_public_replay.audit_class = Poisoned;
    Pvac_legacy_public_replay.can_public_migrate = false;
    public_net = None;
    commitment_net = None;
    blockers = [reason];
    effects = [];
    reason;
  }

let tx_json_of_replay_row = function
  | `Assoc fields ->
    (match List.assoc_opt "tx_json" fields with
    | Some json -> Some json
    | None -> None)
  | _ -> None

let pvac_legacy_public_replay_by_addr t addr ~max_txs =
  let total = Chaindata_index.addr_tx_count t.index addr in
  if total > max_txs then
    {
      total;
      scanned = 0;
      complete = false;
      decision = pvac_legacy_public_replay_blocked "legacy public replay exceeds history cap";
    }
  else
    let rows = txs_by_address t addr ~limit:max_txs ~offset:0 in
    let txs = List.filter_map tx_json_of_replay_row rows in
    let complete = List.length txs = total in
    let decision =
      if complete then
        Pvac_legacy_public_replay.replay_history ~addr txs
      else
        pvac_legacy_public_replay_blocked "legacy public replay history index is incomplete"
    in
    {
      total;
      scanned = List.length txs;
      complete;
      decision;
    }

let get_epoch_summary t epoch_id =
  match Chaindata_index.get_epoch t.index epoch_id with
  | None -> None
  | Some s ->
    (try
       let j = Yojson.Safe.from_string s in
       let open Yojson.Safe.Util in
       let sr = j |> member "state_root" in
       Some (`Assoc [
         "epoch_id", `Int epoch_id;
         "tx_count", j |> member "tx_count";
         "finalized_by", j |> member "finalized_by";
         "finalized_at", j |> member "finalized_at";
         "parent_commit", j |> member "parent_commit";
         "state_root", sr;
         "tree_hash", sr;
         "fees_total", j |> member "fees_total";
         "fees_burned", j |> member "fees_burned";
         "coins_burned", (match member "coins_burned" j with `Null -> `String "0" | x -> x);
         "base_reward", j |> member "base_reward";
         "total_reward", j |> member "total_reward";
         "proposer_reward", j |> member "proposer_reward";
         "validator_reward_each", j |> member "validator_reward_each";
         "reward_recipients", j |> member "reward_recipients";
       ])
     with _ -> None)

let get_epoch_header t epoch_id =
  match Chaindata_index.get_epoch t.index epoch_id with
  | None -> None
  | Some s -> Epochlog.epoch_of_json s

let stored_header ?(report_missing = false) t epoch_id =
  let report reason =
    let bytes, device, inode =
      try let stat = Unix.fstat t.epochlog.fd in stat.st_size, stat.st_dev, stat.st_ino
      with Unix.Unix_error _ -> -1, -1, -1 in
    Octra_log.warn "epochlog"
      "event = read_refused epoch = %d thread = %d file_bytes = %d device = %d inode = %d reason = %s"
      epoch_id (Thread.id (Thread.self ())) bytes device inode
      reason in
  let indexed = match Chaindata_index.get_epoch t.index epoch_id with
    | None when not (Epochlog.contains_epoch t.epochlog epoch_id) ->
      if report_missing then report "index_entry_missing";
      Ok None
    | None -> report "index_entry_missing"; Error "epoch not found"
    | Some raw ->
      match Epochlog.epoch_of_json raw with
      | None -> report "index_header_invalid"; Error "epoch index header invalid"
      | Some header -> Ok (Some header) in
  match indexed with
  | Error _ as error -> error
  | Ok None -> Ok None
  | Ok (Some indexed) ->
    try
      match Epochlog.get ~on_error:(fun error -> report (Epochlog.read_error_message error))
              t.epochlog epoch_id with
      | None -> Error "epoch log entry missing"
      | Some durable when indexed = durable -> Ok (Some durable)
      | Some _ ->
        report "index_header_mismatch";
        Error "epoch metadata does not match epoch log"
    with Unix.Unix_error _ -> Error "epoch log read failed"

let checked_epoch_header t epoch_id =
  Result.bind (stored_header ~report_missing:true t epoch_id) (Option.to_result ~none:"epoch not found")

type epoch_position = {
  header : Epochlog.epoch_header;
  txid_hi : int64;
  txlog_seg : int;
  txlog_off : int;
  epochlog_off : int;
  index_hash : string;
  index_root : string;
}

let epoch_txid_hi (header : Epochlog.epoch_header) =
  if header.tx_count < 0 then Error "epoch transaction count is negative"
  else if Int64.compare header.start_txid 0L < 0 then
    Error "epoch start transaction id is negative"
  else if header.tx_count = 0 then
    Ok (Int64.pred header.start_txid)
  else
    let delta = Int64.of_int (header.tx_count - 1) in
    if Int64.compare header.start_txid (Int64.sub Int64.max_int delta) > 0 then
      Error "epoch transaction range overflows"
    else
      Ok (Int64.add header.start_txid delta)

let empty_prefix_end t epoch_id txid_hi =
  let missing = Error "epoch transaction end is missing" in
  let start = 0, Txlog.header_size and next = Int64.succ txid_hi in
  if t.index.batch <> None || t.tx_writes <> Pending [] then missing else
  let ( let* ) = Result.bind in
  let* () = Txlog.fold_strict ~end_at:start t.txlog ~init:() ~f:(fun () _ -> Error "unexpected prefix transaction")
    |> Result.map_error Txlog.scan_error_message in
  let* previous = Chaindata_index.txid_span t.index txid_hi in
  if Option.is_some previous then missing else
  let* location = Chaindata_index.txid_span t.index next in
  match location with
  | None when t.next_txid = next && Txlog.current_position t.txlog = start -> Ok start
  | Some (0, offset, len) when t.next_txid > next && offset = Txlog.header_size && len >= 8 && len <= max_txlog_record_len ->
    begin try
      let first, _ = Txlog.read_location ~dir:t.txlog.dir ~seg_id:0 ~offset ~len in
      if first > epoch_id then Ok start else Error "first transaction precedes empty prefix end"
    with Unix.Unix_error _ | Failure _ | End_of_file -> Error "first transaction is unreadable"
    end
  | _ -> missing

let received_txlog_end t epoch_id tx_count txid_hi =
  match Opening_successor.received t.rules (Chaindata_index.get_meta t.index Opening_successor.received_key) with
  | Error _ as error -> error
  | Ok (Some stop) when tx_count = 0 && epoch_id > stop.head.epoch_id && txid_hi = stop.head.txid_hi
    && Chaindata_index.get_epoch t.index stop.head.epoch_id = None -> empty_prefix_end t epoch_id txid_hi
  | Ok None when txid_hi = -1L && tx_count = 0 -> Ok (0, Txlog.header_size)
  | Ok _ -> Error "epoch transaction end is missing"

let txlog_end t epoch_id tx_count txid_hi =
  match history_floor t with
  | Error _ as error -> error
  | Ok (Some floor) when txid_hi < History_floor.next_txid floor ->
    if tx_count = 0 && epoch_id > History_floor.epoch floor && txid_hi = History_floor.txid_hi floor then
      empty_prefix_end t epoch_id txid_hi
    else Error "epoch transaction end precedes history floor"
  | Ok None when txid_hi < 0L -> received_txlog_end t epoch_id tx_count txid_hi
  | Ok floor ->
    match Chaindata_index.get_txid_loc_raw t.index txid_hi with
    | None when floor = None -> received_txlog_end t epoch_id tx_count txid_hi
    | None -> Error "epoch transaction end is missing"
    | Some (segment, offset, length)
      when segment < 0
           || offset < Txlog.header_size
           || length < 8
           || length > max_txlog_record_len ->
        Error "epoch transaction end is invalid"
    | Some (segment, offset, length) ->
        if offset > max_int - 4 - length then
          Error "epoch transaction end overflows"
        else
          try
            let stored_epoch, _ =
              Txlog.read_record t.txlog ~seg_id:segment ~offset ~len:length
            in
            if stored_epoch > epoch_id
               || (tx_count > 0 && stored_epoch <> epoch_id) then
              Error "epoch transaction end points to another epoch"
            else
              Ok (segment, offset + 4 + length)
          with exn ->
            Error ("epoch transaction end cannot be read: " ^ Printexc.to_string exn)

let epoch_position t epoch_id =
  match checked_epoch_header t epoch_id with
  | Error _ as error -> error
  | Ok header ->
      begin
        match epoch_txid_hi header with
        | Error _ as error -> error
        | Ok txid_hi ->
            begin
              match txlog_end t epoch_id header.tx_count txid_hi,
                Epochlog.offset_after t.epochlog epoch_id,
                get_epoch_index_commitment t epoch_id with
              | Ok (txlog_seg, txlog_off), Some epochlog_off,
                (Some index_hash, Some index_root) ->
                  Ok {
                    header;
                    txid_hi;
                    txlog_seg;
                    txlog_off;
                    epochlog_off;
                    index_hash;
                    index_root;
                  }
              | Error reason, _, _ -> Error reason
              | _, None, _ -> Error "epoch log end is missing"
              | _, _, _ -> Error "epoch index commitment is incomplete"
            end
      end

let list_epoch_ids t =
  Chaindata_index.list_epoch_ids t.index

let get_epoch_tx_count t epoch_id =
  match Chaindata_index.get_epoch t.index epoch_id with
  | None -> 0
  | Some s ->
    (try
       let j = Yojson.Safe.from_string s in
       Yojson.Safe.Util.(j |> member "tx_count" |> to_int)
     with _ -> 0)

let recent_tx_count t ~n_epochs ~current_epoch =
  let total = ref 0 in
  for i = 0 to n_epochs - 1 do
    let eid = current_epoch - 1 - i in
    if eid >= 0 then
      total := !total + get_epoch_tx_count t eid
  done;
  !total

let archived_refusal_price hash fields =
  let names = ["max_fee"; "vm_budget"; "fee_charged_raw"] in
  let present = List.filter (fun name -> List.mem_assoc name fields) names in
  if present = [] then [] else
  let text name = match List.filter (fun (key, _) -> key = name) fields with
    | [_, `String s] -> s | _ -> invalid_arg name in
  let number name =
    let s = text name in
    if String.length s > Transaction.network_number_chars then invalid_arg name;
    let n = Z.of_string s in
    if Z.to_string n <> s then invalid_arg name else n in
  if text "hash" <> hash then invalid_arg "rejected Program hash differs";
  if present = ["fee_charged_raw"] then charged_field (number "fee_charged_raw") else
  let op = Result.get_ok (Transaction.op_type_of_string (text "op_type")) in
  refusal_price op {max_fee = number "max_fee"; vm_budget = number "vm_budget"} (number "fee_charged_raw")

let get_rejected_entry t hash =
  match Chaindata_index.get_rejected t.index hash with
  | None -> Ok None
  | Some s ->
    (try
       let j = Yojson.Safe.from_string s in
       let open Yojson.Safe.Util in
       let price = archived_refusal_price hash (to_assoc j) in
       Ok (Some ((
         j |> member "from_addr" |> to_string,
         j |> member "to_addr" |> to_string,
         j |> member "amount" |> to_string,
         j |> member "nonce" |> to_int,
         j |> member "error_type" |> to_string,
         j |> member "reason" |> to_string,
         j |> member "epoch_id" |> to_int,
         j |> member "ts" |> to_number
       ), price))
     with _ -> Error "invalid rejected transaction record")

let get_rejected_tx t hash =
  match get_rejected_entry t hash with Ok (Some (row, _)) -> Some row | _ -> None

let rejected_to_row hash rj_json =
  try
    let j = Yojson.Safe.from_string rj_json in
    let open Yojson.Safe.Util in
    let private_op = match j |> member "op_type" with
      | `String ("stealth" | "claim") -> true
      | _ -> false in
    let price = archived_refusal_price hash (to_assoc j) in
    Some (`Assoc ([
      "hash", `String hash;
      "epoch", `Int (j |> member "epoch_id" |> to_int);
      "from", `String (j |> member "from_addr" |> to_string);
      "to", `String (j |> member "to_addr" |> to_string);
      "amount", `String (j |> member "amount" |> to_string);
      "nonce", (if private_op then `Int 0 else `Int (j |> member "nonce" |> to_int));
      "error_type", `String (j |> member "error_type" |> to_string);
      "reason", `String (j |> member "reason" |> to_string);
      "timestamp", j |> member "ts";
      "type", `String "rejected";
    ] @ price))
  with _ -> None

let get_rejected_txs_by_addr t addr ~limit =
  let hashes = Chaindata_index.rejected_by_addr t.index addr ~limit ~offset:0 in
  List.filter_map (fun hash ->
    match Chaindata_index.get_rejected t.index hash with
    | Some s ->
      (try
         let j = Yojson.Safe.from_string s in
         let open Yojson.Safe.Util in
         Some (hash,
               j |> member "epoch_id" |> to_int,
               j |> member "ts" |> to_number)
       with _ -> None)
    | None -> None
  ) hashes

let compute_rejected_by_addr_rows t addr ~limit ~offset =
  let hashes = Chaindata_index.rejected_by_addr_rev t.index addr ~limit ~offset in
  List.filter_map (fun hash ->
    match Chaindata_index.get_rejected t.index hash with
    | Some s -> rejected_to_row hash s
    | None -> None
  ) hashes

let rejected_by_addr_rows t addr ~limit ~offset =
  let total = Chaindata_index.rejected_count_by_addr t.index addr in
  if limit > 100 then
    compute_rejected_by_addr_rows t addr ~limit ~offset
  else
    let key = rejected_rows_page_cache_key addr ~total ~limit ~offset in
    match Hashtbl.find_opt t.rejected_rows_page_cache key with
    | Some rows -> rows
    | None ->
        let rows = compute_rejected_by_addr_rows t addr ~limit ~offset in
        capped_replace t.rejected_rows_page_cache key rows;
        rows

let rejected_by_epoch_rows t epoch_id ~limit ~offset =
  let hashes =
    Chaindata_index.rejected_by_epoch t.index epoch_id ~limit ~offset
  in
  List.filter_map (fun hash ->
    match Chaindata_index.get_rejected t.index hash with
    | Some s -> rejected_to_row hash s
    | None -> None
  ) hashes

let rejected_count_by_addr t addr =
  Chaindata_index.rejected_count_by_addr t.index addr

let get_program_receipt t ~tx_hash =
  match Chaindata_index.get_receipt t.index tx_hash with
  | Some s -> (try Some (Yojson.Safe.from_string s) with _ -> None)
  | None -> None

let get_program_receipt_raw t ~tx_hash =
  Chaindata_index.get_receipt t.index tx_hash

let get_tx_fields t hash =
  match get_tx_by_hash t hash with
  | None -> None
  | Some (_epoch_id, tx_json) ->
    (try
       let j = Yojson.Safe.from_string tx_json in
       let open Yojson.Safe.Util in
       Some (
         j |> member "from" |> to_string,
         j |> member "to_" |> to_string,
         j |> member "amount" |> to_string,
         (try j |> member "nonce" |> to_int with _ -> 0),
         j |> member "ou" |> to_string,
         j |> member "timestamp" |> to_number,
         (try Some (j |> member "message" |> to_string) with _ -> None)
       )
     with _ -> None)

let addr_tx_count t addr =
  Chaindata_index.addr_tx_count t.index addr

let get_meta t key =
  Chaindata_index.get_meta t.index key

let set_meta t key value =
  Chaindata_index.set_meta_direct t.index key value

let list_epochs_with_txs t =
  List.filter (fun eid -> get_epoch_tx_count t eid > 0)
    (Chaindata_index.list_epoch_ids t.index)
  |> List.sort (fun a b -> compare b a)

let get_last_epoch t =
  Epochlog.last t.epochlog

let read_all_epochs t = Epochlog.read_all t.epochlog

let index t = t.index

let txlog t = t.txlog

let txlog_position t = Txlog.current_position t.txlog

let epochlog_offset t = Epochlog.current_offset t.epochlog

let epochlog_offset_after t epoch_id =
  Epochlog.offset_after t.epochlog epoch_id

let epochs_empty_after t ~from_epoch ~to_epoch =
  let rec loop epoch_id =
    if epoch_id > to_epoch then true
    else
      match Epochlog.get t.epochlog epoch_id with
      | Some h when h.Epochlog.tx_count = 0 -> loop (epoch_id + 1)
      | _ -> false
  in
  loop (from_epoch + 1)

let reopen_cut t next =
  Chaindata_index.sync t.index;
  t.next_txid <- next;
  t.tx_writes <- Pending [];
  Hashtbl.clear t.epoch_status_cache;
  Hashtbl.clear t.epoch_rows_page_cache;
  Hashtbl.clear t.addr_rows_page_cache;
  Hashtbl.clear t.public_cache;
  t.public_epoch <- t.public_epoch + 1;
  Hashtbl.clear t.rejected_rows_page_cache;
  Hashtbl.clear t.token_rows_page_cache

let rollback_to_head ?range ?(before_write = fun () -> ()) t ~(head : Head_manifest.t) ~inflight_start_txid ~inflight_tx_count =
  let head_epoch = head.epoch_id in
  if head.txid_hi < -1L || head.txid_hi = Int64.max_int
     || inflight_start_txid <> Int64.succ head.txid_hi
     || inflight_tx_count < 0
     || Int64.of_int inflight_tx_count > Int64.sub Int64.max_int inflight_start_txid then
    invalid_arg "rollback transaction range differs from HEAD";
  let floor =
    match history_floor t with
    | Ok value -> value
    | Error reason -> failwith reason
  in
  begin
    match floor with
    | Some value when head_epoch < History_floor.epoch value ->
        invalid_arg "rollback target precedes history floor"
    | _ -> ()
  end;
  (match Head_cut.inspect ~range ~rules:t.rules ~head ~index:t.index ~txlog:t.txlog ~epochlog:t.epochlog with
   | Ok () -> ()
   | Error reason -> failwith reason);
  verify_auxiliary t (Some head);
  let head_txlog_seg, head_txlog_off, head_epochlog_off =
    match head.txlog_seg, head.txlog_off, head.epochlog_off with
    | Some segment, Some offset, Some epoch_offset -> segment, offset, epoch_offset
    | _ -> invalid_arg "rollback requires journal offsets" in
  let after = Option.map (fun r ->
    if r.Stopped_files.epochs > head_epochlog_off || r.tx > (head_txlog_seg, head_txlog_off)
      || not (Disk_read.Prefix.matches r.epoch_prefix t.epochlog.fd r.epochs)
    then invalid_arg "retained archive cursor differs";
    r.epochs, r.epoch_prefix) range in
  let tx = Option.map (fun r -> r.Stopped_files.tx, r.tx_prefix) range in
  before_write ();
  Txlog.truncate_to ?after:tx t.txlog ~seg_id:head_txlog_seg ~offset:head_txlog_off;
  Epochlog.truncate_to ?after t.epochlog ~offset:head_epochlog_off;
  let metadata = ["repaired_upto_epoch", string_of_int head_epoch;
    "next_txid", Int64.to_string inflight_start_txid] @
    (match floor with
     | Some value when head_epoch = History_floor.epoch value ->
       [Printf.sprintf "eic_epoch_hash:%d" head_epoch, History_floor.epoch_index_hash value;
        Printf.sprintf "eic_epoch_root:%d" head_epoch, History_floor.epoch_index_root value;
        "eic_latest_epoch", string_of_int head_epoch;
        "eic_latest_root", History_floor.epoch_index_root value]
     | _ -> []) in
  let (n_tx, n_ep, n_addr, n_txid) = Chaindata_index.cleanup_after_epoch t.index
    ~metadata
    ~head:(head_anchor head)
    ~max_epoch:head_epoch
    ~start_txid_inflight:inflight_start_txid
    ~tx_count_inflight:inflight_tx_count in

  reopen_cut t inflight_start_txid;
  (n_tx, n_ep, n_addr, n_txid)

let lower_hex_hash value =
  String.length value = 64
  && String.for_all (function '0' .. '9' | 'a' .. 'f' -> true | _ -> false) value

let decode_rebuild_tx ~scope ~public_key_of payload =
  if String.length payload < 65 then Error "transaction payload is too short"
  else
    let hash, tx_json = split_payload payload in
    if not (lower_hex_hash hash) then Error "transaction hash is invalid"
    else
      Tx_archive.index_request ~scope ~public_key_of ~hash ~json:tx_json
      |> Result.map (fun request -> hash, request)

let flush_tx_rebuild t state =
  Chaindata_index.buffer_meta t.index "next_txid" (Int64.to_string state.tx_next);
  Chaindata_index.commit_write t.index;
  Chaindata_index.begin_write t.index;
  {
    state with
    tx_batch = 0;
    tx_hashes = String_set.empty;
    tx_phase = Indexed;
  }

let rebuild_tx_record ~scope ~public_key_of t state (record : Txlog.scan_record) =
  match decode_rebuild_tx ~scope:(scope record.epoch) ~public_key_of record.payload with
  | Error _ as error -> error
  | Ok (hash, request) ->
      let committed_duplicate =
        match state.tx_phase with
        | Initial -> false
        | Indexed -> Chaindata_index.get_tx_loc_raw t.index hash <> None
      in
      if String_set.mem hash state.tx_hashes || committed_duplicate then
        Error "transaction hash is duplicated"
      else
        let fields (tx : _ Transaction.body) = tx.from, tx.to_, Transaction.op_type_to_string tx.op_type,
          Option.value ~default:"" tx.encrypted_data, Option.value ~default:"" tx.message in
        let from_addr, to_addr, op_type, encrypted_data, message = match request with
          | Transaction.Exact tx -> fields tx | Budgeted tx -> fields tx in
        let addrs =
          extract_call_recipient
            ~op_type
            ~encrypted_data
            ~message
            ~from_addr ~to_addr
        in
        Chaindata_index.buffer_tx
          t.index
          ~hash
          ~seg_id:record.segment
          ~offset:record.offset
          ~len:record.length
          ~epoch_id:record.epoch
          ~txid:state.tx_next
          ~from_addr ~to_addr
          ~addrs;
        let state = {
          tx_next = Int64.succ state.tx_next;
          tx_batch = state.tx_batch + 1;
          tx_hashes = String_set.add hash state.tx_hashes;
          tx_phase = state.tx_phase;
        } in
        if state.tx_batch >= rebuild_tx_batch then Ok (flush_tx_rebuild t state)
        else Ok state

let epoch_hashes t header =
  let rec loop txid remaining hashes =
    if remaining = 0 then Ok (List.rev hashes)
    else
      match Chaindata_index.get_txid_loc_raw t.index txid with
      | None -> Error (Printf.sprintf "transaction id is missing: %Ld" txid)
      | Some (segment, offset, length) ->
          try
            let epoch, payload =
              Txlog.read_record t.txlog ~seg_id:segment ~offset ~len:length
            in
            if epoch <> header.Epochlog.id then
              Error
                (Printf.sprintf
                   "transaction epoch mismatch: txid = %Ld"
                   txid)
            else
              let hash, _ = split_payload payload in
              if not (lower_hex_hash hash) then
                Error
                  (Printf.sprintf
                     "transaction hash is invalid: txid = %Ld"
                     txid)
              else
                loop (Int64.succ txid) (remaining - 1) (hash :: hashes)
          with exn -> Error (Printexc.to_string exn)
  in
  loop header.Epochlog.start_txid header.tx_count []

let flush_epoch_rebuild t state =
  Chaindata_index.buffer_meta
    t.index
    "repaired_upto_epoch"
    (string_of_int (state.epoch_next - 1));
  Chaindata_index.buffer_meta t.index "index_schema_version" "v2_ascii64_int32be";
  Chaindata_index.commit_write t.index;
  Chaindata_index.begin_write t.index;
  { state with epoch_batch = 0 }

let rebuild_epoch_record t tx_total state (header : Epochlog.epoch_header) =
  if header.id <> state.epoch_next then
    Error (Printf.sprintf "epoch sequence mismatch: expected = %d actual = %d"
      state.epoch_next header.id)
  else if header.start_txid <> state.epoch_txid then
    Error
      (Printf.sprintf
         "epoch transaction start mismatch: epoch = %d"
         header.id)
  else if header.tx_count < 0
       || header.tx_count > Octra_consensus.C_codec.max_proposal_txs then
    Error
      (Printf.sprintf
         "epoch transaction count is invalid: epoch = %d"
         header.id)
  else if
    Int64.compare
      (Int64.of_int header.tx_count)
      (Int64.sub tx_total state.epoch_txid) > 0
  then
    Error
      (Printf.sprintf
         "epoch transaction range exceeds txlog: epoch = %d"
         header.id)
  else
    match state.prior_state_root with
    | Some prior when header.prev_state_root <> prior ->
        Error
          (Printf.sprintf
             "epoch state root continuity mismatch: epoch = %d"
             header.id)
    | _ ->
        match epoch_hashes t header with
        | Error _ as error -> error
        | Ok hashes ->
            let epoch_hash, epoch_root =
              Epoch_index_commitment.next_root_from_hashes
                ~prev:state.epoch_root
                ~epoch_id:header.id
                ~start_txid:header.start_txid
                hashes
            in
            Chaindata_index.buffer_epoch t.index header.id (Epochlog.epoch_to_json header);
            set_epoch_index_commitment
              t
              ~epoch_id:header.id
              ~epoch_hash
              ~root:epoch_root;
            let state = {
              epoch_next = state.epoch_next + 1;
              epoch_txid = Int64.add state.epoch_txid (Int64.of_int header.tx_count);
              epoch_batch = state.epoch_batch + 1;
              epoch_root;
              prior_state_root = Some header.state_root;
            } in
            if state.epoch_batch >= rebuild_epoch_batch then
              Ok (flush_epoch_rebuild t state)
            else Ok state

let rebuild_index ?(public_key_of = fun _ -> None) t =
  try
    let ( let* ) = Result.bind in
    let* held = match t.rules with None -> Ok None | Some rules -> Fee_opening.hold rules in
    let scope height op =
      let* book = match t.rules with None -> Ok None | Some rules -> Fee_opening.at ?book:held rules ~epoch:height in
      match t.rules, book with
      | Some graph, Some book when height >= book.plan.activation_epoch
          && Rule_graph.table_started graph ~epoch:(Int64.of_int height) && Fee_opening.metered book op ->
          Tx_signature.assigned t.rules ~chain_id:(Rule_graph.chain_id graph) ~epoch:(Int64.of_int height)
          |> Result.map Option.some
      | _ -> Ok None in
    Chaindata_index.begin_rebuild_write t.index;
    let tx_initial = {
      tx_next = 0L;
      tx_batch = 0;
      tx_hashes = String_set.empty;
      tx_phase = Initial;
    } in
    match
      Txlog.fold_strict
        t.txlog
        ~init:tx_initial
        ~f:(rebuild_tx_record ~scope ~public_key_of t)
    with
    | Error error ->
        Chaindata_index.abort_write t.index;
        Error (Txlog.scan_error_message error)
    | Ok tx_state ->
        let tx_state = flush_tx_rebuild t tx_state in
        let epoch_initial = {
          epoch_next = 0;
          epoch_txid = 0L;
          epoch_batch = 0;
          epoch_root = Epoch_index_commitment.genesis_root;
          prior_state_root = None;
        } in
        match
          Epochlog.fold_strict
            t.epochlog
            ~init:epoch_initial
            ~f:(rebuild_epoch_record t tx_state.tx_next)
        with
        | Error error ->
            Chaindata_index.abort_write t.index;
            Error (Epochlog.read_error_message error)
        | Ok epoch_state when epoch_state.epoch_next = 0 ->
            Chaindata_index.abort_write t.index;
            Error "epochlog is empty"
        | Ok epoch_state when epoch_state.epoch_txid <> tx_state.tx_next ->
            Chaindata_index.abort_write t.index;
            Error "txlog contains transactions outside epoch ranges"
        | Ok epoch_state ->
            let epoch_state = flush_epoch_rebuild t epoch_state in
            Chaindata_index.buffer_meta
              t.index
              "next_txid"
              (Int64.to_string tx_state.tx_next);
            Chaindata_index.commit_write t.index;
            t.next_txid <- tx_state.tx_next;
            Hashtbl.clear t.epoch_status_cache;
            Hashtbl.clear t.epoch_rows_page_cache;
            Hashtbl.clear t.addr_rows_page_cache;
            Hashtbl.clear t.public_cache;
            t.public_epoch <- t.public_epoch + 1;
            Hashtbl.clear t.rejected_rows_page_cache;
            Hashtbl.clear t.token_rows_page_cache;
            Ok {
              transactions = tx_state.tx_next;
              epochs = epoch_state.epoch_next;
              last_epoch = epoch_state.epoch_next - 1;
              epoch_index_root = epoch_state.epoch_root;
            }
  with
  | Chaindata_index.Rebuild_has_receipts ->
      Chaindata_index.abort_write t.index;
      Error "index rebuild would discard receipts"
  | exn ->
      Chaindata_index.abort_write t.index;
      Error (Printexc.to_string exn)