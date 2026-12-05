(* SPDX-License-Identifier: BSD-3-Clause *)
(* Copyright (c) 2023-2026 Octra Labs <dev@octra.org> *)

module Transaction = Octra_core.Transaction
module C_types = Octra_consensus.C_types
module C_codec = Octra_consensus.C_codec
module C_hash = Octra_consensus.C_hash
module C_qc = Octra_consensus.C_qc
module C_config = Octra_consensus.C_config
module Finality_log = Octra_consensus.Finality_log
module Bundle_validation = Consensus_bundle_validation

type bundle = {
  tx_hashes : string list;
  txs : Transaction.request list;
  receipts_json : string list;
}

type record = {
  finalize : C_types.finalize;
  validator_set : C_types.validator_set;
  bundle : bundle option;
}

type read_result =
  | Missing
  | Valid of record
  | Invalid of string

type read_error =
  | Read_set of string
  | Read_record of string
  | Read_bundle of string

type rebind_result =
  | Rewritten
  | Unchanged

type proof_result =
  | Proof_repaired
  | Proof_current

type seed_result =
  | Seeded
  | Seed_current

type seed_fault =
  | Seed_pending
  | Seed_invalid of string
  | Seed_conflict of string
  | Seed_io of string

type conflict =
  | History
  | Committed
  | Proof
  | Certificate
  | Bundle

let classify_conflict = function
  | Failure message when String.equal message "conflicting finality history" ->
    Some History
  | Failure message
    when String.equal message "conflicting finality at committed height" ->
    Some Committed
  | Failure message
    when String.equal message "conflicting committed finality journal" ->
    Some Committed
  | Failure message
    when String.equal message "conflicting finality proof history" ->
    Some Proof
  | Failure message
    when String.equal message "conflicting finality journal certificate" ->
    Some Certificate
  | Failure message
    when String.equal message "conflicting finality journal bundle" ->
    Some Bundle
  | _ -> None

let conflict_label = function
  | History -> "history"
  | Committed -> "committed"
  | Proof -> "proof"
  | Certificate -> "certificate"
  | Bundle -> "bundle"

let schema = "octra_finality_journal"
let max_bytes = 128 * 1024 * 1024
let history_limit = 4096L
let zero_root = String.make 32 '\x00'

let dir base =
  Filename.concat base "finality"

let path base =
  Filename.concat (dir base) "pending_finalized.json"

let committed_path base =
  Filename.concat (dir base) "committed_finalized.json"

let history_dir base =
  Filename.concat (dir base) "committed"

let history_path base epoch =
  Filename.concat
    (history_dir base)
    (Int64.to_string epoch ^ ".json")

let fsync_directory target =
  let fd = Unix.openfile target [Unix.O_RDONLY] 0 in
  Fun.protect
    ~finally:(fun () -> Unix.close fd)
    (fun () -> Unix.fsync fd)

let ensure_dir base =
  let target = dir base in
  if Sys.file_exists target then begin
    if not (Sys.is_directory target) then
      failwith "finality journal parent is not a directory"
  end else begin
    Unix.mkdir target 0o750;
    fsync_directory base
  end

let ensure_history_dir base =
  ensure_dir base;
  let target = history_dir base in
  if Sys.file_exists target then begin
    if not (Sys.is_directory target) then
      failwith "finality history is not a directory"
  end else begin
    Unix.mkdir target 0o750;
    fsync_directory (dir base)
  end

let rec write_all fd bytes offset =
  if offset < String.length bytes then begin
    let written =
      Unix.write_substring fd bytes offset (String.length bytes - offset)
    in
    if written <= 0 then failwith "finality journal write returned zero";
    write_all fd bytes (offset + written)
  end

let fsync_dir base =
  fsync_directory (dir base)

let encode_finalize finalize =
  C_codec.encode_finalize finalize
  |> Base64.encode_exn

let decode_finalize encoded =
  encoded
  |> Base64.decode_exn
  |> C_codec.decode_finalize

let bundle_to_json bundle =
  `Assoc [
    "tx_hashes", `List (List.map (fun value -> `String (Text.hash32_hex value)) bundle.tx_hashes);
    "txs", `List (List.map Transaction.request_wire bundle.txs);
    "receipts_json",
      `List (List.map (fun value -> `String value) bundle.receipts_json);
  ]

let record_to_json record =
  `Assoc [
    "schema", `String schema;
    "finalize", `String (encode_finalize record.finalize);
    "validator_set",
      `String
        (record.validator_set
         |> C_codec.encode_validator_set
         |> Base64.encode_exn);
    "bundle",
      (match record.bundle with
       | Some bundle -> bundle_to_json bundle
       | None -> `Null);
  ]

let parse_transaction json =
  let module P = Octra_core.Tx_payload in
  let decoded = match json with
    | `Assoc fields when List.mem_assoc "max_fee" fields || List.mem_assoc "vm_budget" fields ->
      P.read_request ~exact:P.decode_final json
    | _ -> Result.map (fun tx -> Transaction.Exact tx) (P.decode_final json) in
  match decoded with
  | Ok (Transaction.Budgeted _ as tx) when Transaction.request_wire tx <> json ->
    failwith "finality journal transaction: entries out of order"
  | Ok tx -> tx
  | Error error -> failwith ("finality journal transaction: " ^ error)

let bundle_of_json json =
  let open Yojson.Safe.Util in
  {
    tx_hashes =
      json
      |> member "tx_hashes"
      |> to_list
      |> List.map (fun value -> Text.hash32_hex (to_string value));
    txs =
      json
      |> member "txs"
      |> to_list
      |> List.map parse_transaction;
    receipts_json =
      json
      |> member "receipts_json"
      |> to_list
      |> List.map to_string;
  }

let record_of_json ?(read_bundle = true) json =
  let open Yojson.Safe.Util in
  let got_schema = json |> member "schema" |> to_string in
  if got_schema <> schema then failwith "finality journal schema mismatch";
  {
    finalize = json |> member "finalize" |> to_string |> decode_finalize;
    validator_set =
      json
      |> member "validator_set"
      |> to_string
      |> Base64.decode_exn
      |> C_codec.decode_validator_set;
    bundle =
      match if read_bundle then member "bundle" json else `Null with
      | `Null -> None
      | value -> Some (bundle_of_json value);
  }

let bytes record =
  let encoded = Yojson.Safe.to_string (record_to_json record) ^ "\n" in
  if String.length encoded > max_bytes then
    failwith "finality journal exceeds size limit";
  encoded

let read_bytes target =
  if not (Sys.file_exists target) then None
  else
    let stat = Unix.lstat target in
    if stat.Unix.st_kind <> Unix.S_REG then
      failwith "finality journal is not a regular file";
    if stat.Unix.st_size <= 0 || stat.Unix.st_size > max_bytes then
      failwith "finality journal size is invalid";
    let input = open_in_bin target in
    Fun.protect
      ~finally:(fun () -> close_in input)
      (fun () -> Some (really_input_string input stat.Unix.st_size))

let read_record target =
  match read_bytes target with
  | None -> None
  | Some encoded ->
    Some (record_of_json (Yojson.Safe.from_string encoded))

let same_block left right =
  String.equal left.C_types.chain_id right.C_types.chain_id
  && Int64.equal left.epoch_id right.epoch_id
  && String.equal left.proposal_id right.proposal_id
  && C_hash.parent_commit_hash_opt left.parent_commit
     = C_hash.parent_commit_hash_opt right.parent_commit
  && Finality_log.same_commitment
       (Finality_log.of_finalize left)
       (Finality_log.of_finalize right)

let same_bundle left right =
  List.map Text.hash32_hex left.tx_hashes = List.map Text.hash32_hex right.tx_hashes
  && List.map Transaction.request_wire left.txs
     = List.map Transaction.request_wire right.txs
  && left.receipts_json = right.receipts_json

let same_record left right =
  same_block left.finalize right.finalize
  && C_config.validator_set_hash left.validator_set
     = C_config.validator_set_hash right.validator_set
  &&
  match left.bundle, right.bundle with
  | Some left, Some right -> same_bundle left right
  | None, _ | _, None -> true

let staged_counter = ref 0

let rec open_staged target attempts =
  if attempts <= 0 then
    failwith "unable to allocate finality journal staged file";
  incr staged_counter;
  let staged =
    Printf.sprintf
      "%s.next.%d.%d"
      target
      (Unix.getpid ())
      !staged_counter
  in
  try
    let fd =
      Unix.openfile
        staged
        [Unix.O_WRONLY; Unix.O_CREAT; Unix.O_EXCL]
        0o640
    in
    staged, fd
  with
  | Unix.Unix_error (Unix.EEXIST, _, _) ->
    open_staged target (attempts - 1)

let remove_staged path =
  try Unix.unlink path with
  | Unix.Unix_error (Unix.ENOENT, _, _) -> ()

let write_encoded target encoded =
  let staged, fd = open_staged target 1024 in
  let renamed = ref false in
  Fun.protect
    ~finally:(fun () ->
      if not !renamed then remove_staged staged)
    (fun () ->
      Fun.protect
        ~finally:(fun () -> Unix.close fd)
        (fun () ->
          write_all fd encoded 0;
          Unix.fsync fd);
      Unix.rename staged target;
      renamed := true;
      fsync_directory (Filename.dirname target))

let write_record base record =
  ensure_dir base;
  write_encoded (path base) (bytes record);
  if Option.is_some record.bundle then Ready_publication.publish base record.finalize.epoch_id

let retain_conflict base reason finalize =
  let epoch = finalize.C_types.epoch_id in
  if Int64.compare epoch 0L <= 0
     || Int64.compare epoch (Int64.of_int max_int) > 0 then
    failwith "finality conflict height is invalid";
  let epoch = Int64.to_int epoch in
  let need = Sync_need.conflict ~epoch ~head:(epoch - 1) in
  begin match Sync_mark.write ~data_dir:base ~chain:finalize.chain_id need with
  | Ok _ -> ()
  | Error error -> failwith ("finality conflict marker: " ^ error)
  end;
  ensure_dir base;
  let read target =
    try match read_record target with
    | None -> `Null
    | Some record -> record_to_json { record with bundle = None }
    with exn -> `Assoc ["error", `String (Printexc.to_string exn)]
  in
  let prior =
    try match Finality_log.last_entry_fast base with
    | None -> `Null
    | Some entry -> Yojson.Safe.from_string (Finality_log.line entry)
    with exn -> `Assoc ["error", `String (Printexc.to_string exn)]
  in
  let value = `Assoc [
    "schema", `String "octra_finality_conflict_v1";
    "reason", `String reason;
    "incoming", `String (encode_finalize finalize);
    "pending", read (path base);
    "committed", read (committed_path base);
    "history", read (history_path base finalize.epoch_id);
    "entry", prior;
  ] in
  let target = Filename.concat (dir base) "conflict.json" in
  match Sync_mark.write_new target (Yojson.Safe.to_string value ^ "\n") with
  | Ok true -> ()
  | Ok false ->
    begin match read_bytes target with
    | None -> failwith "finality conflict record disappeared"
    | Some raw ->
      let open Yojson.Safe.Util in
      let saved = Yojson.Safe.from_string raw in
      if saved |> member "schema" |> to_string <> "octra_finality_conflict_v1" then
        failwith "finality conflict schema differs";
      ignore (saved |> member "incoming" |> to_string |> decode_finalize)
    end
  | Error error -> failwith ("finality conflict record: " ^ error)

let refuse base reason finalize =
  retain_conflict base reason finalize;
  failwith reason

let guard base finalize action =
  try action () with exn ->
    match classify_conflict exn with
    | None -> raise exn
    | Some _ ->
      let reason = match exn with
        | Failure reason -> reason
        | _ -> Printexc.to_string exn
      in
      refuse base reason finalize

let proof_path base record =
  Filename.concat
    (history_dir base)
    (Int64.to_string record.finalize.C_types.epoch_id
     ^ ".proof-"
     ^ Finality_log.hash_finalize record.finalize
     ^ ".json")

let archive_proof base record =
  ensure_history_dir base;
  let target = proof_path base record in
  if Sys.file_exists target then begin
    match read_record target with
    | Some prior when same_record prior record -> ()
    | Some _
    | None ->
      refuse base "conflicting finality proof history" record.finalize
  end else
    write_encoded target (bytes record)

let persist_certificate base ~validator_set finalize =
  match read_record (path base) with
  | None ->
    write_record base { finalize; validator_set; bundle = None }
  | Some prior when not (Int64.equal prior.finalize.epoch_id finalize.C_types.epoch_id) ->
    failwith "finality journal has another pending height"
  | Some prior
    when same_block prior.finalize finalize
         && C_config.validator_set_hash prior.validator_set
            = C_config.validator_set_hash validator_set ->
    ()
  | Some _ ->
    refuse base "conflicting finality journal certificate" finalize

let validate_bundle ?rules finalize bundle =
  let raw = List.map Text.hash32_hex bundle.tx_hashes, List.map Transaction.request_bytes bundle.txs, bundle.receipts_json in
  Result.map ignore (Bundle_validation.certified ?rules ~header:finalize.C_types.header raw)

let persist_bundle ?rules base finalize bundle =
  begin match validate_bundle ?rules finalize bundle with
  | Ok () -> ()
  | Error reason -> failwith reason
  end;
  match read_record (path base) with
  | None ->
    failwith "finality journal bundle requires certificate"
  | Some prior when not (Int64.equal prior.finalize.epoch_id finalize.C_types.epoch_id) ->
    failwith "finality journal has another pending height"
  | Some prior when not (same_block prior.finalize finalize) ->
    refuse base "conflicting finality journal certificate" finalize
  | Some { bundle = Some existing; _ } ->
    if not (same_bundle existing bundle) then
      refuse base "conflicting finality journal bundle" finalize
  | Some prior ->
    write_record base { prior with bundle = Some bundle }

let quorum ?rules ?policy ~chain_id epoch =
  let ( let* ) = Result.bind in
  let* assigned = Octra_core.Tx_envelope.quorum_at ?rules ~chain_id epoch in
  match assigned, policy with
  | Some a, Some b when a <> b -> Error "finality quorum assignment differs"
  | Some a, _ -> Ok (Some a)
  | None, prior -> Ok prior

let validate_qc ?rules ?policy ~chain_id ~validator_set finalize =
  let ( let* ) = Result.bind in
  let* policy = quorum ?rules ?policy ~chain_id finalize.C_types.epoch_id in
  let verify_vote (vote : C_types.vote) =
    match C_types.pubkey_of_addr validator_set vote.C_types.validator with
    | Some pubkey -> C_hash.verify_vote ~pubkey_raw:pubkey vote
    | None -> false
  in
  let verdict =
    C_qc.validate_persisted_finalize ?policy
      ~chain_id
      ~validator_set
      ~verify_vote
      finalize
  in
  match verdict with
  | C_qc.Valid -> Ok ()
  | C_qc.Invalid reason -> Error ("finality qc " ^ reason)

let validate_record ?rules ?policy ~chain_id record =
  match validate_qc ?rules ?policy ~chain_id ~validator_set:record.validator_set record.finalize with
  | Error _ as error -> error
  | Ok () ->
    match record.bundle with
    | None -> Ok ()
    | Some bundle -> validate_bundle ?rules record.finalize bundle

let history_valid ?rules ~chain_id ~validator_set record =
  match validate_record ?rules ~chain_id record with
  | Ok () -> Ok ()
  | Error _ -> validate_record ?rules ~chain_id { record with validator_set }

let history_copy ?rules record = function
  | Some prior when not (same_block prior.finalize record.finalize) ->
    Error "conflicting finality history"
  | Some prior when C_config.validator_set_hash prior.validator_set
                    = C_config.validator_set_hash record.validator_set ->
    Ok None
  | Some prior ->
    let chain_id = record.finalize.C_types.chain_id in
    Result.bind (validate_record ?rules ~chain_id record) (fun () ->
      Result.map (fun () -> Some { record with bundle = None })
        (history_valid ?rules ~chain_id ~validator_set:record.validator_set prior))
  | None -> Ok (Some { record with bundle = None })

let check_history ?rules base record =
  guard base record.finalize (fun () ->
    match history_copy ?rules record (read_record (history_path base record.finalize.epoch_id)) with
    | Ok next -> next
    | Error reason -> failwith reason)

let keep_parent ?rules ~chain_id base expired old =
  match Option.bind rules Octra_core.Rule_graph.stopped_parent with
  | Some origin when expired > Int64.succ (Int64.of_int origin.head.epoch_id) ->
    (try
       let row = match read_record old with Some row -> row | None -> failwith "retired child missing" in
       if row.finalize.epoch_id <> expired then failwith "retired child height differs";
       (match validate_record ?rules ~chain_id row with Ok () -> () | Error why -> failwith why);
       (match row.finalize.parent_commit with
        | None -> failwith "retired child lacks a parent"
        | Some parent -> Parent_rows.keep ~finality_dir:(dir base) ~sync_dir:fsync_directory ~child:expired parent);
       true
     with exn ->
       Octra_log.warn "finality" "event = retired_child_kept epoch = %Ld reason = %S" expired (Printexc.to_string exn);
       false)
  | _ -> true

let archive_record ?rules base record =
  ensure_history_dir base;
  let epoch = record.finalize.C_types.epoch_id in
  Option.iter (fun next ->
    write_encoded (history_path base epoch) (bytes next);
    Ready_publication.publish base epoch)
    (check_history ?rules base record);
  let expired = Int64.sub epoch history_limit in
  if Int64.compare expired 0L >= 0
     && Option.is_none (Octra_core.Rule_graph.first_parent rules ~epoch:expired) then begin
    let old = history_path base expired in
    if Sys.file_exists old && keep_parent ?rules ~chain_id:record.finalize.chain_id base expired old
       && Option.is_some Octra_core.Store_irmin.gc_keep_epochs then begin
      Unix.unlink old;
      fsync_directory (history_dir base)
    end
  end

let validate ?rules ~chain_id ~validator_set record =
  if
    C_config.validator_set_hash validator_set
    <> C_config.validator_set_hash record.validator_set
  then
    Error "finality journal validator set mismatch"
  else
    validate_record ?rules ~chain_id record

let read_validated_path ?rules ~chain_id ~validator_set target =
  try
    match read_record target with
    | None -> Missing
    | Some record ->
      match validate ?rules ~chain_id ~validator_set record with
      | Ok () -> Valid record
      | Error reason -> Invalid reason
  with exn ->
    Invalid (Printexc.to_string exn)

let read_validated ?rules ~chain_id ~validator_set base =
  read_validated_path ?rules
    ~chain_id
    ~validator_set
    (path base)

let read_checked ?rules ?repair ~chain_id ~check_set base =
  let saved =
    try Ok (Option.map (fun encoded ->
      let json = Yojson.Safe.from_string encoded in
      record_of_json ~read_bundle:false json, json) (read_bytes (path base)))
    with exn -> Error (Printexc.to_string exn)
  in
  match saved with
  | Error reason -> Error (Read_record reason)
  | Ok None -> Ok Missing
  | Ok (Some (record, json)) ->
    let trusted =
      try check_set record
      with exn -> Error (Printexc.to_string exn)
    in
    Result.bind (Result.map_error (fun reason -> Read_set reason) trusted) (fun () ->
        match validate_qc ?rules ~chain_id ~validator_set:record.validator_set record.finalize with
        | Error reason -> Ok (Invalid reason)
        | Ok () ->
          let bundle = try
            match Yojson.Safe.Util.member "bundle" json with
            | `Null -> Ok None
            | value -> Ok (Some (bundle_of_json value))
          with exn -> Error (Printexc.to_string exn) in
          let checked = Result.bind bundle (fun bundle ->
            let record = {record with bundle} in
            match bundle with
            | None -> Ok (Valid record)
            | Some bundle ->
              Result.map (fun () -> Valid record) (validate_bundle ?rules record.finalize bundle)) in
          match checked, repair with
          | Error _, Some (head, root)
            when head >= 0 && head < max_int
              && Int64.equal record.finalize.epoch_id (Int64.succ (Int64.of_int head))
              && String.equal record.finalize.header.prev_state_root root ->
            (try
               write_record base record;
               Ok (Valid record)
             with exn -> Error (Read_record (Printexc.to_string exn)))
          | _ -> Result.map_error (fun reason -> Read_bundle reason) checked)

let read_selected ?rules ?repair ~chain_id ~expected_set base =
  read_checked ?rules ?repair ~chain_id ~check_set:(fun record ->
    Result.bind (expected_set record.finalize.C_types.epoch_id) (fun validator_set ->
      if C_config.validator_set_hash validator_set
         = C_config.validator_set_hash record.validator_set then Ok ()
      else Error "finality journal validator set mismatch")) base

let read_pending_epoch base =
  try
    Ok
      (Option.map
         (fun record -> record.finalize.C_types.epoch_id)
         (read_record (path base)))
  with exn ->
    Error (Printexc.to_string exn)

let check_seed ?rules ~chain_id ~validator_set ~finalize label = function
  | None -> Ok false
  | Some record ->
    begin
      match validate ?rules ~chain_id ~validator_set record with
      | Error reason -> Error (Seed_invalid (label ^ " is invalid: " ^ reason))
      | Ok () when not (Int64.equal record.finalize.epoch_id finalize.C_types.epoch_id) ->
        Error (Seed_invalid (label ^ " has another height"))
      | Ok () when not (same_block record.finalize finalize) ->
        Error (Seed_conflict (label ^ " conflicts with checkpoint"))
      | Ok () -> Ok true
    end

let check_seed_history ?rules record prior =
  let checked = match prior with
    | None -> Ok ()
    | Some prior ->
      match history_valid ?rules ~chain_id:record.finalize.chain_id
        ~validator_set:record.validator_set prior with
      | Ok () -> Ok ()
      | Error reason -> Error (Seed_invalid reason)
  in
  Result.bind checked (fun () ->
    match history_copy ?rules record prior with
    | Ok None -> Ok true
    | Ok (Some _) -> Ok false
    | Error "conflicting finality history" ->
      Error (Seed_conflict "committed finality history conflicts with checkpoint")
    | Error reason -> Error (Seed_invalid reason))

let seed ?rules ~chain_id ~validator_set ~finalize base =
  try
    let record = { finalize; validator_set; bundle = None } in
    match validate ?rules ~chain_id ~validator_set record with
    | Error reason -> Error (Seed_invalid reason)
    | Ok () ->
      begin
        match read_record (path base) with
        | Some _ -> Error Seed_pending
        | None ->
          let epoch = finalize.C_types.epoch_id in
          let current = read_record (committed_path base) in
          let history = read_record (history_path base epoch) in
          begin
            match
              check_seed ?rules
                ~chain_id
                ~validator_set
                ~finalize
                "committed finality journal"
                current,
              check_seed_history ?rules record history
            with
            | Error (Seed_conflict reason), _
            | _, Error (Seed_conflict reason) ->
              retain_conflict base reason finalize;
              Error (Seed_conflict reason)
            | Error reason, _
            | _, Error reason -> Error reason
            | Ok has_current, Ok has_history ->
              archive_record ?rules base record;
              if not has_current then begin
                write_encoded (committed_path base) (bytes record);
                Ready_publication.publish base epoch
              end;
              if has_current && has_history then Ok Seed_current
              else Ok Seeded
          end
      end
  with
  | (Unix.Unix_error _ | Sys_error _) as exn ->
    Error (Seed_io (Printexc.to_string exn))
  | exn -> Error (Seed_invalid (Printexc.to_string exn))

let committed_matches entry record =
  Finality_log.same_commitment
    entry
    (Finality_log.of_finalize record.finalize)

let committed_record_path base epoch =
  let current = committed_path base in
  let historical = history_path base epoch in
  match read_record current with
  | Some record
    when Int64.equal record.finalize.C_types.epoch_id epoch ->
    Some current
  | Some _
  | None ->
    if Sys.file_exists historical then Some historical else None

let read_committed_epoch ?rules ~chain_id ~epoch base =
  try
    match committed_record_path base epoch with
    | None -> Missing
    | Some target ->
      begin
        match read_record target with
        | None -> Missing
        | Some record
          when not (Int64.equal record.finalize.C_types.epoch_id epoch) ->
          Invalid "committed finality journal height mismatch"
        | Some record ->
          begin
            match validate_record ?rules ~chain_id record with
            | Error reason -> Invalid reason
            | Ok () -> Valid record
          end
      end
  with exn ->
    Invalid (Printexc.to_string exn)

let read_at_head ?rules ?policy ?on_prepared ~chain_id ~epoch ~state_root ~txid_hi base =
  let ( let* ) = Result.bind in
  let read selected pending target =
    match Option.map Yojson.Safe.from_string (read_bytes target) with
    | None -> Ok None
    | Some json ->
      let record = record_of_json ~read_bundle:false json in
      if record.finalize.C_types.epoch_id <> epoch then Ok None
      else
      let record = record_of_json json in
      let* () = Result.map_error (fun why -> `Invalid why) (validate_record ?rules ?policy ~chain_id record) in
      let header = record.finalize.header in
      let matches = Text.hash32_hex header.proposed_state_root = state_root && header.txid_hi = txid_hi in
      if pending && Option.is_none record.bundle && matches && Option.is_none selected then
        Error (`Prepared record.finalize.proposal_id)
      else if pending && Option.is_none record.bundle then Error (`Invalid "durable head pending journal has no bundle")
      else if not matches then Error (`Invalid "finality journal differs from durable head")
      else Ok (Some record)
  in
  let merge selected (pending, target) =
    let* selected = selected in
    let* record = read selected pending target in
    match selected, record with
    | Some prior, Some record when not (same_record prior record) ->
      Error (`Invalid "conflicting finality journals at durable head")
    | Some prior, Some record when prior.bundle = None -> Ok (Some record)
    | None, record -> Ok record
    | selected, _ -> Ok selected
  in
  if epoch < 0L || epoch = Int64.max_int then Invalid "durable head epoch is invalid"
  else
    try
      match List.fold_left merge (Ok None)
        [false, committed_path base; false, history_path base epoch; true, path base] with
      | Error (`Prepared id) ->
        Option.iter (fun note -> note id) on_prepared;
        Invalid "durable head pending journal has no bundle"
      | Error (`Invalid reason) -> Invalid reason
      | Ok None -> Missing
      | Ok (Some record) -> Valid record
    with exn -> Invalid (Printexc.to_string exn)

let read_committed_epoch_validated ?rules ~chain_id ~validator_set ~epoch base =
  match read_committed_epoch ?rules ~chain_id ~epoch base with
  | Missing -> Missing
  | Invalid _ as invalid -> invalid
  | Valid record ->
    begin
      match validate ?rules ~chain_id ~validator_set record with
      | Ok () -> Valid record
      | Error reason -> Invalid reason
    end

let rebind_committed ?rules ~chain_id ~validator_set ~entry base =
  try
    match committed_record_path base (Int64.of_int entry.Finality_log.height) with
    | None ->
      Error "committed finality journal is missing"
    | Some target ->
      begin
        match read_record target with
        | None ->
          Error "committed finality journal disappeared"
        | Some record ->
          let got = Finality_log.of_finalize record.finalize in
          if not (committed_matches entry record) then
            Error "committed finality journal commitment mismatch"
          else if
            entry.Finality_log.qc_hash <> got.Finality_log.qc_hash
            && C_config.validator_set_hash record.validator_set
               <> C_config.validator_set_hash validator_set
          then
            Error "committed finality journal certificate mismatch"
          else
            match validate_record ?rules ~chain_id { record with validator_set } with
            | Error reason -> Error reason
            | Ok () ->
              if
                C_config.validator_set_hash record.validator_set
                = C_config.validator_set_hash validator_set
              then
                begin
                  archive_record ?rules base record;
                  Ok Unchanged
                end
              else begin
                let replacement = { record with validator_set } in
                ignore (check_history ?rules base replacement);
                write_encoded target (bytes replacement);
                archive_record ?rules base replacement;
                Ok Rewritten
              end
      end
  with exn ->
    Error (Printexc.to_string exn)

let proof_needed ?rules ~chain_id ~validator_set ~entry base =
  try
    match committed_record_path base (Int64.of_int entry.Finality_log.height) with
    | None -> false
    | Some target ->
      begin
        match read_record target with
        | None -> false
        | Some record when not (committed_matches entry record) -> false
        | Some record ->
          begin
            match validate_record ?rules ~chain_id record with
            | Error _ -> false
            | Ok () ->
              C_config.validator_set_hash record.validator_set
              <> C_config.validator_set_hash validator_set
          end
      end
  with _ ->
    false

let check_proof ?rules ~chain_id ~validator_set ~entry ~finalize base =
  try
    if finalize.C_types.commit_round <> entry.Finality_log.round then
      Error "finality proof round mismatch"
    else
    match committed_record_path base (Int64.of_int entry.Finality_log.height) with
    | None ->
      Error "committed finality journal is missing"
    | Some target ->
      begin
        match read_record target with
        | None ->
          Error "committed finality journal disappeared"
        | Some record when not (committed_matches entry record) ->
          Error "committed finality journal commitment mismatch"
        | Some record when not (same_block record.finalize finalize) ->
          Error "finality proof block mismatch"
        | Some record ->
          begin
            match validate_record ?rules ~chain_id record with
            | Error reason -> Error reason
            | Ok () ->
              let replacement = { record with finalize; validator_set } in
              begin
                match validate_record ?rules ~chain_id replacement with
                | Error reason -> Error reason
                | Ok () ->
                  if
                    C_config.validator_set_hash record.validator_set
                    = C_config.validator_set_hash validator_set
                    && not (same_block record.finalize finalize)
                  then
                    Error "finality proof validator set already current"
                  else
                    Ok ()
              end
          end
      end
  with exn ->
    Error (Printexc.to_string exn)

let repair_committed ?rules ~chain_id ~validator_set ~entry ~finalize base =
  try
    if finalize.C_types.commit_round <> entry.Finality_log.round then
      Error "finality proof round mismatch"
    else
    match committed_record_path base (Int64.of_int entry.Finality_log.height) with
    | None ->
      Error "committed finality journal is missing"
    | Some target ->
      begin
        match read_record target with
        | None ->
          Error "committed finality journal disappeared"
        | Some record when not (committed_matches entry record) ->
          Error "committed finality journal commitment mismatch"
        | Some record when not (same_block record.finalize finalize) ->
          Error "finality proof block mismatch"
        | Some record ->
          begin
            match validate_record ?rules ~chain_id record with
            | Error reason -> Error reason
            | Ok () ->
              let replacement = { record with finalize; validator_set } in
              begin
                match validate_record ?rules ~chain_id replacement with
                | Error reason -> Error reason
                | Ok () ->
                  if
                    C_config.validator_set_hash record.validator_set
                    = C_config.validator_set_hash validator_set
                  then
                    if same_block record.finalize finalize then
                      begin
                        archive_record ?rules base record;
                        Ok Proof_current
                      end
                    else
                      Error "finality proof validator set already current"
                  else begin
                    ignore (check_history ?rules base replacement);
                    archive_proof base record;
                    write_encoded target (bytes replacement);
                    archive_record ?rules base replacement;
                    Ok Proof_repaired
                  end
              end
          end
      end
  with exn ->
    Error (Printexc.to_string exn)

let proof_file ~validator_set_hash proof =
  match read_record proof with
  | None -> Error "finality proof file is invalid"
  | Some record ->
    let actual = C_config.validator_set_hash record.validator_set in
    if String.equal actual validator_set_hash
    then Ok record
    else Error "finality proof validator set mismatch"

let check_file ?rules ~chain_id ~validator_set_hash ~entry ~proof base =
  try
    match proof_file ~validator_set_hash proof with
    | Error _ as error -> error
    | Ok record ->
      check_proof ?rules
        ~chain_id
        ~validator_set:record.validator_set
        ~entry
        ~finalize:record.finalize
        base
  with exn ->
    Error (Printexc.to_string exn)

let repair_file ?rules ~chain_id ~validator_set_hash ~entry ~proof base =
  try
    match proof_file ~validator_set_hash proof with
    | Error _ as error -> error
    | Ok record ->
      repair_committed ?rules
        ~chain_id
        ~validator_set:record.validator_set
        ~entry
        ~finalize:record.finalize
        base
  with exn ->
    Error (Printexc.to_string exn)

let read_history_epoch_validated ?rules ~chain_id ~validator_set ~epoch base =
  read_validated_path ?rules
    ~chain_id
    ~validator_set
    (history_path base epoch)

let empty_bundle = {
  tx_hashes = [];
  txs = [];
  receipts_json = [];
}

let header_has_empty_bundle header =
  header.C_types.tx_list_hash = Octra_consensus.C_engine.tx_list_hash_for_header []
  && header.C_types.receipt_root = C_hash.receipt_root []

let replayable record =
  match record.bundle with
  | Some _ -> Ok record
  | None when header_has_empty_bundle record.finalize.C_types.header ->
    Ok { record with bundle = Some empty_bundle }
  | None ->
    Error "committed finality bundle is missing"

let history_epoch name =
  let suffix = ".json" in
  let suffix_len = String.length suffix in
  let name_len = String.length name in
  if name_len <= suffix_len
     || String.sub name (name_len - suffix_len) suffix_len <> suffix then
    None
  else
    try
      Some
        (String.sub name 0 (name_len - suffix_len)
         |> Int64.of_string)
    with Failure _ ->
      None

let committed_epochs base =
  let historical =
    let target = history_dir base in
    if Sys.file_exists target && Sys.is_directory target then
      Sys.readdir target
      |> Array.to_list
      |> List.filter_map history_epoch
    else
      []
  in
  let current =
    match read_record (committed_path base) with
    | Some record -> [record.finalize.C_types.epoch_id]
    | None -> []
  in
  List.sort_uniq Int64.compare (historical @ current)

let read_replay_backlog ?rules ~chain_id ~expected_set ~head_epoch ~head_root base =
  try
    let epochs =
      committed_epochs base
      |> List.filter (fun epoch -> Int64.compare epoch head_epoch > 0)
    in
    let rec loop expected_epoch expected_root records = function
      | [] -> Ok (List.rev records)
      | epoch :: _ when not (Int64.equal epoch expected_epoch) ->
        Error "committed finality history height gap"
      | epoch :: rest ->
        Result.bind (expected_set epoch) (fun validator_set ->
          match
            read_committed_epoch_validated ?rules
              ~chain_id
              ~validator_set
              ~epoch
              base
          with
          | Missing ->
            Error "committed finality history is missing"
          | Invalid reason ->
            Error reason
          | Valid record ->
            let header = record.finalize.C_types.header in
            if header.C_types.prev_state_root <> expected_root then
              Error "committed finality history root discontinuity"
            else
              match replayable record with
              | Error _ as error -> error
              | Ok replay ->
                loop
                  (Int64.succ epoch)
                  header.C_types.proposed_state_root
                  (replay :: records)
                  rest)
    in
    loop (Int64.succ head_epoch) head_root [] epochs
  with exn ->
    Error (Printexc.to_string exn)

let read_committed_validated ?rules ~chain_id ~entry base =
  match
    read_committed_epoch ?rules
      ~chain_id
      ~epoch:(Int64.of_int entry.Finality_log.height)
      base
  with
  | Missing -> Missing
  | Invalid _ as invalid -> invalid
  | Valid record when committed_matches entry record -> Valid record
  | Valid _ -> Invalid "committed finality journal commitment mismatch"

let attested_root ?rules ~chain_id ~validator_set ~head ~root ~entry base =
  if entry.Finality_log.height <> head then
    Error "finality entry height does not match committed head"
  else
    match
      read_committed_epoch_validated ?rules
        ~chain_id
        ~validator_set
        ~epoch:(Int64.of_int head)
        base
    with
    | Missing -> Error "committed finality journal is missing"
    | Invalid reason -> Error reason
    | Valid record when not (committed_matches entry record) ->
      Error "committed finality journal commitment mismatch"
    | Valid record ->
      let expected = record.finalize.C_types.header.proposed_state_root in
      if String.equal expected zero_root then
        Error "committed finality root is zero"
      else if not (String.equal expected root) then
        Error "committed finality root mismatch"
      else
        Ok expected

let remove base =
  let target = path base in
  if Sys.file_exists target then begin
    Unix.unlink target;
    fsync_dir base
  end

let drop_invalid_unapplied ?rules base ~head =
  try
    match read_record (path base) with
    | None -> Error "pending finality journal is missing"
    | Some record ->
      let expected = Finality_log.of_finalize record.finalize in
      if expected.Finality_log.height <> head + 1 then
        Error "pending finality journal is not next after durable head"
      else if Result.is_ok (validate_qc ?rules
          ~chain_id:record.finalize.chain_id
          ~validator_set:record.validator_set record.finalize) then
        Error "pending finality certificate verifies"
      else
        begin
          match
            Finality_log.drop_matching_uncommitted
              base
              ~head
              expected
          with
          | Error _ as error -> error
          | Ok dropped ->
            remove base;
            Ok dropped
        end
  with exn ->
    Error (Printexc.to_string exn)

let pending base =
  Sys.file_exists (path base)

let committed_for ?rules ~chain_id ~entry base =
  match read_committed_validated ?rules ~chain_id ~entry base with
  | Valid _ -> Ok ()
  | Missing -> Error "committed finality journal is missing"
  | Invalid reason -> Error reason

let rewind_committed ?rules ~chain_id ~entry base =
  match read_committed_validated ?rules ~chain_id ~entry base with
  | Missing -> Error "committed finality journal is missing"
  | Invalid reason -> Error reason
  | Valid _ ->
    begin
      match
        committed_record_path
          base
          (Int64.of_int entry.Finality_log.height)
      with
      | None -> Error "finality rewind source is missing"
      | Some source ->
        let target = committed_path base in
        if source = target then Ok ()
        else if pending base then
          Error "pending finality journal blocks rewind"
        else
          try
            let encoded =
              match read_bytes source with
              | Some value -> value
              | None -> failwith "finality rewind source is missing"
            in
            write_encoded target encoded;
            Ready_publication.publish base (Int64.of_int entry.height);
            Ok ()
          with exn ->
            Error (Printexc.to_string exn)
    end

let restore_committed_from_history ?rules ~chain_id ~validator_set ~epoch base =
  match
    read_history_epoch_validated ?rules
      ~chain_id
      ~validator_set
      ~epoch
      base
  with
  | Missing ->
    Error "finality history source is missing"
  | Invalid reason ->
    Error reason
  | Valid record ->
    if pending base then
      Error "pending finality journal blocks restore"
    else
      try
        write_encoded (committed_path base) (bytes record);
        Ready_publication.publish base epoch;
        Ok record
      with exn ->
        Error (Printexc.to_string exn)

let promote_record ?rules base ~allow_gap pending_record =
  let checked = match rules, pending_record.bundle with
    | Some graph, _ when Octra_core.Rule_graph.has_table graph ->
      validate_record ~rules:graph ~chain_id:pending_record.finalize.chain_id pending_record
    | _, Some body -> validate_bundle ?rules pending_record.finalize body
    | _, None -> Error "finality journal promotion requires verified bundle" in
  (match checked with Ok () -> () | Error why -> failwith why);
  let target = committed_path base in
  begin
    match read_record target with
    | None -> ()
    | Some committed_record ->
      let pending_epoch =
        pending_record.finalize.C_types.epoch_id
      in
      let committed_epoch =
        committed_record.finalize.C_types.epoch_id
      in
      if Int64.compare pending_epoch committed_epoch < 0 then
        failwith "finality journal promotion height decreased"
      else if Int64.equal pending_epoch committed_epoch
              && not (same_record pending_record committed_record) then
        refuse base "conflicting committed finality journal" pending_record.finalize
      else if Int64.compare pending_epoch committed_epoch > 0
              && not allow_gap
              && not
                   (Int64.equal
                      pending_epoch
                      (Int64.add committed_epoch 1L)) then
        failwith "finality journal promotion height gap"
      else
        archive_record ?rules base committed_record
  end;
  Unix.rename (path base) target;
  fsync_dir base;
  archive_record ?rules base pending_record;
  Ready_publication.publish base pending_record.finalize.epoch_id

let pending_with_bundle base =
  let pending_path = path base in
  match read_record pending_path with
  | None ->
    failwith "finality journal promotion requires pending record"
  | Some { bundle = None; _ } ->
    failwith "finality journal promotion requires verified bundle"
  | Some pending_record ->
    pending_record

let promote ?rules base =
  promote_record ?rules base ~allow_gap:false (pending_with_bundle base)

let promote_applied ?rules base ~epoch ~state_root =
  let pending_record = pending_with_bundle base in
  let header = pending_record.finalize.C_types.header in
  if not (Int64.equal pending_record.finalize.C_types.epoch_id epoch) then
    failwith "finality journal applied epoch mismatch";
  if header.C_types.proposed_state_root = zero_root then
    promote_record ?rules base ~allow_gap:false pending_record
  else begin
    if header.C_types.proposed_state_root <> state_root then
      failwith "finality journal applied root mismatch";
    promote_record ?rules base ~allow_gap:true pending_record
  end

let resume_join ?rules ~chain_id ~set_hash ~head ~root ~txid base =
  let checked = read_checked ?rules ~repair:(head, root) ~chain_id
    ~check_set:(fun record ->
      Result.bind (set_hash record.finalize.C_types.epoch_id) (fun expected ->
        if C_config.validator_set_hash record.validator_set = expected then Ok ()
        else Error "finality journal validator set mismatch")) base in
  match checked with
  | Ok Missing -> ()
  | Error (Read_set reason | Read_record reason | Read_bundle reason)
  | Ok (Invalid reason) -> failwith reason
  | Ok (Valid record) ->
    let epoch = record.finalize.C_types.epoch_id in
    if Int64.equal epoch (Int64.of_int head) then begin
      if root = zero_root || record.finalize.header.proposed_state_root <> root then
        failwith "finality journal applied root mismatch";
      if record.finalize.header.txid_hi <> txid then
        failwith "finality journal applied txid mismatch";
      begin match replayable record with
      | Error reason -> failwith reason
      | Ok { bundle = Some bundle; _ } -> persist_bundle ?rules base record.finalize bundle
      | Ok { bundle = None; _ } -> failwith "finality journal bundle is missing"
      end;
      guard base record.finalize (fun () ->
        Finality_log.write base (Finality_log.of_finalize record.finalize));
      promote_applied ?rules base ~epoch ~state_root:root
    end
    else if Int64.equal epoch (Int64.succ (Int64.of_int head)) then begin
      match Octra_core.Opening_successor.range_base rules ~epoch
        ~head:(fun () -> Octra_core.Head_manifest.load base)
        ~physical:Text.hex_to_raw32_lossy ~wire:Fun.id root with
      | Ok before when record.finalize.header.prev_state_root = before -> ()
      | _ -> failwith "finality journal previous root mismatch"
    end else
      failwith "finality journal requires local recovery"

let prepare ?rules base ~chain_id ~validator_set finalize =
  begin match validate_qc ?rules ~chain_id ~validator_set finalize with
  | Ok () -> ()
  | Error reason -> failwith reason
  end;
  let committed =
    match read_committed_epoch_validated ?rules ~chain_id ~validator_set
      ~epoch:finalize.C_types.epoch_id base with
    | Valid record when same_block record.finalize finalize -> Some record.finalize
    | Valid _ -> refuse base "conflicting committed finality journal" finalize
    | Missing -> None
    | Invalid reason -> failwith reason
  in
  let prior = read_record (path base) in
  let selected = match prior with
    | None -> { finalize = Option.value committed ~default:finalize;
        validator_set; bundle = None }
    | Some record when record.finalize.epoch_id <> finalize.epoch_id ->
      failwith "finality journal has another pending height"
    | Some record ->
      begin match validate ?rules ~chain_id ~validator_set record with
      | Error reason -> failwith reason
      | Ok () when not (same_block record.finalize finalize) ->
        refuse base "conflicting finality journal certificate" finalize
      | Ok () ->
        { record with finalize = Option.value committed ~default:record.finalize }
      end
  in
  guard base finalize (fun () ->
    Finality_log.check_write base (Finality_log.of_finalize selected.finalize));
  begin match prior with
  | Some record when bytes record = bytes selected -> ()
  | _ -> write_record base selected
  end;
  selected.finalize

let stage ?rules base ~chain_id ~validator_set ~bundle finalize =
  begin match validate_bundle ?rules finalize bundle with
  | Ok () -> ()
  | Error reason -> failwith reason
  end;
  let selected = prepare ?rules base ~chain_id ~validator_set finalize in
  persist_bundle ?rules base selected bundle;
  selected

let committed base =
  Sys.file_exists (committed_path base)