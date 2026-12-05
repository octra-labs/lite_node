(* SPDX-License-Identifier: BSD-3-Clause *)
(* Copyright (c) 2023-2026 Octra Labs <dev@octra.org> *)

open C_types

let ( let* ) result f =
  Result.bind result f

type t =
  | Memory of (string, vote) Hashtbl.t * vote list list ref * string option ref
  | Disk of string

let max_wire_bytes = 512
let max_epoch_files = 4_096
let max_floor_bytes = 32
let max_round_mark_bytes = 64
let staged_serial = ref 0

let disk ~data_dir =
  Disk (Filename.concat data_dir "vote_log")

let memory () =
  Memory (Hashtbl.create 16, ref [], ref None)

let vote_type = function
  | Prevote -> "prevote"
  | Precommit -> "precommit"

let key (vote : vote) =
  String.concat "\x00"
    [ "octra:local_vote:v1";
      vote.chain_id;
      vote.validator;
      Int64.to_string vote.epoch_id;
      string_of_int vote.round;
      vote_type vote.vote_type ]

let same_statement (left : vote) (right : vote) =
  String.equal left.chain_id right.chain_id
  && Int64.equal left.epoch_id right.epoch_id
  && left.round = right.round
  && left.vote_type = right.vote_type
  && String.equal left.proposal_id right.proposal_id
  && String.equal left.validator right.validator

let digest (vote : vote) =
  key vote
  |> Digestif.SHA256.digest_string
  |> Digestif.SHA256.to_hex

let name (vote : vote) =
  Printf.sprintf "%020Ld_%08d_%s.vote"
    vote.epoch_id
    vote.round
    (digest vote)

let epoch_prefix epoch_id =
  Printf.sprintf "%020Ld_" epoch_id

type record_position = {
  epoch_id : int64;
  round : int;
}

let lowercase_hex value =
  String.length value = 64
  && String.for_all
       (function
         | '0' .. '9'
         | 'a' .. 'f' -> true
         | _ -> false)
       value

let record_position entry =
  try
    if not (Filename.check_suffix entry ".vote") then None
    else
      let body = Filename.remove_extension entry in
      match String.split_on_char '_' body with
      | [raw_epoch; raw_round; raw_digest] ->
        let epoch_id = Int64.of_string raw_epoch in
        let round = int_of_string raw_round in
        if Int64.compare epoch_id 0L >= 0
           && Int64.compare epoch_id Int64.max_int < 0
           && round >= 0
           && round <= C_codec.max_round
           && String.equal raw_epoch (Printf.sprintf "%020Ld" epoch_id)
           && String.equal raw_round (Printf.sprintf "%08d" round)
           && lowercase_hex raw_digest
        then Some { epoch_id; round }
        else None
      | _ -> None
  with _ ->
    None

let floor_path path =
  Filename.concat path "floor"

let round_mark_path path =
  Filename.concat path "round_mark"

let error exn =
  Printexc.to_string exn

let lookup_kind path =
  match Unix.lstat path with
  | stat -> Ok (Some stat.Unix.st_kind)
  | exception Unix.Unix_error (Unix.ENOENT, _, _) -> Ok None
  | exception exn -> Error (error exn)

let journal_present path =
  let* kind = lookup_kind path in
  match kind with
  | None -> Ok false
  | Some Unix.S_DIR -> Ok true
  | Some _ -> Error "vote log path is not a directory"

let optional_record path file read =
  let* present = journal_present path in
  if not present then Ok None else
  let* kind = lookup_kind file in
  match kind with
  | None -> Ok None
  | Some _ -> Result.map Option.some (read file)

let sync_directory path =
  try
    let fd = Unix.openfile path [Unix.O_RDONLY] 0 in
    Fun.protect
      ~finally:(fun () -> Unix.close fd)
      (fun () -> Unix.fsync fd);
    Ok ()
  with exn ->
    Error (error exn)

let rec directory path =
  try
    match (Unix.lstat path).Unix.st_kind with
    | Unix.S_DIR -> Ok ()
    | _ -> Error "vote log path is not a directory"
  with
  | Unix.Unix_error (Unix.ENOENT, _, _) ->
    (try
       Unix.mkdir path 0o700;
       let* () = sync_directory (Filename.dirname path) in
       sync_directory path
     with
     | Unix.Unix_error (Unix.EEXIST, _, _) -> directory path
     | exn -> Error (error exn))
  | exn -> Error (error exn)

let read_all path size =
  let channel = open_in_bin path in
  Fun.protect
    ~finally:(fun () -> close_in_noerr channel)
    (fun () -> really_input_string channel size)

let read_floor path =
  try
    let stat = Unix.lstat path in
    if stat.Unix.st_kind <> Unix.S_REG then
      Error "vote log floor is not regular"
    else if stat.Unix.st_size <= 0 || stat.Unix.st_size > max_floor_bytes then
      Error "vote log floor size is invalid"
    else
      let raw = read_all path stat.Unix.st_size in
      if raw.[String.length raw - 1] <> '\n' then
        Error "vote log floor is invalid"
      else
        let body = String.sub raw 0 (String.length raw - 1) in
        let value = Int64.of_string body in
        if String.equal raw (Int64.to_string value ^ "\n") then Ok value
        else Error "vote log floor is invalid"
  with exn ->
    Error (error exn)

let round_mark_wire epoch_id round =
  Int64.to_string epoch_id ^ " " ^ string_of_int round ^ "\n"

let valid_round_mark epoch_id round =
  Int64.compare epoch_id 0L >= 0
  && Int64.compare epoch_id Int64.max_int < 0
  && round >= 0
  && round <= C_codec.max_round

let read_round_mark path =
  try
    let stat = Unix.lstat path in
    if stat.Unix.st_kind <> Unix.S_REG then
      Error "vote log round mark is not regular"
    else if stat.Unix.st_size <= 0 || stat.Unix.st_size > max_round_mark_bytes then
      Error "vote log round mark size is invalid"
    else
      let raw = read_all path stat.Unix.st_size in
      if raw.[String.length raw - 1] <> '\n' then
        Error "vote log round mark is invalid"
      else
        let body = String.sub raw 0 (String.length raw - 1) in
        match String.split_on_char ' ' body with
        | [raw_epoch; raw_round] ->
          let epoch_id = Int64.of_string raw_epoch in
          let round = int_of_string raw_round in
          if valid_round_mark epoch_id round
             && String.equal raw (round_mark_wire epoch_id round)
          then Ok (epoch_id, round)
          else Error "vote log round mark is invalid"
        | _ -> Error "vote log round mark is invalid"
  with exn ->
    Error (error exn)

let floor = function
  | Memory _ ->
    Ok (Some Int64.min_int)
  | Disk path ->
    optional_record path (floor_path path) read_floor

let round_mark = function
  | Memory _ ->
    Ok None
  | Disk path ->
    optional_record path (round_mark_path path) read_round_mark

let vote_of_wire wire =
  try
    let vote = C_codec.decode_vote wire in
    if String.equal (C_codec.encode_vote vote) wire then Ok vote
    else Error "vote log wire is not exact"
  with exn ->
    Error (error exn)

let read path =
  try
    let stat = Unix.lstat path in
    if stat.Unix.st_kind <> Unix.S_REG then
      Error "vote log record is not regular"
    else if stat.Unix.st_size <= 0 || stat.Unix.st_size > max_wire_bytes then
      Error "vote log record size is invalid"
    else
      read_all path stat.Unix.st_size
      |> vote_of_wire
  with exn ->
    Error (error exn)

let rec write_all fd wire offset =
  if offset < String.length wire then begin
    let written =
      Unix.write_substring fd wire offset (String.length wire - offset)
    in
    if written <= 0 then failwith "vote log write returned zero";
    write_all fd wire (offset + written)
  end

let rec open_staged record attempt =
  if attempt >= 1024 then
    Error "vote log staged record limit exceeded"
  else
    let serial = !staged_serial in
    incr staged_serial;
    let staged =
      record ^ "." ^ string_of_int (Unix.getpid ()) ^ "."
      ^ string_of_int serial ^ ".staged"
    in
    try
      Ok (staged,
          Unix.openfile staged
            [Unix.O_WRONLY; Unix.O_CREAT; Unix.O_EXCL]
            0o600)
    with
    | Unix.Unix_error (Unix.EEXIST, _, _) ->
      open_staged record (attempt + 1)
    | exn -> Error (error exn)

let publish_record ?(sync = sync_directory) path record wire =
  let* staged, fd = open_staged record 0 in
  let renamed = ref false in
  try
    Fun.protect
      ~finally:(fun () -> Unix.close fd)
      (fun () ->
        write_all fd wire 0;
        Unix.fsync fd);
    Unix.rename staged record;
    renamed := true;
    sync path
  with exn ->
    if not !renamed then (try Unix.unlink staged with _ -> ());
    Error (error exn)

let publish_new_record path record wire =
  let* staged, fd = open_staged record 0 in
  try
    Fun.protect
      ~finally:(fun () -> Unix.close fd)
      (fun () ->
        write_all fd wire 0;
        Unix.fsync fd);
    let result =
      try
        Unix.link staged record;
        Ok `Published
      with
      | Unix.Unix_error (Unix.EEXIST, _, _) -> Ok `Existing
      | exn -> Error (error exn)
    in
    (try Unix.unlink staged with _ -> ());
    let* result = result in
    let* () = sync_directory path in
    Ok result
  with exn ->
    (try Unix.unlink staged with _ -> ());
    Error (error exn)

let write_floor path value =
  publish_record path (floor_path path) (Int64.to_string value ^ "\n")

let write_round_mark path epoch_id round =
  publish_record path (round_mark_path path) (round_mark_wire epoch_id round)

let polc_path path = Filename.concat path "polc"

let value_size = 8 * 1024 * 1024

let value_read = function
  | Memory (_, _, value) -> Ok !value
  | Disk path ->
    let path = Filename.concat path "proposal" in
    try
      let stat = Unix.lstat path in
      if stat.Unix.st_kind <> Unix.S_REG || stat.st_size <= 0 || stat.st_size > value_size
      then Error "stored proposal size is invalid"
      else Ok (Some (read_all path stat.st_size))
    with Unix.Unix_error (Unix.ENOENT, _, _) -> Ok None
      | exn -> Error (error exn)

let value_write ?sync store wire =
  if String.length wire = 0 || String.length wire > value_size
  then Error "stored proposal size is invalid"
  else match store with
  | Memory (_, _, value) -> value := Some wire; Ok ()
  | Disk path -> let* () = directory path in
    publish_record ?sync path (Filename.concat path "proposal") wire

let polc_read store =
  match store with
  | Memory (_, proof, _) -> Ok !proof
  | Disk path ->
    let path = polc_path path in
    try
      let stat = Unix.lstat path in
      if stat.Unix.st_kind <> Unix.S_REG || stat.st_size <= 0
        || stat.st_size > C_codec.max_validators * max_wire_bytes * 6 then
        Error "vote proof size is invalid"
      else
        match Yojson.Safe.from_string (read_all path stat.st_size) with
        | `List proofs when List.length proofs <= 3 ->
          let proofs = List.map (function
            | `List votes when votes <> [] && List.length votes <= C_codec.max_validators ->
              List.map (function `String wire -> Base64.decode_exn wire |> vote_of_wire
                |> (function Ok vote -> vote | Error reason -> failwith reason)
                | _ -> failwith "vote proof entry is not text") votes
            | _ -> failwith "vote proof list is invalid") proofs in
          let rounds = List.map (fun (votes : vote list) -> let vote = List.hd votes in
            vote.chain_id, vote.epoch_id, vote.round) proofs in
          if List.length (List.sort_uniq compare rounds) <> List.length proofs then
            Error "vote proof round repeats" else Ok proofs
        | _ -> Error "vote proof list is invalid"
    with Unix.Unix_error (Unix.ENOENT, _, _) -> Ok []
      | exn -> Error (error exn)

let polc_check ?policy ~chain_id ~epoch_id ~validator_set votes =
  match votes with
  | [] -> Error "vote proof is empty"
  | first :: _ ->
    let addrs = List.map (fun (v : vote) -> v.validator) votes in
    let fields (v : vote) = v.chain_id = chain_id && v.epoch_id = epoch_id
      && v.vote_type = Prevote && v.round = first.round
      && v.proposal_id = first.proposal_id in
    let valid set =
      C_types.has_quorum_at ?policy ~chain_id ~epoch_id set addrs
      && List.for_all (fun (v : vote) -> match C_types.pubkey_of_addr set v.validator with
        | Some pubkey -> C_hash.verify_vote ~pubkey_raw:pubkey v | None -> false) votes in
    if first.round < 0 || first.round >= C_codec.max_round
      || Octra_net.Hash_domain.is_nil first.proposal_id || not (List.for_all fields votes)
      || not (C_qc.unique addrs) then Error "vote proof statement differs"
    else if valid validator_set || Option.fold ~none:false ~some:valid
      (C_types.source_set ~chain_id ~epoch_id validator_set) then Ok ()
    else Error "vote proof quorum or signature is invalid"

let polc_ready ?policy ~chain_id ~epoch_id ~validator_set votes =
  let addrs = List.map (fun (vote : vote) -> vote.validator) votes in
  let enough set = C_types.has_quorum_at ?policy ~chain_id ~epoch_id set addrs in
  enough validator_set || Option.fold ~none:false ~some:enough
    (C_types.source_set ~chain_id ~epoch_id validator_set)

let polc_load ?policy store ~chain_id ~epoch_id ~validator_set =
  let* proofs = polc_read store in
  List.fold_left (fun result (votes : vote list) ->
    let* saved = result in
    match votes with
    | [] -> Error "vote proof is empty"
    | first :: _ when first.epoch_id < epoch_id -> Ok saved
    | _ -> let* () = polc_check ?policy ~chain_id ~epoch_id ~validator_set votes in
      Ok (saved @ votes)) (Ok []) proofs

type polc_receipt = {
  chain : string;
  height : int64;
  members : validator_set;
  policy : C_quorum_policy.t option;
  proofs : vote list list;
}

let polc_saved receipt ~policy ~chain_id ~epoch_id ~validator_set ~round ~proposal_id =
  receipt.chain = chain_id && receipt.height = epoch_id
  && receipt.members = validator_set && receipt.policy = Some policy
  && List.exists (function
    | (vote : vote) :: _ -> vote.round = round && vote.proposal_id = proposal_id
    | [] -> false) receipt.proofs

let polc_save ?policy ?(sync = sync_directory) ?(keep_rounds = []) store ~chain_id ~epoch_id ~validator_set ~locked_round votes =
  let* () = polc_check ?policy ~chain_id ~epoch_id ~validator_set votes in
  let first = List.hd votes in
  let* original = polc_read store in
  let* prior = List.fold_left (fun result (proof : vote list) ->
    let* saved = result in
    match proof with
    | [] -> Error "vote proof is empty"
    | old :: _ when old.chain_id <> chain_id || old.epoch_id > epoch_id ->
      Error "vote proof stored height or chain differs"
    | old :: _ when old.epoch_id < epoch_id -> Ok saved
    | old :: _ when old.round = first.round ->
      if old.proposal_id <> first.proposal_id then Error "vote proof conflicts with stored proof"
      else Ok saved
    | _ -> Ok (proof :: saved)) (Ok []) original in
  let sorted = List.sort (fun (a : vote list) (b : vote list) ->
    compare (List.hd b).round (List.hd a).round) (votes :: prior) in
  let newest = (List.hd (List.hd sorted)).round in
  let proofs = List.filter (fun (proof : vote list) -> let round = (List.hd proof).round in
    round = newest || round = locked_round || round = first.round || List.mem round keep_rounds) sorted in
  let* () = if List.length proofs <= 3 then Ok () else Error "vote proof retention is full" in
  let* () = List.fold_left (fun result proof ->
    let* () = result in
    if proof == votes then Ok () else
    polc_check ?policy ~chain_id ~epoch_id ~validator_set proof) (Ok ()) proofs in
  let* () = match store with
  | Memory (_, proof, _) -> proof := proofs; Ok ()
  | Disk path when proofs = original -> sync path
  | Disk path ->
    let* () = directory path in
    let wire = `List (List.map (fun votes -> `List (List.map (fun vote -> `String
      (C_codec.encode_vote vote |> Base64.encode_exn)) votes)) proofs) |> Yojson.Safe.to_string in
    if String.length wire > C_codec.max_validators * max_wire_bytes * 6 then
      Error "vote proof size is invalid"
    else publish_record ~sync path (polc_path path) wire in
  Ok {chain = chain_id; height = epoch_id; members = validator_set; policy; proofs}

let polc_keep ?policy ?sync store ~chain_id ~epoch_id ~validator_set ~locked_round votes =
  let* _ = polc_save ?policy ?sync store ~chain_id ~epoch_id ~validator_set ~locked_round votes in
  Ok ()

let set_floor store ~through_epoch =
  match store with
  | Memory _ ->
    Ok ()
  | Disk path ->
    let* prior = floor store in
    match prior with
    | Some value when Int64.compare value through_epoch > 0 ->
      Error "vote log floor exceeds finalized epoch"
    | Some value when Int64.equal value through_epoch ->
      Ok ()
    | Some _ ->
      write_floor path through_epoch
    | None ->
      let* () = directory path in
      write_floor path through_epoch

let set_round_mark store ~epoch_id ~round =
  if not (valid_round_mark epoch_id round) then
    Error "vote log round mark is invalid"
  else
    match store with
    | Memory _ ->
      Ok ()
    | Disk path ->
      let* () = directory path in
      let* prior = round_mark store in
      match prior with
      | Some (prior_epoch, _) when Int64.compare prior_epoch epoch_id > 0 ->
        Error "vote log round mark exceeds current epoch"
      | Some (prior_epoch, prior_round)
        when Int64.equal prior_epoch epoch_id && prior_round > round ->
        Error "vote log round mark exceeds current round"
      | Some (prior_epoch, prior_round)
        when Int64.equal prior_epoch epoch_id && prior_round = round ->
        Ok ()
      | _ ->
        write_round_mark path epoch_id round

let check_existing path (vote : vote) =
  match read path with
  | Error reason -> Error reason
  | Ok stored when same_statement stored vote -> Ok stored
  | Ok _ -> Error "local vote conflicts with stored vote"

let check_disk path (vote : vote) =
  let* () = directory path in
  let record = Filename.concat path (name vote) in
  let* kind = lookup_kind record in
  if Option.is_some kind then
    check_existing record vote |> Result.map (fun _ -> ())
  else
    Ok ()

let check store (vote : vote) =
  match store with
  | Memory (records, _, _) ->
    let id = key vote in
    (match Hashtbl.find_opt records id with
     | None -> Ok ()
     | Some stored when same_statement stored vote -> Ok ()
     | Some _ -> Error "local vote conflicts with stored vote")
  | Disk path -> check_disk path vote

let keep_disk path (vote : vote) =
  match directory path with
  | Error reason -> Error reason
  | Ok () ->
    let record = Filename.concat path (name vote) in
    let wire = C_codec.encode_vote vote in
    let* kind = lookup_kind record in
    if Option.is_some kind then
      check_existing record vote
    else
      match publish_new_record path record wire with
      | Error reason -> Error reason
      | Ok `Published -> Ok vote
      | Ok `Existing -> check_existing record vote

let keep store (vote : vote) =
  match store with
  | Memory (records, _, _) ->
    let id = key vote in
    (match Hashtbl.find_opt records id with
     | None ->
       Hashtbl.add records id vote;
       Ok vote
     | Some stored when same_statement stored vote -> Ok stored
     | Some _ -> Error "local vote conflicts with stored vote")
  | Disk path -> keep_disk path vote

let find_statement store ~chain_id ~validator ~epoch_id ~round ~vote_type
    ~proposal_id =
  let expected = {
    chain_id;
    epoch_id;
    round;
    vote_type;
    proposal_id;
    validator;
    signature = "";
  } in
  let exact = function
    | Some stored when same_statement stored expected -> Some stored
    | Some _
    | None -> None
  in
  match store with
  | Memory (records, _, _) ->
    Ok (Hashtbl.find_opt records (key expected) |> exact)
  | Disk path ->
    optional_record path (Filename.concat path (name expected)) read |> Result.map exact

let belongs ~chain_id ~validator ~epoch_id (vote : vote) =
  String.equal vote.chain_id chain_id
  && String.equal vote.validator validator
  && Int64.equal vote.epoch_id epoch_id

let opening_votes ~data_dir ~chain_id ~epoch_id =
  let path = Filename.concat data_dir "vote_log" in
  let prefix = epoch_prefix epoch_id in
  let entry = function
    | file when Filename.check_suffix file ".vote" && String.starts_with ~prefix file -> true
    | _ -> false in
  let load saved file =
    let* votes = saved in
    let* vote = read (Filename.concat path file) in
    if name vote <> file || vote.epoch_id <> epoch_id || vote.chain_id <> chain_id then
      Error "opening vote record differs from its position"
    else Ok (vote :: votes) in
  try match Unix.lstat path with
    | stat when stat.st_kind = Unix.S_DIR ->
      let files = Array.to_list (Sys.readdir path) |> List.filter entry in
      if List.length files > max_epoch_files then Error "vote log epoch record limit exceeded"
      else List.fold_left load (Ok []) files
    | _ -> Error "opening vote path is not a directory"
    | exception Unix.Unix_error (Unix.ENOENT, _, _) -> Ok []
  with exn -> Error (error exn)

let round_votes store ~chain_id ~validator ~epoch_id ~round =
  let read_slot vote_type =
    let expected = {chain_id; validator; epoch_id; round; vote_type;
      proposal_id = ""; signature = ""} in
    let* found = match store with
      | Memory (records, _, _) -> Ok (Hashtbl.find_opt records (key expected))
      | Disk path ->
        let file = Filename.concat path (name expected) in
        optional_record path file read in
    match found with
    | Some vote when not (belongs ~chain_id ~validator ~epoch_id vote)
        || vote.round <> round || vote.vote_type <> vote_type ->
      Error "vote log round slot does not match"
    | _ -> Ok found in
  let* prevote = read_slot Prevote in
  let* precommit = read_slot Precommit in
  Ok (List.filter_map Fun.id [prevote; precommit])

let newer round = function
  | None -> Some round
  | Some prior -> Some (max prior round)

let newest_prevotes (vote : vote) (saved : vote list) =
  match saved with
  | [] -> [vote]
  | first :: _ when vote.round = first.round -> saved
  | first :: _ when vote.round > first.round -> [vote; first]
  | _ :: second :: _ when vote.round <= second.round -> saved
  | first :: _ -> [first; vote]

let read_resume ~collect store ~chain_id ~validator ~epoch_id =
  let empty = None, [] in
  let accept exact (top, saved) (vote : vote) =
    if not (belongs ~chain_id ~validator ~epoch_id vote) then top, saved else
    let saved = if collect && vote.vote_type = Prevote
      && not (Octra_net.Hash_domain.is_nil vote.proposal_id) && exact vote
      then newest_prevotes vote saved else saved in
    newer vote.round top, saved in
  match store with
  | Memory (records, _, _) ->
    Ok (Hashtbl.fold (fun _ vote point -> accept (fun _ -> true) point vote) records empty)
  | Disk path ->
    let* present = journal_present path in
    if not present then Ok empty else
    let* () = sync_directory path in
    try
      let entries = Sys.readdir path |> Array.to_list |> List.filter (fun entry ->
        Filename.check_suffix entry ".vote" && String.starts_with ~prefix:(epoch_prefix epoch_id) entry) in
      let* entries = List.fold_left (fun result entry ->
        let* items = result in
        match record_position entry with
        | Some position when Int64.equal position.epoch_id epoch_id -> Ok ((entry, position) :: items)
        | _ -> Error "vote log record name is invalid") (Ok []) entries in
      if List.length entries > max_epoch_files then Error "vote log epoch record limit exceeded" else
      let* top, saved = List.fold_left (fun result (entry, position) ->
        let* top, saved = result in
        match read (Filename.concat path entry) with
        | Ok vote when Int64.equal vote.epoch_id epoch_id ->
          Ok (accept (fun v -> name v = entry) (top, saved) vote)
        | Ok _ -> Error "vote log epoch does not match file"
        | Error _ -> Ok (newer position.round top, saved)) (Ok empty) entries in
      let* mark = round_mark store in
      let top = match mark with
        | Some (height, round) when height = epoch_id -> newer round top
        | _ -> top in
      Ok (top, saved)
    with exn -> Error (error exn)

let max_round store ~chain_id ~validator ~epoch_id =
  Result.map fst (read_resume ~collect:false store ~chain_id ~validator ~epoch_id)

let value_prunable wire through_epoch =
  match wire with
  | Ok None -> false
  | Error _ -> true
  | Ok (Some wire) ->
    try match Yojson.Safe.from_string wire with
      | `List [`String proposal; `List _] ->
        let proposal = Base64.decode_exn proposal |> C_codec.decode_propose in
        proposal.epoch_id <= through_epoch
      | _ -> true
    with _ -> true

let expired_votes path through_epoch =
  let collect result entry =
    let* expired = result in
    if not (Filename.check_suffix entry ".vote") then Ok expired else
    let file = Filename.concat path entry in
    let* vote = read file in
    if name vote <> entry then Error "vote log record differs from its position"
    else if vote.epoch_id <= through_epoch then Ok (file :: expired)
    else Ok expired in
  Array.fold_left collect (Ok []) (Sys.readdir path)

let prune_disk path through_epoch =
  let* present = journal_present path in
  if not present then Ok ()
  else
      try
        let* mark = round_mark (Disk path) in
        let* expired = expired_votes path through_epoch in
        List.iter Unix.unlink expired;
        let* marked =
          match mark with
          | Some (epoch_id, _)
            when Int64.compare epoch_id through_epoch <= 0 ->
            Unix.unlink (round_mark_path path);
            Ok true
          | _ -> Ok false
        in
        let* proof = polc_read (Disk path) in
        let proof_removed = match proof with
          | (vote :: _) :: _ when vote.epoch_id <= through_epoch -> Unix.unlink (polc_path path); true
          | _ -> false in
        let value_removed = if not (value_prunable (value_read (Disk path)) through_epoch)
          then false else
          try Unix.unlink (Filename.concat path "proposal"); true with
          | Unix.Unix_error (Unix.ENOENT, _, _) -> false
          | Unix.Unix_error _ as error ->
            Octra_log.warn "consensus" "event = proposal_record_failed reason = prune_failed detail = %s"
              (Printexc.to_string error);
            false in
        if expired <> [] || marked || proof_removed || value_removed then sync_directory path else Ok ()
      with exn ->
        Error (error exn)

let prune store ~through_epoch =
  match store with
  | Memory (records, proof, value) ->
    Hashtbl.filter_map_inplace
      (fun _ (vote : vote) ->
        if Int64.compare vote.epoch_id through_epoch <= 0 then None
        else Some vote)
      records;
    (match !proof with (vote :: _) :: _ when vote.epoch_id <= through_epoch -> proof := [] | _ -> ());
    if value_prunable (Ok !value) through_epoch then value := None;
    Ok ()
  | Disk path -> prune_disk path through_epoch