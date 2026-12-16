(* SPDX-License-Identifier: BSD-3-Clause *)
(* Copyright (c) 2023-2026 Octra Labs <dev@octra.org> *)

module C_types = Octra_consensus.C_types
module C_config = Octra_consensus.C_config
module Parent = Octra_consensus.C_parent_commit
module Protocol = Octra_consensus.C_protocol
module Finality_log = Octra_consensus.Finality_log
module Journal = Consensus_finality_journal
module Floor = Octra_core.History_floor
module Head = Octra_core.Head_manifest
module G = Octra_core.Rule_graph

type source = {
  rules : Octra_core.Rule_graph.t option;
  chain_id : string;
  data_dir : string;
  activation_epoch : int64;
  chaindata : Octra_core.Store_chaindata.t;
  publications : Ready_publication.pool;
}

let create ?rules ~chain_id ~data_dir ~chaindata getenv =
  let ( let* ) = Result.bind in
  let* activation_epoch = Protocol.activation_epoch_of getenv in
  if Option.is_some (Option.bind rules G.stopped_parent) && (Some chain_id <> Option.map G.chain_id rules
    || activation_epoch <> 0L) then Error "opening proposal protocol differs"
  else Ok {rules; chain_id; data_dir; activation_epoch; chaindata; publications = Ready_publication.create ()}

let required source epoch_id =
  Int64.compare epoch_id source.activation_epoch >= 0

let missing source epoch_id reason =
  if required source epoch_id then Error reason
  else Ok None

let expected_of_parent (parent : C_types.parent_commit) =
  let certificate = parent.certificate in
  Parent.{
    chain_id = certificate.chain_id;
    epoch_id = certificate.epoch_id;
    proposal_id = certificate.proposal_id;
    state_root = certificate.header.proposed_state_root;
    validator_set_hash =
      C_config.validator_set_hash parent.validator_set;
  }

let first_header = Octra_core.Opening_successor.header

let validate ?rules ?policy ~chain_id (parent : C_types.parent_commit) =
  let ( let* ) = Result.bind in
  let* policy = Journal.quorum ?rules ?policy ~chain_id parent.certificate.epoch_id in
  let* () = Octra_core.Opening_successor.parent rules parent in
  if parent.certificate.chain_id <> chain_id then Error "parent certificate chain differs" else
  match Parent.validate ?policy (expected_of_parent parent) parent with
  | Parent.Valid -> Ok (Parent.sorted_commit parent)
  | Parent.Invalid reason -> Error ("invalid parent commit: " ^ reason)

let validate_final ?rules ?policy ~chain_id validator_set final =
  validate ?rules ?policy ~chain_id C_types.{certificate = certificate_of_finalize final; validator_set}

let parent_root ~rules head validator_set (f : C_types.finalize) =
  let ( let* ) = Result.bind in
  match G.first_parent (Some rules) ~epoch:f.epoch_id with
  | None -> Ok f.header.prev_state_root
  | Some s when head () <> Some s.head -> Error "opening apply HEAD differs"
  | Some _ when f.parent_commit <> None -> Error "opening apply predecessor differs"
  | Some s ->
    let* _ = validate_final ~rules ~chain_id:(G.chain_id rules) validator_set f in
    Ok (Consensus_epoch_apply_guard.raw32_of_pre_root s.head.state_root)

let apply_parent ~rules state epoch head =
  let ( let* ) = Result.bind in
  match G.first_parent (Some rules) ~epoch:(Int64.of_int epoch) with
  | None -> Ok (Option.map (fun (f : C_types.finalize) -> f.header.prev_state_root)
    (Consensus_finality_state.find_finalized state epoch))
  | Some _ ->
    let* f, validator_set = Option.to_result ~none:"opening apply certificate missing"
      (Consensus_finality_state.find_finalized_with_set state epoch) in
    if f.epoch_id <> Int64.of_int epoch then Error "opening apply predecessor differs" else
    Result.map Option.some (parent_root ~rules (fun () -> head) validator_set f)

let matches_head ~chain_id floor (head : Head.t) =
  Floor.chain_id floor = chain_id
  && Floor.epoch floor = head.epoch_id
  && Floor.state_root floor = head.state_root
  && Floor.txid_hi floor = head.txid_hi
  && Some (Floor.ledger_state_root floor) = head.ledger_state_root
  && Some (Floor.epoch_index_hash floor) = head.epoch_index_hash
  && Some (Floor.epoch_index_root floor) = head.epoch_index_root

let floor_parent ~at_head source expected_epoch =
  match Octra_core.Store_chaindata.history_floor source.chaindata with
  | Error reason -> Error reason
  | Ok (Some floor)
    when Int64.of_int (Floor.epoch floor) = expected_epoch ->
      let ( let* ) = Result.bind in
      let* () = if not at_head then Ok () else
        match Head.load_result source.data_dir with
        | Head.Missing -> Error "proposal floor HEAD is missing"
        | Head.Corrupt _ -> Error "proposal floor HEAD is invalid"
        | Head.Present head when matches_head ~chain_id:source.chain_id floor head -> Ok ()
        | Head.Present _ -> Error "proposal floor differs from durable head" in
      validate ?rules:source.rules ~chain_id:source.chain_id (Floor.parent_commit floor)
      |> Result.map Option.some
  | Ok _ -> Ok None

let floor_clock ~chain_id ~data_dir ~chaindata (cached : Head.t) =
  let module Store = Octra_core.Store_chaindata in
  let ( let* ) = Option.bind in
  let* floor = Store.history_floor chaindata |> Result.to_option |> Option.join in
  if not (matches_head ~chain_id floor cached) then None else
  match Head.load_result data_dir with
  | Head.Present head when matches_head ~chain_id floor head
    && Store.epochlog_offset chaindata = Octra_core.Epochlog.header_size
    && Result.is_ok (Store.validate_history_floor chaindata floor) ->
    let cert = (Floor.parent_commit floor).certificate in
    let stamp = cert.header.ts in
    let* _ = Octra_consensus.Epoch_time.of_seconds stamp |> Result.to_option in
    (try match Finality_log.last_entry_fast data_dir with
     | None -> Some stamp
     | Some entry when entry.height < head.epoch_id -> Some stamp
     | Some entry ->
       let signed = Finality_log.of_header ~round:cert.commit_round cert.header in
       if Finality_log.same_commitment entry signed && entry.round = signed.round
         && entry.ts = stamp then Some stamp else None
     with Sys_error _ | Unix.Unix_error _ | End_of_file | Failure _ | Yojson.Json_error _
       | Yojson.Safe.Util.Type_error _ -> None)
  | Head.Present _ | Head.Missing | Head.Corrupt _ -> None

let record_parent source (record : Journal.record) =
  validate_final ?rules:source.rules ~chain_id:source.chain_id record.validator_set record.finalize

let load_head source ~epoch_id =
  if epoch_id < 0L then Error "committed head epoch is invalid"
  else
    match Journal.read_committed_epoch ?rules:source.rules ~chain_id:source.chain_id
      ~epoch:epoch_id source.data_dir with
    | Journal.Missing -> floor_parent ~at_head:false source epoch_id
    | Journal.Invalid reason ->
      Error ("committed head journal is invalid: " ^ reason)
    | Journal.Valid record -> Result.map Option.some (record_parent source record)

let read_parent ~at_head source ~epoch_id =
  if Int64.compare epoch_id 0L <= 0 then
    missing source epoch_id "parent commit unavailable at genesis"
  else
    let expected_epoch = Int64.pred epoch_id in
    match Finality_log.last_entry_fast source.data_dir with
    | None ->
      begin
        match floor_parent ~at_head source expected_epoch with
        | Ok (Some _) as parent -> parent
        | Ok None -> missing source epoch_id "parent finality entry is missing"
        | Error _ as error -> error
      end
    | Some entry ->
      let finality_epoch = Int64.of_int entry.Finality_log.height in
      if Int64.compare finality_epoch expected_epoch < 0 then
        begin
          match floor_parent ~at_head source expected_epoch with
          | Ok (Some _) as parent -> parent
          | Ok None -> missing source epoch_id "parent finality entry is behind"
          | Error _ as error -> error
        end
      else if Int64.compare finality_epoch expected_epoch > 0 then
        Error "parent finality entry is ahead"
      else
        match
          Journal.read_committed_validated ?rules:source.rules
            ~chain_id:source.chain_id
            ~entry
            source.data_dir
        with
        | Journal.Missing ->
          missing source epoch_id "parent commit journal is missing"
        | Journal.Invalid reason ->
          Error ("parent commit journal is invalid: " ^ reason)
        | Journal.Valid record ->
          Result.map Option.some (record_parent source record)

let load source ~epoch_id = read_parent ~at_head:false source ~epoch_id

let parent_at_head ?rules ?policy ?on_prepared ~chain_id ~data_dir ~read_floor ~epoch_id (head : Head.t) =
  let ( let* ) = Result.bind in
  if epoch_id < 0L || epoch_id = Int64.max_int
     || epoch_id <> Int64.of_int head.epoch_id then
    Error "validator source epoch differs from durable head"
  else
    match Journal.read_at_head ?rules ?policy ?on_prepared ~chain_id ~epoch:epoch_id
      ~state_root:head.state_root ~txid_hi:head.txid_hi data_dir with
    | Journal.Missing ->
      let* floor = read_floor () in
      (match floor with
       | None -> Error "validator source certificate is missing"
       | Some floor ->
         if not (matches_head ~chain_id floor head) then
           Error "validator source floor differs from durable head"
         else
           validate ?rules ?policy ~chain_id (Floor.parent_commit floor))
    | Journal.Invalid reason -> Error ("validator source journal is invalid: " ^ reason)
    | Journal.Valid record ->
      validate_final ?rules ?policy ~chain_id record.validator_set record.finalize

let durable_parent ~(claim : Octra_core.Validator_registry.ready_payload) source (head : Head.t) =
  let stable () = Head.load_result source.data_dir = Head.Present head in
  let read_floor () = Octra_core.Store_chaindata.history_floor source.chaindata in
  let height = Int64.of_int head.epoch_id in
  let read ?on_prepared read_floor = parent_at_head ?rules:source.rules ?on_prepared ~chain_id:source.chain_id
    ~data_dir:source.data_dir ~read_floor ~epoch_id:height head in
  let waiting = function
    | Ok None -> true
    | Ok (Some prior) -> Floor.epoch prior < head.epoch_id && Floor.chain_id prior = source.chain_id
    | Error _ -> false in
  let matches id =
    claim.head_epoch = height && claim.chain_id = Some source.chain_id
    && claim.state_root = head.state_root && claim.head_proposal_id = Some (Text.raw_to_hex id) in
  let current () = Head.get_cached () = Some head && stable () in
  let absent () =
    let missing = ref false in
    let probe () = let floor = read_floor () in missing := waiting floor; floor in
    let on_prepared id = if matches id then ignore (probe ()) in
    current () && (ignore (read ~on_prepared probe); !missing) in
  let differs = "validator duty differs from durable head" in
  let parent () = match Head.get_cached () with
    | Some tip when tip.epoch_id >= head.epoch_id && tip.epoch_id < max_int
      && (tip.epoch_id <> head.epoch_id || tip = head) ->
      let current () = Head.get_cached () = Some tip && Head.load_result source.data_dir = Head.Present tip in
      let same = tip = head in
      let verify () =
        if not (current ()) then Error differs else
        if same then Result.map (fun _ -> ()) (read read_floor) else Ok () in
      if not (current ()) then Error differs else
      if not (Octra_core.Validator_ready_policy.delivery ~epoch:(Int64.succ (Int64.of_int tip.epoch_id)) ~head:height)
      then Error "validator ready head has expired" else Ok Ready_publication.{same; current; verify}
    | _ -> Error differs in
  let at_floor () =
    let floor = read_floor () in
    if current () && waiting floor then Ready_publication.missing source.publications source.data_dir head {absent; parent};
    floor in
  let on_prepared id = if matches id then ignore (at_floor ()) in
  if not (stable ()) then Error "validator duty differs from durable head" else
  Result.map (fun parent -> parent, stable) (read ~on_prepared at_floor)

let set_at_head_read ?rules ~chain_id ~data_dir ~read_floor ~epoch_id head =
  Result.map (fun parent -> parent.C_types.validator_set) (parent_at_head ?rules ~chain_id ~data_dir ~read_floor ~epoch_id head)

let set_at_head source ~epoch_id head =
  set_at_head_read ?rules:source.rules ~chain_id:source.chain_id ~data_dir:source.data_dir
    ~read_floor:(fun () -> Octra_core.Store_chaindata.history_floor source.chaindata)
    ~epoch_id head

let archived_row data (head : Head.t) =
  let module Store = Octra_core.Store_chaindata in
  let ( let* ) = Result.bind in
  let* floor = Store.history_floor data in
  if floor <> None then Error "opening proposal already has finality" else
  let* row = Store.checked_epoch_header data head.epoch_id in
  let* txid = Store.epoch_txid_hi row in
  let segment, offset = Store.txlog_position data in
  if row.id <> head.epoch_id || row.state_root <> head.state_root || row.finalized_at <> head.ts
    || txid <> head.txid_hi || txid = Int64.max_int || Store.next_txid data <> Int64.succ txid
    || Some segment <> head.txlog_seg || Some offset <> head.txlog_off
    || Some (Store.epochlog_offset data) <> head.epochlog_off
  then Error "opening proposal ledger differs" else Ok ()

let stopped_disk dir data (s : G.stopped) =
  let module Store = Octra_core.Store_chaindata in
  try
    if Head.contents dir <> s.bytes
    then Error "opening proposal HEAD differs" else
    if Finality_log.last_entry_fast dir <> None || Journal.committed dir || Journal.pending dir
    then Error "opening proposal already has finality" else
    match Store.get_meta data Octra_core.Stopped_cursor.key with
    | Some digest -> Octra_core.Stopped_cursor.received data s digest
    | None -> archived_row data s.head
  with Sys_error why | Failure why | Yojson.Json_error why | Yojson.Safe.Util.Type_error (why, _) -> Error why
    | End_of_file -> Error "opening proposal journal ended early"
    | Unix.Unix_error (error, _, _) -> Error (Unix.error_message error)

let parent_clock ~chain_id ~data_dir ~chaindata (head : Head.t) =
  let module Store = Octra_core.Store_chaindata in
  match Option.bind chaindata.Store.rules G.stopped_parent, Store.get_meta chaindata Octra_core.Stopped_cursor.key with
  | Some s, Some _ when s.head.epoch_id = head.epoch_id ->
    if s.head = head && Option.map G.chain_id chaindata.rules = Some chain_id
      && Result.is_ok (Octra_consensus.Epoch_time.of_seconds head.ts)
      && Result.is_ok (stopped_disk data_dir chaindata s) then Some head.ts else None
  | _ -> floor_clock ~chain_id ~data_dir ~chaindata head

let proposal source ~epoch_id =
  if epoch_id < 0L then Error "proposal epoch is invalid"
  else match G.first_parent source.rules ~epoch:epoch_id with
    | Some s -> Result.map (fun () -> None) (stopped_disk source.data_dir source.chaindata s)
    | None when epoch_id = 0L || not (required source epoch_id) -> Ok None
    | None -> read_parent ~at_head:true source ~epoch_id

let verify source ~epoch_id incoming =
  match proposal source ~epoch_id with
  | Error _ as error -> error
  | Ok None ->
    begin
      match incoming with
      | None -> Ok ()
      | Some _ -> Error "unexpected parent commit"
    end
  | Ok (Some expected) ->
    begin
      match incoming with
      | None -> Error "parent commit is missing"
      | Some parent ->
        begin
          let ( let* ) = Result.bind in
          let* policy = Journal.quorum ?rules:source.rules ~chain_id:source.chain_id expected.certificate.epoch_id in
          match Parent.validate ?policy (expected_of_parent expected) parent with
          | Parent.Invalid reason ->
            Error ("invalid parent commit: " ^ reason)
          | Parent.Valid ->
            if Parent.same_block parent expected then Ok ()
            else Error "parent commit does not match local finality"
        end
    end