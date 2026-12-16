(* SPDX-License-Identifier: BSD-3-Clause *)
(* Copyright (c) 2023-2026 Octra Labs <dev@octra.org> *)

open Lwt.Infix

module Anchor = Octra_bootstrap.Sync_anchor
module Archive = Octra_bootstrap.Sync_archive
module Capture = Octra_bootstrap.Sync_capture
module Chain = Sync_chain
module Checkpoint = Octra_bootstrap.State_sync_checkpoint
module Cycle = Octra_bootstrap.Sync_cycle
module Epochlog = Octra_core.Epochlog
module Head = Octra_core.Head_manifest
module Manifest = Octra_bootstrap.State_sync_manifest
module Verify = Octra_bootstrap.State_sync_verify
module Roots = Octra_bootstrap.Root_win
module State_sync = Octra_bootstrap.State_sync
module C_config = Octra_consensus.C_config
module C_types = Octra_consensus.C_types
module Irmin = Octra_core.Store_irmin
module Store = Octra_core.Store_chaindata

type prepared = {
  head : Head.t;
  checkpoint : Checkpoint.body;
  checkpoint_hash : string;
  anchor : Anchor.t;
  trusted_validator_set : C_types.validator_set;
  roots : C_types.finalize list;
}

type deps = {
  rules : Octra_core.Rule_graph.t option;
  migration : string option;
  data_dir : string;
  chain_id : string;
  store : Octra_core.Store_irmin.t;
  chaindata : Octra_core.Store_chaindata.t;
  wallet : Octra_core.Crypto.Wallet.t;
  force_publish : bool;
  config_hash : unit -> (string, string) result;
  trusted_validator_set : unit -> (C_types.validator_set, string) result;
  head : unit -> Head.t option;
  read_finality : int64 -> Consensus_finality_journal.read_result;
  read_root : int64 -> Consensus_finality_journal.read_result;
  exporter_set : unit -> (C_types.validator_set, string) result;
  certificate_path : unit -> string;
  now : unit -> float;
  sleep : float -> unit Lwt.t;
  info : string -> unit;
  warn : string -> unit;
}

let ( let* ) value f =
  match value with
  | Ok item -> f item
  | Error _ as error -> error

let timestamp value =
  match classify_float value with
  | FP_normal | FP_subnormal | FP_zero when value >= 0. ->
      Ok (Int64.of_float value)
  | FP_normal | FP_subnormal | FP_zero
  | FP_infinite | FP_nan ->
      Error "state sync finalized time is invalid"

let epoch_head ~store ~chaindata epoch record =
  if Int64.compare epoch 0L < 0
     || Int64.compare epoch (Int64.of_int max_int) >= 0 then
    Lwt.return_error "state sync epoch exceeds platform range"
  else if record.Consensus_finality_journal.finalize.C_types.epoch_id <> epoch then
    Lwt.return_error "state sync finality epoch differs from target"
  else
    let epoch_id = Int64.to_int epoch in
    match Store.epoch_position chaindata epoch_id with
    | Error reason -> Lwt.return_error reason
    | Ok entry ->
        Irmin.epoch_binding store epoch_id >|= function
        | Error _ as error -> error
        | Ok binding ->
            let finalize = record.finalize in
            let finality = finalize.C_types.header in
            let state_root = Checkpoint.raw_to_hex finality.proposed_state_root in
            let folded =
              Octra_core.Epoch_index_commitment.folded_state_root
                ~ledger_state_root:binding.Irmin.root
                ~epoch_index_root:entry.Store.index_root
            in
            if entry.header.Epochlog.id <> epoch_id then
              Error "state sync epoch header differs from target"
            else if entry.header.state_root <> state_root
                    || folded <> state_root then
              Error "state sync historical state root differs from finality"
            else if entry.txid_hi <> finality.txid_hi then
              Error "state sync historical transaction high-water differs"
            else if entry.header.finalized_at <> finality.ts then
              Error "state sync historical time differs from finality"
            else if entry.header.proposer.creator_addr <> finality.creator_addr
                    || entry.header.proposer.commit_round
                       <> finalize.commit_round then
              Error "state sync historical proposer differs from finality"
            else
              Ok Head.{
                schema_version = Head.schema_version;
                generation = epoch_id;
                epoch_id;
                state_root;
                ledger_state_root = Some binding.root;
                irmin_commit = Some binding.commit;
                txid_hi = entry.txid_hi;
                txlog_seg = Some entry.txlog_seg;
                txlog_off = Some entry.txlog_off;
                epochlog_off = Some entry.epochlog_off;
                commit_id = Anchor.finalize_hash finalize;
                ts = finality.ts;
                quorum_cert_hash = None;
                epoch_index_hash = Some entry.index_hash;
                epoch_index_root = Some entry.index_root;
              }

let prepare_body ~chain_id ~config_hash ~validator_set
    ~steps ~head record =
  let header = record.Consensus_finality_journal.finalize.C_types.header in
  let epoch = record.finalize.epoch_id in
  let active_hash = C_config.validator_set_hash validator_set in
  let finality_hash = C_config.validator_set_hash record.validator_set in
  if active_hash <> finality_hash then
    Error "state sync finality validator set is not active"
  else if List.length steps > Anchor.max_steps then
    Error
      (Printf.sprintf
         "state sync validator chain exceeds limit steps = %d limit = %d"
         (List.length steps)
         Anchor.max_steps)
  else if Int64.compare epoch (Int64.of_int max_int) >= 0 then
    Error "state sync finalized epoch exceeds platform limit"
  else if head.Head.epoch_id <> Int64.to_int epoch then
    Error "state sync HEAD epoch differs from finality"
  else if head.ts <> header.ts then
    Error "state sync HEAD time differs from finality"
  else
    let* index_root =
      match head.epoch_index_root with
      | Some value -> Ok value
      | None -> Error "state sync HEAD index root is missing"
    in
    let folded =
      Octra_core.Epoch_index_commitment.folded_state_root
        ~ledger_state_root:(Head.ledger_state_root head)
        ~epoch_index_root:index_root
    in
    if folded <> head.state_root then
      Error "state sync HEAD folded root is invalid"
    else
      let* created_at = timestamp header.ts in
      let validity = 2_678_400L in
      if Int64.compare created_at (Int64.sub Int64.max_int validity) > 0 then
        Error "state sync validity interval overflows"
      else
        let anchor =
          Anchor.make
            ~steps
            ~finalize:record.finalize
            ~validator_set:record.validator_set
        in
        let quorum_cert_hash = Some (Anchor.finalize_hash record.finalize) in
        let head = Head.{ head with quorum_cert_hash } in
        let checkpoint =
          Checkpoint.of_head
            ~chain_id
            ~config_hash
            ~validator_set_hash:(Manifest.raw_to_hex finality_hash)
            ~created_at
            ~valid_until:(Int64.add created_at validity)
            head
        in
        Ok (head, checkpoint, anchor)

let prepare ?policy ~chain_id ~config_hash ~trusted_validator_set ~validator_set
    ~steps ~head record =
  match prepare_body ~chain_id ~config_hash ~validator_set
    ~steps ~head record with
  | Error reason -> Lwt.return_error reason
  | Ok (head, checkpoint, anchor) ->
      Lwt_preemptive.detach
        (fun () -> Anchor.verify_checkpoint ?policy checkpoint anchor)
        () >>= function
      | Error reason -> Lwt.return_error reason
      | Ok () ->
          Anchor.compact_lwt ?policy ~validator_set:trusted_validator_set anchor
          >|= fun result ->
            let* anchor = result in
            if Anchor.encoded_size anchor > Manifest.manifest_limit then
              Error "state sync finality path exceeds certificate budget before capture"
            else if C_config.validator_set_hash (Anchor.validator_set anchor)
               <> C_config.validator_set_hash validator_set then
              Error "state sync validator transition does not reach active set"
            else
              let* checkpoint_hash = Checkpoint.hash checkpoint in
              Ok {
                head;
                checkpoint;
                checkpoint_hash;
                anchor;
                trusted_validator_set;
                roots = [];
              }

let retention_plan ~retain ~current snapshots =
  let ordered =
    List.sort
      (fun (left_id, left_epoch) (right_id, right_epoch) ->
        let epoch_order = compare right_epoch left_epoch in
        if epoch_order <> 0 then epoch_order
        else String.compare left_id right_id)
      snapshots
  in
  let kept =
    ordered
    |> List.filter_map (fun (id, _) -> Some id)
    |> List.filteri (fun index _ -> index < retain)
    |> fun ids -> List.sort_uniq String.compare (current :: ids)
  in
  ordered
  |> List.filter_map (fun (id, _) ->
    if List.mem id kept then None else Some id)

let lstat path =
  try Some (Unix.lstat path) with
  | Unix.Unix_error (Unix.ENOENT, _, _) -> None

let rec remove_tree path =
  match lstat path with
  | None -> ()
  | Some stat ->
      match stat.Unix.st_kind with
      | Unix.S_DIR ->
          Unix.chmod path (stat.Unix.st_perm lor 0o700);
          Sys.readdir path
          |> Array.iter (fun name ->
            if name <> "." && name <> ".." then
              remove_tree (Filename.concat path name));
          Unix.rmdir path
      | _ -> Unix.unlink path

let remove_snapshots_owned archive ids =
  ids
  |> List.filter_map (fun id ->
    if not (State_sync.valid_snapshot_id id) then
      Some (id, "state sync snapshot id is invalid")
    else
      try
        remove_tree (Archive.path archive id);
        None
      with exn -> Some (id, Printexc.to_string exn))

let remove_snapshots root ids =
  match Archive.run root (fun archive -> remove_snapshots_owned archive ids) with
  | Ok errors -> errors
  | Error reason -> [root, reason]

let snapshot_entries root =
  if not (Sys.file_exists root) then []
  else
    Sys.readdir root
    |> Array.to_list
    |> List.filter_map (fun id ->
      if not (State_sync.valid_snapshot_id id) then None
      else
        let path = Filename.concat root id in
        match Head.load_result path with
        | Head.Present head -> Some (id, head.epoch_id)
        | Head.Missing | Head.Corrupt _ -> None)

let staged_snapshot name =
  let suffix = ".next" in
  if String.ends_with ~suffix name then
    let size = String.length name - String.length suffix in
    size > 0
    && State_sync.valid_snapshot_id (String.sub name 0 size)
  else
    false

let active_lease ~now root (id, _) =
  let snapshot = Filename.concat root id in
  let certificate = State_sync.snapshot_certificate_path snapshot in
  try
    let published_at = (Unix.stat certificate).Unix.st_mtime in
    Sync_lease.read ~now ~published_at ~snapshot_id:id snapshot
  with Unix.Unix_error _ -> None

let retain_owned archive root ~retain ~current =
  let snapshots = snapshot_entries root in
  let leased =
    snapshots
    |> List.filter_map (active_lease ~now:(Unix.gettimeofday ()) root)
    |> Sync_lease.retained
  in
  let removed =
    snapshots
    |> retention_plan ~retain ~current
    |> List.filter (fun id -> not (List.mem id leased))
  in
  let failed = remove_snapshots_owned archive removed in
  let staged =
    Sys.readdir root
    |> Array.to_list
    |> List.filter staged_snapshot
  in
  let failed_stages =
    List.filter_map (fun name ->
      let id = String.sub name 0 (String.length name - 5) in
      try
        if Archive.marked_stage archive id then begin
          Archive.remove_stage archive id;
          None
        end else
          Some (name, "state sync stage ownership is unknown")
      with exn -> Some (name, Printexc.to_string exn)) staged
  in
  failed @ failed_stages

let retain data_dir ~retain ~current =
  let root = State_sync.snapshot_root data_dir in
  if not (Sys.file_exists root) then []
  else
    match Archive.run root (fun archive ->
      retain_owned archive root ~retain ~current:(current ())) with
    | Ok errors -> errors
    | Error reason -> [root, reason]

let publisher_count = 2

let publisher_addresses exporter_set =
  exporter_set.C_types.validators
  |> List.map (fun item -> item.C_types.address)
  |> List.sort_uniq String.compare
  |> List.filteri (fun index _ -> index < publisher_count)

let publisher_override = function
  | None | Some "" -> Ok `Default
  | Some "0" -> Ok `Off
  | Some "1" -> Ok `Force
  | Some _ -> Error "state sync publisher override must be 0 or 1"

let exporter_wallet ~force exporter_set wallet =
  match C_types.pubkey_of_addr exporter_set wallet.Octra_core.Crypto.Wallet.address with
  | Some public_key
    when public_key = wallet.pub
         && (force
             || List.mem wallet.address (publisher_addresses exporter_set)) ->
      Ok ()
  | Some public_key when public_key = wallet.pub ->
      Error "state sync publisher is not selected"
  | Some _ -> Error "state sync exporter wallet public key differs"
  | None -> Error "state sync exporter wallet is not configured"

let publisher_current deps ~force expected =
  match deps.exporter_set () with
  | Error _ as error -> error
  | Ok current ->
      begin
        match exporter_wallet ~force current deps.wallet with
        | Error _ as error -> error
        | Ok ()
          when C_config.validator_set_hash current
               <> C_config.validator_set_hash expected ->
            Error "state sync exporter set changed"
        | Ok () -> Ok ()
      end

let checked_draft migration ~checkpoint ~source_dir ~chunk_size =
  let* draft = Manifest.build ~checkpoint ~source_dir ~chunk_size in
  let* () = Verify.migration migration checkpoint draft.manifest source_dir in
  Ok draft

let build_draft migration prepared target =
  Lwt_preemptive.detach (fun () ->
    let* draft = checked_draft migration ~checkpoint:prepared.checkpoint ~source_dir:target ~chunk_size:(16 * 1024 * 1024) in
    let* () = Manifest.check_blob_names draft.manifest in
    Ok draft) ()

let clear_stage archive target =
  Lwt_preemptive.detach
    (fun () ->
      if not (Archive.owns archive target) then
        invalid_arg "state sync target differs from archive";
      match lstat (target ^ ".next") with
      | None -> ()
      | Some _ ->
          if Archive.marked_stage archive (Filename.basename target) then
            Archive.remove_stage archive (Filename.basename target)
          else
            failwith "state sync stage ownership is unknown")
    ()

let clear_incomplete archive root =
  Lwt_preemptive.detach
    (fun () ->
      try
        Sys.readdir root
        |> Array.to_list
        |> List.filter staged_snapshot
        |> List.filter_map (fun name ->
        let id = String.sub name 0 (String.length name - 5) in
        let stage = Archive.path archive id ^ ".next" in
        try
          if Archive.marked_stage archive id
             && lstat (State_sync.snapshot_certificate_path stage) = None then
            Archive.remove_stage archive id;
          None
        with exn -> Some (name, Printexc.to_string exn))
      with exn -> [root, Printexc.to_string exn])
    ()

let stage_bytes target =
  let path = Filename.concat (target ^ ".next") "ledger.dat" in
  try (Unix.LargeFile.stat path).Unix.LargeFile.st_size with
  | Unix.Unix_error _ -> 0L

let monitor_capture deps prepared target capture =
  let completed = capture >|= fun result -> `Completed result in
  let rec loop prior quiet =
    Lwt.pick [
      Lwt.protected completed;
      (deps.sleep 60. >|= fun () -> `Progress);
    ] >>= function
    | `Completed result -> Lwt.return result
    | `Progress ->
        let bytes = stage_bytes target in
        let quiet = if Int64.compare bytes prior > 0 then 0 else quiet + 1 in
        deps.info
          (Printf.sprintf
             "event = sync_capture_progress epoch = %Ld bytes = %Ld quiet_intervals = %d"
             prepared.checkpoint.epoch
             bytes
             quiet);
        if quiet > 0 && quiet mod 10 = 0 then
          deps.warn
            (Printf.sprintf
               "event = sync_capture_no_progress epoch = %Ld bytes = %Ld seconds = %d"
               prepared.checkpoint.epoch
               bytes
               (quiet * 60));
        loop bytes quiet
  in
  Lwt.finalize
    (fun () -> loop 0L 0)
    (fun () ->
      Lwt.try_bind
        (fun () -> Lwt.no_cancel capture)
        (fun _ -> Lwt.return_unit)
        (fun _ -> Lwt.return_unit))

let write_certificate path certificate =
  Lwt_preemptive.detach
    (fun () -> Manifest.write_json path (Manifest.certificate_json certificate))
    ()

let read_certificate deps exporter_set path =
  match deps.config_hash (), deps.trusted_validator_set () with
  | Error reason, _
  | _, Error reason -> Lwt.return_error reason
  | Ok config_hash, Ok validator_set ->
      Lwt_preemptive.detach Manifest.load_certificate path >>= function
      | Error reason -> Lwt.return_error reason
      | Ok certificate
        when not (Manifest.is_reference certificate)
             || certificate.checkpoint.chain_id <> deps.chain_id
             || certificate.checkpoint.config_hash <> config_hash ->
          Lwt.return_error "state sync stored certificate network differs"
      | Ok certificate ->
          Manifest.verify_certificate_lwt ?rules:deps.rules ~validator_set ~exporter_set certificate

let archive_current deps exporter_set =
  read_certificate deps exporter_set (deps.certificate_path ()) >>= function
  | Error _ -> Lwt.return_unit
  | Ok certificate ->
      let snapshot =
        State_sync.snapshot_dir deps.data_dir certificate.manifest.snapshot_id
      in
      begin match lstat snapshot with
      | None -> Lwt.return_unit
      | Some stat when stat.Unix.st_kind = Unix.S_DIR ->
          write_certificate (State_sync.snapshot_certificate_path snapshot) certificate
      | Some _ -> Lwt.fail_with "state sync previous snapshot is not a directory"
      end

let stored_manifest_hash deps exporter_set prepared target =
  let rec read reason = function
    | [] -> Lwt.return_error reason
    | path :: rest ->
        read_certificate deps exporter_set path >>= function
        | Error reason -> read reason rest
        | Ok certificate when certificate.checkpoint_hash <> prepared.checkpoint_hash ->
            read "state sync stored checkpoint differs" rest
        | Ok certificate -> Lwt.return (Result.map (fun _ -> certificate.manifest_hash)
            (Verify.migration_file deps.migration certificate.manifest))
  in
  read "state sync snapshot has no local certificate"
    [State_sync.snapshot_certificate_path target; deps.certificate_path ()]

type prefix = {
  records : (int64 * Consensus_finality_journal.record) list;
  older : int64 -> (C_types.parent_commit, string) result;
}

type received = {cutoff : int64; prefix : (prefix, string) result Lazy.t}

let snapshot_history ~rules ~data_dir certificate =
  let* encoded = Option.to_result ~none:"installed snapshot finality missing" (Manifest.finality certificate) in
  let* anchor = Anchor.decode encoded in
  let final = Anchor.finality anchor in
  let file name = List.find_opt (fun (f : Manifest.file) -> f.path = name) certificate.manifest.files in
  let* entry = Option.to_result ~none:"installed ready file missing" (file Roots.name) in
  let* values = Roots.read (Filename.concat data_dir Roots.name) in
  let bytes = Roots.encode values in
  let* count = Roots.history_length (Some rules) final.epoch_id in
  if List.length values <> count || Int64.of_int (String.length bytes) <> entry.size
     || Digestif.SHA256.(to_hex (digest_string bytes)) <> entry.sha256 then Error "installed ready file differs" else
  let* _ = Roots.verify ?policy:(Octra_core.Rule_graph.table_quorum rules) ~anchor:final values in
  let rec index (tip : C_types.finalize) voters rest =
    let row = Consensus_finality_journal.{finalize = tip; validator_set = voters; bundle = None} in
    (tip.epoch_id, row) :: (match rest, tip.parent_commit with
      | prior :: remaining, Some parent -> index prior parent.validator_set remaining
      | _ -> []) in
  let older = match file Roots.opening_name with
    | None -> (fun _ -> Error "installed opening file missing")
    | Some f -> Roots.saved_parent ~checkpoint:final.epoch_id ~size:f.size ~sha256:f.sha256
        (Filename.concat data_dir Roots.opening_name) in
  Ok {records = index final (Anchor.validator_set anchor) values; older}

let received_history ~rules ~floor ~data_dir certificate =
  let module Floor = Octra_core.History_floor in
  let* prior = Octra_bootstrap.State_sync_client.floor_of_certificate ~rules certificate in
  if Floor.to_string prior <> Floor.to_string floor then Error "snapshot differs from installed floor"
  else snapshot_history ~rules ~data_dir certificate

let received_row ?received read epoch : Consensus_finality_journal.read_result =
  match read epoch, received with
  | Consensus_finality_journal.Missing, Some history when epoch <= history.cutoff ->
    (match Lazy.force history.prefix with
     | Error reason -> Invalid reason
     | Ok prefix -> match List.assoc_opt epoch prefix.records with Some row -> Valid row | None -> Missing)
  | status, _ -> status

let opening_parent ?received ?(later = lazy None) ~head ~read ~saved epoch =
  let retired tip = epoch <= Int64.sub tip Consensus_finality_journal.history_limit in
  match received_row ?received read epoch, received with
  | Consensus_finality_journal.Valid record, _ ->
    Option.to_result ~none:"snapshot opening parent missing" record.finalize.parent_commit
  | Missing, Some history when epoch <= history.cutoff ->
    let* prefix = Lazy.force history.prefix in prefix.older epoch
  | Missing, _ when retired head || Option.fold ~none:false ~some:retired (Lazy.force later) -> saved epoch
  | Missing, _ -> Error "snapshot opening record missing"
  | Invalid reason, _ -> Error reason

let parent_reader ?received ~rules ~data_dir ~head ~plan:(plan : Octra_core.Rule_graph.activation) ~read previous =
  let missing _ = Error "snapshot opening record missing" in
  let kept child = Parent_rows.find ~finality_dir:(Filename.concat data_dir "finality") ~child in
  let later = lazy (Option.bind (Head.load data_dir) (fun h ->
    let at = Int64.of_int h.Head.epoch_id in
    if at <= head then None else match read at with
    | Consensus_finality_journal.Valid row when row.finalize.epoch_id = at
      && row.finalize.header.txid_hi = h.txid_hi
      && Checkpoint.raw_to_hex row.finalize.header.proposed_state_root = h.state_root -> Some at
    | _ -> None)) in
  let resolve saved = opening_parent ?received ~later ~head ~read ~saved in
  if Roots.opening_count plan head = 0L
  then Lwt.return (resolve missing) else previous () >|= function
  | Ok (prior : Manifest.certificate) when prior.checkpoint.epoch < head ->
    let root = State_sync.snapshot_dir data_dir prior.manifest.snapshot_id in
    let published = lazy (snapshot_history ~rules ~data_dir:root prior) in
    resolve (fun epoch ->
      if epoch > prior.checkpoint.epoch then kept epoch else
      let* prefix = Lazy.force published in
      match List.assoc_opt epoch prefix.records with
      | Some row -> Option.to_result ~none:"snapshot opening parent missing" row.finalize.parent_commit
      | None -> prefix.older epoch)
  | _ -> resolve kept

let publish_owned ?received archive deps ~force exporter_set prepared =
  let target = Archive.path archive prepared.checkpoint_hash in
  let stage = target ^ ".next" in
  deps.info
    (Printf.sprintf
       "event = sync_capture_start epoch = %Ld checkpoint = %s"
       prepared.checkpoint.epoch
       prepared.checkpoint_hash);
  Lwt.catch
    (fun () ->
      let existing source phase =
        let directory = match lstat source with
          | Some stat -> stat.Unix.st_kind = Unix.S_DIR
          | None -> false in
        if not directory then Lwt.return_error "state sync snapshot is not a directory"
        else
        stored_manifest_hash deps exporter_set prepared source >>= function
        | Error reason -> Lwt.return_error reason
        | Ok expected_hash ->
            build_draft deps.migration prepared source >|= function
            | Error reason -> Error reason
            | Ok draft when draft.manifest_hash <> expected_hash ->
                Error "state sync snapshot differs from local certificate"
            | Ok draft ->
                begin
                  match Manifest.validate_reference_body draft.manifest with
                  | Error reason -> Error reason
                  | Ok () ->
                      Ok
                        (draft,
                         draft.manifest.file_count,
                         draft.manifest.total_size,
                         phase)
                end
      in
      let fresh () =
        clear_stage archive target >>= fun () ->
        let profile = Option.bind deps.rules (fun graph ->
          Option.bind (Octra_core.Rule_graph.validator_quorum_activation graph) (fun plan ->
            if not (Octra_core.Rule_graph.has_table graph) || prepared.head.epoch_id < plan.activation_epoch then None
            else Some (graph, plan))) in
        (match profile with
         | None -> Lwt.return_none
         | Some (graph, plan) ->
           parent_reader ?received ~rules:graph ~data_dir:deps.data_dir ~head:prepared.checkpoint.epoch ~plan ~read:deps.read_root
             (fun () -> read_certificate deps exporter_set (deps.certificate_path ())) >|= fun read ->
           Some (graph, plan, prepared.anchor, read))
        >>= fun opening ->
        monitor_capture
          deps
          prepared
          target
          (Capture.stage_owned ?opening ?migration:(Option.map (fun root -> deps.chain_id, root) deps.migration) archive
             ~format:(Capture.format ~chain_id:prepared.checkpoint.chain_id
               ~epoch:prepared.head.epoch_id)
             Capture.{
               data_dir = deps.data_dir;
               head = prepared.head;
               store = deps.store;
               roots = prepared.roots;
             }
             ~target) >>= function
        | Error reason -> Lwt.return_error reason
        | Ok report ->
            build_draft deps.migration prepared stage >|= function
          | Error reason -> Error reason
          | Ok draft -> Ok (draft, report.files, report.bytes, `Staged)
      in
      let capture () =
        if Sys.file_exists target then existing target `Published
        else if Archive.marked_stage archive prepared.checkpoint_hash
                && Sys.file_exists (State_sync.snapshot_certificate_path stage) then
          existing stage `Staged
        else fresh ()
      in
      capture () >>= function
      | Error reason -> Lwt.return_error reason
      | Ok (draft, files, bytes, phase) ->
          begin
            match Manifest.validate_reference_body draft.manifest with
            | Error reason -> Lwt.return_error reason
            | Ok () ->
              begin
                match publisher_current deps ~force exporter_set with
                | Error reason -> Lwt.return_error reason
                | Ok () ->
                    begin
                      match Manifest.make_exporter_signature
                        ~wallet:deps.wallet
                        draft.manifest with
                      | Error reason -> Lwt.return_error reason
                      | Ok exporter_signature ->
                          Lwt_preemptive.detach Anchor.encode prepared.anchor
                          >>= fun encoded ->
                          let certificate = Manifest.{
                            checkpoint = prepared.checkpoint;
                            checkpoint_hash = prepared.checkpoint_hash;
                            authority = Finalized encoded;
                            manifest = draft.manifest;
                            manifest_hash = draft.manifest_hash;
                            exporter_signatures = [exporter_signature];
                          } in
                          begin
                            Manifest.verify_certificate_lwt ?rules:deps.rules
                              ~validator_set:prepared.trusted_validator_set
                              ~exporter_set
                              certificate >>= function
                            | Error reason -> Lwt.return_error reason
                            | Ok verified ->
                                let source = match phase with
                                  | `Staged -> stage
                                  | `Published -> target in
                                archive_current deps exporter_set >>= fun () ->
                                write_certificate
                                  (State_sync.snapshot_certificate_path source)
                                  verified >>= fun () ->
                                Lwt_preemptive.detach (fun () ->
                                  match phase with
                                  | `Published -> Archive.finish_publish archive prepared.checkpoint_hash
                                  | `Staged -> Archive.publish_stage archive prepared.checkpoint_hash)
                                  () >>= fun () ->
                                write_certificate
                                  (deps.certificate_path ())
                                  verified >>= fun () ->
                                Lwt.catch (fun () -> Lwt_preemptive.detach (fun () ->
                                  Sync_chain.prune_local deps.data_dir
                                    ~through_epoch:verified.checkpoint.epoch) ())
                                  (fun exn -> deps.warn (Printf.sprintf
                                    "event = relief_proof_cleanup_failed reason = %s"
                                    (Printexc.to_string exn)); Lwt.return_unit) >>= fun () ->
                                deps.info
                                  (Printf.sprintf
                                     "event = sync_published epoch = %Ld checkpoint = %s files = %d bytes = %Ld"
                                     verified.checkpoint.epoch
                                     verified.checkpoint_hash
                                     files
                                     bytes);
                                Lwt.return_ok verified.checkpoint.epoch
                          end
                    end
              end
          end)
    (fun exn -> Lwt.return_error (Printexc.to_string exn))

let publish ?received deps ~force exporter_set prepared =
  let root = State_sync.snapshot_root deps.data_dir in
  Archive.run_lwt root (fun archive ->
    let clean () =
      clear_incomplete archive root >|= List.iter (fun (snapshot, reason) ->
        deps.warn
          (Printf.sprintf
             "event = sync_cleanup_failed snapshot = %s reason = %s"
             snapshot reason))
    in
    clean () >>= fun () ->
    Lwt.finalize
      (fun () -> publish_owned ?received archive deps ~force exporter_set prepared)
      clean)

let load_published deps exporter_set =
  let path = deps.certificate_path () in
  Lwt_preemptive.detach Manifest.load_certificate path >>= fun loaded ->
    match deps.config_hash (),
      deps.trusted_validator_set (),
      loaded with
    | Ok expected_config, Ok validator_set, Ok certificate
      when Manifest.is_reference certificate
           && certificate.checkpoint.chain_id = deps.chain_id
           && certificate.checkpoint.config_hash = expected_config
           && Manifest.fresh
                ~now:(Int64.of_float (deps.now ()))
                certificate ->
        begin
          Manifest.verify_certificate_lwt ?rules:deps.rules
            ~validator_set
            ~exporter_set
            certificate >>= function
          | Error _ -> Lwt.return_none
          | Ok _ ->
              let target =
                State_sync.snapshot_dir
                  deps.data_dir
                  certificate.manifest.snapshot_id
              in
              let started = deps.now () in
              deps.info
                (Printf.sprintf
                   "event = sync_snapshot_check status = started epoch = %Ld snapshot = %s"
                   certificate.checkpoint.epoch
                   certificate.manifest.snapshot_id);
              Lwt_preemptive.detach
                (fun () ->
                  try
                    let* _ = Verify.migration_file deps.migration certificate.manifest in
                    if not (Sys.file_exists target) then
                      Error "state sync snapshot directory is missing"
                    else
                      match
                        checked_draft deps.migration
                          ~checkpoint:certificate.checkpoint
                          ~source_dir:target
                          ~chunk_size:certificate.manifest.chunk_size
                      with
                      | Error reason -> Error reason
                      | Ok draft
                        when draft.manifest_hash = certificate.manifest_hash ->
                          Ok certificate.checkpoint.epoch
                      | Ok _ -> Error "state sync snapshot manifest hash differs"
                  with exn -> Error (Printexc.to_string exn))
                () >>= fun checked ->
              let elapsed = max 0. (deps.now () -. started) in
              begin
                match checked with
                | Ok epoch ->
                    deps.info
                      (Printf.sprintf
                         "event = sync_snapshot_check status = complete epoch = %Ld elapsed_seconds = %.1f"
                         epoch
                         elapsed);
                    Lwt.return_some epoch
                | Error reason ->
                    deps.warn
                      (Printf.sprintf
                         "event = sync_snapshot_check status = failed epoch = %Ld elapsed_seconds = %.1f reason = %s"
                         certificate.checkpoint.epoch
                         elapsed
                         reason);
                    Lwt.return_none
              end
        end
    | _ -> Lwt.return_none

let read_prepared ?received deps epoch =
  let policy = Option.bind deps.rules Octra_core.Rule_graph.table_quorum in
  match deps.config_hash (), deps.trusted_validator_set () with
  | Error reason, _
  | _, Error reason -> Lwt.return_error reason
  | Ok config_hash, Ok trusted_validator_set ->
      Lwt_preemptive.detach (fun () -> deps.read_finality epoch) () >>= function
      | Consensus_finality_journal.Missing ->
          Lwt.return_error "state sync finality record is missing"
      | Consensus_finality_journal.Invalid reason ->
          Lwt.return_error ("state sync finality record is invalid: " ^ reason)
      | Consensus_finality_journal.Valid record ->
          begin
            match deps.head () with
            | None -> Lwt.return_error "state sync HEAD is missing"
            | Some head when Int64.of_int head.Head.epoch_id < epoch ->
                Lwt.return_error "state sync target is ahead of HEAD"
            | Some _ ->
                epoch_head
                  ~store:deps.store
                  ~chaindata:deps.chaindata
                  epoch
                  record >>= function
                | Error reason -> Lwt.return_error reason
                | Ok head ->
                    let validator_set = record.validator_set in
                    Chain.build ?policy
                      Chain.{
                        data_dir = deps.data_dir;
                        chain_id = deps.chain_id;
                        store = deps.store;
                        chaindata = deps.chaindata;
                        read_finality = deps.read_finality;
                        certificate_path = deps.certificate_path;
                      }
                      ~head_epoch:epoch
                      trusted_validator_set
                      validator_set >>= function
                    | Error reason -> Lwt.return_error reason
                    | Ok steps ->
                        begin
                          prepare ?policy
                              ~chain_id:deps.chain_id
                              ~config_hash
                              ~trusted_validator_set
                              ~validator_set
                              ~steps
                              ~head
                              record >>= function
                          | Error _ as error -> Lwt.return error
                          | Ok prepared ->
                              let rec collect current left acc =
                                if left = 0
                                   || Int64.compare current.C_types.epoch_id 0L = 0 then
                                  Lwt.return_ok (List.rev acc)
                                else
                                  let prior = Int64.pred current.epoch_id in
                                  Lwt_preemptive.detach
                                    (fun () -> received_row ?received deps.read_root prior)
                                    () >>= function
                                  | Consensus_finality_journal.Missing ->
                                      Lwt.return_error
                                        "ready root finality is missing"
                                  | Consensus_finality_journal.Invalid reason ->
                                      Lwt.return_error
                                        ("ready root finality is invalid: " ^ reason)
                                  | Consensus_finality_journal.Valid item ->
                                      Lwt_preemptive.detach (fun () ->
                                        let* next =
                                          Roots.bind ?policy
                                            ~current
                                            ~validator_set:item.validator_set
                                            item.finalize in
                                        let* _ = Roots.verify ?policy ~anchor:current [next] in
                                        Ok next) () >>= function
                                      | Error _ as error -> Lwt.return error
                                      | Ok next ->
                                          collect next (left - 1) (next :: acc)
                              in
                              let final = Anchor.finality prepared.anchor in
                              Lwt_result.bind (Lwt.return (Roots.history_length deps.rules final.epoch_id))
                                (fun count -> collect final count []) >>= function
                              | Error _ as error -> Lwt.return error
                              | Ok roots -> Lwt.return_ok { prepared with roots }
                        end
          end

let table_epochs = function
  | None -> []
  | Some graph -> List.map (fun (height, _) -> Int64.of_int height) (Octra_core.Rule_graph.table_changes graph)

let can_serve epoch height =
  match State_sync_http.snapshot_epoch_state ~current_epoch:epoch ~snapshot_epoch:height with
  | `Ready _ -> true
  | `Old_epoch _ -> false

let capture_epochs ?(changes = []) ~target head =
  match Option.map (fun h -> Int64.of_int h.Head.epoch_id) head with
  | Some latest when latest > target && not (List.mem target changes) ->
      let first = List.fold_left (fun next height ->
        if height > target && height < next && can_serve latest height then height else next) latest changes in
      [first; target]
  | _ -> [target]

let installed_history deps exporter_set =
  match deps.rules with
    | Some rules when Octra_core.Rule_graph.has_table rules ->
      (match Store.history_floor deps.chaindata, Octra_core.Rule_graph.validator_quorum_activation rules with
       | Error reason, _ -> Lwt.return_error reason
       | Ok (Some floor), Some plan when Octra_core.History_floor.epoch floor >= plan.activation_epoch ->
         read_certificate deps exporter_set (State_sync.anchor_path deps.data_dir) >|= fun result ->
         let prefix = lazy (Result.bind result (received_history ~rules ~floor ~data_dir:deps.data_dir)) in
         Ok (Some {cutoff = Int64.of_int (Octra_core.History_floor.epoch floor); prefix})
       | _ -> Lwt.return_ok None)
    | _ -> Lwt.return_ok None

let capture deps ~force exporter_set target =
  let rec loop received last = function
    | [] ->
        Lwt.return_error
          (Option.value ~default:"state sync HEAD is missing" last)
    | epoch :: rest ->
        read_prepared ?received deps epoch >>= function
        | Ok prepared -> publish ?received deps ~force exporter_set prepared
        | Error reason -> loop received (Some reason) rest
  in
  Lwt_result.bind (installed_history deps exporter_set) (fun received ->
    loop received None (capture_epochs ~changes:(table_epochs deps.rules) ~target (deps.head ())))

let rec perform deps ~force exporter_set state effects =
  match effects with
  | [] -> Lwt.return state
  | Cycle.Capture epoch :: rest ->
      let started = deps.now () in
      capture deps ~force exporter_set epoch >>= fun result ->
      let elapsed = max 0. (deps.now () -. started) in
      let outcome =
        match result with
        | Ok published_epoch ->
            deps.info
              (Printf.sprintf
                 "event = sync_capture_complete target_epoch = %Ld published_epoch = %Ld elapsed_seconds = %.1f"
                 epoch
                 published_epoch
                 elapsed);
            Cycle.Published published_epoch
        | Error reason ->
            deps.warn
              (Printf.sprintf
                 "event = sync_capture_failed epoch = %Ld elapsed_seconds = %.1f reason = %s"
                 epoch
                 elapsed
                 reason);
            Cycle.Failed
      in
      begin
        match Cycle.step Cycle.default state (Cycle.Completed { epoch; outcome }) with
        | Error reason ->
            deps.warn ("event = sync_cycle_failed reason = " ^ reason);
            Lwt.return state
        | Ok (next, completed) ->
            perform deps ~force exporter_set next (rest @ completed)
      end
  | Cycle.Retain count :: rest ->
      begin
        match Cycle.published state with
        | None -> perform deps ~force exporter_set state rest
        | Some _ ->
            Lwt.catch
              (fun () ->
                let path = deps.certificate_path () in
                read_certificate deps exporter_set path >>= function
                | Error reason -> Lwt.fail_with reason
                | Ok verified ->
                    let current () =
                      match Manifest.load_certificate path with
                      | Ok certificate when certificate = verified ->
                          certificate.manifest.snapshot_id
                      | Ok _ -> failwith "state sync certificate changed before retention"
                      | Error reason -> failwith reason
                    in
                    Lwt_preemptive.detach
                      (fun () -> retain deps.data_dir ~retain:count ~current)
                      () >|= List.iter (fun (snapshot, reason) ->
                        deps.warn
                          (Printf.sprintf
                             "event = sync_retention_failed snapshot = %s reason = %s"
                             snapshot
                             reason)))
              (fun exn ->
                deps.warn
                  ("event = sync_retention_failed reason = "
                   ^ Printexc.to_string exn);
                Lwt.return_unit) >>= fun () ->
            perform deps ~force exporter_set state rest
      end

let cycle_event ~rules ~chain_id ~epoch =
  let module G = Octra_core.Rule_graph in
  if Option.fold ~none:false ~some:(fun graph -> G.chain_id graph <> chain_id) rules then
    invalid_arg "snapshot rule chain differs";
  let changes = table_epochs rules in
  let starts = List.rev_append changes (List.map Int64.of_int (Consensus_profile.epochs chain_id)) in
  let minimum =
    starts
    |> List.fold_left (fun prior activation ->
      if Int64.compare activation epoch <= 0 then Int64.max prior activation
      else prior) 0L
  in
  if minimum = 0L then Cycle.Finalized epoch
  else if List.mem minimum changes && can_serve epoch minimum then Cycle.Table_changed { epoch; height = minimum }
  else Cycle.Finalized_after { epoch; minimum }

let run_loop deps ~force exporter_set initial =
  let rec loop state =
    match publisher_current deps ~force exporter_set with
    | Error reason ->
        deps.info ("event = sync_cycle_role_changed reason = " ^ reason);
        Lwt.return_unit
    | Ok () ->
        Lwt.catch
          (fun () ->
            match deps.head () with
            | None -> Lwt.return state
            | Some head ->
                begin
                  match Cycle.step
                    Cycle.default
                    state
                    (cycle_event
                       ~rules:deps.rules
                       ~chain_id:deps.chain_id
                       ~epoch:(Int64.of_int head.Head.epoch_id)) with
                  | Error reason ->
                      deps.warn ("event = sync_cycle_failed reason = " ^ reason);
                      Lwt.return state
                  | Ok (next, effects) ->
                      perform deps ~force exporter_set next effects
                end)
          (fun exn ->
            deps.warn
              ("event = sync_loop_failed reason = " ^ Printexc.to_string exn);
            Lwt.return state) >>= fun next ->
        deps.sleep 15. >>= fun () ->
        loop next
  in
  loop initial

let role_retry_seconds = 60.

let rec run deps =
  let retry log event reason =
    log
      (Printf.sprintf
         "event = %s reason = %s retry_seconds = %.0f"
         event
         reason
         role_retry_seconds);
    deps.sleep role_retry_seconds >>= fun () -> run deps
  in
  match publisher_override (Sys.getenv_opt "OCTRA_STATE_SYNC_FORCE_PUBLISH") with
  | Error reason ->
      retry deps.warn "sync_disabled" reason
  | Ok `Off ->
      retry deps.info "sync_cycle_dormant" "snapshot publication turned off by operator"
  | Ok configured_force ->
      let force = deps.force_publish || configured_force = `Force in
      begin
        match deps.exporter_set () with
        | Error reason ->
            retry deps.warn "sync_disabled" reason
        | Ok exporter_set ->
            begin
              match exporter_wallet ~force exporter_set deps.wallet with
              | Error reason ->
                  let selected =
                    publisher_addresses exporter_set
                    |> String.concat ","
                  in
                  retry
                    deps.info
                    "sync_cycle_dormant"
                    (Printf.sprintf
                       "%s wallet = %s selected = %s forced = %b"
                       reason
                       deps.wallet.address
                       selected
                       force)
              | Ok () ->
                  deps.info
                    (Printf.sprintf
                       "event = sync_cycle_check wallet = %s forced = %b"
                       deps.wallet.address
                       force);
                  load_published deps exporter_set >>= fun published ->
                  deps.info
                    (Printf.sprintf
                       "event = sync_cycle_started published = %s interval_epochs = %Ld retain = %d forced = %b"
                       (Option.fold
                          ~none:"none"
                          ~some:Int64.to_string
                          published)
                       (Cycle.interval Cycle.default)
                       (Cycle.retention Cycle.default)
                       force);
                  run_loop deps ~force exporter_set (Cycle.init ~published)
                  >>= fun () ->
                  run deps
            end
      end