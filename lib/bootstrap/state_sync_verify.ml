(* SPDX-License-Identifier: BSD-3-Clause *)
(* Copyright (c) 2023-2026 Octra Labs <dev@octra.org> *)

module Checkpoint = State_sync_checkpoint
module Manifest = State_sync_manifest
module Anchor = Sync_anchor
module Roots = Root_win
module C_types = Octra_consensus.C_types
module Eic = Octra_core.Epoch_index_commitment
module Epochlog = Octra_core.Epochlog
module Finality = Octra_consensus.Finality_log
module Head = Octra_core.Head_manifest
module Store = Octra_core.Store_chaindata

open Lwt.Infix

let fail reason =
  Lwt.return_error reason

let migration_file root (manifest : Manifest.body) =
  let path = Octra_core.Pvac_migration_check.state_relative_path in
  let file = List.find_opt (fun (f : Manifest.file) -> f.path = path) manifest.files in
  match root, file with
  | Some _, None -> Error "snapshot migration accept state is missing"
  | None, Some _ -> Error "unexpected migration accept state"
  | Some expected, Some entry -> Ok (Some (expected, entry))
  | None, None -> Ok None

let migration root (checkpoint : Checkpoint.body) manifest data_dir =
  let module M = Octra_core.Pvac_migration_check in
  let ( let* ) = Result.bind in
  let* assigned = migration_file root manifest in
  match assigned with
  | None ->
    (match Unix.lstat (M.state_path data_dir) with
     | _ -> Error "unexpected migration accept state"
     | exception Unix.Unix_error (Unix.ENOENT, _, _) -> Ok ()
     | exception exn -> Error (Printexc.to_string exn))
  | Some (expected_root, entry) ->
    let* checks, body = M.read_state ~chain_id:checkpoint.chain_id ~expected_root ~data_dir in
    if entry.size <> Int64.of_int (String.length body) || entry.sha256 <> Digestif.SHA256.(digest_string body |> to_hex)
    then Error "snapshot migration record bytes differ"
    else if checkpoint.epoch < 0L || checkpoint.epoch > Int64.of_int max_int
    then Error "migration floor epoch exceeds platform limit"
    else M.bind_floor checks ~config_hash:checkpoint.config_hash ~floor_config_hash:checkpoint.config_hash
      ~floor_epoch:(Int64.to_int checkpoint.epoch)

type history = {ready : (int * string) list; opening : (int * string) option}

let checkpoint_history ?rules ?floor certificate data_dir =
  let ( let* ) = Result.bind in
  let* encoded = Option.to_result ~none:"ready root finality is missing"
    (Manifest.finality certificate) in
  let* anchor = Anchor.decode encoded in
  let final = Anchor.finality anchor in
  let epoch = final.C_types.epoch_id in
  if epoch < 0L || epoch <> certificate.Manifest.checkpoint.epoch then
    Error "ready root checkpoint epoch differs"
  else
    let parent = C_types.{
      certificate = certificate_of_finalize final;
      validator_set = Anchor.validator_set anchor;
    } in
    let matches floor =
      let module Parent = Octra_consensus.C_parent_commit in
      Parent.encode parent = Parent.encode (Octra_core.History_floor.parent_commit floor)
    in
    if not (Option.fold ~none:true ~some:matches floor) then
      Error "finality anchor differs from history floor"
    else
      let* values = Roots.read (Filename.concat data_dir Roots.name) in
      let* count = Roots.history_length rules epoch in
      if List.length values <> count then Error "ready root window length differs"
      else
        let* policy = Octra_core.Rule_graph.quorum_at ?rules ~chain_id:final.chain_id epoch in
        let* roots = Roots.verify ?policy ~anchor:final values in
        match rules, Option.bind rules Octra_core.Rule_graph.validator_quorum_activation with
        | Some graph, Some plan when Option.is_some policy && epoch >= Int64.of_int plan.activation_epoch ->
          let* root = Roots.check_opening ~rules:graph ~plan ~anchor ~values data_dir in
          Ok {ready = roots; opening = Some (plan.anchor_epoch, root)}
        | _ -> Ok {ready = roots; opening = None}

let checkpoint_roots ?rules ?floor certificate data_dir =
  Result.map (fun history -> history.ready) (checkpoint_history ?rules ?floor certificate data_dir)

let startup_history ~rules ~data_dir ~floor =
  let ( let* ) = Result.bind in
  let present path =
    match Unix.lstat path with
    | stat when stat.Unix.st_kind = Unix.S_REG -> Ok true
    | _ -> Error "snapshot input is not a regular file"
    | exception Unix.Unix_error (Unix.ENOENT, _, _) -> Ok false
    | exception exn -> Error (Printexc.to_string exn)
  in
  let path = State_sync.anchor_path data_dir in
  let* roots = present (Filename.concat data_dir Roots.name) in
  let* anchor = present path in
  let empty () = match floor, Option.bind rules Octra_core.Rule_graph.validator_quorum_activation with
    | Some floor, Some plan when Option.fold ~none:false ~some:Octra_core.Rule_graph.has_table rules
      && Octra_core.History_floor.epoch floor >= plan.activation_epoch -> Error "snapshot opening evidence is missing"
    | _ -> Ok {ready = []; opening = None} in
  match roots, anchor with
  | false, false -> empty ()
  | true, false -> Error "ready root finality is missing"
  | _, true ->
      let* certificate = Manifest.load_certificate path in
      if not roots && not (Manifest.is_reference certificate) then empty ()
      else
        let* floor = Option.to_result ~none:"history floor is missing" floor in
        checkpoint_history ?rules ~floor certificate data_dir

let startup_roots ~rules ~data_dir ~floor =
  Result.map (fun history -> history.ready) (startup_history ~rules ~data_dir ~floor)

let check_marker ~epoch = function
  | None -> Error "execution profile marker is missing"
  | Some raw ->
      Result.bind (Octra_core.Epoch_exec.execution_marker_of_string raw) (fun marker ->
        if marker.epoch = epoch then Ok ()
        else Error "execution profile epoch differs")

let verify_execution ?rules ?execution_profile ~chain_id ~epoch store =
  let module E = Octra_core.Epoch_exec in
  let module G = Octra_core.Rule_graph in
  let ( let* ) = Result.bind in
  let mode =
    let* table = G.table_at ?rules ~chain_id (Int64.of_int epoch) in
    match table with
    | Some graph -> G.seatless graph ~epoch |> Result.map_error G.fault_message |> Result.map (fun mode -> mode, true)
    | None -> Ok (G.seatless_at ~chain_id ~epoch, Option.is_some execution_profile) in
  match mode with
  | Error reason -> fail reason
  | Ok (mode, configured) ->
    let expected = Option.bind execution_profile (fun profile -> profile ~chain_id ~epoch) in
    match mode, expected with
    | G.Active, None when configured -> fail "restored execution profile is not configured"
    | G.Active, None ->
      Octra_core.Store_irmin.get_meta store E.execution_meta_key >>= fun marker ->
      begin match check_marker ~epoch marker with
      | Error reason -> fail reason
      | Ok () ->
        Octra_core.Store_irmin.get_meta store "last_epoch" >>= fun last ->
        Octra_core.Store_irmin.get_meta store "current_epoch" >|= fun current ->
        E.check_execution_epochs ~epoch ~last ~current
      end
    | _ -> E.check_execution_state ~profile:(fun ~chain_id:_ ~epoch:_ -> expected) ~chain_id ~epoch store

let verify_keys store data_dir =
  let module J = State_sync_journal in
  Octra_core.Store_irmin.registered_pvac_hashes store >>= function
  | [] -> Lwt.return_ok ()
  | hashes ->
    let buffer = Bytes.create 65536 in
    let rec check = function
      | [] -> Lwt.return_ok ()
      | hash :: _ when not (Manifest.is_lower_hex_64 hash) -> fail "restored PVAC key reference is invalid"
      | hash :: rest ->
        match J.with_local data_dir ("pvac/blobs/" ^ hash ^ ".pk") (J.hash_channel buffer) with
        | Error _ -> fail "restored PVAC key is unavailable"
        | Ok found when found <> hash -> fail "restored PVAC key hash differs"
        | Ok _ -> Lwt.pause () >>= fun () -> check rest in
    check hashes

let restored_prices rules checkpoint head ~stamp =
  let module G = Octra_core.Rule_graph in
  let ( let* ) = Result.bind in
  let* table = G.table_at ?rules ~chain_id:checkpoint.Checkpoint.chain_id checkpoint.epoch in
  match table with
  | Some graph when G.table_started graph ~epoch:checkpoint.epoch ->
    let* mode = G.epoch_time graph ~epoch:(Int64.to_int checkpoint.epoch) |> Result.map_error G.fault_message in
    let priced = Option.is_some (G.prices_at graph ~epoch:(Int64.to_int checkpoint.epoch)) in
    if (mode = G.Active || priced) && head.Head.ts <> stamp then Error "restored HEAD time differs from finality"
    else Ok (if priced then Some (graph, stamp) else None)
  | _ -> Ok None

let verify_prices prices checkpoint store =
  let module S = Octra_core.Store_irmin in
  let ( let* ) = Lwt_result.bind in
  match prices with
  | None -> Lwt.return_ok ()
  | Some (graph, stamp) ->
    let* view = S.capture_read_snapshot store in
    if view.epoch_id <> checkpoint.Checkpoint.epoch || view.state_root <> checkpoint.ledger_state_root then
      fail "restored price ledger differs from checkpoint"
    else
      Octra_core.Fee_state.check_saved graph ~epoch:(Int64.to_int view.epoch_id) ~stamp
        ~read:(fun name -> S.Store.Tree.find view.tree ["meta"; name])

let verify_irmin ?rules ?execution_profile ?prices checkpoint data_dir =
  let path = Filename.concat data_dir "irmin_store" in
  Lwt.catch
    (fun () ->
      Octra_core.Store_irmin.open_store ~readonly:true path >>= fun store ->
      Lwt.finalize
        (fun () ->
          Octra_core.Store_irmin.get_head_hash store >>= function
          | Some root when root = checkpoint.Checkpoint.ledger_state_root ->
              if checkpoint.epoch > Int64.of_int max_int then
                fail "restored epoch exceeds platform limit"
              else
                let epoch = Int64.to_int checkpoint.epoch in
                let chain_id = checkpoint.chain_id in
                verify_execution ?rules ?execution_profile ~chain_id ~epoch store
                >>= (function
                  | Error _ as error -> Lwt.return error
                  | Ok () ->
                    let ( let* ) = Lwt_result.bind in
                    let* () = verify_prices prices checkpoint store in
                    verify_keys store data_dir >|= Result.map (fun () -> root))
          | Some _ -> fail "restored Irmin root does not match checkpoint"
          | None -> fail "restored Irmin store has no head")
        (fun () -> Octra_core.Store_irmin.close store))
    (fun exn -> fail ("restored Irmin verification failed: " ^ Printexc.to_string exn))

let restored_floor ?rules checkpoint data_dir =
  try
    let store =
      Octra_core.Store_chaindata.open_chaindata ?rules
        ~readonly:true
        (Filename.concat data_dir "chaindata")
    in
    Fun.protect
      ~finally:(fun () -> Octra_core.Store_chaindata.close store)
      (fun () ->
        match Octra_core.Store_chaindata.history_floor store with
        | Error reason -> Error ("restored history floor is invalid: " ^ reason)
        | Ok None -> Error "restored history floor is missing"
        | Ok (Some floor) ->
            let module Floor = Octra_core.History_floor in
            let fields_match =
              Floor.chain_id floor = checkpoint.Checkpoint.chain_id
              && Int64.of_int (Floor.epoch floor) = checkpoint.epoch
              && Floor.state_root floor = checkpoint.state_root
              && Floor.ledger_state_root floor = checkpoint.ledger_state_root
              && Floor.txid_hi floor = checkpoint.txid_hi
              && Floor.config_hash floor = checkpoint.config_hash
              && Floor.validator_set_hash floor = checkpoint.validator_set_hash
              && Some (Floor.epoch_index_hash floor) = checkpoint.epoch_index_hash
              && Some (Floor.epoch_index_root floor) = checkpoint.epoch_index_root
            in
            if not fields_match then
              Error "restored history floor differs from checkpoint"
            else
              Octra_core.Store_chaindata.validate_history_floor store floor |> Result.map (fun () -> floor))
  with exn ->
    Error ("restored chaindata verification failed: " ^ Printexc.to_string exn)

let verify ?rules ?execution_profile checkpoint data_dir =
  match Checkpoint.validate checkpoint with
  | Error reason -> fail reason
  | Ok () ->
      match Octra_core.Head_manifest.load_result data_dir with
      | Octra_core.Head_manifest.Missing -> fail "restored HEAD.json is missing"
      | Octra_core.Head_manifest.Corrupt reason ->
          fail ("restored HEAD.json is corrupt: " ^ reason)
      | Octra_core.Head_manifest.Present head
        when not (Checkpoint.matches_head checkpoint head) ->
          fail "restored HEAD.json does not match checkpoint"
      | Octra_core.Head_manifest.Present head ->
          let ( let* ) = Lwt_result.bind in
          let* floor = Lwt.return (restored_floor ?rules checkpoint data_dir) in
          let stamp = (Octra_core.History_floor.parent_commit floor).certificate.header.ts in
          let* prices = Lwt.return (restored_prices rules checkpoint head ~stamp) in
          verify_irmin ?rules ?execution_profile ?prices checkpoint data_dir >|= Result.map (fun _ -> ())

type anchor = {
  header : Epochlog.epoch_header;
  index_hash : string;
  index_root : string;
}

let historical_epoch_limit = 500_000

let txid_hi header =
  if header.Epochlog.tx_count < 0 then Error "historical epoch has negative transaction count"
  else if Int64.compare header.start_txid 0L < 0 then
    Error "historical epoch has negative start transaction id"
  else if header.tx_count = 0 then
    if header.start_txid = 0L then Error "historical epoch has invalid transaction range"
    else Ok (Int64.pred header.start_txid)
  else
    let offset = Int64.of_int (header.tx_count - 1) in
    if Int64.compare header.start_txid (Int64.sub Int64.max_int offset) > 0 then
      Error "historical epoch transaction range overflows"
    else
      Ok (Int64.add header.start_txid offset)

let verify_historical_anchor checkpoint header finality status =
  let epoch = Int64.to_int checkpoint.Checkpoint.epoch in
  if header.Epochlog.id <> epoch then Error "historical epoch id mismatch"
  else if header.state_root <> checkpoint.state_root then
    Error "historical epoch state root mismatch"
  else if finality.Finality.height <> epoch then Error "historical finality height mismatch"
  else if finality.state_root <> checkpoint.state_root then
    Error "historical finality state root mismatch"
  else if finality.creator_addr <> header.proposer.creator_addr
       || finality.round <> header.proposer.commit_round then
    Error "historical finality proposer mismatch"
  else
    match txid_hi header with
    | Error _ as error -> error
    | Ok high when high <> checkpoint.txid_hi || finality.txid_hi <> high ->
        Error "historical transaction high-water mismatch"
    | Ok _ when not status.Store.eic_ok ->
        Error ("historical epoch index is invalid: "
          ^ String.concat "; " status.eic_errors)
    | Ok _ ->
        match status.eic_actual_hash, status.eic_actual_root,
          checkpoint.epoch_index_hash, checkpoint.epoch_index_root with
        | Some hash, Some root, Some expected_hash, Some expected_root
          when hash = expected_hash && root = expected_root ->
            let state_root =
              Eic.folded_state_root
                ~ledger_state_root:checkpoint.ledger_state_root
                ~epoch_index_root:root
            in
            if state_root <> checkpoint.state_root then
              Error "historical folded state root mismatch"
            else
              begin
                match checkpoint.quorum_cert_hash with
                | Some expected when finality.qc_hash <> Some expected ->
                    Error "historical quorum certificate mismatch"
                | _ -> Ok { header; index_hash = hash; index_root = root }
              end
        | Some _, Some _, Some _, Some _ ->
            Error "historical epoch index commitment mismatch"
        | _ -> Error "historical epoch index commitment is incomplete"

let verify_live_head head anchor =
  if head.Head.epoch_id <> anchor.header.Epochlog.id then
    Error "live HEAD epoch mismatch"
  else if head.state_root <> anchor.header.state_root then
    Error "live HEAD state root mismatch"
  else if head.epoch_index_hash <> Some anchor.index_hash
       || head.epoch_index_root <> Some anchor.index_root then
    Error "live HEAD epoch index mismatch"
  else
    match txid_hi anchor.header with
    | Error _ as error -> error
    | Ok high when high <> head.txid_hi -> Error "live HEAD transaction high-water mismatch"
    | Ok _ ->
        let state_root =
          Eic.folded_state_root
            ~ledger_state_root:(Head.ledger_state_root head)
            ~epoch_index_root:anchor.index_root
        in
        if state_root = head.state_root then Ok ()
        else Error "live HEAD folded state root mismatch"

let verify_historical checkpoint data_dir =
  match Checkpoint.validate checkpoint with
  | Error reason -> Error reason
  | Ok () when Int64.compare checkpoint.epoch (Int64.of_int max_int) > 0 ->
      Error "historical checkpoint epoch exceeds platform limit"
  | Ok () ->
      match Head.load_result data_dir with
      | Head.Missing -> Error "live HEAD.json is missing"
      | Head.Corrupt reason -> Error ("live HEAD.json is corrupt: " ^ reason)
      | Head.Present head ->
          let epoch = Int64.to_int checkpoint.epoch in
          let lag = head.epoch_id - epoch in
          if lag < 0 then Error "historical checkpoint is ahead of live HEAD"
          else if lag > historical_epoch_limit then
            Error "historical checkpoint exceeds verification range"
          else
            try
              let store =
                Store.open_chaindata
                  ~readonly:true
                  (Filename.concat data_dir "chaindata")
              in
              Fun.protect
                ~finally:(fun () -> Store.close store)
                (fun () ->
                  let finality = Finality.index data_dir in
                  match Store.checked_epoch_header store epoch,
                    Finality.find finality epoch with
                  | Error reason, _ -> Error ("historical epoch binding failed: " ^ reason)
                  | _, None -> Error "historical finality record is missing"
                  | Ok header, Some finality_entry ->
                      let previous =
                        Octra_core.Startup_recovery.previous_eic_root store epoch
                      in
                      let status =
                        Store.verify_epoch_index_commitment_raw
                          store
                          ~epoch_id:epoch
                          ~start_txid:header.start_txid
                          ~tx_count:header.tx_count
                          ~prev_root:previous
                      in
                      match verify_historical_anchor
                        checkpoint header finality_entry status with
                      | Error _ as error -> error
                      | Ok initial ->
                          let rec walk next anchor =
                            if next > head.epoch_id then verify_live_head head anchor
                            else
                              match Store.checked_epoch_header store next with
                              | Error reason ->
                                  Error ("historical continuity failed: " ^ reason)
                              | Ok current
                                when current.prev_state_root <> anchor.header.state_root ->
                                  Error "historical state root continuity mismatch"
                              | Ok current ->
                                  let status =
                                    Store.verify_epoch_index_commitment_raw
                                      store
                                      ~epoch_id:next
                                      ~start_txid:current.start_txid
                                      ~tx_count:current.tx_count
                                      ~prev_root:anchor.index_root
                                  in
                                  if not status.eic_ok then
                                    Error ("historical epoch index continuity failed: "
                                      ^ String.concat "; " status.eic_errors)
                                  else
                                    match status.eic_actual_hash, status.eic_actual_root with
                                    | Some index_hash, Some index_root ->
                                        walk (next + 1) {
                                          header = current;
                                          index_hash;
                                          index_root;
                                        }
                                    | _ ->
                                        Error "historical epoch index continuity is incomplete"
                          in
                          walk (epoch + 1) initial)
            with exn ->
              Error ("historical checkpoint verification failed: "
                ^ Printexc.to_string exn)