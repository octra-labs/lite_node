(* SPDX-License-Identifier: BSD-3-Clause *)
(* Copyright (c) 2023-2026 Octra Labs <dev@octra.org> *)

type integrity_plan =
  | Fresh_store
  | Verify_store
  | Restore_epoch of {
      epoch : int;
      root : string;
    }
  | Integrity_fatal of string

type head_state =
  | Head_missing
  | Head_corrupt of string
  | Head_ready of {
      epoch : int;
      root : string;
    }

type integrity_deps = {
  head_state : unit -> head_state;
  store_root : unit -> string option;
  epoch_root : int -> string option;
  rollback_epoch : int -> (unit, string) result;
  verify_integrity : unit -> Octra_core.Store_irmin.integrity_result;
  save_state_root : unit -> unit;
  exit_fatal : unit -> unit;
}

type epoch_tag_plan =
  | Tags_present of {
      count : int;
      oldest : int;
      newest : int;
    }
  | Create_initial_tag of int
  | Skip_initial_tag

type epoch_tag_deps = {
  list_epoch_tags : unit -> int list;
  last_epoch : unit -> string option;
  tag_epoch : int -> unit;
}

let state_root_mismatch_error error =
  String.starts_with ~prefix:Octra_core.Store_irmin.root_fault_prefix error

let recoverable_state_root_mismatch r =
  List.for_all state_root_mismatch_error r.Octra_core.Store_irmin.errors
  && r.accounts_ok = r.accounts_sampled

let integrity_plan ~head_state ~store_root ~epoch_root =
  match head_state, store_root with
  | Head_missing, None -> Fresh_store
  | Head_missing, Some root ->
    Integrity_fatal
      ("HEAD.json is missing for an existing store root " ^ root)
  | Head_corrupt reason, _ ->
    Integrity_fatal ("HEAD.json is unreadable: " ^ reason)
  | Head_ready { epoch; _ }, None ->
    Integrity_fatal
      (Printf.sprintf "Irmin HEAD is missing for finalized epoch %d" epoch)
  | Head_ready { root; _ }, Some store_root
    when String.equal root store_root -> Verify_store
  | Head_ready { epoch; root }, Some store_root ->
    begin
      match epoch_root with
      | Some tagged_root when String.equal tagged_root root ->
        Restore_epoch { epoch; root }
      | Some tagged_root ->
        Integrity_fatal
          (Printf.sprintf
             "store root %s differs from finalized root %s and epoch %d tag has root %s"
             store_root
             root
             epoch
             tagged_root)
      | None ->
        Integrity_fatal
          (Printf.sprintf
             "store root %s differs from finalized root %s and epoch %d tag is unavailable"
             store_root
             root
             epoch)
    end

let log_integrity_ok r =
  Octra_log.info "init" "integrity OK state_root = %s accounts = %d/%d"
    r.Octra_core.Store_irmin.head_hash
    r.accounts_ok
    r.accounts_sampled

let log_integrity_fatal r =
  Octra_log.fatal "init"
    "event = integrity_failed state_root = %s accounts = %d/%d"
    r.Octra_core.Store_irmin.head_hash
    r.accounts_ok
    r.accounts_sampled;
  List.iter
    (fun e -> Octra_log.fatal "init" "event = integrity_error reason = %S" e)
    r.errors;
  Octra_log.fatal "init" "event = startup_refused reason = store_integrity"

let verify_store deps =
  let result = deps.verify_integrity () in
  if result.Octra_core.Store_irmin.ok then
    log_integrity_ok result
  else if recoverable_state_root_mismatch result then begin
    deps.save_state_root ();
    let verified = deps.verify_integrity () in
    if verified.Octra_core.Store_irmin.ok then
      log_integrity_ok verified
    else begin
      log_integrity_fatal verified;
      deps.exit_fatal ()
    end
  end else begin
    log_integrity_fatal result;
    deps.exit_fatal ()
  end

let run_integrity deps =
  let head_state = deps.head_state () in
  let store_root = deps.store_root () in
  let epoch_root =
    match head_state with
    | Head_ready { epoch; _ } -> deps.epoch_root epoch
    | Head_missing
    | Head_corrupt _ -> None
  in
  match integrity_plan ~head_state ~store_root ~epoch_root with
  | Fresh_store ->
    Octra_log.info "init" "fresh store - skipping integrity check"
  | Verify_store -> verify_store deps
  | Restore_epoch { epoch; root } ->
    begin
      match deps.rollback_epoch epoch with
      | Error reason ->
        Octra_log.fatal "init"
          "event = store_restore status = rejected epoch = %d reason = %s"
          epoch
          reason;
        deps.exit_fatal ()
      | Ok () ->
        begin
          match deps.store_root () with
          | Some restored when String.equal restored root ->
            deps.save_state_root ();
            Octra_log.warn "init"
              "event = store_restore status = applied epoch = %d root = %s"
              epoch
              root;
            verify_store deps
          | Some restored ->
            Octra_log.fatal "init"
              "event = store_restore status = rejected epoch = %d expected = %s actual = %s"
              epoch
              root
              restored;
            deps.exit_fatal ()
          | None ->
            Octra_log.fatal "init"
              "event = store_restore status = rejected epoch = %d reason = missing_head"
              epoch;
            deps.exit_fatal ()
        end
    end
  | Integrity_fatal reason ->
    Octra_log.fatal "init" "event = store_integrity status = rejected reason = %s"
      reason;
    deps.exit_fatal ()

let epoch_tag_plan ~existing_tags ~last_epoch =
  match existing_tags, last_epoch with
  | [], Some s -> Create_initial_tag (int_of_string s)
  | [], None -> Skip_initial_tag
  | tags, _ ->
    Tags_present {
      count = List.length tags;
      oldest = List.hd tags;
      newest = List.nth tags (List.length tags - 1);
    }

let run_epoch_tags deps =
  match epoch_tag_plan
          ~existing_tags:(deps.list_epoch_tags ())
          ~last_epoch:(deps.last_epoch ()) with
  | Create_initial_tag epoch ->
    deps.tag_epoch epoch;
    Octra_log.info "init"
      "created initial epoch tag = epoch_%d reason = migration_checkpoint"
      epoch
  | Skip_initial_tag ->
    Octra_log.warn "init"
      "no epoch tags and no last_epoch meta - skipping initial tag"
  | Tags_present { count; oldest; newest } ->
    Octra_log.info "init" "epoch tags = %d oldest = %d newest = %d"
      count oldest newest

let irmin_path data_dir =
  data_dir ^ "/irmin_store"

module Core = Octra_core
module E = Core.Epochlog

let refuse reason = raise (Core.Startup_recovery.Refused reason)
let require reason valid = if not valid then refuse reason
let result = function Ok value -> value | Error reason -> refuse reason

type restart = {
  owner : Core.Store_lock.t;
  rules : Core.Rule_graph.t option;
  origin : Core.Head_manifest.t option;
  archive : Core.Rule_graph.stopped option;
  data : int * int;
  ledger : int * int;
  process : int;
}

let startup_rules ?received ?restart ~chain_id ~ready_config_hash ~data_dir ~floor (data : Core.Store_chaindata.t) =
  let module G = Core.Rule_graph in
  let ( let* ) = Result.bind in
  let* history = Octra_bootstrap.State_sync_verify.startup_history ~rules:data.rules ~data_dir ~floor in
  let* opening, ready = match received, Option.bind restart (fun grant -> grant.origin) with
    | None, Some head when floor = None && history.opening = None && history.ready = [] ->
      let* stop = Core.Opening_successor.received data.rules (Core.Store_chaindata.get_meta data Core.Stopped_cursor.key) in
      (match stop with
       | Some s when s.head = head ->
         let row = head.epoch_id, head.state_root in Ok (Some row, [row])
       | _ -> Error "received restart rule anchor differs")
    | None, None -> Ok (history.opening, history.ready)
    | Some head, None when floor = None && history.opening = None && history.ready = [] ->
      (match Option.bind data.rules G.stopped_parent, Core.Store_chaindata.get_meta data Core.Stopped_cursor.key with
       | Some s, Some pin when s.head = head && Core.Head_manifest.contents data_dir = s.bytes ->
         let* () = Core.Stopped_cursor.received data s pin in
         let row = head.epoch_id, head.state_root in Ok (Some row, [row])
       | _ -> Error "received rule anchor differs")
    | _ -> Error "received opening has other history" in
  let root_at epoch =
    match Core.Store_chaindata.checked_epoch_header data epoch with
    | Ok header -> G.Root header.E.state_root
    | Error "epoch not found" ->
      let signed = match opening with Some (at, root) when at = epoch -> Some root | _ -> None in
      let root = match signed, data.rules with
        | Some _, _ -> signed
        | None, Some graph when G.has_table graph -> None
        | None, _ -> Option.bind floor (fun value ->
          G.root_after_floor ~chain_id ~floor_epoch:(Core.History_floor.epoch value) ~epoch) in
      Option.fold ~none:G.Missing ~some:(fun root -> G.Root root) root
    | Error reason -> G.Unreadable reason in
  let* graph = match data.rules with
    | Some graph when G.has_table graph -> G.restore_ready graph ~chain_id ~ready_config_hash ~root_at
    | _ when chain_id = "octra-mainnet" -> Error "mainnet rule table missing"
    | _ -> Ok (G.create_ready ~ready_config_hash ~chain_id ~root_at) in
  Ok (graph, ready)

let check_floor (trust : Sync_cert.trust) plan floor data_dir =
  let module M = Octra_bootstrap.State_sync_manifest in
  let module F = Core.History_floor in
  let rules = match trust.rules with
    | Some rules when Core.Rule_graph.has_table rules
      && Core.Rule_graph.validator_quorum_activation rules = Some plan -> rules
    | _ -> refuse "restart rule table differs" in
  require "restart snapshot network differs" (trust.chain = "octra-mainnet" && F.chain_id floor = trust.chain);
  require "restart snapshot configuration differs" (F.config_hash floor = trust.config);
  let path = Octra_bootstrap.State_sync.anchor_path data_dir in
  require "restart snapshot certificate is not regular" (match Unix.lstat path with
    | stat -> stat.st_kind = Unix.S_REG | exception Unix.Unix_error _ -> false);
  let saved = result (M.load_certificate path) in
  let cert = result (M.verify_reference_certificate ~rules ~validator_set:trust.validators ~exporter_set:trust.exporters saved) in
  let signed = result (Octra_bootstrap.State_sync_client.floor_of_certificate ~rules cert) in
  require "restart snapshot floor differs" (F.to_string floor = F.to_string signed);
  ignore (result (Octra_bootstrap.State_sync_verify.checkpoint_roots ~rules ~floor cert data_dir));
  cert.checkpoint

let check_history ?trust ?publishing ~data_dir path index (plan : Core.Rule_graph.activation) (head : Core.Head_manifest.t) =
  let fd = Unix.openfile path [Unix.O_RDONLY; Unix.O_CLOEXEC; Unix.O_NONBLOCK] 0 in
  Fun.protect ~finally:(fun () -> Unix.close fd) (fun () ->
    let stat = Unix.fstat fd in
    require "epoch history is not a regular file" (stat.st_kind = Unix.S_REG);
    (try E.validate_file_header fd with Failure reason -> refuse reason);
    let finish = match head.epochlog_off with
      | Some offset when offset >= E.header_size && offset <= stat.st_size -> offset
      | _ -> refuse "committed epoch end differs from journal" in
    require "committed transaction range is invalid" (head.txid_hi >= -1L && head.txid_hi < Int64.max_int);
    let inspect txn =
      let module F = Core.History_floor in
      let rules = Option.bind trust (fun value -> value.Sync_cert.rules) in
      let marker = try Some (Lmdb.Map.get index.Core.Chaindata_index.meta ~txn Core.Stopped_cursor.key) with Not_found -> None in
      let received = result (Core.Opening_successor.received rules marker) in
      let compact = match Lmdb.Map.get index.Core.Chaindata_index.meta ~txn Core.Store_chaindata.history_floor_key with
        | bytes ->
          let floor = result (F.of_string ?rules bytes) in
          require "history floor is not part of the restart plan" (F.chain_id floor = "octra-mainnet");
          if F.epoch floor < plan.anchor_epoch then None else begin
            let trust = match trust with Some value -> value | None -> refuse "history floor is not part of the restart plan" in
            require "restart floor height differs" (F.epoch floor >= plan.activation_epoch && F.epoch floor <= head.epoch_id);
            let checkpoint = check_floor trust plan floor data_dir in
            if F.epoch floor = head.epoch_id then require "restart HEAD differs from certificate"
              (Octra_bootstrap.State_sync_checkpoint.matches_head checkpoint head);
            let read key = try Some (Lmdb.Map.get index.meta ~txn key) with Not_found -> None in
            require "restart floor index differs"
              (read (Core.Store_chaindata.epoch_index_hash_key (F.epoch floor)) = Some (F.epoch_index_hash floor)
              && read (Core.Store_chaindata.epoch_index_root_key (F.epoch floor)) = Some (F.epoch_index_root floor));
            Some floor
          end
        | exception Not_found -> None in
      require "received history has a second floor" (received = None || compact = None);
      let archive = match compact, received, Option.bind rules Core.Rule_graph.stopped_parent with
        | None, None, Some ({files = Some files; _} as stop) ->
          let end_at = result (Option.to_result ~none:"stopped epoch cursor missing" stop.head.epochlog_off) in
          result (Core.Stopped_files.check_epoch fd ~end_at files);
          Some stop
        | _ -> None in
      let first = match received with Some _ -> received | None -> archive in
      let rec walk epoch finish root next =
        match compact, received with
        | Some floor, None when epoch = F.epoch floor ->
          require "restart journal does not meet snapshot"
            (finish = E.header_size && root = F.state_root floor && next = F.next_txid floor);
          if epoch = head.epoch_id then require "restart HEAD differs from snapshot"
            (Core.Head_manifest.ledger_state_root head = F.ledger_state_root floor
            && head.epoch_index_hash = Some (F.epoch_index_hash floor) && head.epoch_index_root = Some (F.epoch_index_root floor)
            && head.txlog_seg = Some 0 && head.txlog_off = Some Core.Txlog.header_size)
        | None, Some s when s.head.epoch_id = epoch ->
          require "received restart cursor differs" (finish = E.header_size && epoch = plan.anchor_epoch
            && root = plan.anchor_state_root && root = s.head.state_root && next = Int64.succ s.head.txid_hi
            && (try ignore (Lmdb.Map.get index.epoch_meta ~txn (Int32.of_int epoch)); false with Not_found -> true))
        | _ ->
          if epoch = plan.anchor_epoch then require "restart anchor root differs" (root = plan.anchor_state_root);
          let key = Int32.of_int epoch in
          require "epoch is outside index range" (Int32.to_int key = epoch);
          let raw = try Lmdb.Map.get index.epoch_meta ~txn key with Not_found -> refuse "restart epoch index missing" in
          let length = String.length raw in
          require "restart epoch length is invalid" (length <= E.max_record_len - 4);
          let offset = finish - length - 8 in
          require "restart epoch offset is invalid" (offset >= E.header_size);
          let header = match E.read_record_at ~expected:raw ~on_error:(fun error -> refuse (E.read_error_message error))
            fd epoch offset with
            | Some (_, size, header) when size = length + 4 -> header
            | _ -> refuse "restart epoch extent differs" in
          require "restart epoch root differs" (header.state_root = root);
          (match first with
           | Some s when epoch = s.head.epoch_id + 1 ->
             let cert = Opening_forward.first_certificate ?rules ?publishing ~chain_id:"octra-mainnet"
               ~validator_set:s.voters ~epoch:(Int64.of_int epoch) ~head:(Int64.of_int head.epoch_id) data_dir in
             result (Core.Opening_successor.header s cert.header);
             let start = if received <> None then Some E.header_size else s.head.epochlog_off in
             require "first epoch differs from certificate" (Some offset = start && cert.parent_commit = None
               && header.prev_state_root = s.head.state_root && s.head.txid_hi < Int64.max_int
               && header.start_txid = Int64.succ s.head.txid_hi
               && cert.header.txid_hi = Int64.pred next && cert.header.ts = header.finalized_at
               && Octra_consensus.Finality_log.hex cert.header.proposed_state_root = root)
           | _ -> ());
          require "restart transaction range differs"
            (header.start_txid >= 0L && header.start_txid <= next && header.tx_count >= 0
            && Int64.sub next header.start_txid = Int64.of_int header.tx_count);
          if epoch > plan.anchor_epoch then walk (epoch - 1) offset header.prev_state_root header.start_txid in
      walk head.epoch_id finish head.state_root (Int64.succ head.txid_hi);
      Option.map (fun (s : Core.Rule_graph.stopped) -> s.head) received, archive in
    result (Option.to_result ~none:"restart index transaction aborted" (Lmdb.Txn.go Lmdb.Ro index.env inspect)))

let check_tree rules data_dir (head : Core.Head_manifest.t) profile =
  let module S = Core.Store_irmin in
  let open Lwt.Syntax in
  let* store = S.open_store ~readonly:true (irmin_path data_dir) in
  Lwt.finalize (fun () ->
    let hash = match head.irmin_commit with
      | Some raw -> (match Irmin.Type.of_string S.Store.Hash.t raw with
        | Ok hash when Irmin.Type.to_string S.Store.Hash.t hash = raw -> hash
        | _ -> refuse "restart Irmin commit is invalid")
      | None -> refuse "restart Irmin commit missing" in
    let* found = S.Store.Commit.of_hash store.repo hash in
    let commit = match found with Some commit -> commit | None -> refuse "restart Irmin commit unavailable" in
    let tree = S.Store.Commit.tree commit in
    let root = Irmin.Type.to_string S.Store.Hash.t (S.Store.Tree.hash tree) in
    require "restart ledger root differs" (Core.Head_manifest.ledger_state_root head = root);
    result (S.snapshot_matches ?index_root:head.epoch_index_root ~state_root:head.state_root root);
    let meta key = S.Store.Tree.find tree ["meta"; key] in
    let* marker = meta Core.Epoch_exec.execution_meta_key in
    let* last = meta "last_epoch" in
    let* current = meta "current_epoch" in
    result (Core.Epoch_exec.check_execution_epochs ~epoch:head.epoch_id ~last ~current);
    result (Core.Epoch_exec.check_execution ~profile:(fun ~chain_id:_ ~epoch:_ -> Some profile)
      ~chain_id:"octra-mainnet" ~epoch:head.epoch_id marker);
    match rules with
    | None -> Lwt.return_unit
    | Some graph ->
      let balance = S.balance_from (S.read_value tree) in
      let+ checked = Core.Reward_restart.check graph ~read:meta ~balance ~epoch:head.epoch_id ~stamp:head.ts in
      result checked) (fun () -> S.close store)

let dir_id path =
  match Unix.stat path with
  | dir when dir.st_kind = Unix.S_DIR -> dir.st_dev, dir.st_ino
  | _ -> refuse "restart path is not a directory"
  | exception Unix.Unix_error ((Unix.ENOENT | Unix.ENOTDIR), _, _) -> refuse "restart directory missing"

let release_restart restart = Core.Store_lock.release restart.owner

let archive grant = grant.archive

let history_start ?restart (data : Core.Store_chaindata.t) =
  match Option.bind restart archive, Option.bind restart (fun grant -> grant.origin) with
  | None, None -> Core.Store_chaindata.first_history_epoch data
  | Some stop, None when Option.bind data.rules Core.Rule_graph.stopped_parent = Some stop
    && stop.head.epoch_id < max_int -> Ok (stop.head.epoch_id + 1)
  | Some _, _ -> Error "archive history range differs"
  | None, Some head ->
    Result.bind (Core.Opening_successor.received data.rules (Core.Store_chaindata.get_meta data Core.Stopped_cursor.key))
      (function Some s when s.head = head -> Ok (head.epoch_id + 1) | _ -> Error "received history range differs")

let reserve trust ~lock_wait ~plan ~profile data_dir =
  let data = dir_id data_dir in
  let chain = Filename.concat data_dir "chaindata" in
  let owner = Core.Store_lock.acquire ~wait_seconds:lock_wait chain in
  Core.Store_scope.protect ~close:(fun () -> Core.Store_lock.release owner) (fun () ->
    let head = match Core.Head_manifest.load_result data_dir with
      | Present head -> head
      | Missing -> refuse "mainnet requires a committed HEAD"
      | Corrupt reason -> refuse reason in
    let head, publishing = match trust with
      | Some trust when head.epoch_id = plan.Core.Rule_graph.anchor_epoch && head.epoch_id < max_int
        && head.epoch_id + 1 = plan.activation_epoch && Core.Epoch_commit_marker.file_exists (Core.Epoch_commit_marker.marker_path data_dir) ->
        let next, final = Opening_forward.inspect ~dir:data_dir ~ledger:(irmin_path data_dir) ~trust ~head in
        next, Some final
      | _ -> head, None in
    require "ordinary restart requires HEAD after the transition anchor"
      (head.epoch_id > plan.Core.Rule_graph.anchor_epoch && head.epoch_id >= plan.activation_epoch);
    let expected = match profile ~epoch:head.epoch_id with
      | Some value -> value | None -> refuse "restart execution profile missing" in
    let index = Core.Chaindata_index.open_index ~readonly:true (Filename.concat chain "index") in
    let origin, archive = Fun.protect ~finally:(fun () -> Core.Chaindata_index.close index) (fun () ->
      check_history ?trust ?publishing ~data_dir (Filename.concat chain "epochlog/epochs.dat") index plan head) in
    let ledger = dir_id (irmin_path data_dir) in
    let rules = Option.bind trust (fun value -> value.Sync_cert.rules) in
    Lwt_main.run (check_tree rules data_dir head expected);
    {owner; rules; origin; archive; data; ledger; process = Unix.getpid ()})

let reserve_mainnet = reserve None

let reserve_restart ~(trust : Sync_cert.trust) ~env ~lock_wait data_dir =
  let module G = Core.Rule_graph in
  let chain_id = "octra-mainnet" in
  require "restart network differs" (trust.chain = chain_id);
  let rules = match trust.rules with
    | Some graph when G.chain_id graph = chain_id && G.has_table graph -> graph
    | _ -> refuse "restart rule table missing" in
  require "restart continuation missing" (Option.is_some (G.balance_record rules));
  let _, ready = result (Consensus_profile.ready_inputs ~rules ~chain_id env) in
  require "restart ready configuration differs" (G.ready_config_hash rules = Some ready);
  let plan = match G.validator_quorum_activation rules with
    | Some plan -> plan | None -> refuse "restart quorum plan missing" in
  let profile = result (Consensus_profile.execution_reader trust.rules env) in
  reserve (Some trust) ~lock_wait ~plan ~profile:(profile ~chain_id) data_dir

let open_stores ?restart ?(lock_wait = 0.) data_dir =
  let rules, owner = match restart with
    | None -> None, None
    | Some grant ->
      require "restart process differs" (grant.process = Unix.getpid ());
      require "restart directory differs" (grant.data = dir_id data_dir);
      require "restart ledger directory differs" (grant.ledger = dir_id (irmin_path data_dir));
      grant.rules, Some grant.owner in
  let chaindata = Octra_core.Store_chaindata.open_chaindata ?rules ~lock_wait ?owner
    (Filename.concat data_dir "chaindata") in
  match Lwt_main.run (Octra_core.Store_irmin.open_store (irmin_path data_dir)) with
  | store -> chaindata, store
  | exception error ->
    let trace = Printexc.get_raw_backtrace () in
    (try Octra_core.Store_chaindata.close chaindata with close_error ->
      Octra_log.warn "init" "event = store_close error = %S"
        (Printexc.to_string close_error));
    Printexc.raise_with_backtrace error trace