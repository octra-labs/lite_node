(* SPDX-License-Identifier: BSD-3-Clause *)
(* Copyright (c) 2023-2026 Octra Labs <dev@octra.org> *)

module K = Octra_core
module D = K.Store_chaindata
module S = K.Store_irmin
module H = K.Head_manifest
module Mark = K.Epoch_commit_marker

let get = function Ok value -> value | Error why -> failwith why
let require why holds = if not holds then failwith why

let directory path =
  let entry = Unix.lstat path in
  require "opening requires a directory" (entry.st_kind = Unix.S_DIR);
  entry.st_dev, entry.st_ino

type reader = Archive | Local | Member of string * string

let saved_votes reader rules dir head rows =
  let module V = Octra_consensus.C_vote_log in
  let module C = Octra_consensus.C_types in
  let epoch_id = Int64.succ (Int64.of_int head.H.epoch_id) in
  match K.Rule_graph.first_parent rules ~epoch:epoch_id with
  | None -> require "opening requires clean archived HEAD" (rows = []); []
  | Some s ->
    let chain_id = Opening_release.chain in
    let votes = List.map (fun (row : K.Wal.pending_commit) ->
      require "opening pending height differs" (Int64.of_int row.epoch_id = epoch_id);
      let saved = get (Consensus_pending_commit_recovery.recover_record ?rules ~chain_id ~validator_set:s.voters row) in
      saved.vote) rows in
    let history = get (V.opening_votes ~data_dir:dir ~chain_id ~epoch_id) in
    let precommits = List.filter (fun (v : C.vote) -> v.vote_type = C.Precommit
      && not (Octra_net.Hash_domain.is_nil v.proposal_id)) history in
    let newest = List.sort (fun (a : C.vote) b -> Int.compare b.round a.round) in
    let stored = newest precommits in
    let pending = newest votes in
    let prepared vote =
      match Opening_offer.complete ?rules ~dir s.voters vote with
      | Ok entry -> List.exists (K.Wal.same_pending_commit entry) rows
      | Error _ -> false in
    let history = match pending with
      | _ when pending = stored -> history
      | last :: prior when reader <> Archive && prior = stored
        && List.for_all (fun (v : C.vote) -> v.round < last.round || v.round = last.round && v.vote_type = C.Prevote) history
        && (List.exists (fun (v : C.vote) -> v.round = last.round && v.vote_type = C.Prevote
          && v.validator = last.validator && v.proposal_id = last.proposal_id) history || prepared last) -> last :: history
      | _ -> failwith "opening pending votes differ from signer history" in
    let owner = lazy (match reader with
      | Archive -> None
      | Local -> Some (K.Crypto.Wallet.existing (Filename.concat dir "wallet.json")).address
      | Member (address, _) -> Some address) in
    (match history with
     | [] -> ()
     | first :: _ ->
       let pubkey_raw = get (Option.to_result ~none:"opening vote owner is not a member"
         (C.pubkey_of_addr s.voters first.validator)) in
       Option.iter (fun address ->
         let why = match reader with Member _ -> "signer does not own opening votes" | _ -> "opening pending signer differs" in
         require why (address = first.validator)) (Lazy.force owner);
       require "opening vote signature differs" (List.for_all (fun (v : C.vote) ->
         v.validator = first.validator && Octra_consensus.C_hash.verify_vote ~pubkey_raw v) history));
    (if reader <> Archive then match get (V.floor (V.disk ~data_dir:dir)) with
      | Some floor when floor < epoch_id && Option.fold ~none:false ~some:(C.is_validator s.voters) (Lazy.force owner) ->
        failwith "opening signer requires independent vote history"
      | _ -> ());
    history

type history = Logs | Prefix of K.Stopped_files.proof | Received of K.Rule_graph.stopped

let clean ?rules history reader dir head data store =
  let paths = [Mark.recovery_path dir; Mark.marker_path dir; K.Fork_repair_log.path dir;
    Consensus_finality_journal.path dir; Filename.concat dir "chaindata/.reindex_in_progress"] in
  require "opening requires completed recovery" (not (List.exists Mark.file_exists paths));
  let archived inspect =
    let input, plan, pending, physical = Lwt_main.run (inspect ~data_dir:dir ~chaindata:data ~store) in
    require "opening requires clean archived HEAD" (physical = Some head && input.K.Recovery_phase.wal = []
      && match plan with K.Recovery_phase.Stay (at, []) -> at = head | _ -> false);
    pending in
  let pending = match history with
    | Logs -> archived (K.Startup_recovery.inspect_store ~strict:true)
    | Prefix proof -> archived (K.Startup_recovery.inspect_stopped proof)
    | Received stop -> Lwt_main.run (K.Startup_recovery.inspect_received stop ~data_dir:dir ~chaindata:data ~store) in
  require "opening transaction cursor differs" (head.txid_hi < Int64.max_int && D.next_txid data = Int64.succ head.txid_hi);
  saved_votes reader rules dir head pending

type report = {height : int; epoch : int; parent : string; funded : string}

let checked ?(bond_release = false) ?(resume = false) ?(reader = Archive) ?(wait = 0.) ~env ~dir ~predecessor ~sha256 raw finish =
  let chain = Filename.concat dir "chaindata" and ledger = Startup_store_shell.irmin_path dir in
  let paths () = directory dir, directory chain, directory ledger in
  let identity = paths () in
  let owner = K.Store_lock.acquire ~wait_seconds:wait chain in
  Fun.protect ~finally:(fun () -> K.Store_lock.release owner) (fun () ->
    let bytes = H.contents dir in
    let (trust, prepare), files = get (Opening_release.sealed_files ~predecessor ~sha256 ~head:bytes raw) in
    let chain_id = (Startup_process_shell.network_config ~env).chain_id in
    require "opening network differs" (trust.chain = chain_id);
    Option.iter (fun raw -> get (Snapshot_inputs.members (String.split_on_char ',' raw) trust.validators))
      (env "OCTRA_VALIDATORS");
    let rules = get (Option.to_result ~none:"mainnet rule plan missing" trust.rules) in
    let _, ready = get (Consensus_profile.ready_inputs ~rules ~chain_id env) in
    require "opening ready configuration differs" (K.Rule_graph.ready_config_hash rules = Some ready);
    let head = H.of_json bytes in
    (match reader with
    | Archive | Local -> ()
    | Member (address, pubkey) ->
      require "signer network configuration differs" (env "OCTRA_CONSENSUS_CONFIG_HASH" = Some trust.config);
      let epoch = Int64.succ (Int64.of_int head.epoch_id) in
      let stopped = get (Option.to_result ~none:"signer requires stopped opening"
        (K.Rule_graph.first_parent (Some rules) ~epoch)) in
      require "signer is not an opening member"
        (K.Crypto.Address.verify_address_pubkey address pubkey &&
         Option.map Base64.encode_exn (Octra_consensus.C_types.pubkey_of_addr stopped.voters address) = Some pubkey));
    let unchanged () =
      require "opening requires completed sync recovery"
        (not (List.exists Mark.file_exists [Sync_mark.path dir; Sync_mark.conflict_path dir]));
      require "opening requires completed recovery"
        (not (List.exists Mark.file_exists [K.Fork_repair_log.path dir; Filename.concat chain ".reindex_in_progress"]));
      require "opening directory changed" (paths () = identity);
      require "opening HEAD changed" (H.contents dir = bytes) in
    unchanged ();
    let received = match reader, predecessor with
      | (Member _ | Local), `Stopped _ when not resume ->
        let file = Unix.LargeFile.lstat (Filename.concat chain "epochlog/epochs.dat") in
        require "opening epoch journal is not a regular file" (file.st_kind = Unix.S_REG);
        file.st_size = Int64.of_int K.Epochlog.header_size
      | _ -> false in
    let archive = if resume || received then Logs else match files with None -> Logs | Some entry ->
      let offset = function None -> failwith "stopped archive cursor missing" | Some n -> Int64.of_int n in
      Prefix (K.Stopped_files.verify ~dir ~head_hash:Digestif.SHA256.(to_hex (digest_string bytes))
        ~epoch_end:(offset head.epochlog_off) ~tx_end:(offset head.txlog_off) entry) in
    let parent, verify = if resume then begin
      let parent, header, txs = Opening_forward.signed dir rules trust head predecessor in
      parent, (fun restore data store -> Opening_forward.cut ~restore dir head header txs data store, [])
    end else match predecessor with
      | `Certified signers -> Some (Opening_parent.check dir head signers), (fun _ data store -> false, clean Logs reader dir head data store)
      | `Stopped _ -> None, (fun _ data store ->
        let source = get (Consensus_parent_commit.create ~rules ~chain_id ~data_dir:dir ~chaindata:data env) in
        let epoch_id = Int64.succ (Int64.of_int head.epoch_id) in
        let stop = get (Option.to_result ~none:"opening requires stopped history" (K.Rule_graph.first_parent (Some rules) ~epoch:epoch_id)) in
        let history = match reader, received, D.get_meta data K.Stopped_cursor.key with
          | Archive, _, Some _ -> failwith "compact journal is not a historical archive"
          | (Member _ | Local), true, Some _ -> Received stop
          | (Member _ | Local), true, None -> failwith "stopped journal marker missing"
          | (Member _ | Local), false, Some _ -> failwith "stopped suffix is not empty"
          | _ -> archive in
        require "opening requires stopped history" (get (Consensus_parent_commit.proposal source ~epoch_id) = None);
        false, clean ~rules history reader dir head data store) in
    let stores readonly run =
      let data = D.open_chaindata ~rules ~readonly ?owner:(if readonly then None else Some owner) chain in
      Fun.protect ~finally:(fun () -> D.close data) (fun () ->
        let store = Lwt_main.run (S.open_store ~readonly ledger) in
        Fun.protect ~finally:(fun () -> Lwt_main.run (S.close store)) (fun () -> run data store)) in
    unchanged ();
    let opening store =
      let frame = get (Lwt_main.run (prepare store)) in
      let check view =
        if not bond_release then Startup_epoch_shell.committed head view else
        let module R = K.Reward_ready in
        let open Lwt_result.Syntax in
        let* epoch = Startup_epoch_shell.committed head view in
        let* phase = Lwt_result.ok (S.get_meta view R.meta_key) in
        if phase = Some R.unopened then Lwt.return_ok epoch
        else if phase <> Some R.awaiting_bonds then Lwt.return_error "opening reward phase differs"
        else if K.Rule_graph.planned_bonds rules
        then Lwt.return_ok epoch else Lwt.return_error "waiting opening requires an explicit bond release" in
      let epoch = get (Lwt_main.run (Opening_frame.inspect frame ~rules ~epoch:(head.epoch_id + 1)
        ~head:(fun () -> H.load dir) store check)) in
      frame, {height = head.epoch_id; epoch; parent = head.state_root; funded = Opening_frame.root frame} in
    let (cut, votes), report = stores true (fun data store ->
      let cut = verify false data store in
      cut, snd (opening store)) in
    unchanged ();
    let write use =
      unchanged ();
      stores false (fun data store ->
        if received then require "received opening changed before write" (verify false data store = (cut, votes));
        let frame, actual = opening store in
        require "opening writer differs from inspection" (actual = report);
        unchanged ();
        if resume then begin
          require "opening recovery phase changed" (fst (verify cut data store) = cut);
          require "opening recovery did not restore the parent" (not (fst (verify false data store)));
          unchanged ();
          if cut then Commit_step.reach "parent_restored";
          if Mark.recovery_required dir then Mark.clear_recovery dir;
          if cut then Commit_step.reach "after_opening_cut"
        end;
        let prefix = match archive with Prefix proof -> Some proof | Logs | Received _ -> None in
        use ~prefix ~epoch:actual.epoch rules parent frame data store) in
    finish report votes write)

let inspect ?bond_release ~env ~dir ~predecessor ~sha256 raw =
  checked ?bond_release ~env ~dir ~predecessor ~sha256 raw (fun report _ _ -> report)

let slot (v : Octra_consensus.C_types.vote) =
  v.round, Octra_consensus.C_types.vote_type_to_u8 v.vote_type

let append digest (v : Octra_consensus.C_types.vote) =
  let module O = Octra_net.Oce1 in
  let module S = Digestif.SHA256 in
  let row = O.encode (fun b ->
    O.put_u32_int b v.round;
    O.put_u8 b (snd (slot v));
    O.put_hash32 b v.proposal_id) in
  S.digest_string (S.to_raw_string digest ^ row)

let signer_session ~packet ~height ~public ~votes =
  Octra_net.Hash_domain.hash_encoded "octra:opening:signer_session" (fun b ->
    Octra_net.Oce1.put_hash32 b packet;
    Octra_net.Oce1.put_u64 b height;
    Octra_net.Oce1.put_hash32 b public;
    Octra_net.Oce1.put_hash32 b votes)

let vote_digest ~sha256 ~address ~pubkey votes =
  let module S = Digestif.SHA256 in
  let initial = S.digest_string ("octra:signer:decisions\x00" ^ Base64.decode_exn pubkey ^ S.(to_raw_string (of_hex sha256))) in
  require "signer does not own opening votes"
    (List.for_all (fun (v : Octra_consensus.C_types.vote) -> v.validator = address) votes);
  let ordered = List.sort (fun a b -> compare (slot a) (slot b)) votes in
  List.fold_left append initial ordered

let restore ~dir ~rules ~members ~address ~public ~height ~votes digest (history : Octra_consensus.C_opening_pipe.history) =
  let module C = Octra_consensus.C_types in
  let module V = Octra_consensus.C_vote_log in
  let matches value = require "opening signer history differs" (Digestif.SHA256.to_raw_string value = history.digest) in
  let order votes = List.sort (fun a b -> compare (slot b) (slot a)) votes in
  let position votes = match order votes with
    | [] -> failwith "resume requires recorded opening votes"
    | latest :: _ as ordered ->
      let locked = List.find_opt (fun (v : C.vote) -> v.vote_type = C.Precommit
        && not (Octra_net.Hash_domain.is_nil v.proposal_id)) ordered in
      Some Octra_consensus.C_opening_pipe.{latest; locked} in
  match history.action with
  | Inspect -> matches digest; None
  | First ->
    matches digest;
    let path = Filename.concat dir "vote_log" in
    let clean = match Unix.lstat path with
      | stat -> stat.st_kind = Unix.S_DIR && Array.length (Sys.readdir path) = 0
      | exception Unix.Unix_error (Unix.ENOENT, _, _) -> true in
    require "first vote requires an unused local journal" (votes = [] && clean);
    None
  | Resume ->
    matches digest;
    require "resume requires an unset vote floor" (get (V.floor (V.disk ~data_dir:dir)) = None);
    position votes
  | (Restore (round, vote_type, proposal_id, signature) | Resume_vote (round, vote_type, proposal_id, signature)) as action ->
    let vote = C.{chain_id = Opening_release.chain; epoch_id = height; validator = address; round; vote_type; proposal_id; signature} in
    require "opening vote signature differs" (Octra_consensus.C_hash.verify_vote ~pubkey_raw:public vote);
    require "opening signer position differs" (List.for_all (fun v -> slot v < slot vote) votes);
    matches (append digest vote);
    let log = V.disk ~data_dir:dir in
    require "opening signer floor already set" (get (V.floor log) = None);
    get (V.check log vote);
    (if vote_type = C.Precommit && not (Octra_net.Hash_domain.is_nil proposal_id) then match action with
     | Resume_vote _ -> K.Wal.write_pending_commit dir (get (Opening_offer.complete ~rules ~dir members vote))
     | _ -> failwith "opening precommit requires its saved proposal");
    require "restored opening vote differs" (get (V.keep log vote) = vote);
    (match action with
     | Resume_vote _ ->
       let actual = get (V.opening_votes ~data_dir:dir ~chain_id:vote.chain_id ~epoch_id:height) in
       require "restored opening history differs" (order actual = order (vote :: votes));
       position actual
     | _ -> None)

let inspect_member ~env ~dir ~address ~pubkey =
  let source = get (Opening_release.archive ()) in
  checked ~reader:(Member (address, pubkey)) ~env ~dir ~predecessor:source.predecessor
    ~sha256:source.sha256 source.raw (fun report votes _ ->
      source.sha256, report.epoch, Digestif.SHA256.to_hex (vote_digest ~sha256:source.sha256 ~address ~pubkey votes))

let with_writer ~env ~dir ~predecessor ~sha256 raw use =
  checked ~env ~dir ~predecessor ~sha256 raw (fun _ _ write -> write (fun ~prefix:_ -> use))

type node = {
  epoch : int;
  prefix : K.Stopped_files.proof option;
  received : K.Head_manifest.t option;
  member_session : address:string -> pubkey:string -> string * string option *
    (Octra_consensus.C_opening_pipe.history -> Octra_consensus.C_opening_pipe.position option);
  parent : Octra_consensus.C_types.parent_commit option;
  frame : Opening_frame.t;
  data : D.t;
  store : S.t;
  ledger : K.Ledger.t;
}

let node ~resume ~wait ~env ~dir (source : Opening_release.archive) use =
  Option.iter (fun reason -> raise (K.Startup_recovery.Refused reason))
    (Startup_node_boot_shell.recovery_override_error ~consensus_mode:true ~recovery_required:false
      ~skip_recovery:(env "OCTRA_SKIP_RECOVERY" = Some "1") ~skip_index_match:(env "OCTRA_SKIP_INDEX_MATCH" = Some "1"));
  let entered = ref false in
  try
    checked ~reader:Local ~resume ~wait ~env ~dir ~predecessor:source.predecessor ~sha256:source.sha256 source.raw
      (fun _ votes write -> write (fun ~prefix ~epoch rules parent frame data store ->
        let head = get (Option.to_result ~none:"opening HEAD missing" (H.load_to_cache dir)) in
        require "opening node epoch differs" (epoch = head.epoch_id + 1
          && (match parent with Some prior -> prior.certificate.epoch_id = Int64.of_int head.epoch_id
            | None -> Option.fold ~none:false ~some:(fun (s : K.Rule_graph.stopped) -> s.head = head)
              (K.Rule_graph.first_parent (Some rules) ~epoch:(Int64.of_int epoch))));
        let _, verify = Lwt_main.run (S.startup_accounts store (K.Ledger.of_accounts ~rules store)) in
        let report, ledger = Lwt_main.run (verify ()) in
        require "opening account integrity differs" (report.ok && report.head_hash = H.ledger_state_root head);
        require "opening requires a clean account ledger" (not ledger.dirty && Hashtbl.length ledger.dirty_addrs = 0);
        require "opening node rule table differs" (Option.bind data.rules K.Rule_graph.table_hash = K.Rule_graph.table_hash rules);
        entered := true;
        let member_session ~address ~pubkey =
          let module S = Digestif.SHA256 in
          let height = Int64.of_int epoch in
          let origin = get (Option.to_result ~none:"signer requires the stopped parent"
            (K.Rule_graph.first_parent (Some rules) ~epoch:height)) in
          let public = Base64.decode_exn pubkey in
          require "opening signer wallet differs" (not resume && parent = None && K.Crypto.Address.verify_address_pubkey address pubkey
            && Octra_consensus.C_types.pubkey_of_addr origin.voters address = Some public);
          let digest = vote_digest ~sha256:source.sha256 ~address ~pubkey votes in
          let binding = signer_session ~packet:S.(to_raw_string (of_hex source.sha256))
            ~height ~public ~votes:(S.to_raw_string digest) in
          binding, List.assoc_opt address source.devices,
          restore ~dir ~rules ~members:origin.voters ~address ~public ~height ~votes digest in
        let received = match parent, D.get_meta data K.Stopped_cursor.key with
          | None, Some pin when pin = source.sha256 -> Some head
          | _ -> None in
        use {epoch; prefix; received; member_session; parent; frame; data; store; ledger}))
  with (Failure why | Invalid_argument why) when not !entered -> raise (K.Startup_recovery.Refused why)

let with_node ~env ~dir source use = node ~resume:false ~wait:0. ~env ~dir source use

let restart_source dir (trust : Sync_cert.trust) use =
  match Option.bind trust.rules K.Rule_graph.validator_quorum_activation, H.load_result dir with
  | Some plan, H.Present head when head.epoch_id = plan.anchor_epoch && head.epoch_id < max_int
    && head.epoch_id + 1 = plan.activation_epoch ->
    if not (Mark.file_exists (Consensus_finality_journal.path dir)) then
      (match K.Rule_graph.first_parent trust.rules ~epoch:(Int64.of_int plan.activation_epoch) with
       | Some s when head = s.head ->
         Some (use ~resume:false (Opening_forward.get (Opening_release.archive ())))
       | _ -> None)
    else
    (match Mark.read_marker dir with
    | Some mark when mark.phase <> "chaindata_committed" && mark.phase <> "irmin_begin" -> None
    | _ ->
      let source = Opening_forward.get (Opening_release.archive ()) in
      (try Some (use ~resume:true source) with Opening_forward.Written -> None))
  | _ -> None

let restart ~env ~dir ~wait trust use =
  restart_source dir trust (fun ~resume source -> node ~resume ~wait ~env ~dir source use)

let inspect_restart ~env ~dir trust inspect =
  restart_source dir trust (fun ~resume source ->
    checked ~reader:Local ~resume ~env ~dir ~predecessor:source.predecessor ~sha256:source.sha256 source.raw
      (fun _ _ _ -> inspect ()))