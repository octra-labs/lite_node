(* SPDX-License-Identifier: BSD-3-Clause *)
(* Copyright (c) 2023-2026 Octra Labs <dev@octra.org> *)

module B = Octra_bootstrap
module R = B.Root_win
module G = Octra_core.Rule_graph
module C = Octra_consensus.C_types
module H = Octra_consensus.C_hash
module J = Snapshot_votes

let get = J.get
let need = J.check
let members = List.init 7 (fun i ->
  let secret = String.make 32 (Char.chr (65 + i)) in
  let module E = Mirage_crypto_ec.Ed25519 in
  let pubkey = E.priv_of_octets secret |> Result.get_ok |> E.pub_of_priv |> E.pub_to_octets in
  C.{address = Octra_core.Crypto.Address.address_from_pubkey (Base64.encode_exn pubkey); pubkey}, secret)

let take n = List.filteri (fun i _ -> i < n)
let hex = B.State_sync_checkpoint.raw_to_hex
let parent voters f = C.{certificate = certificate_of_finalize f; validator_set = voters}

let reward_history rules (origin : G.stopped) =
  let module K = Octra_core in
  let module N = Octra_node_runtime in
  let prior = J.hex "history on archive" and signed = J.hex "signed epoch" in
  let first = String.sub origin.head.state_root 0 64 in
  let current = {origin.head with epoch_id = 12; state_root = J.hex "tip"} in
  let input height root =
    let mark = K.Reward_ready.{period = 0L; window = 0; head = {height; root}; signature = String.make 64 'a'} in
    let tx = K.Transaction.{from = ""; to_ = ""; amount = Z.zero; nonce = 1; ou = Z.zero;
      timestamp = 0.; signature = ""; public_key = None; message = Some (K.Reward_ready.encode mark);
      op_type = ValidatorReady; encrypted_data = None} in
    mark, tx in
  let test archive =
    let reads = ref [] in
    let history h =
      reads := h :: !reads;
      Ok (if h = 11 then Some signed else if archive then Some prior else None) in
    let cases = [input 9L prior; input 10L first; input 10L prior; input 11L signed] in
    let rejected = Error "reward ready finalized root differs" in
    let pool (mark, _) = N.Reward_pool.mark_root ~rules ~history ~head:(fun () -> Some current) current mark
      |> Result.map (fun stable -> stable ()) in
    need "reward marks differed by local history"
      (List.map pool cases = [rejected; Ok true; rejected; Ok true] && !reads = [11]);
    reads := [];
    let read at = Lwt.return (get (history at)) in
    need "pinned marks required inherited rows"
      (Result.is_ok (Lwt_main.run (K.Reward_roots.prepare ~rules ~epoch:13L ~parent:current.state_root ~read
        (List.map snd cases))) && !reads = [11]);
    let _, tx = List.hd (List.rev cases) in
    need "missing signed history accepted"
      (Lwt_main.run (K.Reward_roots.prepare ~rules ~epoch:13L ~parent:current.state_root
        ~read:(fun _ -> Lwt.return_none) [tx]) = Error K.Reward_roots.missing) in
  List.iter test [true; false];
  need "opening mark used proposal parent"
    (K.Reward_roots.resolve ~rules ~epoch:11L ~parent:(J.hex "packet") 10L = `Root first);
  need "expired stopped head accepted"
    (K.Reward_roots.resolve ~rules ~epoch:76L ~parent:signed 10L = `Outside);
  need "historical lookup was changed"
    (K.Reward_roots.resolve ~rules ~epoch:10L ~parent:prior 8L = `Read 8)

let rotation ~series rules voters block first =
  let module F = Octra_node_runtime.Consensus_finality_journal in
  let keys = take 5 members in
  Test_workspace.with_dir "opening-journal" (fun dir ->
    let put (f : C.finalize) =
      F.persist_certificate dir ~validator_set:voters f;
      F.persist_bundle ~rules dir f {tx_hashes = []; txs = []; receipts_json = []};
      F.promote_applied ~rules dir ~epoch:f.epoch_id ~state_root:f.header.proposed_state_root in
    let read set h = F.read_committed_epoch_validated ~rules ~chain_id:first.C.chain_id
      ~validator_set:set ~epoch:(Int64.of_int h) dir in
    let after i (p : C.finalize) =
      block i (hex p.header.proposed_state_root) (Some (parent voters p)) keys in
    put first;
    let chosen : C.finalize = block 11 (hex first.header.prev_state_root) None (take 6 members) in
    need "alternate opening certificate changed the block" (first.header = chosen.header && first.precommits <> chosen.precommits);
    let second = after 12 chosen in
    put second;
    let third = after 13 second in put third;
    let plan = Option.get (G.validator_quorum_activation rules) in
    let rec window tip rows = if tip = 78 then rows else
      let next = after (succ tip) (List.hd rows) in window (succ tip) (next :: rows) in
    let history = window 12 [second; first] in
    let checkpoint = List.hd history in
    let anchor f = B.Sync_anchor.make ~steps:[] ~finalize:f ~validator_set:voters in
    let row epoch = List.find (fun (f : C.finalize) -> f.epoch_id = epoch) history in
    get (R.write_opening ~rules ~plan ~anchor:(anchor checkpoint) ~values:(take R.width (List.tl history))
      ~read:(fun epoch -> Ok (Option.get (row epoch).parent_commit)) dir);
    let file = Filename.concat dir R.opening_name in
    let raw = Price_bridge.read file in
    let size = Int64.of_int (String.length raw) and sha256 = J.hex raw in
    let source hash = R.saved_parent ~checkpoint:78L ~size ~sha256:hash file in
    let check_row h expected = match read voters h with
      | F.Valid row -> need "signed certificate bytes differ"
          (Octra_consensus.C_codec.encode_finalize row.finalize = Octra_consensus.C_codec.encode_finalize expected)
      | F.Missing -> failwith (Printf.sprintf "signed row %d lost during rotation" h)
      | F.Invalid why -> failwith why in
    let check_first () = check_row 11 first in
    let last = if series then
      let rec advance i p = if i > 4106 then p else
        let f = after i p in put f; advance (succ i) f in
      advance 14 third
    else
      let p = block 4105 (J.hex "earlier root") None keys in
      let f = after 4106 p in put f; f in
    check_first ();
    let at = after 4107 last in put at; check_first ();
    check_row 12 second;
    let tip = after 4108 at in put tip; check_first ();
    need "ordinary row kept after rotation" (read voters 12 = F.Missing);
    let resolve head read saved = Octra_node_runtime.Sync_publish.opening_parent ~head ~read ~saved in
    let journal epoch = F.read_committed_epoch ~rules ~chain_id:first.chain_id ~epoch dir in
    let restored = resolve tip.epoch_id journal (source sha256) 12L |> get in
    need "published parent was not the committed attachment"
      (Octra_consensus.C_parent_commit.encode restored = Octra_consensus.C_parent_commit.encode (parent voters chosen));
    let unused _ = failwith "snapshot consulted for an unexpired or invalid row" in
    need "recent hole used a saved snapshot" (resolve at.epoch_id journal unused 12L = Error "snapshot opening record missing");
    need "invalid row used a saved snapshot" (resolve tip.epoch_id (fun _ -> F.Invalid "invalid row") unused 12L = Error "invalid row");
    need "changed parent file accepted" (Result.is_error (resolve tip.epoch_id journal (source (J.hex "other file")) 12L));
    let publish saved = Test_workspace.with_dir "next-snapshot" (fun target ->
      let latest = after 79 checkpoint in
      let values = take R.width history in
      let read epoch = if epoch = 12L then resolve tip.epoch_id journal saved epoch else Ok (Option.get (row epoch).parent_commit) in
      Result.bind (R.write_opening ~rules ~plan ~anchor:(anchor latest) ~values ~read target) (fun () ->
        let item = Octra_consensus.C_parent_commit.encode (Option.get (row 14L).parent_commit) in
        let length = Bytes.create 4 in Bytes.set_int32_be length 0 (Int32.of_int (String.length item));
        need "new snapshot altered previous evidence" (Price_bridge.read (Filename.concat target R.opening_name)
          = Bytes.to_string length ^ item ^ raw);
        R.check_opening ~rules ~plan ~anchor:(anchor latest) ~values target)) in
    need "new snapshot did not verify the stopped root" (publish (source sha256) = Ok plan.anchor_state_root);
    need "another genuine quorum substituted for the attached parent"
      (publish (fun _ -> Ok (parent voters first)) = Error "snapshot opening parent differs");
    need "missing rotated evidence accepted" (publish (fun _ -> Error "missing prefix") = Error "missing prefix");
    let reader head = Lwt_main.run (Octra_node_runtime.Sync_publish.parent_reader
      ~rules ~data_dir:dir ~head ~plan ~read:journal (fun () -> Lwt.return_error "no published snapshot")) in
    let cold = reader tip.epoch_id in
    let kept = get (cold 12L) in
    need "retired parent differs from the signed child"
      (Octra_consensus.C_parent_commit.encode kept = Octra_consensus.C_parent_commit.encode (parent voters chosen));
    need "retired parent did not prove the stopped root" (publish cold = Ok plan.anchor_state_root);
    need "missing unexpired child used the retired parent"
      (reader at.epoch_id 12L = Error "snapshot opening record missing");
    if series then Test_workspace.with_dir "rotated-snapshot" (fun target ->
      let values = List.init R.width (fun n -> match journal (Int64.sub tip.epoch_id (Int64.of_int (succ n))) with
        | F.Valid record -> record.finalize | _ -> failwith "recent signed root missing") in
      let used = ref [] and retained = source sha256 in
      let saved epoch = used := epoch :: !used; retained epoch in
      let read = resolve tip.epoch_id journal saved in
      let anchor = anchor tip in
      ignore (R.verify ?policy:(G.table_quorum rules) ~anchor:tip values |> get);
      get (R.write_opening ~rules ~plan ~anchor ~values ~read target);
      need "rotation did not recover the anchored prefix" (!used = [12L]
        && R.check_opening ~rules ~plan ~anchor ~values target = Ok plan.anchor_state_root);
      Printf.printf "status = pass case = rotated_snapshot height = %Ld saved_child = 12 bytes = %d\n%!"
        tip.epoch_id (Unix.stat (Filename.concat target R.opening_name)).st_size);
    let store = Filename.concat (Filename.concat dir "finality") "signed_parents" in
    let prior = store ^ ".prior" in
    Unix.rename store prior;
    Unix.close (Unix.openfile store [Unix.O_WRONLY; Unix.O_CREAT; Unix.O_EXCL] 0o600);
    let next = after 4109 tip in put next;
    check_row 13 third;
    need "unreadable retired store produced a parent" (Result.is_error (reader next.epoch_id 12L));
    Unix.unlink store;
    Unix.rename prior store;
    let last = after 4110 next in put last;
    need "retired child was not copied on retry" (read voters 13 = F.Missing
      && Result.map Octra_consensus.C_parent_commit.encode (reader last.epoch_id 13L)
         = Ok (Octra_consensus.C_parent_commit.encode (parent voters second)));
    if series then Test_workspace.with_dir "first-snapshot" (fun target ->
      let values = List.init R.width (fun n -> match journal (Int64.sub last.epoch_id (Int64.of_int (succ n))) with
        | F.Valid record -> record.finalize | _ -> failwith "recent signed root missing") in
      let anchor = anchor last in
      get (R.write_opening ~rules ~plan ~anchor ~values ~read:(reader last.epoch_id) target);
      need "first snapshot after rotation did not prove the stopped root"
        (R.check_opening ~rules ~plan ~anchor ~values target = Ok plan.anchor_state_root);
      Printf.printf "status = pass case = first_snapshot height = %Ld bytes = %d\n%!"
        last.epoch_id (Unix.stat (Filename.concat target R.opening_name)).st_size);
    let other = C.make_validator_set (List.tl voters.C.validators) in
    need "first row accepted other roster" (match read other 11 with F.Invalid _ -> true | _ -> false);
    Printf.printf "status = pass case = opening_rotation first = 11 last = 4108\n%!")

let test ~series raw =
  let size_case count size =
    let n = Z.of_int64 count and bytes = Z.of_int64 size in
    let allowed = Z.sign n > 0 && Z.compare bytes (Z.mul n (Z.of_int 5)) >= 0
      && Z.compare bytes (Z.mul n (Z.of_int 4_000_004)) <= 0 in
    need "opening size differs from framed capacity" (R.opening_size ~count size = allowed) in
  List.iter (fun count -> List.iter (size_case count)
    [-1L; 0L; 4L; 5L; 9L; 10L; 4_000_003L; 4_000_004L; 4_000_005L; 8_000_008L;
     8_000_009L; 32_000_001L; Int64.max_int])
    [-1L; 0L; 1L; 2L; 8L; 25000L; Int64.div Int64.max_int 5L; Int64.max_int];
  let head = Yojson.Safe.Util.(to_string (member "head" (Yojson.Safe.from_string raw))) in
  let rules = Octra_node_runtime.Opening_release.stopped ~sha256:(J.hex raw) ~head raw |> get in
  let origin = Option.get (G.stopped_parent rules) and plan = Option.get (G.validator_quorum_activation rules) in
  reward_history rules origin;
  let voters = origin.voters and policy = G.table_quorum rules in
  let block i before prior keys =
    J.sign voters (Int64.of_int i) before (J.hex ("snapshot " ^ string_of_int i)) prior keys in
  let first keys previous = block 11 (hex previous) None keys in
  let good = first (take 5 members) origin.previous in
  rotation ~series rules voters block good;
  let check ?(declared = voters) first height result =
    Test_workspace.with_dir "stopped-roots" (fun dir ->
      let rec chain i current history =
        if i > height then current, history else
        let set = if current.C.epoch_id = 11L then declared else voters in
        chain (i + 1) (block i (hex current.C.header.proposed_state_root) (Some (parent set current))
          (take 5 members)) (current :: history) in
      let final, history = chain 12 first [] in
      let anchor = B.Sync_anchor.make ~steps:[] ~finalize:final ~validator_set:(if height = 11 then declared else voters) in
      let values = take R.width history in
      need "requested unsigned history" (R.history_length (Some rules) final.epoch_id = Ok (List.length values));
      let reads = ref [] in
      let read epoch =
        reads := epoch :: !reads;
        let f = List.find (fun (row : C.finalize) -> row.epoch_id = epoch) history in
        Option.to_result ~none:"missing test parent" f.parent_commit in
      let write = R.write_opening ~rules ~plan ~anchor ~values ~read dir in
      (match result with
       | Error why -> need "unexpected writer result" (write = Error why)
       | Ok () ->
           get write;
           let proven = R.verify ?policy ~anchor:final values |> get in
           need "history floor differs" (List.length proven = List.length values + 1
             && fst (List.hd (List.rev proven)) = max 11 (height - R.width));
           need "full stopped root differs" (R.check_opening ~rules ~plan ~anchor ~values dir = Ok origin.head.state_root);
           need "archive reached unsigned epoch" (List.for_all (fun h -> h >= 12L) !reads);
           need "opening file presence differs" (Sys.file_exists (Filename.concat dir R.opening_name) = (height > 76)));
      Test_workspace.with_dir "received-roots" (fun received ->
        if height > 76 then begin
          let channel = open_out_bin (Filename.concat received R.opening_name) in
          Fun.protect ~finally:(fun () -> close_out channel) (fun () ->
            List.iter (fun (f : C.finalize) ->
              if f.epoch_id >= 12L && f.epoch_id < Int64.of_int (height - R.width) then
                let bytes = Octra_consensus.C_parent_commit.encode (Option.get f.parent_commit) in
                output_binary_int channel (String.length bytes); output_string channel bytes) history)
        end;
        need "unexpected receiver result"
          (R.check_opening ~rules ~plan ~anchor ~values received = Result.map (fun () -> origin.head.state_root) result))) in
  need "unsigned checkpoint accepted" (R.history_length (Some rules) 10L = Error "snapshot precedes signed history");
  need "historic history shortened" (R.history_length None 11L = Ok 11);
  List.iter (fun h -> check good h (Ok ())) [11; 12; 75; 76; 77; 78];
  let declared = C.make_weighted_validator_set
    (List.map (fun (v, w) -> v, Z.add w w) (C.weights_of_set voters)) |> get in
  List.iter (fun h ->
    check ~declared good h (Error "opening successor signer set differs");
    check (first (take 4 members) origin.previous) h (Error "snapshot opening qc qc_quorum");
    check (first (take 5 members) (H.proposal_id good.header)) h (Error "opening successor predecessor differs"))
    [11; 12; 76; 78];
  Printf.printf "status = pass case = stopped_snapshot first = 11 checkpoints = 6 refusals = 13\n%!"

let images packet digest data exporter earlier later tip =
  let module M = B.State_sync_manifest in
  let module A = B.Sync_anchor in
  let module F = Octra_node_runtime.Consensus_finality_journal in
  let module P = Octra_consensus.C_parent_commit in
  let raw = Price_bridge.read packet in
  need "opening packet digest differs" (J.hex raw = digest);
  let head = Yojson.Safe.Util.(to_string (member "head" (Yojson.Safe.from_string raw))) in
  let rules = get (Octra_node_runtime.Opening_release.stopped ~sha256:digest ~head raw) in
  let origin = Option.get (G.stopped_parent rules) and plan = Option.get (G.validator_quorum_activation rules) in
  let set = origin.voters in
  let trusted = get (A.encoded_validator_set set) in
  let exporter_set = C.make_validator_set [List.find (fun (v : C.validator_info) -> v.address = exporter) trusted.validators] in
  let checked id =
    let dir = B.State_sync.snapshot_dir data id in
    let stored = get (M.load_certificate (B.State_sync.snapshot_certificate_path dir)) in
    let cert = get (M.verify_reference_certificate ~rules ~validator_set:trusted ~exporter_set stored) in
    need "snapshot id differs" (cert.manifest.snapshot_id = id);
    let anchor = get (A.decode (Option.get (M.finality cert))) in
    let entry name = List.find (fun (f : M.file) -> f.path = name) cert.manifest.files in
    let bytes = Price_bridge.read (Filename.concat dir R.name) and window = entry R.name in
    need "signed ready file differs" (J.hex bytes = window.sha256 && Int64.of_int (String.length bytes) = window.size);
    let values = get (R.decode bytes) in
    ignore (get (R.verify ?policy:(G.table_quorum rules) ~anchor:(A.finality anchor) values));
    need "signed history did not reach stopped root"
      (R.check_opening ~rules ~plan ~anchor ~values dir = Ok origin.head.state_root);
    let file = entry R.opening_name in
    cert, R.saved_parent ~checkpoint:cert.checkpoint.epoch ~size:file.size ~sha256:file.sha256
      (Filename.concat dir R.opening_name) in
  let prior, _ = checked earlier and after, compare = checked later in
  let high = prior.checkpoint.epoch and tip = Int64.of_string tip in
  let low = Int64.sub high (Int64.of_int R.width) in
  let read epoch = F.read_committed_epoch_validated ~rules ~chain_id:prior.checkpoint.chain_id
    ~validator_set:set ~epoch data in
  need "retirement lacks a verified later certificate"
    (match read tip with F.Valid row -> row.finalize.epoch_id = tip
      && high <= Int64.sub tip F.history_limit | _ -> false);
  need "later snapshot does not cover earlier ready window"
    (high <= Int64.sub after.checkpoint.epoch (Int64.of_int (R.width + 1)));
  let actual = Lwt_main.run (Octra_node_runtime.Sync_publish.parent_reader
    ~rules ~data_dir:data ~head:tip ~plan ~read (fun () -> Lwt.return_ok prior)) in
  for i = 0 to R.width + 1 do
    let epoch = Int64.sub high (Int64.of_int i) in
    need "covered height unexpectedly has a local certificate" (read epoch = F.Missing);
    need "published parent bytes differ between snapshots" (P.encode (get (actual epoch)) = P.encode (get (compare epoch)))
  done;
  need "missing successor received historical signatures"
    (actual (Int64.succ high) = Error "snapshot opening record missing");
  Printf.printf "case = published_parents first = %Ld last = %Ld matched = %d later = %Ld tip = %Ld\n%!"
    (Int64.pred low) high (R.width + 2) after.checkpoint.epoch tip

let () = match Array.to_list Sys.argv with
  | [_; path] -> test ~series:false (Price_bridge.read path)
  | [_; path; "--series"] -> test ~series:true (Price_bridge.read path)
  | [_; "--images"; packet; digest; data; exporter; earlier; later; tip] ->
    images packet digest data exporter earlier later tip
  | _ -> invalid_arg "expected opening file, series or signed images"