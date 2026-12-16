(* SPDX-License-Identifier: BSD-3-Clause *)
(* Copyright (c) 2023-2026 Octra Labs <dev@octra.org> *)

module K = Octra_core
module N = Octra_node_runtime
module C = Octra_consensus.C_types
module H = Octra_consensus.C_hash
module B = Octra_consensus.C_engine
module D = Octra_consensus.C_driver
module V = Octra_consensus.C_vote_log
module F = Octra_consensus.Finality_log
module J = N.Consensus_finality_journal
module P = Octra_consensus.C_parent_commit
module Clock = Octra_consensus.Epoch_time

let chain_id = Opening_pair.chain
let need = Opening_chain.require
let ok = Opening_chain.get
let run = Lwt_main.run
let raw = Opening_chain.raw
let stamp h = 10. *. float_of_int h

let offer_domain file pins =
  let packet = In_channel.with_open_bin file In_channel.input_all in
  let field row name = Yojson.Safe.Util.(member name row |> to_string) in
  let head = field (Yojson.Safe.from_string packet) "head" in
  let pins = Yojson.Safe.from_file pins in
  let fields = Yojson.Safe.Util.to_assoc pins in
  let predecessor = match List.assoc_opt "opening_set_hash" fields, List.assoc_opt "historical_set_hash" fields with
    | Some (`String hash), None -> `Stopped hash
    | None, Some (`String hash) -> `Certified hash
    | _ -> failwith "offer requires one signer set" in
  let trust, _ = N.Opening_release.sealed ~sha256:(field pins "package_sha256") ~head ~predecessor packet |> ok in
  let epoch = Int64.succ (Int64.of_int (K.Head_manifest.of_json head).epoch_id) in
  K.Tx_signature.assigned trust.rules ~chain_id:trust.chain ~epoch |> ok

type voter = {dir : string; node : D.t; last : C.finalize option ref}

let create ~set ~data ~address ~key ~public body =
  let module S = Octra_net.P2p_swarm in
  let sign = Mirage_crypto_ec.Ed25519.sign ~key in
  let verify who msg signature = Option.fold ~none:false ~some:(fun pubkey_raw ->
    H.verify_ed25519 ~pubkey_raw ~msg ~signature) (C.pubkey_of_addr set who) in
  let env = function "OCTRA_ADVERTISE_HOST" -> Some "127.0.0.1" | "OCTRA_PEERS" -> Some "127.0.0.1:2" | _ -> None in
  let local = run (Octra_net.P2p_advertise.read ~env ~listen_port:1) |> ok in
  let last = ref None in
  let height () = Option.fold ~none:0L ~some:(fun (f : C.finalize) -> f.epoch_id) !last in
  let root () = Option.fold ~none:(String.make 32 '\x00') ~some:(fun (f : C.finalize) -> f.header.proposed_state_root) !last in
  let swarm = S.create ~local {listen_port = 1; chain_id; node_id = Octra_net.P2p_handshake.node_id_of_pubkey public;
    node_addr = address; pubkey_raw = public; consensus_config_hash = raw (Opening_chain.digest chain_id);
    binary_hash = raw (Opening_chain.digest "historical signer"); require_binary_hash = false; upgrade_plan = None;
    profile_plan = []; allowed_pubkeys = []; bootstrap_peers = []; max_peers = 0;
    sign_fn = sign; best_epoch_fn = height; best_root_fn = root} in
  let check_parent ~epoch_id parent = match !last, parent with
    | None, None when epoch_id = 1L -> Ok ()
    | Some f, Some proof when epoch_id = Int64.succ f.epoch_id ->
      let expected = P.{chain_id; epoch_id = f.epoch_id; proposal_id = f.proposal_id; state_root = root ();
        validator_set_hash = Octra_consensus.C_config.validator_set_hash set} in
      if P.validate expected proof = P.Valid then Ok () else Error "historical parent differs"
    | _ -> Error "historical height differs" in
  let check (p : C.propose) =
    let header = p.header in
    let row, hashes, _ = body header.epoch_id in
    let previous = Option.map (fun (f : C.finalize) -> ok (Clock.of_seconds f.header.ts)) !last in
    header.prev_state_root = root () && header.proposed_state_root = raw row.K.Epochlog.state_root
    && header.txid_hi = Int64.pred (Int64.add row.start_txid (Int64.of_int row.tx_count))
    && header.ts = row.finalized_at && header.creator_addr = row.proposer.creator_addr && p.round = row.proposer.commit_round
    && p.tx_hashes = hashes && header.tx_list_hash = B.tx_list_hash_for_header hashes
    && header.receipt_root = H.receipt_root [] && header.parent_commit_hash = H.parent_commit_hash_opt p.parent_commit
    && Result.is_ok (check_parent ~epoch_id:header.epoch_id p.parent_commit)
    && Result.is_ok (Clock.check_proposal ~rule:Historical ~kind:Fresh ~now:(stamp row.id) ~previous ~entry:header.ts) in
  let before ~epoch_id ~round ~proposal_id ~proposed_state_root ~txid_hi ~proposal_wire ~vote_wire =
    let _, hashes, txs = body epoch_id in
    let hashes = List.map F.hex hashes in
    Lwt.return (N.Consensus_proposal.handle_before_precommit
      {chain_id; validator_set = (fun () -> set); current_tx_hashes = (fun () -> hashes);
       cached_bundle = (fun pid -> if pid = proposal_id then
         Some (hashes, List.map (fun tx -> Yojson.Safe.to_string (K.Transaction.to_yojson tx)) txs, []) else None);
       sync_bundle = (fun ~tx_hashes:_ ~txs:_ ~receipts_json:_ -> failwith "unexpected historical bundle change");
       mark_unsynced = (fun () -> ()); write_pending = K.Wal.write_pending_commit data; now = (fun () -> stamp (Int64.to_int epoch_id))}
      ~epoch_id ~round ~proposal_id ~proposed_state_root ~txid_hi ~validator_addr:address ~proposal_wire ~vote_wire) in
  let finalized ~validator_set (f : C.finalize) =
    let row, hashes, txs = body f.epoch_id in
    let expected = P.{chain_id; epoch_id = Int64.succ (height ()); proposal_id = H.proposal_id f.header;
      state_root = raw row.K.Epochlog.state_root; validator_set_hash = Octra_consensus.C_config.validator_set_hash set} in
    need "historical quorum differs" (P.validate expected C.{validator_set; certificate = certificate_of_finalize f} = P.Valid
      && Result.is_ok (check_parent ~epoch_id:f.epoch_id f.parent_commit));
    ignore (J.stage data ~chain_id ~validator_set ~bundle:{tx_hashes = List.map F.hex hashes; txs = List.map (fun tx -> K.Transaction.Exact tx) txs; receipts_json = []} f);
    F.write data (F.of_finalize f);
    J.promote_applied data ~epoch:f.epoch_id ~state_root:f.header.proposed_state_root;
    K.Wal.delete_pending_commits_for_epoch data (Int64.to_int f.epoch_id);
    last := Some f;
    Lwt.return_unit in
  let config = D.{chain_id; my_addr = address; sign_fn = sign; verify_fn = verify; role_can_vote = (fun () -> true);
    can_vote = (fun () -> true); execute_fn = check; verify_parent_commit = check_parent;
    verify_proposal = (fun p -> Lwt.return (if check p then Proposal_accept else Proposal_reject));
    on_finalized = finalized; make_proposal = (fun _ -> Lwt.return_none); before_precommit_broadcast = before;
    lookup_epoch_root = (fun h -> if h = height () then Some (root ()) else None); local_head_epoch = height;
    lookup_bundle = (fun _ -> None); lookup_catchup_range = (fun ~from_epoch:_ ~max_epochs:_ -> `NotFound);
    on_resource_attestation = (fun _ -> Lwt.return_unit); scheduled_validator_set_config = None;
    load_scheduled_validator_set_config = (fun () -> Lwt.return_none); resource_committee_config = None} in
  let vote_log = V.disk ~data_dir:data in
  need "historical signer directory already used" (V.floor vote_log = Ok None);
  F.ensure_dir data;
  let node = D.create ~config ~validator_set:set ~swarm ~start_height:1L ~vote_log
    ~sync_log:(Octra_consensus.C_sync_log.memory ()) ~relief_log:(Octra_consensus.C_relief_log.memory ()) in
  ok (D.prepare_vote_log node (Ok []));
  {dir = data; node; last}

let saved voter epoch kind pid =
  let node = voter.node and round = 0 in
  let validator = node.config.my_addr in
  let log = V.disk ~data_dir:voter.dir in
  let votes = V.round_votes log ~chain_id ~validator ~epoch_id:epoch ~round |> ok in
  match List.filter (fun (v : C.vote) -> v.vote_type = kind) votes with
  | [v] when v.proposal_id = pid && H.verify_vote ~pubkey_raw:(Option.get (C.pubkey_of_addr node.engine.vs validator)) v -> v
  | _ -> failwith "historical signer vote missing"

let certify members body parent count =
  let epoch = Int64.of_int count in
  let row, hashes, _ = body epoch in
  let leader = List.find (fun v -> B.am_i_leader v.node.engine) members in
  let header = C.{proto_version = Octra_consensus.C_protocol.version_for_epoch epoch; chain_id; epoch_id = epoch;
    prev_state_root = raw row.K.Epochlog.prev_state_root; proposed_state_root = raw row.state_root;
    tx_list_hash = B.tx_list_hash_for_header hashes; receipt_root = H.receipt_root []; parent_commit_hash = H.parent_commit_hash_opt parent;
    creator_addr = leader.node.config.my_addr; txid_hi = Int64.pred (Int64.add row.start_txid (Int64.of_int row.tx_count));
    ts = row.finalized_at} in
  B.do_propose ?parent_commit:parent leader.node.engine header hashes ~sign_fn:leader.node.config.sign_fn;
  let proposal = Option.get leader.node.engine.current_proposal in
  let pid = H.proposal_id header in
  List.iter (fun v ->
    let node = v.node in
    need "historical proposal refused" (node.config.execute_fn proposal
      && H.verify_propose ~pubkey_raw:(Option.get (C.pubkey_of_addr node.engine.vs proposal.proposer)) proposal);
    if v != leader then B.on_propose node.engine proposal ~sign_fn:node.config.sign_fn
      ~verify_fn:node.config.verify_fn ~execute_fn:node.config.execute_fn) members;
  let deliver kind =
    List.iter (fun v -> run (D.process_outputs v.node)) members;
    let votes = List.map (fun v -> saved v epoch kind pid) members in
    List.iter (fun v -> List.iter (fun vote -> B.on_vote v.node.engine vote ~sign_fn:v.node.config.sign_fn) votes) members in
  deliver C.Prevote;
  deliver C.Precommit;
  List.iter (fun v ->
    run (D.process_outputs v.node);
    let f = Option.get !(v.last) in
    need "historical signer did not advance" (f.proposal_id = pid && f.epoch_id = epoch
      && V.floor (V.disk ~data_dir:v.dir) = Ok (Some epoch) && v.node.engine.state.height = Int64.succ epoch);
    ignore (saved v epoch C.Precommit pid)) members;
  let f = Option.get !(leader.last) in
  Some C.{validator_set = leader.node.engine.vs; certificate = certificate_of_finalize f}

let seats ~address (set : C.validator_set) =
  let indices = List.init set.n Fun.id in
  let leader epoch_id =
    let who = (C.leader_of set ~epoch_id ~round:0).address in
    List.find (fun i -> address i = who) indices in
  let add seats i = if List.length seats = 3 || List.mem i seats then seats else seats @ [i] in
  List.fold_left add [] (leader 11L :: leader 12L :: indices)

let history dir ~owners ~set ~address ~key ~public (head : K.Head_record.t) =
  let old = Filename.concat dir "old" in
  Opening_archive.read old (fun db ->
    let body epoch =
      let row = K.Store_chaindata.checked_epoch_header db (Int64.to_int epoch) |> ok in
      let txs = List.init row.tx_count (fun i ->
        let id = Int64.add row.start_txid (Int64.of_int i) in
        let hash, wire = Option.get (K.Store_chaindata.get_tx_by_txid db id) in
        let tx = K.Transaction.of_yojson (Yojson.Safe.from_string wire) |> ok in
        need "certified input differs" (K.Transaction.hash tx = hash && K.Tx_signature.check (Network chain_id) tx = Ok ());
        raw hash, tx) in
      row, List.map fst txs, List.map snd txs in
    let members = List.map (fun i ->
      let folder = Filename.concat dir (string_of_int i) in
      Unix.mkdir folder 0o700;
      let data = Filename.concat folder "data" in
      Opening_archive.copy old data;
      create ~set ~data ~address:(address i) ~key:(key i) ~public:(public i) body) owners in
    let final = List.fold_left (certify members body) None (List.init head.epoch_id succ) |> Option.get in
    need "historical signers stopped at another root" (final.certificate.header.proposed_state_root = raw head.state_root
      && final.certificate.header.ts = head.ts && final.certificate.header.txid_hi = head.txid_hi);
    List.iter (fun v -> run (D.stop v.node)) members;
    Printf.printf "event = historical_signers head = %d voters = %d time = %.3f\n%!" head.epoch_id (List.length members) head.ts)

let inspect ~prior ~active ~owner ~required ~sha256 dir package through =
  let old = Filename.concat (Filename.dirname (Filename.dirname dir)) "old" in
  let trust, _ = N.Opening_release.funding ~sha256 ~head:(K.Head_manifest.contents old) package |> ok in
  let graph = Option.get trust.rules in
  let floor = V.disk ~data_dir:dir in
  let head = K.Head_manifest.load dir |> Option.get in
  let first = through = 10 in
  let durable = V.floor floor |> ok |> Option.get in
  need "historical signer floor differs" (if first then head.epoch_id = 10 && durable = 10L
    else durable >= Int64.of_int through && durable <= Int64.of_int head.epoch_id);
  if first then begin
    let files = Sys.readdir (Filename.concat dir "vote_log") |> Array.to_list |> List.filter (fun f -> Filename.check_suffix f ".vote") in
    need "unexpected signing records at historical stop" (List.length files = 2 && K.Wal.read_pending_commits dir = [])
  end;
  Opening_archive.read dir (fun db ->
    let step last i =
      let epoch = Int64.of_int i and set = if i <= 10 then prior else active in
      let row = ok (K.Store_chaindata.checked_epoch_header db i) in
      let f = match J.read_committed_epoch_validated ~rules:graph ~chain_id ~validator_set:set ~epoch dir with
        | Valid r -> r.finalize | Invalid why -> failwith why | Missing -> failwith "signer certificate missing" in
      let pid = H.proposal_id f.header in
      need "signer certificate differs from history" (f.proposal_id = pid && f.epoch_id = epoch
        && f.header.ts = row.finalized_at && f.header.proposed_state_root = raw row.state_root
        && f.header.txid_hi = Int64.pred (Int64.add row.start_txid (Int64.of_int row.tx_count))
        && row.proposer.creator_addr = f.header.creator_addr && row.proposer.commit_round = f.commit_round
        && f.header.prev_state_root = raw row.prev_state_root);
      (match last, f.parent_commit with
       | None, None when i = 1 -> ()
       | Some (p : C.finalize), Some parent ->
         let voters = if i <= 11 then prior else active in
         let expected = P.{chain_id; epoch_id = Int64.pred epoch; proposal_id = p.proposal_id;
           state_root = p.header.proposed_state_root; validator_set_hash = Octra_consensus.C_config.validator_set_hash voters} in
         let policy = J.quorum ~rules:graph ~chain_id expected.epoch_id |> ok in
         need "signer certificate parent differs" (P.validate ?policy expected parent = P.Valid
           && f.header.parent_commit_hash = H.parent_commit_hash parent)
       | _ -> failwith "signer history is not consecutive");
      if first && i = 10 then begin
        let votes = V.round_votes floor ~chain_id ~validator:owner ~epoch_id:epoch ~round:f.commit_round |> ok in
        need "own historical votes missing" (List.map (fun (v : C.vote) -> v.vote_type) votes = [C.Prevote; C.Precommit]
          && List.for_all (fun (v : C.vote) -> v.proposal_id = pid && H.verify_vote ~pubkey_raw:(Option.get (C.pubkey_of_addr set owner)) v) votes)
      end;
      if i > 10 then need "opening signing quorum differs"
        (List.sort String.compare (List.map (fun (v : C.vote) -> v.validator) f.precommits) = List.sort String.compare required);
      Some f in
    ignore (List.fold_left step None (List.init through succ)));
  Printf.printf "event = signer_history through = %d owner = %s\n%!" through owner

let joined ~evidence ~sha256 dir packet =
  let head = Yojson.Safe.Util.(member "head" (Yojson.Safe.from_string packet) |> to_string) in
  let rules = ok (N.Opening_release.stopped ~sha256 ~head packet) in
  let origin = Option.get (K.Rule_graph.stopped_parent rules) in
  let set = origin.voters and first = origin.head.epoch_id + 1 in
  let read height = match J.read_committed_epoch_validated ~rules ~chain_id ~validator_set:set ~epoch:(Int64.of_int height) dir with
    | J.Valid record -> record.finalize | J.Invalid why -> failwith why | J.Missing -> failwith "joined certificate missing" in
  let parent f = C.{validator_set = set; certificate = certificate_of_finalize f} in
  let start = read first in
  need "joined opening differs" (start.parent_commit = None && K.Opening_successor.header origin start.header = Ok ());
  let step db previous height =
    let final = read height and row = ok (K.Store_chaindata.checked_epoch_header db height) in
    let saved = Option.get final.parent_commit in
    let checked = ok (N.Consensus_parent_commit.validate ~rules ~chain_id saved) in
    need "joined certificate used another parent" (P.same_block checked (parent previous)
      && checked.validator_set = set && final.header.parent_commit_hash = H.parent_commit_hash saved);
    need "joined certificate differs from the ledger" (final.header.proposed_state_root = raw row.state_root
      && final.header.prev_state_root = raw row.prev_state_root && final.header.prev_state_root = previous.header.proposed_state_root
      && final.header.ts = row.finalized_at && final.header.txid_hi = Int64.pred (Int64.add row.start_txid (Int64.of_int row.tx_count)));
    let owners = List.map (fun (v : C.vote) -> v.validator) final.precommits in
    (match evidence with
     | `Owners required -> need "joined vote owners differ" (List.sort String.compare owners = List.sort String.compare required)
     | `Root root ->
       need "ordinary quorum differs" (List.length set.validators = 7 && List.length (List.sort_uniq String.compare owners) >= 5);
       if height = first + 2 then need "ordinary ledger root differs" (row.state_root = root));
    final in
  let last = Opening_archive.read dir (fun db -> List.fold_left (step db) start [first + 1; first + 2]) in
  Printf.printf "event = joined_history first = %d through = %d voters = %d\n%!" first (first + 2) (List.length last.precommits)

let check_voters ~rules ~opening ~dir ~store ~chaindata (row : J.record) =
  let module A = Octra_bootstrap.Sync_anchor in
  let policy = K.Rule_graph.table_quorum rules in
  let trusted = ok (A.encoded_validator_set opening) in
  let deps = N.Sync_chain.{data_dir = dir; chain_id; store; chaindata;
    read_finality = (fun h -> J.read_committed_epoch ~rules ~chain_id ~epoch:h dir);
    certificate_path = (fun () -> Filename.concat dir "state_sync/certificate.json")} in
  let steps = ok (run (N.Sync_chain.build ?policy deps ~head_epoch:row.finalize.epoch_id trusted row.validator_set)) in
  let encoded = A.encode (A.make ~steps ~finalize:row.finalize ~validator_set:row.validator_set) in
  ignore (ok (A.verify_path ?policy ~validator_set:trusted encoded))

let member ~sha256 ~owner ~pubkey dir packet epoch =
  let module S = K.Store_irmin in
  let head = Yojson.Safe.Util.(member "head" (Yojson.Safe.from_string packet) |> to_string) in
  let rules = ok (N.Opening_release.stopped ~sha256 ~head packet) in
  let origin = Option.get (K.Rule_graph.stopped_parent rules) in
  need "member certificate precedes opening" (epoch > Int64.of_int origin.head.epoch_id);
  let name = Filename.concat dir ("finality/committed/" ^ Int64.to_string epoch ^ ".json") in
  let set = Yojson.Safe.Util.(member "validator_set" (Yojson.Safe.from_file name) |> to_string)
    |> Base64.decode_exn |> Octra_consensus.C_codec.decode_validator_set in
  let row = match J.read_history_epoch_validated ~rules ~chain_id ~validator_set:set ~epoch dir with
    | Valid row -> row | Invalid why -> failwith why | Missing -> failwith "member certificate missing" in
  let f = row.finalize in
  need "member certificate height differs" (f.epoch_id = epoch && f.header.epoch_id = epoch);
  match List.filter (fun (vote : C.vote) -> vote.validator = owner) f.precommits with
  | [] -> None
  | [vote] ->
    need "member precommit differs" (C.pubkey_of_addr set owner = Some pubkey && vote.chain_id = chain_id
      && vote.epoch_id = epoch && vote.round = f.commit_round && vote.vote_type = C.Precommit
      && vote.proposal_id = H.proposal_id f.header && H.verify_vote ~pubkey_raw:pubkey vote);
    Opening_archive.read dir (fun chaindata ->
      let store = run (S.open_store ~readonly:true (Filename.concat dir "irmin_store")) in
      Fun.protect ~finally:(fun () -> run (S.close store)) (fun () ->
        check_voters ~rules ~opening:origin.voters ~dir ~store ~chaindata row;
        let ledger = ok (K.Store_chaindata.checked_epoch_header chaindata (Int64.to_int epoch)) in
        need "member certificate ledger root differs" (raw ledger.state_root = f.header.proposed_state_root);
        Some (vote.round, F.hex vote.proposal_id, ledger.state_root)))
  | _ -> failwith "duplicate member precommit"

let wallet_epoch ?(member = false) ~sha256 ~recipient dir packet height inspect =
  let module S = K.Store_irmin in
  let module Db = K.Store_chaindata in
  let head = Yojson.Safe.Util.(member "head" (Yojson.Safe.from_string packet) |> to_string) in
  let rules = ok (N.Opening_release.stopped ~sha256 ~head packet) in
  let origin = Option.get (K.Rule_graph.stopped_parent rules) in
  let epoch = Int64.of_int height in
  let record = match J.read_committed_epoch ~rules ~chain_id ~epoch dir with
    | J.Valid row -> row | J.Invalid why -> failwith why | J.Missing -> failwith "funding certificate missing" in
  let final = record.finalize in
  need "wallet opening membership differs" (C.is_validator origin.voters recipient = member);
  Opening_archive.read dir (fun db ->
    let row = ok (Db.checked_epoch_header db height) in
    let wire = List.init row.tx_count (fun i ->
      let hash, bytes = Option.get (Db.get_tx_by_txid db (Int64.add row.start_txid (Int64.of_int i))) in
      let tx = ok (K.Transaction.of_yojson (Yojson.Safe.from_string bytes)) in
      need "stored funding transaction hash differs" (K.Transaction.hash tx = hash);
      hash, tx) in
    let tx_hashes, txs = List.split wire in
    let receipts_json = Option.get (K.Preverify_receipt_store.read dir ~epoch_id:height) in
    ok (J.validate_bundle ~rules final {tx_hashes; txs = List.map (fun tx -> K.Transaction.Exact tx) txs; receipts_json});
    let store = run (S.open_store ~readonly:true (Filename.concat dir "irmin_store")) in
    Fun.protect ~finally:(fun () -> run (S.close store)) (fun () ->
      check_voters ~rules ~opening:origin.voters ~dir ~store ~chaindata:db record;
      let epoch_index_root = Option.get (snd (Db.get_epoch_index_commitment db height)) in
      let leaf path =
        let proof = run (S.merkle_proof_at_epoch store height path) |> ok in
        let ledger_state_root = proof.ledger_state_root in
        let root = K.Epoch_index_commitment.folded_state_root ~ledger_state_root ~epoch_index_root in
        need "funding proof root differs" (row.state_root = root && raw root = final.header.proposed_state_root);
        ok (S.verify_merkle_proof_det ~ledger_state_root ~path ~proof:proof.proof) |> Option.get in
      inspect final row.state_root wire leaf))

let payment ?bond ~sha256 ~address dir packet height digest amount =
  let recipient = address 7 in
  wallet_epoch ~sha256 ~recipient dir packet height (fun final _ wire leaf ->
    let epoch = final.epoch_id in
    let tx = match List.filter (fun (id, _) -> id = digest) wire with
      | [_, tx] -> tx | _ -> failwith "funding hash not in certificate" in
    ok (K.Tx_signature.check (K.Tx_signature.Network chain_id) tx);
    let from, dest, op, debit = match bond with
      | None -> address 0, recipient, K.Transaction.Standard, 1004000
      | Some _ -> recipient, K.Validator_registry.escrow_address, K.Transaction.ValidatorBond, 1000000 in
    need "signed funding terms differ" (tx.from = from && tx.to_ = dest && tx.op_type = op
      && tx.amount = Z.of_int debit && tx.ou = Z.of_int 1000 && tx.nonce = 1);
    let balance who = ok (K.Account_pack.balance (leaf (K.Store_irmin.account_data_path who))) in
    match bond with
    | None -> need "certified recipient balance differs" (balance recipient = amount)
    | Some pubkey ->
      let module R = K.Validator_registry in
      let registry = ok (R.of_string (leaf ["meta"; R.meta_key])) in
      let entry = Option.get (R.find recipient registry) in
      need "certified bond differs" (entry.bond = amount && entry.pubkey = pubkey && entry.bonded_epoch = epoch);
      need "bond balances differ" (balance recipient = Z.of_int 3000 && balance dest = Z.of_int 8000000))

let ready ~first ~sha256 ~address ~pubkey dir packet height bonded =
  wallet_epoch ~sha256 ~recipient:address dir packet height (fun final _ wire leaf ->
    let epoch = final.epoch_id in
    let module R = K.Validator_registry in
    let tx = match List.filter (fun (_, tx) -> tx.K.Transaction.from = address && tx.op_type = ValidatorReady) wire with
      | [_, tx] -> tx | _ -> failwith "signed readiness missing" in
    ok (K.Tx_signature.check (K.Tx_signature.Network chain_id) tx);
    let ready = ok (R.ready_payload_of_message tx.message) in
    let entry = Option.get (R.find address (ok (R.of_string (leaf ["meta"; R.meta_key])))) in
    let module F = K.Set_fold in
    let duty = F.receipt ~address (ok (F.of_string (leaf ["meta"; F.meta_key]))) in
    let stage = if first then tx.nonce = 2 && entry.ready_epoch = None && duty.pulse = Some epoch
      else tx.nonce > 2 && entry.ready_epoch = Some epoch in
    need "certified readiness differs" (stage && tx.to_ = address
      && tx.ou = Z.of_int 1000 && tx.public_key = Some (Base64.encode_exn pubkey)
      && ready.consensus_pubkey_b64 = Base64.encode_exn pubkey && Option.is_some ready.head_proposal_id
      && ready.head_epoch < epoch && entry.bonded_epoch = bonded
      && entry.pubkey = pubkey && entry.bond = Z.of_int 1000000))