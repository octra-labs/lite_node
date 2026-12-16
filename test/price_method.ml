(* SPDX-License-Identifier: BSD-3-Clause *)
(* Copyright (c) 2023-2026 Octra Labs <dev@octra.org> *)

module K = Octra_core
module T = K.Transaction
module S = K.Store_irmin
module V = Octra_vm
module N = Octra_node_runtime
module A = Opening_payment
module X = K.Epoch_exec

let run = Lwt_main.run
let ok = A.ok
let need = A.require
let z = Z.of_int

let table head profile store =
  let circle, pvac, fhe, raw = Price_opening.terms "1" in
  let number n = `String (string_of_int n) in
  let prices = raw [circle; pvac "17"; fhe; `List [`String "program_work";
    `List (List.map number [10000; 40000; 8; 2; 9]); number 2000000; number 300000; number 41]] in
  let limit = Octra_bootstrap.State_sync_manifest.manifest_limit in
  let proof, rows = run (K.Program_origin.produce store ~limit ~epoch:head.K.Head_record.epoch_id
    ~commit:(Option.get head.irmin_commit) ~root:(K.Head_record.ledger_state_root head)) |> ok in
  let wire head = Opening_pair.table ~extra:["program_result"; "program_source"; "tx_envelope"; "vm_bytes";
    "proof_exec"; "scalar_work"; "private_payload"; "tx_network"; "circle"; "wasm_compute"] head
    ^ Octra_net.Oce1.encode (fun buf ->
      List.iter (Octra_net.Oce1.put_string buf) ["program_calls"; "stored_programs"; K.Rule_graph.program_directory rows;
        "private_work"]; Octra_net.Oce1.put_u64 buf 8123L;
      List.iter (Octra_net.Oce1.put_string buf) ["verification_prices"; prices; "tx_domain"; "rehearsal.method"]) in
  let ready = Opening_pair.ready in
  Yojson.Safe.to_string (`Assoc ["head", `String (K.Head_record.to_json head); "directory", `String proof;
    "profile", `String profile; "table", `String (Base64.encode_exn (wire head));
    "record", `String (Opening_pair.payment_record head ~wire ~ready ~profile ~payments:true)])

let preview ?(enter = Fun.id) rules store members parent_commit (head : K.Head_record.t) stamp =
  let module Shell = N.Consensus_proposal_preview_shell in
  let module C = Octra_consensus.C_types in
  let epoch = head.epoch_id + 1 in
  let prev_state_root = A.raw head.state_root and policy () = K.Rule_graph.table_quorum rules in
  let read (point : K.Head_record.t) clock = match parent_commit, policy () with
    | Some (parent : C.parent_commit), Some policy when parent.certificate.header.proposed_state_root = A.raw point.state_root ->
      Lwt_result.map (fun active -> active, parent, policy)
        (A.signed_parent rules store members parent_commit (point.epoch_id + 1) point.state_root clock)
    | _ -> Lwt.return_error "method reward parent differs" in
  let closing_parent = N.Reward_pool.block_parent ~policy read ~head:K.Head_manifest.get_cached in
  let backend = Shell.node_backend ~rules ~voting_set:(fun ~epoch:_ -> Ok (Some members)) ~closing_parent
    ~program_trust:V.Program_trust.empty ~legacy_replay:(fun ~epoch:_ ~address:_ ~cipher:_ -> failwith "unexpected cipher")
    ~private_result_policy:(K.Private_result_policy.for_epoch ~activation_epoch:0) ~max_fhe:0 ~max_stealth:0
    store (K.Ledger.create store) in
  let inputs ~capture ~epoch_id = enter (); backend.inputs ~capture ~epoch_id in
  let deps = Shell.{rules; chain_id = A.chain; backend = {backend with inputs}; ready_max_lag = 0;
    ready_state_root_at = (fun _ -> Lwt.fail_with "unexpected ready mark"); warn = ignore} in
  let epoch_id = Int64.of_int epoch in
  let proposer = (C.leader_of members ~epoch_id ~round:0).address in
  let validator_pubkeys = List.map (fun (v : C.validator_info) -> v.address, Base64.encode_exn v.pubkey) members.validators in
  let request preverify txs : _ N.Consensus_proposal.preview_request = {epoch_id; epoch_ts = stamp; proposal_id = "paid method";
    expected_prev_root = K.Head_record.ledger_state_root head; prev_state_root; parent_commit;
    proposer; validator_pubkeys; preverify; txs} in
  let pass visit preverify txs = First_wallet.with_head head (fun () -> run (visit (request preverify txs))) in
  let unopened = {deps with backend = {backend with inputs = (fun ~capture:_ ~epoch_id:_ -> failwith "unexpected preview")}} in
  let empty = request (K.Preverify_commit.create []) [] in
  let plan, _ = Option.get (K.Rule_graph.opening_prices rules) in
  List.iter (fun capture ->
    need "priced preview ignored network"
      (run (Shell.members {unopened with chain_id = "other"} ~capture empty) = Error "transaction rule network differs");
    need "priced preview before opening"
      (run (Shell.members unopened ~capture {empty with epoch_id = Int64.pred (Int64.of_int plan.activation_epoch)})
        = Error "priced preview requires an active fee table")) [true; false];
  pass (Shell.run deps ~catch_exn:true), (fun capture -> pass (Shell.members deps ~capture ~catch_exn:true)), Shell.members deps ~capture:true ~catch_exn:true, Shell.run deps

let check ~owners ~checks ~certify ~anchor ~start dir profile source members = Opening_ingress.other dir source "method-window" (fun store ->
  let a, b = Opening_cipher.owners () in
  let image = V.Oct_compile.compile "program Meter { state { n: int } public fn step() { self.n = 1 } }" in
  Option.iter failwith image.error;
  let journal = V.Program_journal.create () in
  let target, made = V.Program.deploy ~journal store a.address "CUSTOM" [||] image.bytecode 1 in
  need "historical method deployment failed" made.success;
  Fee_store_case.batch store (fun () -> V.Program_store.stage store journal; run (S.commit_epoch_batch store "method before opening"));
  let first = anchor store in
  let packet = table first profile store in
  let rule_file = Filename.concat dir "method-rules.json" in
  Out_channel.with_open_bin rule_file (fun out -> output_string out packet);
  let rules = Price_lock.rules packet in
  let seal : Octra_consensus.C_types.parent_commit = start store rules first in
  let parent_commit = Some seal in
  let head = {(Opening_ingress.point store (first.epoch_id + 1)) with ts = seal.certificate.header.ts} in
  let scope = K.Tx_signature.Scoped (A.chain, "rehearsal.method") in
  let ordinary = K.Tx_signature.sign scope T.{from = a.address; to_ = b.address; amount = z 37; nonce = 2;
    timestamp = 0.25; op_type = Standard; encrypted_data = None; message = None; signature = "";
    public_key = Some a.public; ou = z 1000} a.signing in
  let method_order ?(domain = scope) ?(op = T.LegacyCall) ?(message = "[]") ?(amount = Z.zero) budget cap =
    let order = T.{ordinary with to_ = target; amount; nonce = 1; op_type = op;
      encrypted_data = Some "step"; message = Some message; ou = {vm_budget = z budget; max_fee = z cap}} in
    let module E = Mirage_crypto_ec.Ed25519 in
    let key = E.priv_of_octets (Base64.decode_exn a.signing) |> Result.get_ok in
    T.Budgeted {order with signature = Base64.encode_exn (E.sign ~key (ok (K.Tx_signature.order_bytes domain order)))} in
  let visits = ref 0 in
  let plain, pass, capture, preview_node = preview ~enter:(fun () -> incr visits) rules store members parent_commit head ordinary.timestamp in
  let observed () = run (S.get_commit_hash store), run (S.state_hash store), run (S.get_account store a.address),
    run (S.load_program_storage store target) |> S.sorted_storage_pairs in
  let before = observed () in
  let gate = K.Preverify_commit.create [] in
  let transfer = K.Tx_signature.sign scope {ordinary with nonce = 1} a.signing in
  let overlap = [method_order 120000 600000; T.Exact transfer] in
  let disabled = K.Tx_signature.sign scope {ordinary with op_type = T.Op01Burn} a.signing in
  let denied = Error (T.bft_reject_reason disabled.op_type) in
  need "ordinary preview lost operation policy" (plain gate [disabled] = denied);
  List.iter (fun capture ->
    let previous = !visits in
    need "mixed preview lost ordinary operation policy"
      (pass capture gate [method_order 120000 600000; T.Exact disabled] = denied && !visits = previous);
    let result = pass capture gate overlap in
    need "duplicate sender position reached execution" (!visits = previous);
    need "preview accepted two members at one sender position" (result = Error "duplicate sender nonce" && observed () = before)) [true; false];
  let old = plain gate [transfer] |> ok and typed, _ = pass false gate [T.Exact transfer] |> ok in
  need "ordinary preview changed in the signed runner" (old.post_state_root = typed.post_state_root &&
    old.artifacts.confirmed = [transfer, 0] && typed.artifacts.confirmed = [T.Exact transfer, 0] &&
    old.artifacts.confirmed_fees = typed.artifacts.confirmed_fees && typed.artifacts.confirmed_fees = transfer.ou);
  let balance = run (S.get_balance store a.address) in
  let unfunded = method_order ~amount:(Z.succ balance) 1 600000 in
  let factory = method_order ~op:T.ProgramExec ~message:"{\"params\":[],\"program_create\":\"child\"}" 1 600000 in
  List.iter (fun capture ->
    let empty, _ = pass capture gate [] |> ok and declined, _ = pass capture gate [unfunded] |> ok in
    need "unfunded method changed the ledger or paid a fee" (declined.post_state_root = empty.post_state_root
      && declined.artifacts.confirmed = [] && Z.equal declined.artifacts.confirmed_fees Z.zero
      && match declined.artifacts.rejected with
      | [row] -> row.tx = unfunded && not row.charged && row.error_type = "program_input" | _ -> false);
    need "missing factory dispatch became an unpaid outcome"
      (pass capture gate [factory] = Error (Printexc.to_string (Failure "Program factory execution required")) && observed () = before))
    [true; false];
  let test ~success budget cap =
    let method_tx = method_order budget cap and transfer = T.Exact ordinary in
    let inputs = [method_tx; transfer] in
    let author, receipts = pass true gate (List.rev inputs) |> ok in
    let rows = author.artifacts in
    let module Notes = K.Tx_outcome.Signed in
    let module Author = N.Consensus_proposal in
    let module Cache = N.Consensus_bundle_cache in
    let parts result =
      let rows = result.X.artifacts in
      List.map fst rows.confirmed, List.filter_map (fun r -> if r.X.charged then Some r.tx else None) rows.rejected,
      List.map (fun r -> r.X.tx, r.error_type, r.reason) rows.rejected in
    let confirmed, charged, rejected = parts author in
    let notes = Notes.build ~charged ~inputs rejected |> ok in
    let epoch = head.epoch_id + 1 and first_id = Int64.succ head.txid_hi in
    let root result confirmed =
      let previous = Option.value head.epoch_index_root ~default:K.Epoch_index_commitment.genesis_root in
      let _, index = K.Epoch_index_commitment.next_root_from_hashes ~prev:previous ~epoch_id:epoch
        ~start_txid:first_id (List.map T.request_id confirmed) in
      A.raw (K.Epoch_index_commitment.folded_state_root ~ledger_state_root:result.X.post_state_root ~epoch_index_root:index) in
    need "simple method acquired a proof receipt" (receipts.receipts = []);
    let make ?(result = author) confirmed notes = Author.build_proposal_envelope ~chain_id:A.chain ~epoch_id:(Int64.of_int epoch)
      ~prev_state_root:(A.raw head.state_root) ~members:(Author.confirmed_members confirmed)
      ~receipts_json:(Notes.encode [] notes) ~proposed_state_root:(root result confirmed)
      ~creator_addr:(Octra_consensus.C_types.leader_of members ~epoch_id:(Int64.of_int epoch) ~round:0).address ~next_txid:first_id
      ~head_txid_hi:(Some head.txid_hi) ~parent_commit ~ts:ordinary.timestamp in
    let envelope = make confirmed notes in
    let cache = Cache.create ~cap:1 in
    let prices = K.Fee_opening.read rules |> ok |> Option.get in
    let fees = run (K.Fee_state.input_block store prices head) |> ok in
    if not success then begin
      let txs = List.map (function T.Exact tx -> tx | Budgeted _ -> failwith "unexpected confirmed method") confirmed in
      let saved = {envelope.frozen_bundle with txs} in
      need "round lost the signed charge" (Price_selection.reuse ?parent_commit rules fees head saved)
    end;
    let repeat ?parent block =
      let saved = Cache.create ~cap:1 in
      let key = Cache.freeze_key ~epoch_id:envelope.header.epoch_id ~round:0 in
      Cache.freeze saved key block;
      let deps = Price_selection.round_deps ?parent_commit:parent head envelope.header (Cache.find_frozen saved)
        (Cache.publish_block saved ~member:Fun.id) in
      let plan = run (Author.make_member_proposal ~rules ~fees deps ~chain_id:A.chain ~epoch_id:envelope.header.epoch_id
        ~root_to_raw32:A.raw ~limits:Price_selection.limits) in
      plan, Cache.peek_raw saved (Octra_consensus.C_hash.proposal_id block.header) in
    let kept, bytes = repeat ?parent:parent_commit envelope.frozen_bundle in
    need "saved proposal changed its body" (bytes = Some (envelope.tx_hashes, List.map T.request_bytes confirmed, envelope.receipts_json));
    need "saved proposal changed its header" (match kept with Some plan ->
      plan.header = envelope.header && plan.parent_commit = parent_commit && plan.tx_hashes = envelope.tx_hashes | None -> false);
    need "saved proposal used another parent" (repeat envelope.frozen_bundle = (None, None));
    need "saved proposal used changed receipts"
      (repeat ?parent:parent_commit {envelope.frozen_bundle with receipts_json = ["other"]} = (None, None));
    if not success then begin
      let result, _ = pass true gate [method_tx] |> ok in
      let accepted, charged, rejected = parts result in
      need "method did not pay on refusal" (accepted = [] && charged = [method_tx] && Z.sign result.artifacts.confirmed_fees > 0);
      let only = make ~result accepted (Notes.build ~charged ~inputs:[method_tx] rejected |> ok) in
      let stock, wire = First_wallet.with_head head (fun () ->
        Price_author.build ~with_transfer:false ~owners ~store ~rules ~fees ~members ~parent:seal ~head ~stamp:ordinary.timestamp
          ~capture ~preview:preview_node ~run_many:(checks rules store epoch) ~limits:Price_selection.limits method_tx ordinary) in
      need "charge without a confirmed member was not proposed" (stock.header = only.header && wire = ([], [], only.receipts_json));
      let plan, bytes = repeat ?parent:parent_commit only.frozen_bundle in
      need "saved charge became an empty block" (match plan with Some p ->
        p.header = only.header && p.tx_hashes = [] && only.receipts_json <> [] && bytes = Some ([], [], only.receipts_json) | None -> false)
    end;
    let publish ?(current = fun () -> true) block = Author.publish_priced ~rules ~fees ~current
      ~member:Fun.id ~publish:(Cache.publish_block cache ~member:Fun.id) block in
    let refuse block reason =
      need ("author should refuse: " ^ reason) (publish block = Error reason && (Cache.stats cache).stores = 0) in
    let replace order =
      let change tx = if tx = method_tx then order else tx in
      let notes = List.map (fun (row : _ K.Tx_outcome.refused) -> {row with tx = change row.tx}) notes in
      (make (List.map change confirmed) notes).frozen_bundle in
    let offer = K.Fee_state.program_offer ~target fees ~rules T.LegacyCall ~work:(z budget) |> ok in
    refuse (replace (method_order budget (Z.to_int (Z.pred offer.held)))) "fee cap exceeded";
    refuse (replace (method_order ~domain:(K.Tx_signature.Network A.chain) budget cap)) "fee order signature differs";
    refuse {envelope.frozen_bundle with header = {envelope.header with prev_state_root = String.make 32 'p'}}
      "verification fee parent differs";
    need "expired author published bytes" (publish ~current:(fun () -> false) envelope.frozen_bundle
      = Error "proposal is no longer current" && (Cache.stats cache).stores = 0);
    ok (publish envelope.frozen_bundle);
    let bytes = Option.get (Cache.lookup_raw cache envelope.proposal_id) in
    let room = N.Proposal_budget.totals ~member:Fun.id inputs in
    let limits = N.Proposal_budget.{max_txs = room.count; max_bytes = room.bytes; max_ou = room.ou} in
    let plan, published = First_wallet.with_head head (fun () ->
      Price_author.build ~owners ~store ~rules ~fees ~members ~parent:seal ~head ~stamp:ordinary.timestamp ~capture
        ~preview:preview_node ~run_many:(checks rules store epoch) ~limits method_tx ordinary) in
    need "stock author differs from separate execution" (plan.header = envelope.header && plan.parent_commit = parent_commit && published = bytes);
    let bytes = published in
    let body, _ = run (N.Consensus_bundle_validation.priced_inputs store ~rules ~limits ~head:(fun () -> Some head)
      ~header:envelope.header bytes) |> ok in
    let received = K.Preverify_commit.receipts_of_strings body.notes.preverify |> ok |> K.Preverify_commit.create in
    let replay, _ = pass false received body.inputs |> ok in
    let accepted, charged, rejected = parts replay in
    ok (Notes.verify_replay ~inputs:body.inputs ~confirmed:body.confirmed ~rejections:body.notes.rejections ~observed:accepted ~charged rejected);
    need "cached method execution differs from proposed root" (root replay accepted = envelope.header.proposed_state_root);
    need "method preview changed parent, receipt positions or replay" (author = replay && observed () = before &&
      rows.tx_count = 2 && rows.confirmed = (if success then [method_tx, 0; transfer, 1] else [transfer, 1]));
    need "method preview charged the ceiling or missed a fee" (rows.confirmed_fees = z 301000);
    need "method refusal is not paid" (match success, rows.rejected with
      | true, [] -> true | false, [row] -> row.tx = method_tx && row.charged && row.error_type = "program_exec_failed"
      | _ -> false);
    let label = Printf.sprintf "method-%d-%d" budget cap in
    let history = Filename.concat dir (label ^ "-history") in
    let _, _, receipt_bytes = bytes in
    let hex = K.Epoch_index_commitment.root_hex in
    let header = envelope.header in
    let votes = Hashtbl.create members.n in
    let run_many = checks rules store epoch in
    let vote voter (proposal : Octra_consensus.C_types.propose) =
      let evidence = Price_vote.check ~owners ~voter ~controls:(Hashtbl.length votes = 0) ~run_many ~capture
        ~rules ~fees ~head ~members ~parent:parent_commit ~limits ~bytes proposal in
      Hashtbl.replace votes voter evidence; true in
    let saved = ref [] in
    let precommit (proposal : Octra_consensus.C_types.propose) (signed : Octra_consensus.C_types.vote) =
      let module Codec = Octra_consensus.C_codec in
      let exe = Unix.realpath Sys.executable_name in
      let hashes, wires, receipts = if signed.validator = proposal.proposer then bytes else Hashtbl.find votes signed.validator in
      let destination = Filename.concat dir (label ^ "-vote-" ^ signed.validator) in
      Unix.mkdir destination 0o700;
      let body = ref bytes and synced = ref [] in
      let deps = Author.{chain_id = A.chain; validator_set = (fun () -> members);
        current_tx_hashes = (fun () -> !synced);
        cached_bundle = (fun pid -> if pid = envelope.proposal_id then Some !body else None);
        sync_bundle = (fun ~tx_hashes ~txs ~receipts_json ->
          need "synced another method body" ((tx_hashes, List.map T.request_bytes txs, receipts_json) = bytes);
          synced := tx_hashes);
        mark_unsynced = (fun () -> synced := []); write_pending = K.Wal.write_pending_commit destination;
        now = (fun () -> header.ts)} in
      let persist voter = Author.handle_before_precommit ~rules deps ~epoch_id:header.epoch_id ~round:signed.round
        ~proposal_id:envelope.proposal_id ~proposed_state_root:header.proposed_state_root ~txid_hi:header.txid_hi
        ~validator_addr:voter ~proposal_wire:(Codec.encode_propose proposal) ~vote_wire:(Codec.encode_vote signed) in
      let untouched () = !synced = [] && K.Wal.read_pending_commits destination = [] in
      body := hashes, wires, "different" :: receipts;
      need "changed receipt reached the vote journal" (not (persist signed.validator) && untouched ());
      body := bytes;
      need "other voter reached the vote journal" (not (persist "") && untouched ());
      need "precommit did not persist the signed method" (persist signed.validator && !synced = hashes);
      let argv = [|exe; "--read-method-lock"; destination; rule_file; Price_lock.hash packet;
        Base64.encode_exn (Codec.encode_validator_set members); Price_lock.body_id proposal signed hashes wires receipts|] in
      need "fresh process did not recover method lock" (run (Lwt_process.exec (exe, argv)) = Unix.WEXITED 0);
      saved := signed :: !saved in
    let cert = certify precommit receipt_bytes vote header.ts parent_commit epoch members (hex header.prev_state_root)
      (hex header.proposed_state_root) confirmed in
    let proof = cert.Octra_consensus.C_types.certificate in
    need "certificate contains a vote missing from the pending journals" (List.for_all (fun v -> List.mem v !saved) proof.precommits);
    Printf.printf "event = method_vote success = %b stored = %d certified = %d\n%!" success (List.length !saved) (List.length proof.precommits);
    need "method certificate header differs" (proof.header = header && proof.precommits <> []);
    let finalize = Octra_consensus.C_types.{chain_id = proof.chain_id; epoch_id = proof.epoch_id; header;
      commit_round = proof.commit_round; proposal_id = proof.proposal_id; parent_commit; precommits = proof.precommits} in
    let finality = Octra_consensus.C_codec.{finalize; validator_set = members} in
    let module J = N.Consensus_finality_journal in
    let destination = Filename.concat dir (label ^ "-journal") in
    Unix.mkdir destination 0o700;
    let module Apply = N.Consensus_finalized_apply in
    let module Log = Octra_consensus.Finality_log in
    let remote = cap = 600000 in
    let node = Cache.node_runtime ~rules (if remote then Cache.create ~cap:1 else cache) in
    let hashes, wires, outcomes = bytes in
    let same = function
      | J.Valid {finalize = recovered; bundle = Some block; _} ->
        recovered = finalize && block.tx_hashes = hashes && List.map T.request_bytes block.txs = wires
        && block.receipts_json = outcomes
      | J.Invalid why -> failwith why
      | _ -> false in
    let deps = Apply.node_deps ~rules {
      check_finality = (fun f -> Log.check_write destination (Log.of_finalize f));
      finish_applied = (fun _ -> false); write_finality = (fun f -> Log.write destination (Log.of_finalize f));
      persist_finality_certificate = J.prepare ~rules destination ~chain_id:A.chain;
      persist_finality_bundle = J.persist_bundle ~rules destination;
      store_proposer = ignore; chaos_after_finality_log = (fun () -> ());
      cached_bundle_data = node.saved_members; checked_bundle_data = node.checked_members;
      wait_bundle = node.wait_members;
      header_has_empty_bundle = node.header_has_empty_bundle; store_empty_bundle = node.store_empty_bundle;
      driver = (fun () -> failwith "certified method lost from cache");
      set_proposal = (fun _ _ -> need "local method replaced by peer" remote); store_proposal_bundle = node.restore_members;
      sleep = Lwt_unix.sleep; bundle_wait_timeout_seconds = 2.;
      bundle_wait_expired = (fun ~epoch_id:_ -> failwith "certified method timed out");
      post_finalize = (fun ~epoch_id ~proposed_root ->
        need "journal released wrong block" (epoch_id = header.epoch_id && proposed_root = header.proposed_state_root);
        Lwt.return N.Consensus_post_finalize.Applied)} in
    let queries = ref 0 and ranges = ref 0 in
    let deps = {deps with query_bundle = (fun h ~validate ->
      incr queries;
      need "peer query did not start from the missing certified header" (h = header && node.saved_members h = None);
      let reply = Octra_consensus.C_driver.{responder_addr = "method-peer";
        tx_hashes = List.map A.raw hashes; txs_json = wires; receipts_json = outcomes} in
      need "peer accepted a different receipt list" (not (validate {reply with receipts_json = "other" :: outcomes}));
      need "peer refused the certified method" (validate reply);
      Lwt.return (if success then Some reply else None));
      range_bundle = (fun h ~timeout ->
        incr ranges;
        need "unexpected method range query" (remote && not success && h = header && timeout > 0.);
        let record = Octra_consensus.C_codec.{epoch_id = header.epoch_id; prev_state_root = header.prev_state_root;
          state_root = header.proposed_state_root; tx_list_hash = header.tx_list_hash; tx_hashes = List.map A.raw hashes;
          txs_json = wires; receipt_root = header.receipt_root; receipts_json = outcomes; epoch_ts = header.ts;
          creator_addr = header.creator_addr; commit_round = proof.commit_round; reward_source = None; finality = None} in
        let read row = Apply.range_payload ~rules ~header Octra_consensus.C_driver.{responder_addr = "range-peer";
          request_id = "method"; status = "ok"; records = [row]; next_epoch = None} in
        need "range accepted a different height" (read {record with epoch_id = Int64.succ header.epoch_id} = None);
        need "range accepted different receipts" (read {record with receipts_json = []} = None);
        Lwt.return (read record))} in
    need "certified method not released" (run (Apply.run ~rules deps ~validator_set:members finalize) = N.Consensus_post_finalize.Applied);
    need "peer query count differs" (!queries = if remote then 1 else 0);
    need "peer range count differs" (!ranges = if remote && not success then 1 else 0);
    Printf.printf "event = method_peer success = %b requests = %d ranges = %d\n%!" success !queries !ranges;
    let pending () = J.read_selected ~rules ~chain_id:A.chain ~expected_set:(fun h ->
      if h = header.epoch_id then Ok members else Error "wrong journal epoch") destination
      |> Result.map_error (function J.Read_set e | Read_record e | Read_bundle e -> e) |> ok in
    need "cold journal did not recover certified method" (same (pending ()));
    let wrong = J.{tx_hashes = hashes; txs = confirmed; receipts_json = "other" :: outcomes} in
    need "uncertified receipt changed pending block" ((try J.persist_bundle ~rules destination finalize wrong; false with Failure _ -> true)
      && same (pending ()));
    let archive readonly visit =
      let db = K.Store_chaindata.open_chaindata ~readonly ~rules history in
      Fun.protect ~finally:(fun () -> K.Store_chaindata.close db) (fun () -> visit db) in
    let receiver = run (S.get_balance store b.address) in
    Opening_ingress.other dir store label (fun child -> archive false (fun data ->
      need "apply copy parent differs" (run (S.state_hash child) = K.Head_record.ledger_state_root head
        && run (S.get_commit_hash child) = head.irmin_commit);
      run (S.tag_epoch child head.epoch_id);
      let ledger = K.Ledger.create child in
      let backend, env = A.context rules store members parent_commit epoch ordinary.timestamp head.state_root child ledger in
      let env = {env with X.ready_state_root_at = Some (fun _ -> Lwt.fail_with "unexpected ready mark")} in
      let reward = N.Consensus_reward_attribution.resolve_for_epoch ~rules ~chain_id:A.chain ~epoch_id:(Int64.of_int epoch)
        ~proposer_addr:env.proposer_addr ~validator_pubkeys:env.validator_pubkeys parent_commit |> ok in
      let mode = K.Rule_graph.account_pack rules ~epoch |> Result.map_error K.Rule_graph.fault_message |> ok in
      run (S.begin_epoch_batch ~mode child);
      K.Ledger.begin_journal ledger |> ok;
      K.Store_chaindata.begin_batch data;
      let refused = List.map (fun row -> row.X.tx, row.reason) rows.rejected in
      let kept, fees, final = First_wallet.with_head head (fun () ->
        run (Payment_body.members ~recorded:[] ~refused ~rules ~store:child ~ledger ~data ~reward ~parent:parent_commit
          ~closing_source:(Option.get backend.closing_source) ~gate:received ~max_fhe:0 ~ledger_root:head.state_root
          ~parent_root:head.state_root ~env ~set:members (List.rev body.inputs))) in
      need "live method totals differ" (kept = body.confirmed && fees = z 301000 && final.plan.fees_burned = z 60200);
      run (K.Ledger.flush_dirty_lwt ledger);
      run (S.commit_epoch_batch child "paid method block");
      K.Ledger.commit_journal ledger |> ok;
      K.Store_chaindata.commit_batch data));
    K.Preverify_receipt_store.write history ~epoch_id:epoch ~receipts:receipt_bytes;
    let child = run (S.open_store (Filename.concat dir label)) in
    Fun.protect ~finally:(fun () -> run (S.close child)) (fun () ->
      let sender = Option.get (run (S.get_account child a.address)) in
      let debit = Z.sub balance sender.balance and credit = Z.sub (run (S.get_balance child b.address)) receiver in
      need ("cold method sender nonce: " ^ string_of_int sender.nonce) (sender.nonce = 2);
      need ("cold method debit: " ^ Z.to_string debit) (debit = z 301037);
      let author = (Octra_consensus.C_types.leader_of members ~epoch_id:(Int64.of_int epoch) ~round:0).address in
      let inclusion = if b.address = author then z 24080 else Z.zero in
      need ("cold transfer and inclusion credit: " ^ Z.to_string credit) (credit = Z.add (z 37) inclusion);
      let post = run (S.state_hash child) in
      need ("cold method root: " ^ post ^ " expected " ^ replay.post_state_root) (post = replay.post_state_root));
    J.promote_applied ~rules destination ~epoch:header.epoch_id ~state_root:header.proposed_state_root;
    need "committed journal lost signed method" (same (J.read_committed_epoch_validated ~rules ~chain_id:A.chain
      ~validator_set:members ~epoch:header.epoch_id destination));
    archive true (fun data ->
      let bill = K.Store_chaindata.get_program_receipt data ~tx_hash:(T.request_id method_tx) |> Option.get in
      let field name = Yojson.Safe.Util.member name bill in
      need "cold method receipt differs" (field "fee_charged_raw" = `String "300000" && field "success" = `Bool success
        && field "method" = `String "step" && field "epoch" = `Int epoch);
      let validator_pubkeys = List.map (fun (v : Octra_consensus.C_types.validator_info) ->
        v.address, Base64.encode_exn v.pubkey) members.validators in
      let source = N.Consensus_reward_attribution.resolve_for_epoch ~rules ~chain_id:A.chain ~epoch_id:header.epoch_id
        ~proposer_addr:header.creator_addr ~validator_pubkeys parent_commit |> ok |> N.Consensus_reward_attribution.to_source |> ok in
      let record = K.Epochlog.{empty_epoch_header with id = epoch; start_txid = first_id; tx_count = List.length confirmed;
        state_root = hex header.proposed_state_root; prev_state_root = hex header.prev_state_root;
        finalized_at = header.ts; proposer = {creator_addr = header.creator_addr; commit_round = proof.commit_round}; reward_source = Some source} in
      let rows = List.map (fun tx -> let id = T.request_id tx in
        match K.Store_chaindata.get_tx_by_hash data id with
        | Some (at, raw) when at = epoch -> id, raw | _ -> failwith "cold confirmed request missing") confirmed in
      let receipts = K.Preverify_receipt_store.read history ~epoch_id:epoch |> Option.get in
      let range rows receipts finality = Octra_bootstrap.State_sync.check_range_record ~rules ~chain_id:A.chain
        ~reward_source:(fun _ _ -> Ok source) ~epoch_id:epoch ~epoch:record ~finality ~rows receipts in
      let served, _ = range rows receipts finality |> ok in
      need "certified range changed bytes" ((served.tx_hashes, served.txs_json, served.receipts_json) = bytes);
      let shifted = {record with start_txid = Int64.succ first_id} in
      need "range ignored certified cursor" (Octra_bootstrap.State_sync.check_range_record ~rules ~chain_id:A.chain
        ~reward_source:(fun _ _ -> Ok source) ~epoch_id:epoch ~epoch:shifted ~finality ~rows receipts
        = Error "finality_invalid:finality transaction high-water mismatch");
      let only at value = if at = epoch then Some value else None in
      let reader = N.Consensus_catchup_read.{chain_id = A.chain; epoch_time = (fun at -> only at header.ts);
        get_epoch_json = (fun at -> only at (K.Epochlog.epoch_to_json record)); root_to_raw32 = A.raw;
        get_tx_by_txid = (fun id -> let offset = Int64.sub id first_id in
          if offset < 0L then None else List.nth_opt rows (Int64.to_int offset));
        read_receipts = (fun at -> K.Preverify_receipt_store.read history ~epoch_id:at |> Option.get);
        read_finality = (fun at -> only at finality); reward_source = (fun _ _ -> failwith "unexpected unassigned reward")} in
      need "peer and RPC range differ" (match N.Consensus_catchup_read.range ~rules reader ~from_epoch:header.epoch_id ~max_epochs:1 with
        | `Ok ([record], _) -> record = served | _ -> false);
      let later = {reader with epoch_time = (fun at -> only at (header.ts +. 1.))} in
      need "peer range lost committed time check"
        (N.Consensus_catchup_read.range ~rules later ~from_epoch:header.epoch_id ~max_epochs:1 = `NotFound);
      let no_votes = {finality with finalize = {finalize with precommits = []}} in
      need "cold range ignored certificate votes" (Result.is_error (range rows receipts no_votes));
      let other = method_order ~domain:(K.Tx_signature.Network A.chain) budget cap in
      let alternate = replace other in
      let alt_rows = List.map (fun (id, wire) -> if id = T.request_id method_tx
        then T.request_id other, T.request_bytes other else id, wire) rows in
      let expected = if success then "transaction_invalid:" else "receipt_invalid:" in
      need "range did not authenticate order in its recorded position"
        (range alt_rows alternate.receipts_json finality = Error (expected ^ "fee order signature differs"));
      if not success then need "cold range omitted paid refusal" (Result.is_error (range rows [] finality));
      Printf.printf "event = method_range epoch = %d success = %b votes = %d confirmed = %d receipts = %d root = %s\n%!"
        epoch success (List.length proof.precommits) (List.length rows) (List.length receipts) (hex header.proposed_state_root));
    need "duplicate order in preview" (pass true gate [method_tx; method_tx] = Error "duplicate sender nonce");
    let room lane = let limit = K.Resource_lanes.block_budget gate.calls lane in
      if lane = K.Resource_lanes.Program then {limit with max_ou = z (budget - 1)} else limit in
    List.iter (fun capture -> need "method budget not enforced on both previews"
      (pass capture (K.Preverify_commit.create ~budgets:room []) inputs = Error "preverify_commit_gate:lane_budget:program:ou"))
      [true; false];
    author.post_state_root in
  let good = test ~success:true 120000 600000 and refused = test ~success:false 1 600000 in
  need "missing method write did not change the root" (good <> refused);
  need "higher ceiling bought a different execution" (good = test ~success:true 120000 700000);
  Printf.printf "event = method_apply confirmed_fee_raw = 301000 refused_fee_raw = 301000 burn_raw = 60200 confirmed_root = %s refused_root = %s\n%!" good refused)