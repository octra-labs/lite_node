(* SPDX-License-Identifier: BSD-3-Clause *)
(* Copyright (c) 2023-2026 Octra Labs <dev@octra.org> *)

module K = Octra_core
module X = K.Epoch_exec
module S = K.Store_irmin
module V = K.Validator_registry
module P = K.Reward_payout
module E = Mirage_crypto_ec.Ed25519
module C = Octra_consensus.C_types

let run = Lwt_main.run
let get = Opening_chain.get
let need = Opening_chain.require
let z = Z.of_int

let saved_marks chain active next key =
  let module T = K.Reward_time in
  let module Pool = Octra_node_runtime.Reward_pool in
  let clock = T.schedule ~chain_id:chain ~origin_ms:Z.zero ~window_ms:(z 60000)
    ~grace_ms:(z 120000) ~skew_ms:(z 2000) ~windows:8 |> get |> T.finalized_clock in
  let boundary = T.funding_edge clock ~at_ms:(z 599999) |> get in
  let time = T.funded_time clock boundary ~opening:(String.make 64 'a') ~validators:active |> get in
  let head = T.{height = 12L; root = String.make 64 'b'} in
  let mark t w = let sig_ = T.sign_work ~validators:next t ~window:w ~head ~key
    ~now_ms:(z ((8 + w) * 60000 + 30000)) |> get in
    T.note ~validators:next t ~window:w ~head sig_ |> get in
  let marked = mark (mark time 5) 6 in
  let context = K.Reward_ready.{clock; validators = active} in
  let read ?(sealed = 15) raw roster =
    let calls = ref [] in
    let finalized ~clock:_ ~epoch ~start ~stop =
      calls := (epoch, start, stop) :: !calls;
      if start < z 10 then Lwt.fail_with "reward assignment predates history"
      else Lwt.return (List.filter (fun (right, _) -> right > start) [z 13, active; z sealed, roster]) in
    let out = run (Pool.load ~authority:None ~finalized ~epoch:14 context raw) in
    out, !calls in
  let range = [14, z 10, z 16] in
  List.iter (fun state ->
    let bytes = T.encode state in
    let saved, calls = read (Some bytes) next in
    let pool = get saved in
    need "funded pool history scope differs" (calls = range && T.encode pool.time = bytes);
    need "funded pool lost an unsigned open window" (pool.work 2 = Ok active && pool.work 4 = Ok active);
    need "funded pool assigned outside history" (pool.work 5 = Ok next && pool.work 6 = Ok next
      && pool.work 7 = Error "reward opening is not sealed" && Result.is_error (pool.work 1))) [time; marked];
  need "funded pool accepted a different signing set"
    (read (Some (T.encode marked)) active = (Error "saved reward window validator set differs", range));
  need "unsealed saved window survived restart"
    (read ~sealed:14 (Some (T.encode marked)) next = (Error "reward opening is not sealed", range));
  need "unreadable clock scanned funding history" (match read (Some "bad clock") next with
    | Error _, [] -> true | _ -> false);
  print_endline "event = funded_pool first = 10 stop = 16 pending = 2 reads = 1"

let open_funding db ledger rules (terms : K.Reward_profile.t) elected ~epoch ~stamp =
  let prepare ?(write = S.set_meta db) epoch epoch_ts =
    run (K.Reward_origin.prepare ~rules ~election:elected db ~write ~epoch ~epoch_ts terms) in
  let root () = run (S.get_batch_tree_hash db) in
  let refuse reason f =
    let before = root () in
    let result = try ignore (f ()); Ok () with Failure why -> Error why in
    need ("funding refusal differs: " ^ reason) (result = Error reason && root () = before) in
  run (S.begin_epoch_batch db);
  let clean = S.save_batch db |> get in
  run (S.set_meta db "other_input" "1");
  refuse "reward funding parent differs" (fun () -> prepare epoch stamp);
  get (S.restore_batch db clean);
  refuse "reward origin differs: reward_epoch" (fun () -> prepare (epoch + 1) stamp);
  refuse "reward funding scope differs" (fun () -> prepare epoch (stamp -. 2.));
  let write name value = if name = P.shares_key then Lwt.fail_with "funding write interrupted" else S.set_meta db name value in
  refuse "funding write interrupted" (fun () -> prepare ~write epoch stamp);
  let activated = prepare epoch stamp in
  need "activated reward profile differs" (C.same_voting_set activated.context.validators (K.Reward_assignment.election_members elected));
  refuse "reward election is not awaiting bonds" (fun () -> prepare epoch stamp);
  let stop = Option.get (K.Rule_graph.stopped_parent rules) in
  let authority = K.Reward_time.authority ~since:(K.Rule_graph.successor_height stop) stop.voters |> get in
  let voters = activated.context.validators in
  let proposer = (List.hd voters.validators).address in
  let finish authority voters = run (K.Reward_epoch.apply_with ~rules ~election:elected authority ~voting_set:voters
    ~context:{activated.context with validators = voters} ~policy:activated.policy ~store:db ~ledger ~write:(S.set_meta db)
    ~epoch ~epoch_ts:stamp ~proposer ~paid:[]) in
  let before = root () in
  need "funded footer accepted missing parent authority" (finish None voters = Error "reward funding footer differs" && root () = before);
  need "funded footer accepted founder roster" (finish (Some authority) stop.voters = Error "reward funding footer differs" && root () = before);
  let finished = finish (Some authority) voters |> get in
  need "first funded epoch issued before work" (finished.issued = Z.zero && finished.amounts = []);
  run (S.set_meta db "last_epoch" (string_of_int epoch));
  let result = Option.get (root ()) in
  run (S.commit_epoch_batch db "first backed reward period");
  result

let payment_parent db rules signers ~parent_ts ~epoch =
  let module Q = Octra_consensus.C_hash in
  let chain = K.Rule_graph.chain_id rules in
  let terms = Option.get (run (S.get_meta db K.Reward_profile.key)) |> K.Reward_profile.decode ~chain_id:chain |> get in
  let voters = terms.context.validators in
  let proposer = (List.hd voters.validators).address in
  let prev_state_root = run (S.state_hash db) in
  let height = Int64.of_int (epoch - 1) in
  let header = C.{proto_version = Octra_consensus.C_protocol.version_for_epoch height; chain_id = chain;
    epoch_id = height; creator_addr = proposer; ts = parent_ts; prev_state_root = Q.receipt_root [];
    proposed_state_root = Opening_chain.raw prev_state_root; parent_commit_hash = Q.parent_commit_hash_opt None;
    txid_hi = 0L; receipt_root = Q.receipt_root []; tx_list_hash = Octra_node_runtime.Consensus_proposal.tx_list_hash []} in
  let proposal = Q.proposal_id header in
  let precommits = List.map (fun (address, secret) ->
    let vote = C.{chain_id = chain; epoch_id = height; round = 0; vote_type = Precommit; proposal_id = proposal;
      validator = address; signature = ""} in
    {vote with signature = E.sign ~key:secret (Q.vote_sign_bytes vote)}) signers in
  let parent = C.{validator_set = voters; certificate = {chain_id = chain; epoch_id = height; commit_round = 0;
    header; proposal_id = proposal; precommits}} in
  let policy = Option.get (K.Rule_graph.table_quorum rules) in
  let snap = run (S.capture_read_snapshot db) |> get in
  let authority = run (K.Reward_assignment.certified_snapshot ~rules snap ~clock:terms.context.clock ~policy
    ~epoch:(epoch - 1) ~state_root:prev_state_root ~proposal ~set_hash:(Octra_consensus.C_config.validator_set_hash voters) parent) |> get in
  terms, prev_state_root, parent, authority

let funded_fee ?(refused = false) ?(bond = false) ?(security = 720) db rules ~amount ~key ~recipient ~signers ~parent_ts ~epoch ~stamp ~nonce =
  let terms, prev_state_root, parent, authority = payment_parent db rules signers ~parent_ts ~epoch in
  let chain = K.Rule_graph.chain_id rules and write = S.set_meta db in
  let voters = terms.context.validators in
  let proposer = (List.hd voters.validators).address in
  let keys = List.map (fun (v : C.validator_info) -> v.address, Base64.encode_exn v.pubkey) voters.validators in
  let public = Base64.encode_exn (E.pub_to_octets (E.pub_of_priv key)) in
  let payer = K.Crypto.Address.address_from_pubkey public in
  let mode = K.Tx_signature.assigned (Some rules) ~chain_id:chain ~epoch:(Int64.of_int epoch) |> get in
  let op_type, message = if not bond then K.Transaction.Standard, None else
    let pubkey = E.pub_to_octets (E.pub_of_priv key) in
    let msg = V.bond_message ~chain_id:chain ~address:payer ~amount ~nonce ~pubkey in
    K.Transaction.ValidatorBond, Some (Yojson.Safe.to_string (`Assoc ["consensus_pubkey", `String public;
      "proof", `String (Base64.encode_exn (E.sign ~key msg))])) in
  let tx = K.Transaction.{from = payer; to_ = recipient; amount; nonce; ou = z 1001; timestamp = stamp;
    signature = ""; public_key = Some public; message; op_type; encrypted_data = None} in
  let signed = K.Tx_signature.sign mode tx (Base64.encode_exn (E.priv_to_octets key)) in
  let tx = K.Transaction.of_yojson (K.Transaction.to_yojson signed) |> get in
  get (K.Tx_signature.check mode tx);
  need "window payment lacks rehearsal binding" (Result.is_error (K.Tx_signature.check (Network chain) tx));
  let env = X.{chain_id = chain; epoch_id = epoch; epoch_ts = stamp; proposer_addr = proposer;
    validator_pubkeys = keys; validator_addrs = List.map fst keys; prev_state_root;
    ready_max_lag = 0; ready_state_root_at = None} in
  let fold = get (Octra_node_runtime.Set_rule.bind rules ~chain_id:chain ~epoch ~parent:(Some parent)) in
  let ledger = K.Ledger.create db in
  let backend = X.make_live_backend ~rules ~fold ~voting_set:(epoch, voters) db ledger in
  let why = "validator bond requires an opening member" in
  if bond then begin
    let module N = Octra_node_runtime in
    let stopped = Option.get (K.Rule_graph.stopped_parent rules) in
    let manifest = {stopped.head with epoch_id = epoch - 1; state_root = X.normalize_ready_state_root prev_state_root;
      ledger_state_root = Some prev_state_root; irmin_commit = run (S.get_commit_hash db); ts = parent_ts} in
    let head () = Some manifest in
    run (S.tag_epoch db (epoch - 1));
    let state = run (N.Reward_pool.read_state ~rules ~parent:(fun _ _ -> Lwt.return_ok authority) ~store:db ~head ~chain_id:chain manifest) in
    ignore (get state);
    let head () = Some (epoch - 1) in
    let runtime = N.Node_rest_facade.{swarm_ref = ref None; signing = (fun () -> mode);
      duty = (fun () -> Ok N.Duty_rules.empty); pin_duty = Test_workspace.no_duty_read;
      reward_state = (fun () -> state); proof_mode = (fun _ -> Ok K.Rule_graph.Active);
      check_ingress = N.Node_rest_facade.check_ingress rules ~head; queue_head = (fun () -> Option.map Int64.of_int (head ()));
      preverify_admit = (fun _ -> Ok ()); save_drops = ignore; find_drop = (fun _ -> None); drops_by_addr = (fun _ ~limit:_ ~offset:_ -> [])} in
    let staged = run (N.Node_rest_facade.stage_tx ~relay:false ~bft_mode:true runtime ledger tx) in
    let id = K.Transaction.hash tx in
    need "pool bond release differs" (staged = (if refused then Error why else Ok id)
      && Option.is_some (K.Tx_staging.find_by_hash id) <> refused);
    K.Tx_staging.remove_processed [id]
  end;
  run (S.begin_epoch_batch db);
  let before = run (S.get_batch_tree_hash db) in
  let result = run (X.process_standard_tx ~backend ~env tx) in
  if refused then begin
    run (K.Ledger.flush_dirty_lwt ledger);
    need "closed bond changed funded state" (result = Error ("validator_bond_rejected", why)
      && before = run (S.get_batch_tree_hash db));
    S.abort_epoch_batch db
  end else
  let paid = match result with Ok charge -> charge | Error (_, why) -> failwith why in
  let settle () = run (K.Reward_epoch.apply_with ~rules (Some authority) ~voting_set:voters ~context:terms.context
    ~policy:terms.policy ~store:db ~ledger ~write ~epoch ~epoch_ts:stamp ~proposer ~paid:[paid]) in
  if nonce = 1 then begin
    let saved = S.save_batch db |> get in
    run (S.remove_path db ["meta"; K.Reward_assignment.funding_key]);
    let root = run (S.get_batch_tree_hash db) in
    need "partial fee accepted missing funding" (settle () = Error "reward funding record differs"
      && root = run (S.get_batch_tree_hash db));
    get (S.restore_batch db saved)
  end;
  let receipt = settle () |> get in
  need "funded payment split differs" (paid = z 1001 && receipt.burned = z (921 - security) && receipt.issued = Z.zero
    && receipt.fees.security = z security && receipt.amounts = [proposer, z 80]);
  run (K.Ledger.flush_dirty_lwt ledger);
  run (write "last_epoch" (string_of_int epoch));
  run (S.commit_epoch_batch db "funded window payment")

let funded_ready db rules ~epoch ~root ~authority ~parent_ts ~address ~key ~now =
  let module N = Octra_node_runtime in
  let chain_id = K.Rule_graph.chain_id rules in
  let stopped = Option.get (K.Rule_graph.stopped_parent rules) in
  let manifest = {stopped.head with epoch_id = epoch - 1; state_root = X.normalize_ready_state_root root;
    ledger_state_root = Some root; irmin_commit = run (S.get_commit_hash db); ts = parent_ts} in
  let head () = Some manifest in
  let parent _ _ = Lwt.return_ok authority in
  let profile ~epoch = Some (N.Reward_pool.view_profile ~rules ~chain_id ~epoch:(epoch - 1)) in
  run (S.tag_epoch db (epoch - 1));
  let state = run (N.Reward_pool.read_state ~rules ~parent ~store:db ~head ~chain_id manifest) in
  ignore (get state);
  let tx = run (N.Ready_sender.read_duty ~rules ~parent ~profile ~store:db ~head ~address ~now_ms:(fun () -> now)
    (N.Ready_sender.draft_with (Some rules) ~address ~key)) |> get |> Option.get in
  let signing = K.Tx_signature.assigned (Some rules) ~chain_id ~epoch:(Int64.of_int epoch) |> get in
  get (N.Reward_pool.pending ~signing state tx);
  let pin = N.Reward_pool.pin ~epoch:(Int64.of_int epoch) state tx |> get |> Option.get in
  need "funded mark lost its parent" (pin ());
  need "funded mark accepted under another domain" (Result.is_error (K.Tx_signature.check (Network chain_id) tx));
  tx

let post_ready db rules signers ~epoch ~parent_ts ~now =
  let chain_id = K.Rule_graph.chain_id rules and stamp = Z.to_float now /. 1000. in
  let terms, root, parent, authority = payment_parent db rules signers ~parent_ts ~epoch in
  let voters = terms.context.validators in
  let keys = List.map (fun (v : C.validator_info) -> v.address, Base64.encode_exn v.pubkey) voters.validators in
  let address = fst (List.hd keys) in
  let tx = funded_ready db rules ~epoch ~root ~authority ~parent_ts ~address ~key:(List.assoc address signers) ~now in
  let ledger = K.Ledger.create db and write = S.set_meta db in
  let env = X.{chain_id; epoch_id = epoch; epoch_ts = stamp; proposer_addr = address; validator_addrs = List.map fst keys;
    validator_pubkeys = keys; prev_state_root = root; ready_max_lag = 0; ready_state_root_at = None} in
  let fold = Octra_node_runtime.Set_rule.bind rules ~chain_id ~epoch ~parent:(Some parent) |> get in
  let base = X.make_live_backend ~rules ~fold ~voting_set:(epoch, voters) db ledger in
  let backend = {base with reward_ready = Some terms.context} in
  run (S.begin_epoch_batch db);
  let charge = match run (X.process_standard_tx ~backend ~env tx) with Ok fee -> fee | Error (_, why) -> failwith why in
  need "first signed mark fee differs" (charge = z 1000 && tx.nonce = 1);
  let settled = run (K.Reward_epoch.apply_with ~rules (Some authority) ~voting_set:voters ~context:terms.context
    ~policy:terms.policy ~store:db ~ledger ~write ~epoch ~epoch_ts:stamp ~proposer:address ~paid:[charge]) |> get in
  need "first signed mark fee split differs" (settled.burned = z 200 && settled.issued = Z.zero
    && settled.fees.security = z 720 && settled.amounts = [address, z 80]);
  run (K.Ledger.flush_dirty_lwt ledger);
  run (write "last_epoch" (string_of_int epoch));
  run (S.commit_epoch_batch db "funded operator mark");
  tx, run (S.state_hash db)

let funded_close db rules signers ~epoch ~boundary ~close_ms =
  let module T = K.Reward_time in
  let parent_ts = Z.to_float (Z.succ boundary) /. 1000. and stamp = Z.to_float close_ms /. 1000. in
  let terms, root, _, authority = payment_parent db rules signers ~parent_ts ~epoch in
  let voters = terms.context.validators and clock = terms.context.clock in
  let proposer = (List.hd voters.validators).address in
  let ledger = K.Ledger.create db and write = S.set_meta db in
  let time = Option.get (run (S.get_meta db K.Reward_ready.meta_key)) |> T.decode clock ~validators:voters |> get in
  let through = T.windows clock in
  let window = (T.funding_edge clock ~at_ms:boundary |> get).skipped in
  let head = T.{height = Int64.of_int (epoch - 1); root = X.normalize_ready_state_root root} in
  let now_ms = Z.(add boundary (of_int 30000)) in
  let time = List.fold_left (fun time (address, key) ->
    let mark = if address = proposer then
      let tx = funded_ready db rules ~epoch ~root ~authority ~parent_ts ~address ~key ~now:now_ms in
      let ready = K.Reward_ready.decode tx.message |> get in
      need "funded sender chose another window" (ready.head = head && ready.window = window && ready.period = T.period_id time);
      T.{signer = address; bytes = ready.signature}
    else T.sign_work ~validators:voters time ~key ~now_ms ~window ~head |> get in
    T.note ~validators:voters time ~window ~head mark |> get) time signers in
  let votes = List.fold_left (fun votes (_, key) ->
    let signature = T.sign_clock ~authority time ~key ~now_ms:close_ms ~through |> get in
    K.Reward_close.note ~authority time votes ~through signature |> get) [] signers in
  run (S.begin_epoch_batch db);
  run (write K.Reward_ready.meta_key (T.encode time));
  let signed_close = K.Reward_close.save votes in
  run (write K.Reward_close.meta_key signed_close);
  let settle () = run (K.Reward_epoch.apply_with ~rules (Some authority) ~voting_set:voters ~context:terms.context
    ~policy:terms.policy ~store:db ~ledger ~write ~epoch ~epoch_ts:stamp ~proposer ~paid:[]) in
  let saved = S.save_batch db |> get in
  run (S.remove_path db ["meta"; K.Reward_fee_settle.key]);
  let pending = run (S.get_batch_tree_hash db) in
  need "worked window accepted missing fee accounts" (settle () = Error "invalid fee accounts"
    && run (S.get_batch_tree_hash db) = pending);
  get (S.restore_batch db saved);
  let receipt = settle () |> get in
  let expected = List.mapi (fun i (addr, _) -> addr, z (if i < 2 then 191 else 192)) signers in
  need "worked window settlement differs" (receipt.issued = z 50 && receipt.burned = Z.zero
    && List.sort compare receipt.amounts = List.sort compare expected);
  run (K.Ledger.flush_dirty_lwt ledger);
  run (write "last_epoch" (string_of_int epoch));
  run (S.commit_epoch_batch db "first worked window");
  run (S.state_hash db), signed_close

let elected_block path dir db ledger rules (snapshot : S.read_snapshot) ~epoch ~stamp ~index_root
    ~state_root ~(pinned : C.parent_commit) (parent : C.parent_commit) (voters : C.validator_set) =
  let module Pool = Octra_node_runtime.Reward_pool in
  let chain_id = K.Rule_graph.chain_id rules and policy () = K.Rule_graph.table_quorum rules in
  let prior = epoch - 1 and root = state_root in
  let closing = match path with
    | `Replay -> Pool.replay_parent ~rules snapshot (policy ()) ~height:prior ~state_root ~index_root:(Option.get index_root) pinned
      ~epoch ~root
    | `Node ->
      let stop = Option.get (K.Rule_graph.stopped_parent rules) in
      let epoch_index_root = Option.get index_root and epoch_index_hash = String.make 64 'c' in
      let head = {stop.head with epoch_id = prior; state_root; ledger_state_root = Some snapshot.state_root;
        irmin_commit = Some snapshot.commit_hash; epoch_index_root = index_root; epoch_index_hash = Some epoch_index_hash;
        ts = parent.certificate.header.ts; txid_hi = 0L} in
      let hash = Octra_consensus.C_config.validator_set_hash parent.validator_set in
      let floor = K.History_floor.create ~rules:(Some rules) ~chain_id ~epoch:prior ~state_root ~ledger_state_root:snapshot.state_root
        ~txid_hi:0L ~config_hash:(String.make 64 'a') ~validator_set_hash:Digestif.SHA256.(to_hex (of_raw_string hash))
        ~epoch_index_hash ~epoch_index_root ~parent_commit:pinned |> get in
      run (S.tag_epoch db prior);
      let read = Pool.closing_reader ~rules:(Some rules) ~store:db ~policy ~chain_id ~data_dir:dir
        ~read_floor:(fun () -> Ok (Some floor)) in
      Pool.block_parent ~policy read ~head:(fun () -> Some head) ~epoch ~root in
  let fold = Octra_node_runtime.Set_rule.bind rules ~chain_id ~epoch ~parent:(Some parent) |> get in
  let execute ?(available = true) commit (set : C.validator_set) =
    let keys = List.map (fun (v : C.validator_info) -> v.address, Base64.encode_exn v.pubkey) set.validators in
    let signed = closing (Some commit) in
    let closing_source = if available then signed else {signed with parent = (fun clock ->
      Lwt_result.map (fun (active, _) -> active, None) (signed.parent clock))} in
    let backend = X.make_live_backend ~rules ~fold ~voting_set:(epoch, set) ~closing_source db ledger in
    let env = X.{chain_id; epoch_id = epoch; epoch_ts = stamp; proposer_addr = fst (List.hd keys);
      validator_pubkeys = keys; validator_addrs = List.map fst keys; prev_state_root = root;
      ready_max_lag = 0; ready_state_root_at = None} in
    run (X.run ~backend ~env ~txs:[] ~process_tx:X.process_standard_tx) in
  let refuse ?available reason commit set =
    let before = run (S.state_hash db) in
    need ("epoch accepted invalid funding: " ^ reason)
      (execute ?available commit set = Error (Printexc.to_string (Failure reason)) &&
        run (S.state_hash db) = before && run (S.get_batch_tree_hash db) = None &&
        run (S.get_meta db K.Reward_assignment.funding_key) = None) in
  let cert = parent.certificate in
  refuse "reward closing parent differs: qc_quorum"
    {parent with certificate = {cert with precommits = List.filteri (fun i _ -> i < 4) cert.precommits}} voters;
  refuse "reward closing parent differs: proposal_id"
    {parent with certificate = {cert with proposal_id = String.make 32 'z'}} voters;
  refuse "reward election members differ" parent parent.validator_set;
  refuse ~available:false "reward election reader is missing" parent voters;
  ignore (execute parent voters |> get);
  need "epoch executor did not fund elected validators" (Option.is_some (run (S.get_meta db K.Reward_assignment.funding_key)));
  run (S.state_hash db)

let funding_change ~before ~after ~height ~reboot =
  let module G = K.Rule_graph in
  let pin graph = Option.get (G.table_hash graph) in
  let domain = snd (Option.get (G.signing_plan before)) in
  let assign ?(packet = Opening_chain.digest "test package") ?(network = domain) ?(next = pin after) graph height =
    G.schedule_marks graph ~chain_id:(G.chain_id before) ~domain:network ~packet ~prior:(pin before) ~next ~height in
  need "other opening accepted for paid marks" (Result.is_error (assign ~packet:(Opening_chain.digest "other") before height));
  need "other table accepted for paid marks" (Result.is_error (assign ~next:(pin before) before height));
  need "other domain accepted for paid marks" (Result.is_error (assign ~network:"other" before height));
  need "unassigned table accepted earlier election" (reboot after = Error "reward funding origin differs");
  List.iter (fun at ->
    let assigned = get (assign before at) in
    need "duplicate table change accepted" (assign assigned at = Error "table change pins differ");
    need "table view took a table change" (assign (get (G.stored_table assigned ~epoch:(at - 1))) at = Error "table view cannot take a table change");
    need "paid marks changed the opening or parent table" (pin assigned = pin before
      && G.table_hash_at assigned ~epoch:(at - 1) = Some (pin before)
      && G.table_hash_at assigned ~epoch:at = Some (pin after)
      && not (G.paid_marks (Some (assigned, Int64.of_int (at - 1))))
      && G.paid_marks (Some (assigned, Int64.of_int at)));
    let wallet = Octra_node_runtime.Wallet_pool.table_pin assigned in
    let later = get (assign before (at + 1)) in
    let check epoch graph =
      let h = Int64.of_int epoch in
      (Option.get (wallet h)) (graph, h) in
    need "wallet pin ignored table height" (check (at - 1) later && not (check at later)
      && check at assigned && check (at + 1) later && not (check (at + 1) before));
    need "wallet pin accepted another epoch" (not ((Option.get (wallet (Int64.of_int at))) (assigned, Int64.of_int (at + 1))));
    need "wallet pin accepted invalid height" (Option.is_none (wallet 0L)
      && Option.is_none (wallet (Int64.succ (Int64.of_int32 Int32.max_int))));
    get (reboot assigned)) [height; height + 1];
  let early = get (assign before (height - 1)) in
  need "election accepted table from a different height" (reboot early = Error "reward funding origin differs")

let change_profile chain voters height before after assign =
  let module N = Octra_node_runtime in
  let module P = N.Consensus_profile in
  let env _ = None in
  let read graph = get (P.execution_reader (Some graph) env) ~chain_id:chain in
  let profile graph = Option.get (get (P.assigned_profile (Some graph) ~chain_id:chain ~height:0L env)) in
  let changed = assign height in
  let sibling = assign (height + 1) in
  let trust graph = N.Sync_cert.{rules = Some graph; chain; validators = voters; exporters = voters; config = "test"} in
  let checked graph = N.Snapshot_authority.create ~chain ~rules:(Some graph) (Some (trust changed)) in
  let expected graph epoch = Option.get (read graph ~epoch) in
  let row = profile changed in
  let wire = N.P2p_config.standard_profiles ~profile:row ~chain_id:chain env in
  need "swarm has no profile at the assigned height" (match List.filter
    (fun (p : Octra_net.P2p_swarm.profile) -> p.epoch = Int64.of_int height) wire with
    | [point] -> point.profile_hash = expected changed height
    | _ -> false);
  let next = expected sibling (height + 1) in
  need "table change lost its opening record" (K.Rule_graph.balance_record changed = K.Rule_graph.balance_record before
    && K.Rule_graph.balance_record before <> K.Rule_graph.balance_record after);
  need "changed profile kept opening rules or reopened balances" (next <> expected before height && next <> expected after height);
  List.iter (fun (epoch, graph) ->
    let want = if epoch < height then expected before epoch else next in
    need "execution profile missed assigned height" (read changed ~epoch = Some want);
    need "peer profile missed assigned height" (P.peer_hash ~profile:row ~chain_id:chain ~epoch env = want);
    let standard, digest, rows = P.report (Some row) ~chain_id:chain ~epoch env in
    let _, single, _ = P.report (Some (profile graph)) ~chain_id:chain ~epoch env in
    need "reported table profile differs" (standard = want && digest = single && List.assoc_opt height rows = Some next))
    [height - 1, before; height, after; height + 1, after];
  let calls = ref [] in
  let switch at = calls := at :: !calls; Lwt.return_unit in
  List.iter (fun applied_epoch -> run (N.Consensus_epoch_apply_finish_shell.cutover (Some changed)
    ~chain_id:chain ~applied_epoch ~switch)) [height - 2; height - 1; height];
  need "peer switch did not follow exact parent" (!calls = [height]);
  ignore (get (checked changed));
  List.iter (fun graph ->
    need "snapshot accepted different table schedule" (Result.is_error (checked graph));
    need "snapshot cache shared across table schedules"
      (N.Sync_cert.trust_hash (trust changed) <> N.Sync_cert.trust_hash (trust graph))) [before; sibling]

let election (terms : K.Reward_profile.t) first bind =
  let module U = K.Validator_set_update in
  let module Q = Octra_consensus.C_hash in
  let module B = K.Validator_policy in
  let chain = K.Reward_time.chain_id terms.context.clock in
  let key i = E.priv_of_octets (String.make 32 (Char.chr i)) |> Result.get_ok in
  let member i =
    let pubkey = E.pub_to_octets (E.pub_of_priv (key i)) in
    C.{address = K.Crypto.Address.address_from_pubkey (Base64.encode_exn pubkey); pubkey} in
  let founders = List.init 7 ((+) 1) and entrants = List.init 4 ((+) 21) in
  let active = C.make_weighted_validator_set (List.map (fun i -> member i, B.min_bond) founders) |> get in
  let profile = K.Reward_profile.encode {terms with context = {terms.context with validators = active}} in
  let bind ?(profile = profile) ?(release = K.Rule_graph.After_election) ?(bonds = false) ?(marks = false) ?(retain = false) founders retire = bind ~founders ~release ~retire ~bonds ~marks ~retain profile active in
  let rules = bind false false and assigned = bind true false and retiring = bind true true in
  need "first election assignment did not change table identity" (K.Rule_graph.table_hash rules <> K.Rule_graph.table_hash assigned
    && not (K.Rule_graph.founder_entry rules) && K.Rule_graph.founder_entry assigned);
  let terms = K.Reward_profile.decode ~chain_id:chain profile |> get in
  Founder_deposits.check ~rules ~terms ~epoch:first ~donor:(key 31) (List.map key founders);
  need "fee retirement did not change table identity" (K.Rule_graph.table_hash retiring <> K.Rule_graph.table_hash assigned
    && K.Rule_graph.unearned_burn retiring && not (K.Rule_graph.unearned_burn assigned));
  let deposits ?(terms = terms) ?evidence ?readiness ?sample rules = Founder_deposits.deposits ?evidence ?readiness ?sample ~amount:(Z.mul (z 10_000) K.Denomination.units_per_oct)
    ~rules ~terms ~epoch:first ~donor:(key 31) (List.map key founders) in
  List.iter (fun rules -> ignore (deposits rules)) [assigned; retiring];
  let bonded = bind ~bonds:true true true in
  ignore (deposits ~evidence:(false, `Replay) retiring);
  let replay = deposits ~evidence:(true, `Replay) bonded in
  let node = deposits ~evidence:(true, `Node) bonded in
  need "bonded opening roots differ between readers" (List.length replay = 3 && replay = node);
  let replay = deposits ~readiness:(`Replay, false) bonded in
  let node = deposits ~readiness:(`Node, false) bonded in
  need "signed founder readiness and payment roots differ" (List.length node = 23 && node = replay);
  let marked = bind ~marks:true ~bonds:true true true in
  let retained = bind ~retain:true ~bonds:true true true in
  let height = first + 5 in
  let pin graph = Option.get (K.Rule_graph.table_hash graph) in
  let assign height = get (K.Rule_graph.schedule_marks retained ~chain_id:chain
    ~domain:(snd (Option.get (K.Rule_graph.signing_plan retained))) ~packet:(Opening_chain.digest "test package")
    ~prior:(pin retained) ~next:(pin marked) ~height) in
  change_profile chain active height retained marked assign;
  let shift = assign height in
  let roots graph path = deposits ~readiness:(path, false) ~sample:true graph in
  let old = roots retained `Node and changed = roots shift `Node in
  let prefix = List.filteri (fun i _ -> first + i + 1 < height) in
  need "paid marks changed earlier roots" (List.length (prefix old) = 4 && prefix old = prefix changed);
  need "paid marks did not take effect in the assigned block" (List.nth old 4 <> List.nth changed 4);
  need "table change replay roots differ" (changed = roots shift `Replay);
  let saved = deposits ~readiness:(`Node, false) marked in
  need "paid missing vote replay differs" (List.length saved = 18 && List.nth saved 15 <> List.nth node 15
    && saved = deposits ~readiness:(`Replay, false) marked);
  let daily = K.Reward_time.schedule ~chain_id:chain ~origin_ms:(Z.of_string "1795572711761")
    ~window_ms:(z 60000) ~grace_ms:(z 5000) ~skew_ms:(z 2000) ~windows:1440 |> get |> K.Reward_time.finalized_clock in
  let annual = K.Reward_cycle.timed_policy ~clock:daily ~scale:(Z.pow (z 10) 18) ~year_seconds:(z 31536000)
    ~stake_rate:(z 3, z 50) ~capacity_rate:(Z.one, z 25) |> get in
  let daily_terms : K.Reward_profile.t = {context = {clock = daily; validators = active}; policy = annual} in
  let daily_handoff = bind ~profile:(K.Reward_profile.encode daily_terms) ~bonds:true true true in
  let run_day transfers =
    let start path = deposits ~terms:daily_terms ~readiness:(path, transfers) daily_handoff in
    let replay_day = start `Replay in
    let node_day = start `Node in
    need "daily founder payment roots differ" (List.length node_day = 23 && node_day = replay_day && replay_day <> replay);
    node_day in
  let still = run_day false and busy = run_day true in
  need "user transfers did not change the funded ledger" (List.nth still 17 = List.nth busy 17
    && List.nth still 18 <> List.nth busy 18);
  Printf.printf "event = founder_terms clock = %s policy = %s\n%!" (K.Reward_time.encode_schedule daily)
    (K.Reward_cycle.encode_policy annual);
  let clock = terms.context.clock and origin = Option.get (K.Opening_funds.assigned (Some rules)) in
  let source = Int64.of_int (first + 2) in
  let at = Int64.add source B.activation_delay in
  let principal i = Z.add B.min_bond (z i) in
  let sum = List.fold_left (fun n i -> Z.add n (principal i)) Z.zero entrants in
  let bond amount book i =
    let v = member i in
    let public = Base64.encode_exn v.pubkey in
    let msg = V.bond_message ~chain_id:chain ~address:v.address ~amount ~nonce:1 ~pubkey:v.pubkey in
    V.apply_bond B.parameters ~chain_id:chain ~epoch:(Int64.of_int first) ~address:v.address
      ~sender_pubkey_b64:public ~amount ~nonce:1
      V.{consensus_pubkey_b64 = public; proof_b64 = Base64.encode_exn (E.sign ~key:(key i) msg)} book |> get in
  let book = List.fold_left (fun book i -> bond (principal i) book i) V.empty entrants in
  let ready later = List.fold_left (fun book i -> let v = member i in
    V.mark_ready ~epoch:(if later && i = 21 then Int64.succ source else source)
      ~address:v.address ~consensus_pubkey_b64:(Base64.encode_exn v.pubkey) book |> get) book entrants in
  let snap = V.snapshot B.parameters ~activate_epoch:at (ready false) |> get in
  let pending = U.make_weighted ~source_epoch:snap.source_epoch ~activate_epoch:at snap.validators |> get in
  let next = C.make_weighted_validator_set (List.map (fun i -> member i, principal i) entrants) |> get in
  saved_marks chain active next (key 21);
  let accounts db = Irmin.Type.to_string S.Store.Hash.t (S.Store.Tree.hash (Option.get (run (S.read_tree db ["accounts"])))) in
  let roots = Hashtbl.create 3 in
  let handoffs = ref [] in
  let inspect ~change ~closed ~rules ~audit ~pending ~post ~edge ~path ~fund ~epoch ~held ~registry ~scheduled ~voters ~count = Test_workspace.with_dir "funded-election" (fun dir ->
    let retire = K.Rule_graph.unearned_burn rules in
    let cash = K.Reward_cycle.observed terms.policy origin |> get |> fun m ->
      K.Reward_cycle.burn m (z (if retire then 921 else 201)) |> get in
    let width = K.Reward_time.windows clock in
    let slot = z (3 * width - if edge then 1 else 2) in
    let stamp = Z.to_float (K.Reward_time.opening_ms clock slot) /. 1000. +. 1. in
    let use f = let db = run (S.open_store (Filename.concat dir "store")) in
      Fun.protect ~finally:(fun () -> run (S.close db)) (fun () -> f db) in
    let out, saved = use (fun db ->
      let ledger = K.Ledger.create db in
      get (K.Ledger.add_account ledger V.escrow_address held);
      if not retire then get (K.Ledger.add_account ledger P.escrow (z 720));
      let balance = if K.Rule_graph.founder_entry rules then Z.add B.min_bond (z (if retire then 2003 else 1001))
        else z (if post then 4000 else 3000) in
      get (K.Ledger.add_account ledger (member 31).address balance);
      run (K.Ledger.flush_dirty_lwt ledger);
      List.iter (fun (k, s) -> run (S.set_meta db k s))
        ([K.Reward_ready.meta_key, K.Reward_ready.awaiting_bonds; K.Reward_profile.key, profile;
          "last_epoch", Int64.to_string epoch; "reward_epoch", Int64.to_string epoch; V.meta_key, V.to_string registry;
          K.Opening_funds.origin, origin; P.money_key, K.Reward_cycle.encode cash;
          P.absent_key, "0"; P.burn_key, "0"; K.Reward_fee_settle.pool_key, "0"] @ K.Reward_cycle.counters cash
        @ (if retire then [] else [P.held_key, "720"])
        @ (if scheduled then [U.pending_meta_key, U.to_string pending] else []));
      if fund && K.Rule_graph.founder_entry rules then begin
        let parent = run (K.Reward_origin.entry_roster `Parent (Some rules) (S.get_meta db) ~epoch:(Int64.to_int epoch + 1)) in
        need "waiting election released bond entry" (Option.fold ~none:false ~some:(C.same_voting_set active) parent)
      end;
      let snapshot = run (S.capture_read_snapshot db) |> get in
      let index_root = Option.map (fun _ -> String.make 64 'd') path in
      let state_root = Option.fold ~none:snapshot.state_root ~some:(fun epoch_index_root ->
        K.Epoch_index_commitment.folded_state_root ~ledger_state_root:snapshot.state_root ~epoch_index_root) index_root in
      run (S.begin_epoch_batch db);
      run (S.set_meta db V.meta_key (V.to_string V.empty));
      run (S.set_meta db U.pending_meta_key (U.to_string pending));
      let header = C.{proto_version = Octra_consensus.C_protocol.version_for_epoch epoch; chain_id = chain;
        epoch_id = epoch; creator_addr = (member 1).address; ts = stamp -. 1.; prev_state_root = Q.receipt_root [];
        proposed_state_root = Opening_chain.raw state_root; parent_commit_hash = Q.parent_commit_hash_opt None;
        txid_hi = 0L; receipt_root = Q.receipt_root []; tx_list_hash = Octra_node_runtime.Consensus_proposal.tx_list_hash []} in
      let proposal = Q.proposal_id header in
      let signed count = List.init count (fun n -> let i = n + 1 in
        let vote = C.{chain_id = chain; epoch_id = epoch; round = 0; vote_type = Precommit;
          proposal_id = proposal; validator = (member i).address; signature = ""} in
        {vote with signature = E.sign ~key:(key i) (Q.vote_sign_bytes vote)}) in
      let parent = C.{validator_set = active; certificate = {chain_id = chain; epoch_id = epoch;
        commit_round = 0; header; proposal_id = proposal; precommits = signed count}} in
      let chosen = run (K.Reward_assignment.elected_snapshot ~rules ?index_root snapshot ~clock
        ~epoch:(Int64.to_int epoch) ~state_root ~proposal
        ~set_hash:(Octra_consensus.C_config.validator_set_hash active) parent ~next:voters) in
      Option.iter (fun expected ->
        let observed = run (K.Reward_assignment.founder_stake ~rules ?index_root snapshot ~clock
          ~epoch:(Int64.to_int epoch) ~state_root ~proposal
          ~set_hash:(Octra_consensus.C_config.validator_set_hash active) parent ~next:voters) in
        let result = function Ok None -> "none" | Ok (Some raw) -> Z.to_string raw | Error msg -> msg in
        need ("certified founder backing differs: " ^ result observed ^ " expected " ^ result expected)
          (observed = expected)) audit;
      S.abort_epoch_batch db;
      let saved = if fund then
        let prior = accounts db in
        let epoch = Int64.to_int at in
        let root = match path with None -> open_funding db ledger rules terms (Option.get (get chosen)) ~epoch ~stamp
          | Some path ->
            let n = if path = `Node then count else 11 - count in
            let pinned = {parent with certificate = {parent.certificate with precommits = signed n}} in
            elected_block path dir db ledger rules snapshot ~epoch ~stamp ~index_root ~state_root ~pinned parent voters in
        Some (prior, root) else None in
      Result.map (Option.map K.Reward_assignment.election_members) chosen, saved) in
    if K.Rule_graph.founder_entry rules then Option.iter (fun (prior, root) ->
      let signers = List.filter_map (fun i -> let v = member i in
        if C.is_validator voters v.address then Some (v.address, key i) else None) founders in
      use (fun db ->
      let height = Int64.to_int at and read = S.get_meta db and balance = S.get_balance db in
      need "founder cold ledger differs" (accounts db = prior && root = run (S.state_hash db) && run (balance V.escrow_address) = held);
      get (run (K.Reward_restart.check rules ~read ~balance ~epoch:height ~stamp));
      let roster point at = run (K.Reward_origin.entry_roster point (Some rules) read ~epoch:at) in
      need "first funding opened bonds before its certificate" (match roster `Parent height with
        | Some set -> C.same_voting_set set active | None -> false);
      need "pool of elected members changed" (roster `Applied height = None);
      funded_fee ~bond:true ~refused:closed ~security:(if retire then 0 else 720) db rules ~amount:B.min_bond ~key:(key 31) ~recipient:V.escrow_address
        ~signers ~parent_ts:stamp ~epoch:(height + 1) ~stamp:(stamp +. 1.) ~nonce:1;
      if retire && not closed then begin
        need "partial window kept a fee" (run (balance P.escrow) = Z.zero && run (read P.held_key) = None
          && run (read "emission_remaining") = Some "1842" && run (read K.Reward_fee_settle.pool_key) = Some "0");
        let ms = K.Reward_time.opening_ms clock (Z.succ slot) in
        funded_fee db rules ~amount:Z.one ~key:(key 31) ~recipient:(member 32).address ~signers
          ~parent_ts:(stamp +. 1.) ~epoch:(height + 2) ~stamp:(Z.to_float (Z.succ ms) /. 1000.) ~nonce:2
      end;
      handoffs := (root, run (S.state_hash db)) :: !handoffs);
      use (fun db ->
        let registry = Option.get (run (S.get_meta db V.meta_key)) |> V.of_string |> get in
        let payer = Option.get (run (S.get_account db (member 31).address)) in
        if closed then begin
          need "closed bond changed on cold read" (root = run (S.state_hash db) && V.find (member 31).address registry = None
            && payer.balance = Z.add B.min_bond (z (if retire then 2003 else 1001))
            && payer.nonce = 0 && run (S.get_balance db V.escrow_address) = held)
        end else
        let outside = Option.get (V.find (member 31).address registry) in
        need "cold outside bond did not preserve principal" (outside.bond = B.min_bond && outside.ready_epoch = None
          && payer.balance = Z.zero && payer.nonce = (if retire then 2 else 1) && run (S.get_balance db V.escrow_address) = Z.add held B.min_bond);
        let next_epoch, next_stamp = if retire then begin
          need "first open window retired earned security" (run (S.get_meta db P.held_key) = None
            && run (S.get_balance db P.escrow) = z 720 && run (S.get_meta db K.Reward_fee_settle.pool_key) = Some "720"
            && run (S.get_meta db "emission_remaining") = Some "2043" && run (S.get_balance db (member 32).address) = Z.one);
          2, Z.to_float (Z.succ (K.Reward_time.opening_ms clock (Z.succ slot))) /. 1000.
        end else 1, stamp +. 1. in
        let reboot graph = run (K.Reward_restart.check graph ~read:(S.get_meta db) ~balance:(S.get_balance db)
          ~epoch:(Int64.to_int at + next_epoch) ~stamp:next_stamp) in
        get (reboot rules);
        Option.iter (fun after ->
          let root = run (S.state_hash db) and saved = run (S.get_meta db K.Reward_assignment.funding_key) in
          funding_change ~before:rules ~after ~height:(Int64.to_int at) ~reboot;
          need "cold table check changed the ledger" (run (S.state_hash db) = root
            && run (S.get_meta db K.Reward_assignment.funding_key) = saved);
          Printf.printf "event = cold_election epoch = %Ld root = %s\n%!" at root) change);
      if K.Rule_graph.paced_bonds rules ~epoch:(Int64.succ at) then begin
        let epoch = Int64.to_int at + 2 in
        let prior = C.weights_of_set voters |> List.mapi (fun i (v, w) ->
          v, if i < 3 then w else Z.div w (z 100)) |> C.make_weighted_validator_set |> get in
        need "entire paid roster already fits" (not (C.within_bond_step prior voters));
        let root, pending = use (fun db ->
          let _, prev_state_root, parent, _ = payment_parent db rules signers ~parent_ts:(stamp +. 1.) ~epoch in
          let keys = List.map (fun v -> v.C.address, Base64.encode_exn v.pubkey) prior.validators in
          let env = X.{chain_id = chain; epoch_id = epoch; epoch_ts = stamp +. 2.; prev_state_root;
            proposer_addr = fst (List.hd keys); validator_pubkeys = keys; validator_addrs = List.map fst keys;
            ready_max_lag = 0; ready_state_root_at = None} in
          let fold = Octra_node_runtime.Set_rule.bind rules ~chain_id:chain ~epoch ~parent:(Some parent) |> get in
          let backend = X.make_live_backend ~rules ~fold ~voting_set:(epoch, prior) db (K.Ledger.create db) in
          let cfg = X.set_fold_cfg (X.fold_at backend epoch) in
          let members = env.validator_addrs in
          let state = K.Set_fold.note_set cfg ~epoch:(Int64.of_int epoch) ~active:members K.Set_fold.empty |> get in
          let state, _ = K.Set_fold.lock cfg ~active:members state |> get in
          let before = accounts db and book = run (S.get_meta db V.meta_key) in
          run (S.begin_epoch_batch db);
          run (X.save_set_fold backend state);
          run (X.schedule_validator_snapshot ~backend ~env ());
          let pending = Option.get (run (S.get_meta db U.pending_meta_key)) |> U.of_string |> get in
          let next = U.validator_set pending |> get in
          need "paid snapshot did not persist a funded intermediate set" (pending.source_epoch = Some (Int64.of_int epoch)
            && next.n = voters.n && Z.gt next.total_weight prior.total_weight && Z.lt next.total_weight voters.total_weight
            && C.within_bond_step prior next && List.for_all (fun (v, w) ->
              Z.leq w (List.assoc v.C.address voters.weights)) (C.weights_of_set next));
          run (S.commit_epoch_batch db "paid snapshot");
          need "scheduled votes moved money" (accounts db = before && run (S.get_meta db V.meta_key) = book);
          run (S.state_hash db), pending) in
        use (fun db -> need "paid snapshot differs after reopening" (run (S.state_hash db) = root
          && run (S.get_meta db U.pending_meta_key) = Some (U.to_string pending)));
        Printf.printf "event = paid_bond_step total_before = %s total_after = %s total_funded = %s root = %s\n%!"
          (Z.to_string prior.total_weight) (Z.to_string (get (U.validator_set pending)).total_weight)
          (Z.to_string voters.total_weight) root
      end) saved else
    Option.iter (fun (prior, root) -> use (fun db ->
      let read name = run (S.get_meta db name) in
      let raw name = Option.get (read name) in
      let after = K.Reward_cycle.decode ~origin terms.policy (raw P.money_key) |> get in
      let period = Option.get after.period in
      let time = K.Reward_time.decode clock ~validators:next (raw K.Reward_ready.meta_key) |> get in
      let shares = K.Reward_share.decode after ~validators:next (raw P.shares_key) |> get in
      need "cold funding changed balances" (root = run (S.state_hash db) && accounts db = prior && read "total_supply" = None &&
        read P.held_key = Some "720" && read "emission_remaining" = Some "201" && run (S.get_balance db P.escrow) = z 720 &&
        run (S.get_balance db V.escrow_address) = sum && after.remaining = z 201 && after.credit = Z.zero);
      need "cold funding reset elapsed windows" (K.Reward_time.first_open time = Z.succ slot && period.stake = sum &&
        period.active = 0 && period.closed = Z.to_int (Z.erem (Z.succ slot) (z (K.Reward_time.windows clock))) &&
        List.for_all (fun i -> let a = (member i).address in read (P.credit_key a) = Some "0" &&
          List.assoc a (K.Reward_share.credits shares) = Z.zero && run (S.get_balance db a) = Z.zero) entrants);
      need "cold funding record missing" (Option.is_some (read K.Reward_assignment.funding_key));
      let height = Int64.to_int at and find = S.get_meta db in
      let restart read = run (K.Reward_restart.check rules ~read ~balance:(S.get_balance db) ~epoch:height ~stamp) in
      get (restart find);
      let key = K.Reward_assignment.funding_key in
      let fields = Yojson.Safe.Util.to_list (Yojson.Safe.from_string (raw key)) in
      let altered = Yojson.Safe.to_string (`List (List.mapi (fun i x -> if i = 3 then `String (String.make 64 'c') else x) fields)) in
      let pool read = run (Octra_node_runtime.Reward_pool.profile ~rules:(Some rules) ~chain_id:chain ~epoch:height
        ~at:(K.Reward_assignment.at db) ~read) in
      need "funded pool read the wrong opening roster" (C.same_voting_set (get (pool find)).validators next);
      List.iter (fun value ->
        let read name = if name = key then Lwt.return value else find name in
        need "cold funding accepted an absent or changed election" (restart read = Error "reward funding record differs");
        need "pool accepted an absent or changed election" (pool read = Error "reward funding record differs")) [None; Some altered];
      need "cold funding ignored changed assigned keys" (restart (fun name ->
        if name = "reward_members:0" then Lwt.return_some "" else find name) = Error "reward member hash differs");
      let members = run (K.Reward_assignment.committed find ~clock ~epoch:height
        ~stamp:(Octra_consensus.Epoch_time.of_seconds stamp |> get)) in
      let lookup slot = try ignore (run (members slot)); Ok () with Failure reason -> Error reason in
      need "cold funding assigned earlier work" (lookup slot = Error "reward assignment predates history");
      need "cold funding assigned unsealed work" (lookup (Z.succ slot) = Error "reward opening is not sealed");
      let input = post, edge, (if path = None then 0 else count) in
      (match Hashtbl.find_opt roots input with None -> Hashtbl.add roots input root | Some prior ->
        need "reward funding roots differ" (root = prior));
      Option.iter (fun path -> Printf.printf "event = elected_block reader = %s epoch = %d votes = %d root = %s\n%!"
        (if path = `Node then "node" else "replay") height count root) path;
      Printf.printf "event = funded_state first_slot = %s remaining = 201 held = 720 issued = 0 root = %s\n%!"
        (Z.to_string (K.Reward_time.first_open time)) root)) saved;
    let saved = if K.Rule_graph.founder_entry rules then None else saved in
    Option.iter (fun _ ->
      let first = Z.succ slot and first_stamp = stamp in
      let signers = List.map (fun i -> (member i).address, key i) entrants in
      let boundary = K.Reward_time.opening_ms clock first in
      List.iter (fun (nonce, ms, pool) ->
        let epoch = Int64.to_int at + nonce and stamp = Z.to_float ms /. 1000. in
        need "payment timestamp differs from window boundary" (Octra_consensus.Epoch_time.of_seconds stamp = Ok (Z.to_int64 ms));
        let parent_ts = if nonce = 1 then first_stamp else Z.to_float (Z.pred boundary) /. 1000. in
        let proposer = (List.hd next.validators).address in
        let operator = post && nonce = 2 in
        let amount = if operator then 1000 else 17 in
        let recipient = if operator then proposer else (member 32).address in
        use (fun db -> funded_fee db rules ~amount:(z amount) ~key:(key 31) ~recipient ~signers ~parent_ts ~epoch ~stamp ~nonce);
        use (fun db ->
          let balance addr = run (S.get_balance db addr) and find = S.get_meta db in
          let account = Option.get (run (S.get_account db (member 31).address)) in
          let start = if post then 4000 else 3000 in
          need "cold funded payment accounts differ" (account.balance = z (start - nonce * 1001 - (nonce - 1) * 17 - amount)
            && account.nonce = nonce && balance (member 32).address = z (if operator then 17 else nonce * 17)
            && balance proposer = z (nonce * 80 + if operator then amount else 0)
            && balance P.escrow = z (720 + nonce * 720) && balance V.escrow_address = sum);
          need "cold funded payment reserves differ" (run (find P.held_key) = Some "1440"
            && run (find K.Reward_fee_settle.pool_key) = Some (string_of_int pool)
            && run (find "emission_remaining") = Some (string_of_int (201 + nonce * 201)) && run (find "total_supply") = None);
          let book = run (K.Reward_fee_book.load db clock (z pool)) in
          need "fee assigned to wrong window" (match book with None -> pool = 0
            | Some b -> b.slot = first && b.first = Z.zero && b.last = Z.zero && b.total = z 720 && b.spent = Z.zero);
          get (run (K.Reward_restart.check rules ~read:find ~balance:(S.get_balance db) ~epoch ~stamp))))
        [1, Z.pred boundary, 0; 2, Z.succ boundary, 720];
      Printf.printf "event = funded_window_fees paid = 2002 burned = 402 author = 160 new_held = 720 booked = 720 issued = 0\n%!";
      if post then begin
        let epoch = Int64.to_int at + 3 and now = Z.add boundary (z 30000) in
        let tx, root = use (fun db -> post_ready db rules signers ~epoch ~parent_ts:(Z.to_float (Z.succ boundary) /. 1000.) ~now) in
        use (fun db ->
          let read = S.get_meta db and balance = S.get_balance db in
          let row = Option.get (run (S.get_account db tx.from)) in
          let mark = K.Reward_ready.decode tx.message |> get in
          let time = K.Reward_time.decode clock ~validators:next (Option.get (run (read K.Reward_ready.meta_key))) |> get in
          let due signer = K.Reward_time.due ~validators:next time ~signer ~now_ms:now in
          let other = List.find (fun (who, _) -> who <> tx.from) signers |> fst in
          need "cold mark did not distinguish the two operators" (due tx.from = Ok None && due other = Ok (Some mark.window));
          need "cold signed mark differs" (root = run (S.state_hash db) && row.balance = z 240 && row.nonce = 1
            && run (balance V.escrow_address) = sum && run (read P.held_key) = Some "1440"
            && run (balance P.escrow) = z 2880 && run (read K.Reward_fee_settle.pool_key) = Some "1440");
          get (run (K.Reward_restart.check rules ~read ~balance ~epoch ~stamp:(Z.to_float now /. 1000.)));
          Printf.printf "event = funded_ready slot = %s received = 1000 fee = 1000 author = 80 balance = 240 nonce = 1\n%!" (Z.to_string first))
      end else
      let period_end = Z.mul (Z.succ (Z.ediv first (z width))) (z width) in
      let close_ms = K.Reward_time.opening_ms clock (Z.add period_end (z 3)) and epoch = Int64.to_int at + 3 in
      let root, signed_close = use (fun db -> funded_close db rules signers ~epoch ~boundary ~close_ms) in
      use (fun db ->
        let find = S.get_meta db and balance = S.get_balance db in
        let proposer = (List.hd next.validators).address in
        let fee_unit = Z.mul (z 4) K.Denomination.max_supply in
        let remainder ticks unit weight denominator =
          Z.erem (Z.mul (Z.ediv (Z.mul (z ticks) unit) sum) weight) denominator in
        List.iteri (fun i (who, _) ->
          let earned = if i < 2 then 191 else 192 in
          let weight = principal (21 + i) in
          let issue_credit = remainder 502 fee_unit weight (Z.mul (z 10) fee_unit) in
          let fee_credit = remainder 720 fee_unit weight fee_unit in
          need "cold first payout differs" (run (balance who) = z (earned + if who = proposer then 160 else 0)
            && run (find (P.credit_key who)) = Some (Z.to_string issue_credit)
            && run (find (K.Reward_fee_settle.credit_key who)) = Some (Z.to_string fee_credit))) signers;
        need "cold first payout changed protected funds" (root = run (S.state_hash db) && run (balance P.escrow) = z 1444
          && run (balance V.escrow_address) = sum && run (find P.held_key) = Some "1440"
          && run (find K.Reward_fee_settle.pool_key) = Some "0" && run (find "emission_remaining") = Some "553"
          && run (balance (member 31).address) = z 964 && run (balance (member 32).address) = z 34);
        let stamp = Z.to_float close_ms /. 1000. in
        get (run (K.Reward_restart.check rules ~read:find ~balance ~epoch ~stamp));
        let child = epoch + 1 in
        let terms, _, _, authority = payment_parent db rules signers ~parent_ts:stamp ~epoch:child in
        let ledger = K.Ledger.create db in
        run (S.begin_epoch_batch db);
        run (S.set_meta db K.Reward_close.meta_key signed_close);
        let pending = run (S.get_batch_tree_hash db) in
        let again = run (K.Reward_epoch.apply_with ~rules (Some authority) ~voting_set:next ~context:terms.context
          ~policy:terms.policy ~store:db ~ledger ~write:(S.set_meta db) ~epoch:child ~epoch_ts:(stamp +. 1.)
          ~proposer ~paid:[]) in
        need "old close changed the successor" (again = Error "invalid reward time signature"
          && run (S.get_batch_tree_hash db) = pending);
        S.abort_epoch_batch db;
        need "old close changed committed balances" (run (S.state_hash db) = root);
        Printf.printf "event = first_funded_payout paid = 766 issued = 50 held = 1440 escrow = 1444 root = %s\n%!" root)) saved;
    out) in
  let check ?change ?(rules = rules) ?(closed = false) ?audit ?(pending = pending) ?(post = false) ?(edge = false) ?path ?(epoch = Int64.pred at) ?(held = sum) ?(registry = ready false)
      ?(scheduled = true) ?(voters = next) ?(count = 5) ?(fund = false) () =
    inspect ~change ~closed ~rules ~audit ~pending ~post ~edge ~path ~fund ~epoch ~held ~registry ~scheduled ~voters ~count in
  let cohort = List.filteri (fun i _ -> i < 5) founders in
  let amount = Z.mul (z 10_000) K.Denomination.units_per_oct in
  let registry = List.fold_left (fun rows i -> let v = member i in
    let rows = bond amount rows i in
    V.mark_ready ~epoch:source ~address:v.address ~consensus_pubkey_b64:(Base64.encode_exn v.pubkey) rows |> get)
    V.empty cohort in
  let voted = V.snapshot B.parameters ~activate_epoch:at registry |> get in
  let promotion = U.make_weighted ~source_epoch:voted.source_epoch ~activate_epoch:at voted.validators |> get in
  let voters = U.validator_set promotion |> get in
  let stake = Z.of_string "50000000000" in
  ignore (get (check ~rules:(bind ~retain:true true false) ~change:(bind ~marks:true true false)
    ~fund:true ~pending:promotion ~registry ~held:stake ~voters ()));
  let funded ~held ~count audit =
    ignore (check ~pending:promotion ~registry ~held ~count ~voters ~audit ()) in
  funded ~held:stake ~count:5 (Ok (Some stake));
  funded ~held:stake ~count:4 (Error "reward parent differs: qc_quorum");
  funded ~held:(Z.pred stake) ~count:5 (Error "waiting bond escrow is below registry");
  let release height = bind ~release:(K.Rule_graph.Public_at height) true false in
  let closed = bind ~release:K.Rule_graph.Roster_only true false in
  let refuse_release founders release reason =
    need "invalid bond release accepted" (try ignore (bind ~release founders false); false
      with Opening_chain.Refused error -> error = reason) in
  refuse_release false K.Rule_graph.Roster_only "bond release requires founder entry";
  List.iter (fun height -> refuse_release true (K.Rule_graph.Public_at height) "bond release height outside opening")
    [Int64.of_int first; Int64.succ (Int64.of_int32 Int32.max_int)];
  let before = release (Int64.add at 2L) and on = release (Int64.succ at) in
  let hashes = List.map K.Rule_graph.table_hash [assigned; closed; before; on] in
  need "bond release lacks a separate table identity" (List.length (List.sort_uniq compare hashes) = 4);
  List.iter (fun (rules, closed) ->
    handoffs := [];
    List.iter (fun path -> ignore (get (check ~closed ~rules ~path ~fund:true ~pending:promotion ~registry
      ~held:stake ~voters ()))) [`Node; `Replay];
    need "first founder handoff roots differ" (match !handoffs with [a; b] -> a = b | _ -> false);
    let root, child = List.hd !handoffs in
    Printf.printf "event = founder_handoff epoch = %Ld closed = %b retire = %b stake_raw = %s root = %s successor_root = %s\n%!"
      at closed (K.Rule_graph.unearned_burn rules) (Z.to_string stake) root child) [release (Int64.of_int (first + 1)), false; assigned, false; retiring, false; closed, true; before, true; on, false;
        bind ~release:(K.Rule_graph.Paced_at (Int64.succ at)) true false, false];
  need "assigned election ignored opening membership" (check ~rules:assigned () = Error "first election member differs");
  ignore (check ~audit:(Error "first election member differs") ());
  Printf.printf "event = founder_backing members = 5 stake_raw = %s\n%!" (Z.to_string stake);
  need "signed election differs from bonded keys" (match check ~fund:true () with
    | Ok (Some elected) -> C.same_voting_set next elected | _ -> false);
  ignore (check ~fund:true ~count:6 () |> get);
  ignore (check ~edge:true ~fund:true () |> get);
  List.iter (fun edge -> ignore (check ~post:true ~edge ~fund:true () |> get)) [false; true];
  List.iter (fun count -> List.iter (fun path -> ignore (check ~fund:true ~count ~path () |> get))
    [`Node; `Replay]) [5; 6];
  need "different recorded participation has the same root" (Hashtbl.find roots (false, false, 5) <> Hashtbl.find roots (false, false, 6));
  need "deposit alone selected a roster" (check ~scheduled:false ~voters:active () = Ok None);
  need "funding preceded promotion" (check ~epoch:(Int64.sub at 2L) ~voters:active () = Ok None);
  need "funding accepted another roster" (check ~voters:active () = Error "reward election members differ");
  let changed = C.make_weighted_validator_set (List.map (fun i ->
    member i, (if i = 22 then Z.succ (principal i) else principal i)) entrants) |> get in
  need "funding accepted another weight" (check ~voters:changed () = Error "reward election members differ");
  need "funding accepted late readiness" (check ~registry:(ready true) () = Error "reward election lacks ready backing");
  let exiting epoch = V.request_exit ~epoch ~address:(member 21).address (ready false) |> get in
  need "funding ignored exit at election" (check ~registry:(exiting source) () = Error "reward election lacks ready backing");
  need "later exit changed prior election" (match check ~registry:(exiting (Int64.succ source)) () with
    | Ok (Some set) -> C.same_voting_set next set | _ -> false);
  need "funding accepted missing principal" (check ~held:(Z.pred sum) () = Error "waiting bond escrow is below registry");
  need "funding accepted a short certificate" (check ~count:4 () = Error "reward parent differs: qc_quorum");
  Printf.printf "event = funded_election source = %Ld activation = %Ld members = 4 principal = %s\n%!" source at (Z.to_string sum)

let check ~rules ~(profile : K.Reward_profile.t) ~epoch ~stamp ~key ~(payload : V.bond_payload) ~amount money =
  let set = profile.context.validators and chain = K.Rule_graph.chain_id rules in
  let keys = List.map (fun (v : C.validator_info) -> v.address, Base64.encode_exn v.pubkey) set.validators in
  let proposer = fst (List.hd keys) and public = payload.consensus_pubkey_b64 in
  let owner = K.Crypto.Address.address_from_pubkey public in
  let mode = get (K.Tx_signature.assigned (Some rules) ~chain_id:chain ~epoch:(Int64.of_int epoch)) in
  let body = Yojson.Safe.to_string (`Assoc ["consensus_pubkey", `String public; "proof", `String payload.proof_b64]) in
  let tx = K.Transaction.{from = owner; to_ = V.escrow_address; amount; nonce = 1; ou = z 1001;
    timestamp = stamp; signature = ""; public_key = Some public; message = Some body; op_type = ValidatorBond;
    encrypted_data = None} in
  let signed = K.Tx_signature.sign mode tx (Base64.encode_exn (E.priv_to_octets key)) in
  let tx = K.Transaction.of_yojson (K.Transaction.to_yojson signed) |> get in
  get (K.Tx_signature.check mode tx);
  need "deposit is not restricted to its rehearsal" (match mode with K.Tx_signature.Scoped _ ->
    Result.is_error (K.Tx_signature.check (Network chain) tx) | _ -> false);
  Test_workspace.with_dir "waiting-payment" (fun dir ->
    let use f =
      let db = run (S.open_store (Filename.concat dir "store")) in
      Fun.protect ~finally:(fun () -> run (S.close db)) (fun () -> f db) in
    let root = use (fun db ->
      let ledger = K.Ledger.create db and write = S.set_meta db in
      let initial = Z.add amount (z 2000) in
      get (K.Ledger.add_account ledger owner initial);
      run (K.Ledger.flush_dirty_lwt ledger);
      List.iter (fun (k, v) -> run (write k v)) ([K.Opening_funds.origin, Option.get money.K.Reward_cycle.origin;
        K.Reward_profile.key, K.Reward_profile.encode profile; K.Reward_ready.meta_key, K.Reward_ready.awaiting_bonds;
        K.Reward_epoch.epoch_key, string_of_int (epoch - 1); P.absent_key, "0"; P.burn_key, "0"; P.money_key, K.Reward_cycle.encode money;
        K.Reward_fee_settle.pool_key, "0"; V.meta_key, V.to_string V.empty] @ K.Reward_cycle.counters money);
      let prev_state_root = run (S.state_hash db) in
      let env = X.{chain_id = chain; epoch_id = epoch; epoch_ts = stamp; proposer_addr = proposer;
        validator_pubkeys = keys; validator_addrs = List.map fst keys; prev_state_root;
        ready_max_lag = 0; ready_state_root_at = None} in
      let fold = get (Octra_node_runtime.Set_rule.bind rules ~chain_id:chain ~epoch ~parent:None) in
      let backend = X.make_live_backend ~rules ~fold ~voting_set:(epoch, set) db ledger in
      run (S.begin_epoch_batch db);
      ignore (run (K.Reward_origin.prepare ~rules db ~write ~epoch ~epoch_ts:stamp profile));
      let paid = match run (X.process_standard_tx ~backend ~env tx) with
        | Ok fee -> fee | Error (_, reason) -> failwith reason in
      let receipt = run (K.Reward_epoch.apply_with ~rules None ~voting_set:set ~context:profile.context
        ~policy:profile.policy ~store:db ~ledger ~write ~epoch ~epoch_ts:stamp ~proposer ~paid:[paid]) |> get in
      need "waiting deposit charge differs" (paid = z 1001 && receipt.issued = Z.zero && receipt.burned = z 201
        && receipt.amounts = [proposer, z 80] && receipt.fees.security = z 720);
      run (K.Ledger.flush_dirty_lwt ledger);
      run (S.commit_epoch_batch db "pending validator deposit");
      run (S.state_hash db)) in
    use (fun db ->
      let read = S.get_meta db and balance = S.get_balance db in
      need "pending deposit root changed on reopen" (run (S.state_hash db) = root);
      get (run (K.Reward_restart.check rules ~read ~balance ~epoch ~stamp));
      let raw = run (read V.meta_key) |> Option.get |> V.of_string |> get in
      let wallet = Option.get (run (S.get_account db owner)) in
      need "pending principal or nonce differs" ((Option.get (V.find owner raw)).bond = amount
        && run (balance V.escrow_address) = amount && wallet.balance = z 999 && wallet.nonce = 1);
      need "pending fee balances differ" (run (balance proposer) = z 80 && run (balance P.escrow) = z 720
        && run (read P.held_key) = Some "720" && run (read "emission_remaining") = Some "201"
        && run (read K.Reward_fee_settle.pool_key) = Some "0" && run (read P.shares_key) = None
        && run (read "total_supply") = None);
      Printf.printf "event = pending_deposit fee = 1001 proposer = 80 held = 720 burn = 201 issued = 0 root = %s\n%!" root))