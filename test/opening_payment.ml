(* SPDX-License-Identifier: BSD-3-Clause *)
(* Copyright (c) 2023-2026 Octra Labs <dev@octra.org> *)

module C = Octra_consensus.C_types
module G = Octra_core.Rule_graph
module S = Octra_core.Store_irmin
module L = Octra_core.Ledger
module X = Octra_core.Epoch_exec
module T = Octra_core.Reward_time
module W = Octra_core.Reward_ready
module P = Octra_core.Reward_profile
module Tx = Octra_core.Transaction
module Parent = Octra_consensus.C_parent_commit
module H = Octra_consensus.C_hash

let run = Lwt_main.run
let ok = function Ok value -> value | Error reason -> failwith reason
let require reason condition = if not condition then failwith reason
let chain = "octra-mainnet"
let z = Z.of_int
let raw = Octra_node_runtime.Consensus_epoch_apply_guard.raw32_of_pre_root
let file dir closing height = Filename.concat dir (Printf.sprintf "payment-%d-%d.json" closing height)

let rules dir timed =
  let head = Octra_core.Head_manifest.load (Filename.concat dir "old") |> Option.get in
  require "payment history root differs" (head.epoch_id = 10 && head.state_root =
    "5c21e92b1f16a7fdaac8bd1602d6ca686341a8e1cb9f608880ebf3f3b0dd1710");
  let root_at at = require "payment anchor height differs" (at = head.epoch_id); G.Root head.state_root in
  let digest = if timed then "03c8485ff4ad02bc4ea317e49a97717ca41eb7367bb14b78ed06717f7f4fd91a"
    else "06e3a5f4ea6697f569d7c188491e24e1f88a8bd7e09776a3b69772983f7d6a1c" in
  Reward_journal.journal_rules ~height:10 ~anchor:head.state_root ~root_at ~timed ~digest false

let funded_rules dir timed =
  let old = Octra_core.Head_manifest.load (Filename.concat dir "old") |> Option.get in
  let bytes name = In_channel.with_open_bin (Filename.concat dir name) In_channel.input_all in
  if timed then Octra_core.Opening_rules.read ~chain_id:chain ~head:(bytes "old/HEAD.json") ~profile:(bytes "terms")
    ~table:(bytes "rules") ~ready_config_hash:Opening_pair.ready ~encrypt:true ~decrypt:true ~renew:false
    ~continuation_hash:Opening_pair.both |> ok else
  let old_head_hash = Opening_chain.digest (Octra_core.Head_manifest.to_json old) in
  let continuation_hash = "cfca4d15b208521a630a2eb53bfd04b8daedc52543b6599665cfc2f764b20129" in
  G.bind_balance (rules dir timed) ~continuation_hash ~old_head_hash ~ready_config_hash:(String.make 64 'c')
    ~money_profile_hash:"907a553c2e25f0a30ddbf5a02f7504e34cc58b7cad9b4114f60a296c1c00967a"
    ~encrypt:true ~decrypt:true |> ok

let check_marker select key address =
  let module N = Octra_node_runtime in
  let module Wire = Octra_net.P2p_handshake in
  let module Key = Mirage_crypto_ec.Ed25519 in
  let pubkey_raw = Key.pub_to_octets (Key.pub_of_priv key) in
  let env = Sys.getenv_opt in
  let module Trust = Octra_vm.Program_trust in
  let program_trust_hash = Trust.config_hash (Result.get_ok (Trust.of_env env)) in
  let offered timed =
    let graph = select timed in
    let profile = N.Consensus_profile.assigned_profile (Some graph) ~chain_id:chain ~height:10L env |> ok in
    let offers = N.P2p_config.standard_profiles ?profile ~chain_id:chain ?program_trust_hash env in
    let row : Octra_net.P2p_swarm.profile = List.find (fun row -> row.Octra_net.P2p_swarm.epoch = 11L) offers in
    row.config_hash in
  let own = offered true and other = offered false in
  fun store height root ->
    let marker = match run (S.get_meta store X.execution_meta_key) with
      | Some bytes -> X.execution_marker_of_string bytes |> ok
      | None -> failwith "payment execution marker missing" in
    require "payment execution marker height differs" (marker.epoch = height);
    let hash = Octra_consensus.C_config.network_hash ~chain_id:chain ?program_trust_hash
      ~runtime_profile_hash:marker.profile () in
    let agrees consensus_config_hash =
      let hello = Wire.make_hello ~chain_id:chain ~node_addr:address ~pubkey_raw ~consensus_config_hash
        ~listen_port:1 ~best_epoch:(Int64.of_int height) ~best_root:(raw root) ~sign_fn:(Key.sign ~key)
        |> Wire.encode_hello |> Wire.decode_hello in
      Wire.validate_hello ~my_chain_id:chain ~my_config_hash:hash ~allowed_pubkeys:[pubkey_raw] hello = Ok () in
    require "payment marker differs from signed peer" (agrees own);
    require "payment marker accepted another clock" (not (agrees other))

let check_clock dir store ~funded_root ~devnet ~install =
  let reason = "mainnet reward clock requires finalized membership" in
  let commit = run (S.get_commit_hash store) in
  Fun.protect ~finally:(fun () -> S.abort_epoch_batch store) (fun () ->
    (match install () with
    | Ok () -> failwith "historical mainnet opening installed"
    | Error why -> require ("opening refusal differs: " ^ why) (why = reason));
    require "refusal changed funded state" (run (S.get_batch_tree_hash store) = Some funded_root));
  require "refusal changed stored opening" (run (S.get_commit_hash store) = commit
    && run (S.state_hash store) = funded_root && run (S.get_meta store P.key) = None);
  let stored = run (S.open_store ~readonly:true (Filename.concat dir "approved")) in
  Fun.protect ~finally:(fun () -> run (S.close stored)) (fun () ->
    let load timed read = run (P.load ~rules:(Some (rules dir timed)) ~read ~chain_id:chain ~epoch:11) in
    require "historical mainnet profile loaded" (load true (S.get_meta stored) = Error reason);
    require "inactive clock selected" (load false (fun _ -> failwith "inactive clock read") = Ok None));
  require "historical devnet profile changed"
    (Result.map (Option.map P.encode) (P.select ~active:true ~chain_id:"octra-devnet" (Some devnet))
      = Ok (Some devnet))

let signed_parent ?index_root rules store members prior height before clock =
  match prior with
  | None -> Lwt.return_error "opening payment has no prior certificate"
  | Some (c : C.parent_commit) ->
    let open Lwt_result.Syntax in
    let epoch = height - 1 in
    let* snapshot = S.capture_read_snapshot_at ?index_root store ~epoch_id:(Int64.of_int epoch) ~state_root:before in
    Octra_core.Reward_assignment.voting_snapshot ~rules ?index_root snapshot ~clock
      ~policy:(Option.get (G.table_quorum rules)) ~epoch ~state_root:before
      ~proposal:c.certificate.proposal_id ~set_hash:(Octra_consensus.C_config.validator_set_hash members) c

let authority ?index_root rules store members prior height before clock =
  Lwt_result.map fst (signed_parent ?index_root rules store members prior height before clock)

let parent_hash prior local = match prior with
  | None -> local
  | Some (c : C.parent_commit) -> Octra_node_runtime.Text.raw_to_hex c.certificate.header.proposed_state_root

let context ?index_root rules source members prior height stamp before store ledger =
  let epoch_id = Int64.of_int height in
  let parent = signed_parent ?index_root rules source members prior height before in
  let closing_source = X.{quorum_at = G.table_quorum rules; parent} in
  let execution_profile = Octra_node_runtime.Consensus_profile.execution_reader (Some rules) Sys.getenv_opt |> ok in
  let backend = X.make_live_backend ~rules ~execution_profile ~closing_source ~voting_set:(height, members) store ledger in
  let env = X.{chain_id = chain; epoch_id = height; epoch_ts = stamp; prev_state_root = parent_hash prior before;
    proposer_addr = (C.leader_of members ~epoch_id ~round:0).address;
    validator_addrs = List.map (fun (v : C.validator_info) -> v.address) members.validators;
    validator_pubkeys = List.map (fun (v : C.validator_info) -> v.address, Base64.encode_exn v.pubkey) members.validators;
    ready_state_root_at = None; ready_max_lag = 0} in
  backend, env

let check_terms dir store before members =
  let on = funded_rules dir true and off = funded_rules dir false in
  let read graph height =
    let backend, env = context graph store members None height 0.001 before store (L.create store) in
    try let selected = run (X.reward_backend ~backend ~env) in
      Ok (Option.map (fun context -> P.encode {context; policy = Option.get selected.reward_policy}) selected.reward_ready)
    with Failure error -> Error error in
  let terms = run (S.get_meta store P.key) |> Option.get in
  require "opening terms rejected" (read on 11 = Ok (Some terms));
  let profile = P.decode ~chain_id:chain terms |> ok in
  let changed = C.weights_of_set members |> List.mapi (fun i (member, weight) ->
    member, if i = 0 then Z.succ weight else weight) |> C.make_weighted_validator_set |> ok in
  let alternate = P.encode {profile with context = {profile.context with validators = changed}} in
  require "alternate opening is not distinct and valid" (terms <> alternate && Result.is_ok (P.decode ~chain_id:chain alternate));
  run (S.begin_epoch_batch store);
  Fun.protect ~finally:(fun () -> S.abort_epoch_batch store) (fun () ->
    run (S.set_meta store P.key alternate);
    require "changed opening terms accepted" (read on 11 = Error "private opening profile differs");
    require "prior epoch read assigned terms" (read on 10 = Ok None);
    require "initial roster required after opening" (read on 12 = Ok (Some alternate)));
  require "inactive monetary path blocked ordinary work" (read off 11 = Ok None);
  require "opening terms check changed parent" (run (S.state_hash store) = before && run (S.get_meta store P.key) = Some terms)

let execute rules source members prior height stamp before store ledger txs =
  let backend, env = context rules source members prior height stamp before store ledger in
  X.run ~backend ~env ~txs ~process_tx:X.process_standard_tx

let request ?opening ?private_artifacts ?key_artifacts ?budgets ?parent_root ?index_root ?(receipts = []) ?(max_fhe = 0) rules store ledger members prior height stamp before txs =
  let module N = Octra_node_runtime in
  let expected = Option.value parent_root ~default:(parent_hash prior before) in
  let read = N.Consensus_profile.result_env ~rules ~chain_id:chain Sys.getenv_opt |> ok in
  let activation_epoch = Octra_core.Private_result_policy.activation_epoch_of read |> ok in
  let engine = N.Consensus_proposal_preview_shell.node_backend ~opening_at:(fun at -> if at = height then opening else None)
    ?private_artifacts ?key_artifacts ~rules ~voting_set:(fun ~epoch ->
    require "unexpected payment voting height" (epoch = height); Ok (Some members))
    ~closing_parent:(fun ~epoch ~root parent -> X.{quorum_at = G.table_quorum rules;
      parent = (fun clock -> if root <> expected then Lwt.return_error "payment proposal parent differs" else
        signed_parent ?index_root rules store members parent epoch (if Option.is_some parent_root then root else before) clock)})
    ~program_trust:Octra_vm.Program_trust.empty ~legacy_replay:(fun ~epoch:_ ~address:_ ~cipher:_ ->
      failwith "unexpected payment cipher") ~private_result_policy:(Octra_core.Private_result_policy.for_epoch ~activation_epoch)
    ~max_fhe ~max_stealth:0 store ledger in
  let _, env = context rules store members prior height stamp before store ledger in
  let request = N.Consensus_proposal.{epoch_id = Int64.of_int height; epoch_ts = stamp; proposer = env.proposer_addr;
    validator_pubkeys = env.validator_pubkeys; expected_prev_root = before; prev_state_root = expected;
    proposal_id = "opening-payment"; parent_commit = prior; preverify = Octra_core.Preverify_commit.create ?budgets receipts; txs} in
  let module Preview = N.Consensus_proposal_preview_shell in
  Preview.{chain_id = chain; rules; backend = engine; ready_state_root_at = (fun _ -> Lwt.return_none); ready_max_lag = 0; warn = ignore},
  request

let proposed ?opening ?(capture = false) ?private_artifacts ?key_artifacts ?budgets ?parent_root ?index_root ?receipts ?max_fhe rules store ledger members prior height stamp before txs =
  let module Preview = Octra_node_runtime.Consensus_proposal_preview_shell in
  let deps, request = request ?opening ?private_artifacts ?key_artifacts ?budgets ?parent_root ?index_root ?receipts ?max_fhe rules store ledger members
    prior height stamp before txs in
  if capture then Lwt_result.map (fun (row : Preview.prepared) -> row.execution) (Preview.prepare deps ~catch_exn:true request)
  else Preview.run deps ~catch_exn:true request

let prepared ?receipts ?max_fhe rules store ledger members prior height stamp before txs =
  let deps, request = request ?receipts ?max_fhe rules store ledger members prior height stamp before txs in
  Octra_node_runtime.Consensus_proposal_preview_shell.prepare deps ~catch_exn:true request

let live ~closing ~fees rules store ledger members prior height stamp before txs =
  let module N = Octra_node_runtime in
  let module F = N.Consensus_epoch_apply_finalize in
  let backend, env = context rules store members prior height stamp before store ledger in
  let reward = N.Consensus_reward_attribution.resolve_for_epoch ~rules ~chain_id:chain ~epoch_id:(Int64.of_int height)
    ~proposer_addr:env.proposer_addr ~validator_pubkeys:env.validator_pubkeys prior |> ok in
  run (S.begin_epoch_batch store);
  L.begin_journal ledger |> ok;
  let backend = run (X.reward_backend ~backend ~env) in
  let backend = run (X.prepare_reward_period ~backend ~env) in
  run (X.prepare_validator_penalties ~backend ~env);
  let confirmed, refused, paid, total = fees backend env txs in
  require "payment finalizer refused inputs" (refused = [] && List.rev confirmed = txs);
  let effects = F.node_effects ~rules ~voting_set:(height, members) ?closing:backend.closing
    {store; ledger; get_meta = (fun k -> L.run_s (S.get_meta store k))} in
  let result = run (F.run effects {tree_ref = ref (Octra_core.Tree.create ~epoch_id:height ~parent_commit:before);
    chain_id = chain; epoch_id = height; epoch_ts = stamp; epoch_start = Unix.gettimeofday ();
    proposer_addr = env.proposer_addr; validator_addr = env.proposer_addr; validator_pubkeys = env.validator_pubkeys;
    active_validators = env.validator_addrs; reward; ready_state_root_at = (fun _ -> Lwt.return_none);
    ready_max_lag = 0; confirmed_fees = total; paid_fees = List.rev paid;
    confirmed_txs = List.map (fun tx -> Tx.Exact tx) txs;
    deferred_count = 0; short = Fun.id}) in
  let issue, burn = if height = 12 then 0, 600 else if height = closing then 100000, 26140 else 0, 0 in
  require "payment footer amounts differ" (result.plan.base_reward = z issue && result.plan.reward_burned = z burn);
  run (L.flush_dirty_lwt ledger);
  run (S.commit_epoch_batch store "opening payment");
  L.commit_journal ledger |> ok;
  run (S.state_hash store)

let applied txs result =
  let r = ok result in
  List.iter (fun (row : X.tx_reject) -> failwith row.reason) r.X.artifacts.rejected;
  require "payment inputs differ" (List.map fst r.artifacts.confirmed = txs);
  r.post_state_root

let balances ~closing address members store =
  let ledger = L.create store in
  let meta k = run (S.get_meta store k) |> Option.get in
  let leader h = (C.leader_of members ~epoch_id:(Int64.of_int h) ~round:0).address in
  let tip who h = if who = leader h then 240 else 0 in
  List.iteri (fun i (work, fees) ->
    let who = address i in
    let item = L.find ledger who in
    require "opening payment recipient differs" (item.balance = z (2000000 + work - 1000 * fees
      + tip who 12 + tip who closing) && item.nonce = fees)) [25540, 2; 25540, 2; 25540, 1; 0, 1];
  let total = z (9000000 + 100000 - 25000 - 1200 - 540) in
  require "opening payment supply differs" (Z.of_string (meta "total_supply") = total
    && Z.of_string (meta "emission_remaining") = Z.sub Octra_core.Denomination.max_supply total
    && Z.sub total (L.get_total_supply ledger) = z 600000
    && (L.find ledger (address 1)).encrypted_balance = Some (Opening_chain.funded_cipher 600000L));
  require "opening payment escrow differs" (meta Octra_core.Reward_epoch.pool_key = "2160"
    && (L.find ledger Octra_core.Reward_payout.escrow).balance = z 2160
    && (L.find ledger Octra_core.Validator_registry.escrow_address).balance = z 400000);
  let profile = P.decode ~chain_id:chain (meta P.key) |> ok in
  let money = Octra_core.Reward_cycle.decode profile.policy (meta Octra_core.Reward_payout.money_key) |> ok in
  require "opening payment period differs" ((Option.get money.period).id = 1L && (Option.get (Octra_core.Reward_cycle.total money)) = total)

let verify ?(receipts = []) rules members prior height before cert txs =
  let c = cert.C.certificate in
  let header = c.header and epoch = Int64.of_int height in
  let expected = Parent.{chain_id = chain; epoch_id = epoch; state_root = header.proposed_state_root;
    validator_set_hash = Octra_consensus.C_config.validator_set_hash members; proposal_id = H.proposal_id header} in
  require "opening payment certificate differs" (Parent.validate ?policy:(G.table_quorum rules) expected cert = Parent.Valid);
  let signing = if Option.is_some (G.signing_plan rules) then Octra_core.Tx_signature.assigned (Some rules) ~chain_id:chain ~epoch |> ok
    else Octra_core.Tx_signature.at ~chain_id:chain ~epoch in
  List.iter (fun tx -> Octra_core.Tx_signature.check signing tx |> ok) txs;
  let hashes = List.map (fun tx -> raw (Tx.hash tx)) txs in
  let prev = Option.fold ~none:0L ~some:(fun (p : C.parent_commit) -> p.certificate.header.txid_hi) prior in
  require "opening payment body differs" (header.prev_state_root = raw before && header.parent_commit_hash = H.parent_commit_hash_opt prior
    && header.tx_list_hash = Octra_consensus.C_engine.tx_list_hash_for_header hashes
    && header.receipt_root = H.receipt_root receipts && header.txid_hi = Int64.add prev (Int64.of_int (List.length hashes))
    && header.creator_addr = (C.leader_of members ~epoch_id:epoch ~round:0).address)

let check_cursor graph store epoch stamp =
  let balance = S.get_balance store in
  let saved key = run (S.get_meta store key) |> Option.get in
  let terms = P.decode ~chain_id:chain (saved P.key) |> ok in
  let current = Octra_core.Reward_cycle.decode terms.policy (saved Octra_core.Reward_payout.money_key) |> ok in
  let period = Option.get current.period in
  let other = T.create terms.context.clock ~period:period.id ~first:period.closed ~opening:(String.make 64 'e')
    ~validators:terms.context.validators |> ok |> T.encode in
  let read key = if key = W.meta_key then Lwt.return_some other else S.get_meta store key in
  require "unrelated reward cursor accepted"
    (run (Octra_core.Reward_restart.check graph ~read ~balance ~epoch ~stamp) = Error "restart reward cursor differs");
  let key = Octra_core.Reward_payout.money_key in
  let map f value = `Assoc (List.map f (Yojson.Safe.Util.to_assoc value)) in
  let raised = Yojson.Safe.from_string (saved key) |> map (function
    | "period", row -> "period", map (function
      | "quota", _ -> "quota", `String (Z.to_string (Z.succ period.quota))
      | field -> field) row
    | field -> field) |> Yojson.Safe.to_string in
  let read name = if name = key then Lwt.return_some raised else S.get_meta store name in
  require "restart accepted excess quota"
    (run (Octra_core.Reward_restart.check graph ~read ~balance ~epoch ~stamp) = Error "reward quota exceeds policy")

let wall_ms () = Unix.gettimeofday () |> Octra_consensus.Epoch_time.of_seconds |> ok |> Z.of_int64

let restore ?(funded = false) ?(closing = 13) ~key ~address ~validators dir origin target =
  let select = if funded then funded_rules dir else rules dir in
  let marker = check_marker select (key 0) (address 0) in
  require "payment replay height differs" (closing = 13 || closing = 17);
  let policy = select true in
  let store = run (S.open_store target) in
  let stamps = Fun.protect ~finally:(fun () -> run (S.close store)) (fun () ->
    require "opening payment replay source differs" (run (S.state_hash store) = origin);
    let ledger = L.create store in
    let _, stamps = List.fold_left (fun (prior, stamps) height ->
      let before = run (S.state_hash store) in
      let cert, txs = Opening_chain.read (file dir closing height) in
      verify policy validators prior height before cert txs;
      let header = cert.certificate.header in
      if height > 12 && height < closing then begin
        let previous = (Option.get prior).certificate.header.ts in
        require "payment cadence differs" (txs = [] && header.ts -. previous = 0.25)
      end;
      let observed = wall_ms () in
      let after = run (execute policy store validators prior height header.ts before store ledger txs) |> applied txs in
      require "opening payment replay differs" (raw after = header.proposed_state_root && run (S.state_hash store) = after);
      marker store height after;
      if funded then begin
        run (Octra_core.Reward_restart.check policy ~read:(S.get_meta store) ~balance:(S.get_balance store)
          ~epoch:height ~stamp:header.ts) |> ok;
        if height = 11 then check_cursor policy store height header.ts
      end;
      run (S.tag_epoch store height);
      Some cert, observed :: stamps) (None, []) (List.init (closing - 10) ((+) 11)) in
    balances ~closing address validators store;
    List.rev stamps) in
  Out_channel.with_open_text (target ^ ".times") (fun out ->
    List.iter (fun ms -> Printf.fprintf out "%s\n" (Z.to_string ms)) stamps)

let check ~funded ~dense ~key ~address ~validators ~sign ~certify ~fees dir store origin =
  require "opening payment inherited a release profile" (Sys.getenv_opt "OCTRA_BFT_RELEASE_PROFILE" = None);
  let select = if funded then funded_rules dir else rules dir in
  let on = select true and off = select false in
  let marker = check_marker select (key 0) (address 0) in
  require "payment anchor already has an execution marker" (run (S.get_meta store X.execution_meta_key) = None);
  let meta k = run (S.get_meta store k) |> Option.get in
  let profile = P.decode ~chain_id:chain (meta P.key) |> ok in
  let clock = profile.context.clock in
  require "opening payment not installed" (T.uses_finalized_clock clock && meta W.meta_key = W.unopened
    && run (S.state_hash store) = origin && C.same_voting_set profile.context.validators validators);
  check_terms dir store origin validators;
  let early = Filename.concat dir (if dense then "payment-dense-copy" else "payment-copy") in
  let late = Filename.concat dir "payment-late" in
  let closing, extra = if dense then 17, [13, 30.25; 14, 30.5; 15, 30.75; 16, 31.] else 13, [] in
  let blocks = [11, 0.001; 12, 30.] @ extra @ [closing, 362.] in
  let expected_commit = Option.get (run (S.get_commit_hash store)) in
  List.iter (fun target -> run (S.create_compact_store store ~expected_commit ~target) |> ok |> ignore)
    (if dense then [early] else [early; late]);
  let disabled txs =
    let source = run (S.open_store early) in
    Fun.protect ~finally:(fun () -> run (S.close source)) (fun () ->
      let stamp = 0.001 in
      let scratch action = Octra_core.State_preview.with_state ~base_store:source
        ~expected_prev_root:origin ~epoch_id:11 ~proposal_id:"payment-clock" action in
      let first view book = execute off source validators None 11 stamp origin view book [] in
      let after = run (scratch first) |> applied [] in
      let confirm (p : C.propose) = p.header.proposed_state_root = raw (run (scratch first) |> applied []) in
      let cert = certify confirm stamp None 11 origin after [] in
      verify off validators None 11 origin cert [];
      run (scratch (fun view book ->
        let open Lwt.Syntax in
        let* block = first view book in
        require "other clock parent differs" (applied [] block = after);
        let+ result = proposed off view book validators (Some cert) 12 30. after txs in
        Ok result)) |> ok) in
  let ledger = L.create store in
  ignore (List.fold_left (fun prior (height, stamp) ->
    let before = run (S.state_hash store) in
    let marked = if height > 12 && height < closing then Some (meta W.meta_key) else None in
    let signed i body = sign ((L.find ledger (address i)).nonce + 1) stamp i body in
    let state () = run (W.load_at store ~epoch:(height - 1) profile.context (Some (meta W.meta_key))) |> ok in
    let inputs = match height with
      | 11 -> []
      | 12 -> let state = state () in List.map (fun i ->
        let head = T.{height = 11L; root = parent_hash prior before} in
        W.prepare_with ~validators ~state ~key:(key i) ~address:(address i) ~now_ms:(z 30000) ~head
        |> ok |> Option.get |> signed i) [0; 1; 2]
      | h when h < closing -> []
      | _ ->
        let active = run (authority on store validators prior height before clock) |> ok in
        let state = state () in
        List.map (fun i -> Octra_core.Reward_close.prepare_with (Some active) ~state ~votes:[]
          ~key:(key i) ~address:(address i) ~now_ms:(z 362000) |> ok |> Option.get |> signed i) [0; 1; 3] in
    let txs = Tx.consensus_order inputs in
    let preview policy = run (Octra_core.State_preview.with_state ~base_store:store ~base_ledger:ledger
      ~expected_prev_root:before ~epoch_id:height ~proposal_id:"opening-payment"
      (fun view book -> execute policy store validators prior height stamp before view book txs)) in
    let proposal policy = run (proposed policy store ledger validators prior height stamp before txs) in
    let after = if height = 11 then begin
      let reason = "reward attribution rejected: weighted reward requires current parent commit" in
      require "unsigned opening reached proposal" (proposal on = Error (Printexc.to_string (Failure reason)));
      applied txs (preview on)
    end else begin
      require "payment accepted another parent profile" (proposal off = Error "execution profile hash differs");
      if txs <> [] then require "disabled opening payment accepted"
        (disabled txs = Error "transaction envelope: timed rewards not active");
      applied txs (proposal on)
    end in
    require "payment preview changed source" (run (S.state_hash store) = before);
    let votes = ref 0 in
    let accepted (p : C.propose) =
      incr votes;
      let checked = if height = 11 then preview on else proposal on in
      p.header.proposed_state_root = raw (applied txs checked) in
    let cert = certify accepted stamp prior height before after txs in
    require "opening payment voters skipped preview" (!votes = validators.n - 1);
    verify on validators prior height before cert txs;
    let actual = if height = 11 then run (execute on store validators prior height stamp before store ledger txs) |> applied txs
      else live ~closing ~fees on store ledger validators prior height stamp before txs in
    require "opening payment execution differs" (actual = after && actual = run (S.state_hash store));
    marker store height actual;
    if funded then run (Octra_core.Reward_restart.check on ~read:(S.get_meta store) ~balance:(S.get_balance store)
      ~epoch:height ~stamp) |> ok;
    Option.iter (fun saved -> require "empty epoch changed paid work" (meta W.meta_key = saved)) marked;
    run (S.tag_epoch store height);
    Opening_chain.save (file dir closing height) cert txs;
    Some cert) None blocks);
  balances ~closing address validators store;
  let image = Unix.realpath Sys.executable_name in
  let packets () = List.map (fun (height, _) ->
    In_channel.with_open_bin (file dir closing height) In_channel.input_all |> Opening_chain.digest) blocks in
  let signed = packets () in
  let start = T.opening_ms clock Z.zero in
  let width = Z.sub (T.opening_ms clock Z.one) start in
  require "opening payment window differs" (Z.equal start Z.zero && Z.equal width (z 60000));
  let replay target =
    let mode = if funded then "--read-funded" else "--read-table" in
    let status = run (Lwt_process.exec ~timeout:120. (image, [|image; mode; dir; origin; target;
      string_of_int closing|])) in
    require "opening payment cold replay refused" (status = Unix.WEXITED 0);
    require "signed payment packets changed" (packets () = signed);
    let copy = run (S.open_store ~readonly:true target) in
    Fun.protect ~finally:(fun () -> run (S.close copy)) (fun () ->
      let root = run (S.state_hash copy) in
      require "opening payment reopened root differs" (root = run (S.state_hash store));
      marker copy closing root);
    let times = In_channel.with_open_text (target ^ ".times") In_channel.input_all in
    let slot ms = Z.ediv (Z.sub (Z.of_string ms) start) width in
    match List.rev (String.split_on_char '\n' times) with
    | "" :: a :: rest when List.length rest = closing - 11 ->
      List.fold_left (fun (lo, hi) ms -> let s = slot ms in Z.min lo s, Z.max hi s) (slot a, slot a) rest
    | _ -> failwith "missing payment clock samples" in
  let _, last = replay early in
  if not dense then begin
    let edge = Z.add start (Z.mul (Z.succ last) width) in
    let delay = Z.sub edge (wall_ms ()) in
    require "local clock moved behind replay" (Z.leq delay width);
    if Z.sign delay > 0 then run (Lwt_unix.sleep (Z.to_float delay /. 1000.));
    let first, _ = replay late in
    require "cold replays shared a local window" (Z.lt last first);
    Printf.printf "event = payment_clock early = %s late = %s packets = %s\n%!"
      (Z.to_string last) (Z.to_string first) (Opening_chain.digest (String.concat ":" signed))
  end;
  Printf.printf "status = pass case = opening_payment blocks = %d wallets = 4 origin = laboratory\n%!" (List.length blocks)