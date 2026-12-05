(* SPDX-License-Identifier: BSD-3-Clause *)
(* Copyright (c) 2023-2026 Octra Labs <dev@octra.org> *)

module Tx = Octra_core.Transaction

let run = Lwt_main.run
let require reason value = if not value then failwith reason
let ok = function Ok value -> value | Error why -> failwith why
let root = String.make 64 'a'

let journal_rules ?(circle_calls = false) ?(height = 42) ?(anchor = root) ?root_at ?digest ?timed ?(extra = []) active =
  let module G = Octra_core.Rule_graph in
  let chain_id = "octra-mainnet" in
  let plan = G.{anchor_epoch = height; activation_epoch = height + 1; anchor_state_root = anchor} in
  let root_at = Option.value root_at ~default:(fun epoch -> require "journal anchor differs" (epoch = height); G.Root anchor) in
  let needed = ["validator_quorum"; "stake"; "seatless"; "math"; "standard"; "proof_key"; "cipher_migration"] in
  let rows = G.startup_checks (G.create ~chain_id ~root_at) |> List.map (fun (row : G.check) ->
    let on = if row.name = "epoch_time" then Option.value timed ~default:active
      else if active then row.name <> "tx_network" else List.mem row.name needed || List.mem row.name extra in
    row.name, if on then Some plan else None) in
  let table_hash = if active then "80ae02e1cc9a915b22dd4e64030164bec40bba50f9f125d8061080493492a5fd"
    else "c1cb0c74d3cf8439c1356f91ea882127d25128a734403da09f76288b962a4730" in
  let table_hash = Option.value digest ~default:table_hash in
  G.open_table ~circle_calls ~chain_id ~table_hash ~root_at rows ~round_epoch:(Some (Int64.of_int (height + 1))) |> ok

let wallet_close ~at ~dir ~rules ~off ~store ~head ~chain_id ~address ~key ~parent ~pool =
  let module Owner = Octra_node_runtime.Ready_sender in
  let module P = Octra_node_runtime.Reward_pool in
  let wallet rules name enabled =
    let directory = Filename.concat dir name in
    Unix.mkdir directory 0o700;
    let signal, reply = Lwt.wait () in
    let finish value = if Lwt.is_sleeping signal then Lwt.wakeup_later reply value in
    let reads = ref 0 and sent = ref [] in
    let head () =
      incr reads;
      if not enabled && !reads = 2 then finish None;
      Some head in
    let owner = Owner.start_wallet_with ~rules parent ~control:Owner.reward_only ~chain_id ~store ~head ~address ~key
      ~directory ~now_ms:(fun () -> Z.of_int at) ~send:(fun tx ->
        sent := tx :: !sent; finish (Some tx); Lwt.return_ok ()) ~warn:failwith in
    Fun.protect ~finally:(fun () -> run (Owner.shutdown owner)) (fun () ->
      let event = try run (Lwt_unix.with_timeout 5. (fun () -> signal)) with
        | Lwt_unix.Timeout -> failwith "wallet did not complete reward decision" in
      match event, !sent with
      | Some tx, [same] when enabled -> require "wallet close differs" (same = tx && tx.from = address
        && Octra_core.Reward_close.is_close tx.message && P.check pool tx = Ok ())
      | None, [] when not enabled -> require "disabled wallet read no head" (!reads >= 2)
      | _ -> failwith "wallet reward mode differs") in
  wallet off "wallet-off" false;
  wallet rules "wallet-on" true

let read_mark dir hash epoch =
  let module J = Octra_node_runtime.Consensus_finality_journal in
  let read ?rules () = J.read_at_head ?rules ~chain_id:"octra-mainnet" ~epoch
    ~state_root:(String.make 64 'b') ~txid_hi:1L dir in
  (match read ~rules:(journal_rules true) () with
   | J.Valid {bundle = Some {txs = [tx]; _}; _} -> require "saved mark differs" (Tx.request_id tx = hash)
   | J.Invalid why -> failwith why
   | _ -> failwith "saved mark missing");
  List.iter (function J.Invalid _ -> () | _ -> failwith "closed time read mark")
    [read ~rules:(journal_rules false) (); read ()];
  let module P = Octra_node_runtime.Consensus_parent_commit in
  let point = Octra_core.Head_manifest.{schema_version = 3; generation = 1; epoch_id = Int64.to_int epoch;
    state_root = String.make 64 'b'; ledger_state_root = None; irmin_commit = None; txid_hi = 1L;
    txlog_seg = None; txlog_off = None; epochlog_off = None; commit_id = "mark"; ts = 43.;
    quorum_cert_hash = None; epoch_index_hash = None; epoch_index_root = None} in
  let parent ?policy rules head = P.parent_at_head ~rules ?policy ~chain_id:"octra-mainnet" ~data_dir:dir
    ~read_floor:(fun () -> failwith "stored mark used floor") ~epoch_id:epoch head in
  let ok_parent = parent (journal_rules true) point |> ok in
  require "parent mark hash differs" (ok_parent.certificate.header.tx_list_hash =
    Octra_consensus.C_engine.tx_list_hash_for_header [Octra_node_runtime.Consensus_epoch_apply_guard.raw32_of_pre_root hash]);
  require "disabled parent mark accepted" (Result.is_error (parent (journal_rules false) point));
  require "another quorum read mark" (Result.is_error
    (parent ~policy:(Octra_consensus.C_quorum_policy.for_chain "octra-mainnet") (journal_rules true) point));
  require "another head read mark" (Result.is_error (parent (journal_rules true) {point with txid_hi = 2L}))

let apply_mark dir rules validators tx (first : Octra_consensus.C_types.finalize) =
  let module N = Octra_node_runtime in
  let module Cache = N.Consensus_bundle_cache in
  let epoch = Int64.to_int first.epoch_id and published = ref 0 in
  let head = ref (epoch - 1) and finalized = ref false in
  let cache = Cache.create ~cap:4 in
  ignore (Cache.store cache ~pid:first.proposal_id ~tx_hashes:[Tx.hash tx] ~txs:[tx] ~receipts_json:[]);
  require "unassigned cache accepted mark" (Option.is_none (Cache.cached_header cache first.header));
  let runtime = N.Consensus_finality_runtime.create_node_runtime ~rules N.Consensus_finality_runtime.{
    committed_epoch_root_raw = (fun at -> if at = !head then Some first.header.proposed_state_root else None);
    data_dir = dir; bundles = Cache.node_runtime ~rules cache; driver_ref = ref None;
    proposal_state = N.Consensus_proposal_state.create (); catchup_queue = N.Consensus_catchup_queue.create ();
    consensus_finalized = finalized; current_epoch = ref epoch; committed_head_epoch = (fun () -> !head);
    sleep = (fun _ -> require "mark advanced before release" !finalized; head := epoch; Lwt.return_unit);
    read_pre_finalize_root = (fun () -> Some first.header.prev_state_root);
    read_commit_root = (fun () -> Lwt.return_some first.header.proposed_state_root);
    read_local_root_raw = (fun () -> Lwt.return first.header.proposed_state_root);
    apply_timeout_seconds = 2.; stall_timeout_seconds = 4.; require_sync = (fun _ -> failwith "mark requested sync");
    fatal_exit = (fun () -> failwith "mark stopped finality"); catchup_active = ref false;
    runtime_state = N.Consensus_runtime_state.create (); finality = N.Consensus_finality_state.callbacks
      (N.Consensus_finality_state.create ()); set_state_attested = (fun ~head:at ~root ->
        require "mark attested another root" (at = epoch && root = first.header.proposed_state_root); incr published)} in
  let apply () = run (Lwt_unix.with_timeout 4. (fun () -> runtime.apply_finalized ~validator_set:validators first)) in
  apply (); apply ();
  require "mark completion repeated" (!published = 1)

let disk_range ~chain_id ~rules ~dir data head =
  let module N = Octra_node_runtime in
  let module H = Octra_core.Head_manifest in
  let reader = N.Sync_range_read.create ~rules ~data_dir:dir ~chain_id data and saved = H.get_cached () in
  Fun.protect ~finally:(fun () -> H.cached := saved; run (N.Sync_range.shutdown reader)) (fun () ->
    H.set_cached head;
    let from_epoch = Int64.of_int head.epoch_id in
    let reply = run (N.Sync_range.load reader {from_epoch; max_epochs = 1; part = None;
      hash = None; head = Some head; origin = Assigned}) in
    match reply with
    | Error _ -> failwith "stored range read failed"
    | Ok item -> N.Consensus_join_rpc.parse_range ~from_epoch (Yojson.Safe.from_string item.body))

let stored_range ~chain_id prior tx (record : Octra_node_runtime.Consensus_join_rpc.record) =
  let module N = Octra_node_runtime in
  let module S = Octra_core.Store_chaindata in
  let module L = Octra_core.Epochlog in
  let module H = Octra_core.Head_manifest in
  let module J = N.Consensus_finality_journal in
  Test_workspace.with_dir "served-reward" (fun dir ->
    let data = S.open_chaindata (Filename.concat dir "chaindata") in
    Fun.protect ~finally:(fun () -> S.close data) (fun () ->
      let hash = Tx.hash tx and final = record.finality.finalize in
      S.begin_batch data;
      List.iter (fun (height, (item : Tx.t)) ->
        S.save_tx data ~hash:(Tx.hash item) ~epoch_id:height ~from_addr:item.from ~to_addr:item.to_
          ~op_type:(Tx.op_type_to_string item.op_type) ~tx_json:(Yojson.Safe.to_string (Tx.to_yojson item))
          ~message:(Option.value item.message ~default:"") ~encrypted_data:"") [41, prior; 43, tx];
      S.set_epoch data L.{empty_epoch_header with id = 43; start_txid = 1L; tx_count = 1;
        prev_state_root = record.prev_state_root; state_root = record.state_root; finalized_at = record.epoch_ts;
        finalized_by = record.creator_addr; proposer = {creator_addr = record.creator_addr; commit_round = record.commit_round};
        reward_source = Some record.reward_source};
      S.commit_batch data;
      let on = journal_rules true in
      ignore (J.stage ~rules:on dir ~chain_id ~validator_set:record.finality.validator_set
        ~bundle:{txs = [Tx.Exact tx]; tx_hashes = [hash]; receipts_json = []} final);
      J.promote ~rules:on dir;
      let head = H.{schema_version = 3; generation = 1; epoch_id = 43; state_root = record.state_root;
        ledger_state_root = None; irmin_commit = None; txid_hi = 1L; txlog_seg = None; txlog_off = None;
        epochlog_off = None; commit_id = "range"; ts = record.epoch_ts; quorum_cert_hash = None;
        epoch_index_hash = None; epoch_index_root = None} in
      let read rules = disk_range ~chain_id ~rules ~dir data head in
      require "stored disabled range served" (read (journal_rules false) = N.Consensus_join_rpc.Missing);
      match read on with
      | N.Consensus_join_rpc.Records [item] -> require "stored range bytes differ" (item = record); Some item
      | N.Consensus_join_rpc.Missing -> None
      | _ -> failwith "unexpected stored range"))

let range_mark ~chain_id ~validators ~entries ~prior tx (parent : Octra_consensus.C_types.parent_commit) final =
  let module C = Octra_consensus.C_types in
  let module N = Octra_node_runtime in
  let module S = N.Consensus_catchup_shell in
  let module J = N.Consensus_join_rpc in
  let module I = Octra_core.Epoch_index_commitment in
  let hash = Tx.hash tx and header = final.C.header in
  let proposer = parent.certificate.header.creator_addr in
  let source = C.{reward_proposer_addr = proposer; reward_proposer_public_key = C.pubkey_of_addr validators proposer;
    reward_members = List.map (fun ((member : C.validator_info), weight) -> C.{reward_address = member.address;
      reward_public_key = Some member.pubkey; reward_weight = weight}) entries} |> Octra_consensus.C_reward_source.validate |> ok in
  let record = J.{epoch_id = 43L; prev_state_root = root; state_root = String.make 64 'b';
    tx_list_hash = I.raw_hex header.tx_list_hash; tx_hashes = [hash];
    txs_json = [Yojson.Safe.to_string (Tx.to_yojson tx)]; receipts_json = [];
    receipt_root = I.raw_hex header.receipt_root; epoch_ts = header.ts; creator_addr = header.creator_addr;
    commit_round = final.commit_round; reward_source = source;
    finality = Octra_consensus.C_codec.{validator_set = validators; finalize = final}} in
  let record = match stored_range ~chain_id prior tx record with
    | Some item -> item | None -> failwith "stored reward range missing" in
  let cursor = J.{epoch = 43L; prev_root = root; txid = 1L; eic = I.genesis_root} in
  let _, index = I.next_root ~prev:cursor.eic ~epoch_id:43 [I.item ~txid:1L ~hash] in
  let set_hash = Octra_consensus.C_config.validator_set_hash validators in
  let expected_validator_set_hash height = require "range set height differs" (height = 43L); Ok set_hash in
  let exercise rules record accepts =
    let chunk = J.range_response ~source:"local" ~from_epoch:43L ~max_epochs:1 (J.Records [record]) |> Option.get in
    let module L = Octra_core.Epochlog in
    let elog = L.{empty_epoch_header with id = 43; state_root = record.state_root; prev_state_root = root;
      start_txid = 1L; tx_count = 1; finalized_at = header.ts; finalized_by = header.creator_addr;
      proposer = {creator_addr = header.creator_addr; commit_round = final.commit_round};
      reward_source = Some record.reward_source} in
    let stored = N.Consensus_catchup_read.{chain_id; get_epoch_json = (fun h ->
      if h = 43 then Some (L.epoch_to_json elog) else None); epoch_time = (fun _ -> Some header.ts);
      get_tx_by_txid = (fun n -> if n = 1L then Some (hash, List.hd record.txs_json) else None);
      read_receipts = (fun _ -> []); root_to_raw32 = N.Consensus_epoch_apply_guard.raw32_of_pre_root;
      reward_source = (fun _ h -> Ok (Option.get h.L.reward_source)); read_finality = (fun _ -> Some record.finality)} in
    (match N.Consensus_catchup_read.range ?rules stored ~from_epoch:43L ~max_epochs:1 with
     | `Ok (rows, _) -> require "served wrong range" (accepts && rows = chunk.records)
     | `NotFound -> require "assigned range not served" (not accepts)
     | `Internal reason -> failwith reason);
    let head = ref 42 and effects = ref 0 in
    let effect () = incr effects in
    let applied reward txs =
      let members = List.map (fun (v : Octra_core.Epoch_exec.reward_validator) -> v.address, v.weight)
        reward.N.Consensus_reward_attribution.validators |> List.sort compare in
      let wanted = List.map (fun ((v : C.validator_info), w) -> v.address, w) entries |> List.sort compare in
      require "range attribution differs" (reward.proposer_addr = proposer && members = wanted && txs = [tx]);
      require "range applied twice" (!head = 42);
      effect (); head := 43; Lwt.return_unit in
    let stored_root () = if !head = 42 then header.prev_state_root else header.proposed_state_root in
    let point_source = S.{head_epoch = (fun () -> !head); read_root = (fun () -> Lwt.return (stored_root ()));
      cached_head = (fun () -> {cached_root = stored_root (); cached_eic = Some (if !head = 42 then cursor.eic else index)});
      next_txid = (fun () -> if !head = 42 then 1L else 2L)} in
    let p2p = S.{rules; chain_id; expected_validator_set_hash; head_before_record = point_source.head_epoch;
      find_finalized = (fun _ -> None); put_proposer = (fun _ _ -> effect ()); put_expected_root = (fun _ _ -> effect ());
      activate_gap = effect; point_source; write_finality = (fun item -> effect (); item);
      promote_finality = (fun _ -> effect ()); apply_record = (fun item -> applied item.reward item.parsed_txs);
      advance_height = (fun height -> require "range next height differs" (height = 44L); Lwt.return_unit)} in
    let checked = run (S.apply_chunk_records p2p ~prev_eic:cursor.eic ~start_txid:cursor.txid chunk) in
    if accepts then ignore (ok checked) else require "range accepted or wrote a refused record"
      (Result.is_error checked && !effects = 0);
    require "range left wrong head" (!head = if accepts then 43 else 42);
    head := 42; effects := 0;
    let join = J.{chain_id; expected_validator_set_hash; current_epoch = (fun () -> !head + 1);
      put_proposer = (fun _ _ -> effect ()); put_root = (fun _ _ -> effect ());
      stage_finality = (fun item -> effect (); item); promote_finality = effect;
      apply = (fun ~txs ~receipts_json:_ ~proposer_info:_ ~reward ~epoch_ts:_ ~validator_set:_ ~parent_commit:_ -> applied reward txs);
      root = (fun () -> I.raw_hex (stored_root ())); eic = (fun () -> Some index)} in
    let result = try Ok (run (J.apply_records ?rules join ~cursor [record])) with Failure error -> Error error in
    if accepts then begin
      let next, count = ok result in
      require "join cursor differs" (count = 1 && next.epoch = 44L && next.txid = 2L && next.eic = index
        && next.prev_root = record.state_root)
    end else require "join accepted or wrote a refused record" (Result.is_error result && !effects = 0);
    require "join left wrong head" (!head = if accepts then 43 else 42) in
  let on = Some (journal_rules true) in
  let chunk = J.range_response ~source:"local" ~from_epoch:43L ~max_epochs:1 (J.Records [record]) |> Option.get in
  let prove ?rules () = S.check_qcs ?rules ~chain_id ~expected_validator_set_hash ~start_txid:1L chunk.records in
  let policy = N.Consensus_finality_journal.quorum ?rules:on ~chain_id 43L |> ok in
  let prove_head ?policy () = J.proved_head ?policy ~chain_id ~validator_hash:(fun _ -> set_hash)
    {epoch = 43L; root = record.state_root} record in
  require "range proof used other quorum" (ok (prove ?rules:on ()) = chunk.records && Result.is_error (prove ()));
  require "join head used other quorum" (prove_head ?policy () && not (prove_head ()));
  exercise on record true;
  exercise (Some (journal_rules false)) record false;
  exercise None record false;
  let first = List.hd source.reward_members in
  let changed = {record with reward_source = {source with reward_members =
    {first with reward_weight = Z.succ first.reward_weight} :: List.tl source.reward_members}} in
  require "stored another payout" (stored_range ~chain_id prior tx changed = None);
  exercise on changed false;
  exercise on {record with state_root = String.make 64 'c'} false;
  exercise on {record with finality = {record.finality with finalize = {final with precommits = List.tl final.precommits}}} false

let apply_body ?(stage = fun () -> Lwt.return_unit) ?(refused = []) ~rules ~store ~ledger ~data ~reward ~parent ~closing_source ~gate ~max_fhe
    ~ledger_root ~parent_root ~(env : Octra_core.Epoch_exec.env) ~set txs =
  let module C = Octra_core in
  let open Lwt.Syntax in
  let mode = C.Rule_graph.account_pack rules ~epoch:env.epoch_id |> Result.map_error C.Rule_graph.fault_message |> ok in
  let* () = C.Store_irmin.begin_epoch_batch ~mode store in
  let* () = stage () in
  C.Ledger.begin_journal ledger |> ok;
  C.Store_chaindata.begin_batch data;
  Payment_body.apply ~recorded:[] ~refused ~rules ~store ~ledger ~data ~reward ~parent ~closing_source ~gate ~max_fhe
    ~ledger_root ~parent_root ~env ~set txs

let apply_close ?certified ?(receipts = []) ~dir ~(head : Octra_core.Head_manifest.t) ~rules ~store ~ledger ~reward ~parent
    ~(env : Octra_core.Epoch_exec.env) ~set ~proposer txs =
  let module C = Octra_core in
  let module D = C.Store_chaindata in
  let module N = Octra_node_runtime in
  let open Lwt.Syntax in
  let epoch = env.epoch_id and chain_id = env.chain_id in
  let data = D.open_chaindata ~rules (Filename.concat dir "chaindata") in
  Lwt.finalize (fun () ->
    let start = D.next_txid data in
    require "recovery parent cursor differs" (start = Int64.succ head.txid_hi && epoch = head.epoch_id + 1);
    let last = N.Consensus_runtime_boot_shell.last_commit data in
    let policy () = C.Rule_graph.table_quorum rules in
    let read = N.Reward_pool.closing_reader ~rules:(Some rules) ~store ~policy ~chain_id ~data_dir:dir
      ~read_floor:(fun () -> D.history_floor data) in
    let closing_source = N.Reward_pool.block_parent ~policy read ~head:(fun () -> Some head)
      ~epoch ~root:head.state_root parent in
    let* prior = C.Store_irmin.get_meta store "last_epoch" in
    let* confirmed, fees, settled = apply_body ~rules ~store ~ledger ~data ~reward ~parent ~closing_source
      ~gate:(C.Preverify_commit.create (C.Preverify_commit.receipts_of_strings receipts |> ok))
      ~max_fhe:(N.Startup_runtime_limits.private_limits {int_value = N.Env.int_value; opt = Sys.getenv_opt}).max_fhe_per_epoch
      ~ledger_root:(C.Head_manifest.ledger_state_root head)
      ~parent_root:last ~env ~set txs in
    let current = settled.tree.new_commit in
    match certified with
    | Some signed ->
      let module Write = N.Consensus_epoch_apply_commit in
      require "stored parent differs" (C.Head_manifest.load_to_cache dir = Some head);
      let effects = Write.node_effects {data_dir = dir; store; ledger; chaindata = data;
        finality_state = N.Consensus_finality_state.create (); irmin_last_epoch = (fun () -> int_of_string (Option.get prior));
        require_sync = (fun _ -> failwith "recovery requires sync"); exit = (fun () -> failwith "recovery commit stopped")} in
      let+ committed = Write.run effects {epoch_id = epoch; epoch_ts = env.epoch_ts; current_epoch = epoch + 1;
        consensus_mode = true; layera_diag = false; replay_trace = false; pre_state_hash = C.Head_manifest.ledger_state_root head;
        pre_consensus_root = head.state_root; expected_root = Some signed; parent_commit = current; proposer_addr = env.proposer_addr;
        proposer_info = proposer; proposer_source = "certificate"; round = proposer.commit_round;
        validators = List.length env.validator_addrs; validators_sha = Octra_consensus.C_config.validator_set_hash set;
        ordered_txs_count = List.length txs; confirmed_txs = List.map (fun tx -> Tx.Exact tx) confirmed;
        confirmed_count = List.length confirmed; confirmed_fees = fees;
        plan = settled.plan; prev_supply = settled.reward_meta.prev_supply; emission_remaining = settled.reward_meta.emission_remaining;
        reward_recipients = settled.reward_recipients; reward_source = N.Consensus_reward_attribution.to_source reward |> ok;
        epoch_receipts_json = receipts; account_addrs = env.validator_addrs; short = Fun.id; find_account = (fun addr ->
          Option.map N.Consensus_epoch_apply_guard.account_view_of_ledger_account (C.Ledger.find_opt ledger addr));
        progress = N.Consensus_epoch_commit.commit_progress ()} in
      let written = Option.get (C.Head_manifest.load dir) in
      require "stored child differs" (written.epoch_id = epoch && written.state_root = committed.post_consensus_root);
      written, settled.plan
    | None ->
      let* () = C.Ledger.flush_dirty_lwt ledger in
      let* () = C.Store_irmin.commit_epoch_batch store "reward close" in
      C.Ledger.commit_journal ledger |> ok;
      let+ state = C.Store_irmin.state_hash store in
      let hash, index = C.Epoch_index_commitment.next_root_from_hashes ~prev:(Option.get head.epoch_index_root)
        ~epoch_id:epoch ~start_txid:start (List.map Tx.hash confirmed) in
      let root = C.Epoch_index_commitment.folded_state_root ~ledger_state_root:state ~epoch_index_root:index in
      let source = N.Consensus_reward_attribution.to_source reward |> ok in
      D.set_epoch data (N.Consensus_epoch_commit.epoch_header ~epoch_id:epoch ~state_root:root
        ~prev_state_root:head.state_root ~parent_commit:current ~start_txid:start ~tx_count:(List.length confirmed)
        ~finalized_by:env.proposer_addr ~finalized_at:env.epoch_ts ~proposer ~confirmed_fees:fees
        ~plan:settled.plan ~reward_recipients:settled.reward_recipients ~reward_source:source);
      D.set_epoch_index_commitment data ~epoch_id:epoch ~epoch_hash:hash ~root:index;
      if receipts <> [] then C.Preverify_receipt_store.write dir ~epoch_id:epoch ~receipts;
      D.commit_batch data;
      let written = C.Head_manifest.{head with epoch_id = epoch; generation = head.generation + 1; state_root = root;
        ledger_state_root = Some state; txid_hi = Int64.pred (D.next_txid data); ts = env.epoch_ts;
        commit_id = string_of_int epoch; epoch_index_hash = Some hash; epoch_index_root = Some index} in
      written, settled.plan) (fun () -> D.close data; Lwt.return_unit)

let read_close ~dir ~chain_id ~rules head =
  let module N = Octra_node_runtime in
  let module D = Octra_core.Store_chaindata in
  let data = D.open_chaindata ~readonly:true (Filename.concat dir "chaindata") in
  Fun.protect ~finally:(fun () -> D.close data) (fun () ->
    match disk_range ~chain_id ~rules ~dir data head with
    | N.Consensus_join_rpc.Records [record] -> record
    | _ -> failwith "recovery range missing")

let recover ?set_epoch ~rpc ~dir ~rules ~chain_id ~set ~parent ~(record : Octra_node_runtime.Consensus_join_rpc.record) execute =
  let module N = Octra_node_runtime in
  let module J = N.Consensus_join_rpc in
  let module S = N.Consensus_catchup_shell in
  let module F = N.Consensus_finality_journal in
  let module H = Octra_core.Head_manifest in
  let raw = N.Consensus_epoch_apply_guard.raw32_of_pre_root in
  let height = parent.H.epoch_id + 1 in
  let epoch = Int64.of_int height in
  let cursor = J.{epoch; prev_root = parent.state_root; txid = Int64.succ parent.txid_hi;
    eic = Option.get parent.epoch_index_root} in
  let head = ref parent.epoch_id and txid = ref cursor.txid in
  let root = ref cursor.prev_root and index = ref cursor.eic in
  let expected_validator_set_hash at =
    if at = Option.value set_epoch ~default:epoch then Ok (Octra_consensus.C_config.validator_set_hash set)
    else Error "unexpected recovery height" in
  let apply ~txs ~receipts_json ~proposer_info ~reward ~epoch_ts ~validator_set ~parent_commit =
    let open Lwt.Syntax in
    require "recovery applied twice" (!head = parent.epoch_id);
    let+ (written : Octra_core.Head_manifest.t), _ = execute ~txs ~receipts_json ~proposer_info ~reward ~epoch_ts
      ~validator_set ~parent_commit in
    index := Option.get written.epoch_index_root;
    root := written.state_root;
    txid := Int64.succ written.txid_hi;
    head := height in
  let stage (proof : Octra_consensus.C_codec.catchup_finality) txs receipts_json =
    let module Log = Octra_consensus.Finality_log in
    F.guard dir proof.finalize (fun () ->
      let saved = F.stage ~rules dir ~chain_id ~validator_set:proof.validator_set
        ~bundle:{txs = List.map (fun tx -> Tx.Exact tx) txs; tx_hashes = List.map (fun tx -> raw (Tx.hash tx)) txs; receipts_json} proof.finalize in
      let entry = Log.of_finalize saved in
      Log.check_write dir entry;
      Log.write dir entry) in
  let promote () = F.promote_applied ~rules dir ~epoch ~state_root:(raw !root) in
  let put_root at value = require "recovery proposed another root" (at = height && raw value = raw record.J.state_root) in
  let put_proposer at (p : Octra_core.Epochlog.proposer_info) = require "recovery proposed another creator"
    (at = height && p.creator_addr = record.creator_addr && p.commit_round = record.commit_round) in
  if rpc then begin
    let deps = J.{chain_id; expected_validator_set_hash; current_epoch = (fun () -> !head + 1);
      put_proposer; put_root; stage_finality = (fun row ->
        stage row.record.finality row.txs row.record.receipts_json; row);
      promote_finality = promote; apply; root = (fun () -> !root); eic = (fun () -> Some !index)} in
    let finish, count = run (J.apply_records ~rules deps ~cursor [record]) in
    require "recovered join cursor differs" (count = 1 && finish.epoch = Int64.succ epoch
      && finish.prev_root = !root && finish.txid = !txid && finish.eic = !index)
  end else begin
    let chunk = J.range_response ~source:"local" ~from_epoch:epoch ~max_epochs:1 (J.Records [record]) |> Option.get in
    let point_source = S.{head_epoch = (fun () -> !head); read_root = (fun () -> Lwt.return (raw !root));
      cached_head = (fun () -> {cached_root = raw !root; cached_eic = Some !index}); next_txid = (fun () -> !txid)} in
    let deps = S.{rules = Some rules; chain_id; expected_validator_set_hash; head_before_record = point_source.head_epoch;
      find_finalized = (fun _ -> None); put_proposer; put_expected_root = put_root;
      activate_gap = (fun () -> failwith "recovery range gap"); point_source;
      write_finality = (fun row -> stage (Option.get row.record.finality) row.parsed_txs row.record.receipts_json; row);
      promote_finality = (fun _ -> promote ()); advance_height = (fun at ->
        require "recovery height differs" (at = Int64.succ epoch); Lwt.return_unit);
      apply_record = (fun row ->
        let proof = Option.get row.record.finality in
        apply ~txs:row.parsed_txs ~receipts_json:row.record.receipts_json ~proposer_info:row.proposer
          ~reward:row.reward ~epoch_ts:row.record.epoch_ts ~validator_set:proof.validator_set
          ~parent_commit:proof.finalize.parent_commit)} in
    ignore (ok (run (S.apply_chunk_records deps ~prev_eic:cursor.eic ~start_txid:cursor.txid chunk)))
  end;
  (match F.read_at_head ~rules ~chain_id ~epoch ~state_root:!root ~txid_hi:(Int64.pred !txid) dir with
   | F.Valid {bundle = Some body; _} -> require "recovered journal lost transactions"
       (List.map Tx.request_id body.txs = record.tx_hashes)
   | F.Invalid why -> failwith why
   | _ -> failwith "recovered journal is missing");
  !root, !index, !txid

let check ~dir ~chain_id ~validators ~cert ~other tx =
  let module N = Octra_node_runtime in
  let module J = N.Consensus_finality_journal in
  let body = J.{tx_hashes = [N.Consensus_epoch_apply_guard.raw32_of_pre_root (Tx.hash tx)];
    txs = [Tx.Exact tx]; receipts_json = []} in
  let stage ?rules ~chain_id bundle finalize = J.stage ?rules dir ~chain_id ~validator_set:validators ~bundle finalize in
  let refused f = try ignore (f ()); false with Failure _ -> not (J.pending dir) in
  let on = journal_rules true and off = journal_rules false in
  let first = cert 43 and early = cert 42 in
  let module O = Octra_core.Tx_outcome in
  let rejected = O.encode_rejection {position = 0; tx; error_type = "refused"; reason = "mark"; charged = false} in
  List.iter (fun (receipts, inputs) ->
    let admit ?rules epoch = Octra_core.Tx_envelope.check_outcome ?rules ~chain_id ~epoch ~receipts inputs in
    require "historical outcome admitted mark" (admit 43L = Error "timed rewards not active");
    require "early outcome admitted mark" (admit ~rules:on 42L = Error "timed rewards not active");
    require "disabled outcome admitted mark" (admit ~rules:off 43L = Error "timed rewards not active");
    require "assigned outcome lost mark" (admit ~rules:on 43L = Ok ()))
    [[], [tx]; [rejected], []];
  let header = first.Octra_consensus.C_types.header in
  let record = Octra_consensus.C_codec.{epoch_id = first.epoch_id; prev_state_root = header.prev_state_root;
    state_root = header.proposed_state_root; tx_list_hash = header.tx_list_hash; tx_hashes = body.tx_hashes;
    txs_json = [Yojson.Safe.to_string (Tx.to_yojson tx)]; receipt_root = header.receipt_root; receipts_json = [];
    epoch_ts = header.ts; creator_addr = header.creator_addr; commit_round = first.commit_round;
    reward_source = None; finality = None} in
  let range = Octra_consensus.C_driver.{responder_addr = "range"; request_id = "mark"; status = "ok";
    records = [record]; next_epoch = None} in
  let fetch rules = N.Consensus_finalized_apply.range_payload ~rules ~header range in
  require "mark range table differs" (Option.is_some (fetch on) && Option.is_none (fetch off));
  require "early mark staged" (refused (fun () -> stage ~rules:on ~chain_id body early));
  require "unassigned mark staged" (refused (fun () -> stage ~chain_id body first));
  require "disabled mark staged" (refused (fun () -> stage ~rules:off ~chain_id body first));
  require "another network staged" (refused (fun () -> stage ~rules:on ~chain_id:"other" body first));
  require "unsigned mark block staged" (refused (fun () -> stage ~rules:on ~chain_id body {first with precommits = []}));
  require "different mark body staged" (refused (fun () ->
    stage ~rules:on ~chain_id {body with txs = [Tx.Exact other]} first));
  ignore (stage ~rules:on ~chain_id body first);
  List.iter (fun rules ->
    let stopped = try J.promote ?rules dir; false with Failure why -> why = "timed rewards not active" in
    require "disabled mark promoted" (stopped && J.pending dir && not (J.committed dir)))
    [Some off; None];
  let fresh = Filename.concat dir "node" in
  Unix.mkdir fresh 0o700;
  apply_mark fresh on validators tx first;
  let hash = Tx.hash tx in
  read_mark fresh hash 43L;
  let image = Unix.realpath Sys.executable_name in
  let args = [|image; "--read-mark"; fresh; hash|] in
  require "cold mark read differs" (run (Lwt_process.exec (image, args)) = Unix.WEXITED 0);
  require "following mark refused" (J.validate_bundle ~rules:on (cert 44) body = Ok ())