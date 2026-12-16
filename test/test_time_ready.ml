(* SPDX-License-Identifier: BSD-3-Clause *)
(* Copyright (c) 2023-2026 Octra Labs <dev@octra.org> *)

module T = Octra_core.Reward_time
module R = Octra_core.Reward_cycle
module W = Octra_core.Reward_ready
module X = Octra_core.Epoch_exec
module S = Octra_core.Store_irmin
module L = Octra_core.Ledger
module Tx = Octra_core.Transaction
module Registry = Octra_core.Validator_registry
module E = Mirage_crypto_ec.Ed25519
module P = Octra_core.Reward_payout
module Shares = Octra_core.Reward_share

let run = Lwt_main.run
let z = Z.of_int
let ok = function Ok value -> value | Error reason -> failwith reason
let require name value = if not value then failwith name
let key index = E.priv_of_octets (String.make 32 (Char.chr (65 + index))) |> Result.get_ok
let public index = E.pub_of_priv (key index) |> E.pub_to_octets
let address index = Base64.encode_exn (public index) |> Octra_core.Crypto.Address.address_from_pubkey
let chain = "time-ready-test"
let root = String.make 64 'a'

let roster ?(count = 4) weight = List.init count (fun index ->
  Octra_consensus.C_types.{address = address index; pubkey = public index}, weight)
  |> Octra_consensus.C_types.make_weighted_validator_set |> ok

let validators = roster (z 100000)

let schedule ?(grace = 120000) chain origin_ms = T.schedule ~chain_id:chain ~origin_ms ~window_ms:(z 60000)
  ~grace_ms:(z grace) ~skew_ms:(z 2000) ~windows:4 |> ok
let clock = schedule chain Z.zero
let context = W.{clock; validators}
let timed_policy clock = R.timed_policy ~clock ~scale:(z 10) ~year_seconds:(z 240)
  ~stake_rate:(Z.one, Z.one) ~capacity_rate:(Z.one, Z.one) |> ok
let policy = timed_policy clock
let supply = z 9000000
let reserve = Z.sub Octra_core.Denomination.max_supply supply
let start_money ?(total = supply) policy = R.create policy ~supply:total ~remaining:(Z.sub Octra_core.Denomination.max_supply total) ~credit:Z.zero |> ok
  |> fun value -> R.start_period value ~id:0L ~stake:(z 400000) |> ok
let start_time ?(clock = clock) ?(validators = validators) money =
  T.create clock ~period:0L ~first:0 ~opening:(Option.get money.R.period).opening ~validators |> ok
let money = start_money policy
let initial = start_time money

let opening_vote index =
  let signature = T.sign_clock initial ~key:(key index) ~now_ms:(z 182000) ~through:1 |> ok in
  T.{through = 1; signature}

let message state index = W.prepare ~state ~key:(key index) ~address:(address index)
  ~now_ms:(z 30000) ~head:{height = 10L; root} |> ok |> Option.get

let transaction ?(signing = Octra_core.Tx_signature.Network chain) ?(nonce = 1) ?(units = 1000) ?(amount = Z.zero) ?(stamp = 30.)
    ?target ?(op_type = Tx.ValidatorReady) index message =
  let to_ = if op_type = Tx.ValidatorBond then Registry.escrow_address else address (Option.value target ~default:index) in
  let tx = Tx.{from = address index; to_; amount; nonce;
    ou = z units; timestamp = stamp; signature = ""; public_key = Some (Base64.encode_exn (public index));
    message = Some message; op_type; encrypted_data = None} in
  Octra_core.Tx_signature.sign signing tx
    (E.priv_to_octets (key index) |> Base64.encode_exn)

let parameters = Octra_core.Validator_entry.{min_bond = Z.one; max_validators = 1000;
  activation_delay = 1L; unbonding_epochs = 2L}

let funded ?(chain = chain) ?(parameters = parameters) ?(epoch = 1L) weights =
  List.mapi (fun i w -> i, z w) weights |> List.fold_left (fun registry (index, amount) ->
    let proof = Registry.bond_message ~chain_id:chain ~address:(address index)
      ~amount ~nonce:1 ~pubkey:(public index) |> E.sign ~key:(key index) in
    let pubkey = Base64.encode_exn (public index) in
    Registry.apply_bond parameters ~chain_id:chain ~epoch ~address:(address index)
      ~sender_pubkey_b64:pubkey ~amount ~nonce:1
      {consensus_pubkey_b64 = pubkey; proof_b64 = Base64.encode_exn proof} registry |> ok)
    Registry.empty

let registry = funded [100000; 100000; 100000; 100000]

let setup ?(clock = clock) ?(opening = money) ?(backing = (validators, registry))
    ?(origin = 0.) ?(sealed = false) store =
  let validators, registry = backing in
  let context = W.{clock; validators} in
  let ledger = L.create store in
  List.iter (fun index -> L.add_account_with_pubkey ledger (address index) (z 2000000)
    (Base64.encode_exn (public index)) |> ok) [0; 1; 2; 3];
  L.add_account ledger Registry.escrow_address validators.total_weight |> ok;
  run (L.flush_dirty_lwt ledger);
  List.iter (fun (name, value) -> run (S.set_meta store name value)) [
    "total_supply", Z.to_string (Option.get (Octra_core.Reward_cycle.total opening)); "emission_remaining", Z.to_string opening.remaining;
    "last_epoch", "10"; "current_epoch", "11";
    Registry.meta_key, Registry.to_string registry; W.meta_key, T.encode (start_time ~clock ~validators opening);
    Octra_core.Reward_profile.key, Octra_core.Reward_profile.encode {context; policy = opening.R.policy};
    P.money_key, R.encode opening; P.burn_key, "0"; P.absent_key, "0";
    P.shares_key, Shares.encode (Shares.start ~carry:Z.zero opening ~validators
      ~credits:(List.init 4 (fun index -> address index, Z.zero)) |> ok);
  ];
  List.iter (fun index -> run (S.set_meta store (P.credit_key (address index)) "0")) [0; 1; 2; 3];
  run (Octra_core.Reward_assignment.seed store ~ledger ~write:(S.set_meta store) ~clock
    ~epoch:(if sealed then 9 else 10) ~epoch_ts:origin validators);
  if sealed then run (Octra_core.Reward_assignment.note store ~ledger ~write:(S.set_meta store) ~clock ~epoch:10
    ~epoch_ts:30. validators);
  ledger

let backend ?(chain = chain) ?(enabled = true) store ledger =
  let saved k = L.run_s (S.get_meta store k) in
  let height = Option.fold ~none:11 ~some:(fun raw -> 1 + int_of_string raw)
    (saved Octra_core.Reward_epoch.epoch_key) in
  let set = Option.fold ~none:validators ~some:(fun raw ->
    (Octra_core.Reward_profile.decode ~chain_id:chain raw |> ok).context.validators)
    (saved Octra_core.Reward_profile.key) in
  X.make_live_backend ~voting_set:(height, set) ?reward_ready:(if enabled then Some context else None)
    ~emission_policy:Octra_core.Emission_policy.Allow
    ~emission_schedule:Octra_core.Emission_schedule.inactive
    ~validator_policy:Octra_core.Validator_policy.Inactive store ledger

let env = X.{chain_id = chain; epoch_id = 11; proposer_addr = address 3;
  validator_addrs = List.init 4 address; validator_pubkeys = List.init 4 (fun i -> address i, Base64.encode_exn (public i));
  prev_state_root = root; epoch_ts = 35.; ready_state_root_at = None; ready_max_lag = 0}

let accounts ledger = List.map (L.find_opt ledger)
  (Registry.escrow_address :: P.escrow :: List.init 4 address)

let footer ?reward ?(execution = env) ?(epoch = 11) ?(epoch_ts = env.epoch_ts) ?(proposer = env.proposer_addr) backend paid total =
  let module N = Octra_node_runtime in
  let module Footer = N.Consensus_epoch_apply_footer in
  let deps = (N.Consensus_epoch_apply_finalize.node_effects {
    store = backend.X.store; ledger = backend.ledger;
    get_meta = (fun key -> L.run_s (S.get_meta backend.store key));}).footer in
  let request = Footer.{chain_id = execution.X.chain_id; epoch_id = epoch; epoch_ts;
    proposer_addr = proposer; validator_pubkeys = execution.validator_pubkeys;
    reward = Option.value reward ~default:(X.default_reward execution);
    ready_state_root_at = (fun _ -> Lwt.return (Some root)); ready_max_lag = 0;
    confirmed_fees = total; short = Fun.id} in
  let timed env paid = X.settle_timed_epoch ~backend ~env ~paid in
  Footer.run_node ~timed ~paid deps request

let test_paths () = Test_workspace.with_dir "time-ready" (fun directory ->
  let store = run (S.open_store (Filename.concat directory "live")) in
  Fun.protect ~finally:(fun () -> run (S.close store)) (fun () ->
    let ledger = setup store in
    let txs = List.init 3 (fun index -> transaction index (message initial index)) in
    let execute store ledger = X.run ~backend:(backend store ledger) ~env ~txs
      ~process_tx:X.process_standard_tx in
    let before = run (S.state_hash store) in
    let preview = run (Octra_core.State_preview.with_state ~base_store:store ~base_ledger:ledger
      ~epoch_id:11 ~proposal_id:"time-ready" execute) |> ok in
    require "preview changed base" (run (S.state_hash store) = before);
    let path = Filename.concat directory "replay" in
    let expected_commit = run (S.get_commit_hash store) |> Option.get in
    run (S.create_compact_store store ~expected_commit ~target:path) |> ok |> ignore;
    let restored = run (S.open_store path) in
    let replay = Fun.protect ~finally:(fun () -> run (S.close restored)) (fun () ->
      run (execute restored (L.create restored)) |> ok) in
    let live = run (execute store ledger) |> ok in
    require "ready preview replay roots differ" (preview = replay && replay = live);
    require "time ready not applied" (List.length live.artifacts.confirmed = 3 && live.artifacts.rejected = []);
    require "ready fee disappeared" (live.artifacts.confirmed_fees = z 3000);
    let saved = run (S.get_meta store W.meta_key) |> W.load context |> ok in
    List.iter (fun index ->
      require "sender sent duplicate window"
        (W.prepare ~state:saved ~key:(key index) ~address:(address index)
          ~now_ms:(z 31000) ~head:{height = 11L; root} = Ok None)) [0; 1; 2];
    let total = run (S.get_meta store "total_supply") |> Option.get |> Z.of_string in
    require "ready rewrote private supply" (Z.sub total (L.get_total_supply ledger) = z 600000);
    require "ready changed registry" (run (S.get_meta store Registry.meta_key) = Some (Registry.to_string registry))))

let test_refusals () = Test_workspace.with_dir "time-ready-errors" (fun directory ->
  let store = run (S.open_store (Filename.concat directory "store")) in
  Fun.protect ~finally:(fun () -> run (S.close store)) (fun () ->
    let ledger = setup store in
    let signed = transaction 0 (message initial 0) in
    let invalid = [
      {signed with Tx.signature = Base64.encode_exn (String.make 64 'x')};
      transaction 0 (message initial 1);
      transaction 0 (W.encode W.{period = 1L; window = 0; head = {height = 10L; root}; signature = String.make 64 'x'});
      transaction 0 "{}";
    ] in
    let before = run (S.state_hash store) in
    List.iter (fun tx ->
      run (S.begin_epoch_batch store);
      L.begin_journal ledger |> ok;
      let result = run (Octra_core.Tx_savepoint.run ~ledger ~store (fun () ->
        X.process_standard_tx ~backend:(backend store ledger) ~env tx)) in
      require "invalid ready accepted" (Result.is_error result);
      require "invalid ready charged" ((L.find ledger (address 0)).nonce = 0);
      S.abort_epoch_batch store;
      L.abort_journal ledger |> ok;
      require "invalid ready changed root" (run (S.state_hash store) = before)) invalid;
    let check label change env =
      run (S.begin_epoch_batch store);
      L.begin_journal ledger |> ok;
      change ();
      let base = backend store ledger in
      let result = run (Octra_core.Tx_savepoint.run ~ledger ~store (fun () ->
        X.process_standard_tx ~backend:base ~env signed)) in
      require label (Result.is_error result);
      S.abort_epoch_batch store;
      L.abort_journal ledger |> ok in
    check "wrong root accepted" (fun () -> ()) {env with prev_state_root = String.make 64 'b'};
    check "wrong chain accepted" (fun () -> ()) {env with chain_id = "other"};
    check "missing bond accepted" (fun () -> run (S.set_meta store Registry.meta_key (Registry.to_string Registry.empty))) env;
    check "permanent exclusion ignored" (fun () ->
      run (S.set_meta store ("validator_penalty:" ^ address 0) "excluded")) env;
    check "unfunded bond accepted" (fun () -> L.debit ledger Registry.escrow_address (z 400000) 1 |> ok) env;
    run (S.begin_epoch_batch store);
    L.begin_journal ledger |> ok;
    let result = run (Octra_core.Tx_savepoint.run ~ledger ~store (fun () ->
      X.process_standard_tx ~backend:(backend ~enabled:false store ledger) ~env signed)) in
    require "time ready active without context" (Result.is_error result);
    S.abort_epoch_batch store;
    L.abort_journal ledger |> ok))

let test_committed () = Test_workspace.with_dir "ready-committed" (fun directory ->
  let store = run (S.open_store (Filename.concat directory "store")) in
  Fun.protect ~finally:(fun () -> run (S.close store)) (fun () ->
    let ledger = setup ~sealed:true store in
    let root = run (S.state_hash store) in
    let head = Octra_core.Head_manifest.{schema_version = 3; generation = 1; epoch_id = 10;
      state_root = String.make 64 'c'; ledger_state_root = Some root; irmin_commit = None;
      txid_hi = 0L; txlog_seg = None; txlog_off = None; epochlog_off = None;
      commit_id = "ready-head"; ts = 30.; quorum_cert_hash = None;
      epoch_index_hash = None; epoch_index_root = None} in
    let current = ref (Some head) in
    let module Sender = Octra_node_runtime.Ready_sender in
    let drafts = ref 0 in
    let prepare now_ms = run (Sender.read_duty ~profile:(Sender.fixed context) ~store
      ~head:(fun () -> !current) ~address:(address 0) ~now_ms (fun ~pool ~committed ~confirmed ~closing ~at ->
        incr drafts;
        Sender.draft ~pool ~committed ~confirmed ~closing ~at ~address:(address 0) ~key:(key 0))) in
    let read now = prepare (fun () -> now) in
    let before = read (z 30000) |> ok |> Option.get in
    let idle_reads = ref 0 in
    let observer = Sender.launch ~control:{Sender.reward_only with rewards = false}
      ~profile:(Sender.fixed context) ~chain_id:chain ~store ~directory
      ~head:(fun () -> incr idle_reads; !current) ~address:(address 0) ~key:(key 0)
      ~now_ms:(fun () -> z 30000) ~send:(fun _ -> failwith "idle observer sent work") ~warn:failwith in
    Fun.protect ~finally:(fun () -> run (Sender.shutdown observer)) (fun () ->
      require "idle observer did not receive wake" (Sender.wake observer);
      run (Lwt.pause ());
      require "idle observer read the ledger" (!idle_reads = 0));
    let status () = run (Octra_node_runtime.Ready_sender.status ~context ~store ~head:(fun () -> !current) before) in
    require "fresh work not current" (status () = Octra_node_runtime.Ready_actor.Current);
    require "sender signed ledger instead of finality root"
      ((W.decode before.message |> ok).head.root = head.state_root);
    run (S.begin_epoch_batch store);
    L.begin_journal ledger |> ok;
    run (S.write store (S.account_data_path (address 0)) "uncommitted");
    run (S.set_meta store W.meta_key "uncommitted");
    require "sender read open epoch batch" (read (z 30000) = Ok (Some before));
    S.abort_epoch_batch store;
    L.abort_journal ledger |> ok;
    require "sender signed outside time window" (read (z 60000) = Ok None);
    current := Some {head with ledger_state_root = Some (String.make 64 'b')};
    require "sender signed wrong committed root" (Result.is_error (read (z 30000)));
    current := None;
    require "sender signed without committed head" (Result.is_error (read (z 30000)));
    current := Some head;
    let count = !drafts in
    let moved = prepare (fun () -> current := Some {head with generation = 2}; z 30000) in
    require "sender returned work for another head" (moved = Error "reward sender head changed");
    require "sender drafted on a replaced head" (!drafts = count);
    current := Some head;
    let first = run (S.get_commit_hash store) in
    let moved = prepare (fun () ->
      L.run_s (S.set_meta store "current_epoch" "12");
      L.run_s (S.set_meta store "current_epoch" "11");
      z 30000) in
    require "test did not replace commit" (run (S.get_commit_hash store) <> first && run (S.state_hash store) = root);
    require "sender returned work from replaced commit" (moved = Error "preview_state_changed");
    require "sender drafted on a replaced commit" (!drafts = count);
    let account = L.find ledger (address 0) in
    run (S.set_account store (address 0) {account with nonce = before.nonce});
    current := Some {head with generation = 2; ledger_state_root = Some (run (S.state_hash store))};
    require "sender retried spent nonce" (status () = Octra_node_runtime.Ready_actor.Consumed);
    let expected = read (z 30000) |> ok |> Option.get in
    require "sender used wrong owned nonce" (expected.nonce = before.nonce + 1);
    run (S.write store (S.account_data_path (address 1)) "invalid");
    current := Some {head with ledger_state_root = Some (run (S.state_hash store))};
    require "unrelated account changed signed bytes" (read (z 30000) = Ok (Some expected));
    require "unrelated account changed pending status" (status () = Octra_node_runtime.Ready_actor.Consumed);
    current := Some {head with ledger_state_root = Some (String.sub (run (S.state_hash store)) 0 16)};
    require "sender accepted a ledger root prefix" (read (z 30000) = Error "preview_state_changed");
    current := Some {head with ledger_state_root = Some (run (S.state_hash store)); irmin_commit = first};
    require "sender accepted a different manifest commit" (read (z 30000) = Error "preview_state_changed");
    let cipher value = run (S.set_account store (address 0) {account with nonce = before.nonce;
      encrypted_balance = Some value});
      current := Some {head with ledger_state_root = Some (run (S.state_hash store))} in
    cipher "0";
    require "empty stored cipher changed nonce" (read (z 30000) = Ok (Some expected));
    cipher "unknown";
    let count = !drafts in
    require "sender accepted unsupported owned cipher" (read (z 30000) = Error "reward sender account format differs"
      && !drafts = count);
    require "journal ignored unsupported owned cipher" (match status () with
      | exception Failure reason -> reason = "reward sender account format differs" | _ -> false);
    run (S.write store (S.account_data_path (address 0)) "invalid");
    current := Some {head with ledger_state_root = Some (run (S.state_hash store))};
    let refused f = match f () with
      | _ -> false
      | exception Failure reason -> reason = "account data rejected: account value is not json" in
    require "draft ignored malformed owned account" (refused (fun () -> read (z 30000)));
    require "status ignored malformed owned account" (refused status)))

let evidence ?(signer = 0) () =
  let vote proposal_id =
    let vote = Octra_consensus.C_types.{chain_id = chain; epoch_id = 10L; round = 1;
      vote_type = Precommit; proposal_id; validator = address signer; signature = ""} in
    {vote with signature = E.sign ~key:(key signer) (Octra_consensus.C_hash.vote_sign_bytes vote)} in
  Octra_consensus.C_evidence.vote_conflict
    (vote (String.make 32 'a')) (vote (String.make 32 'b')) |> Option.get

let cut_proof signer =
  let module Evidence = Octra_core.Validator_evidence in
  let proof = Evidence.message (evidence ~signer ()) |> Option.some |> Evidence.proof_of_message |> ok in
  Evidence.verify ~chain_id:chain ~current_epoch:11L ~evidence_epochs:100L
    ~bonded_epoch:1L ~address:(address signer) ~pubkey:(public signer) proof |> ok

let save_cut store proof stamp =
  let module Cut = Octra_core.Reward_cut in
  let cut = Cut.make proof ~epoch:11L ~epoch_ts:stamp |> ok in
  run (S.set_meta store (Cut.penalty cut.address) cut.id);
  run (S.set_meta store (Cut.key cut.address) (Cut.encode cut))

let record_slash store ledger =
  let proof = cut_proof 0 in
  save_cut store proof env.epoch_ts;
  let registry, burned = Registry.apply_slash ~current_epoch:11L ~evidence_epochs:100L proof registry |> ok in
  L.debit_amount_only ledger Registry.escrow_address burned |> ok;
  run (L.flush_dirty_lwt ledger);
  let money = R.burn money burned |> ok in
  List.iter (fun (key, value) -> run (S.set_meta store key value)) [
    Registry.meta_key, Registry.to_string registry; P.money_key, R.encode money;
    "total_supply", Z.to_string (Option.get (Octra_core.Reward_cycle.total money)); "emission_remaining", Z.to_string money.remaining;
  ]; money

let test_payout slash = Test_workspace.with_dir "ready-payout" (fun directory ->
  let store = run (S.open_store (Filename.concat directory "live")) in
  Fun.protect ~finally:(fun () -> run (S.close store)) (fun () ->
    let ledger = setup store in
    let txs = List.init 3 (fun index -> transaction index (message initial index)) in
    run (X.run ~backend:(backend store ledger) ~env ~txs ~process_tx:X.process_standard_tx) |> ok |> ignore;
    if slash then ignore (record_slash store ledger);
    List.iter (fun (epoch, epoch_ts) ->
      run (Octra_core.Reward_assignment.note store ~ledger ~write:(S.set_meta store) ~clock ~epoch ~epoch_ts validators))
      [11, 35.; 12, 360.];
    let time = run (S.get_meta store W.meta_key) |> W.load context |> ok in
    let signatures = List.map (fun index ->
      let signature = T.sign_clock time ~key:(key index) ~now_ms:(z 1000000) ~through:4 |> ok in
      T.{through = 4; signature}) [1; 2; 3] in
    let apply store ledger write = P.apply_clock ~epoch:12 ~epoch_ts:360. ~fee_pool:Z.zero
      ~context ~policy ~store ~ledger ~write ~through:4 ~signatures in
    let before = run (S.state_hash store) in
    let public = L.get_total_supply ledger in
    for fail_at = 1 to 10 do
      run (S.begin_epoch_batch store);
      L.begin_journal ledger |> ok;
      let batch = run (S.get_batch_tree_hash store) in
      let writes = ref 0 in
      let write name value =
        incr writes;
        if !writes = fail_at then Lwt.fail_with "injected reward payout write"
        else S.set_meta store name value in
      require "payout interruption accepted" (Result.is_error (run (apply store ledger write)));
      require "payout interruption changed public funds" (L.get_total_supply ledger = public);
      require "payout interruption kept escrow account" (not (L.mem ledger P.escrow));
      require "payout interruption changed state" (run (S.get_batch_tree_hash store) = batch);
      require "payout interruption changed commit" (run (S.state_hash store) = before);
      S.abort_epoch_batch store;
      L.abort_journal ledger |> ok
    done;
    let execute store ledger =
      let open Lwt.Syntax in
      let* () = S.begin_epoch_batch store in
      L.begin_journal ledger |> ok;
      let* result = apply store ledger (S.set_meta store) in
      let result = ok result in
      let* () = L.flush_dirty_lwt ledger in
      let* root = S.get_batch_tree_hash store in
      let* () = S.commit_epoch_batch store "reward-payout" in
      L.commit_journal ledger |> ok;
      Lwt.return_ok (result, root) in
    let preview = run (Octra_core.State_preview.with_state ~base_store:store ~base_ledger:ledger
      ~epoch_id:12 ~proposal_id:"reward-payout" execute) |> ok in
    require "payout preview changed base" (run (S.state_hash store) = before);
    let path = Filename.concat directory "replay" in
    let expected_commit = run (S.get_commit_hash store) |> Option.get in
    run (S.create_compact_store store ~expected_commit ~target:path) |> ok |> ignore;
    let restored = run (S.open_store path) in
    let replay = Fun.protect ~finally:(fun () -> run (S.close restored)) (fun () ->
      run (execute restored (L.create restored)) |> ok) in
    let live = run (execute store ledger) |> ok in
    require "payout preview live replay differ" (preview = live && replay = live);
    let (next, amounts, movement, _), _ = live in
    require "gross escrow mint differs" (movement.minted = z 100000);
    require "payout differs from individual weight"
      (List.assoc (address 1) amounts = z 25000 && List.assoc (address 3) amounts = Z.zero);
    require "offender received reward"
      (List.assoc_opt (address 0) amounts = if slash then None else Some (z 25000));
    require "missing participant share not burned" (movement.burned = z (if slash then 50000 else 25000));
    require "payout changed encrypted principal" (Z.sub (Option.get (Octra_core.Reward_cycle.total next)) (L.get_total_supply ledger) = z 600000);
    require "payout exceeded supply" (Z.add (Option.get (Octra_core.Reward_cycle.total next)) next.remaining = Octra_core.Denomination.max_supply);
    require "payout stored wrong global supply"
      (run (S.get_meta store "total_supply") = Some (Z.to_string (Option.get (Octra_core.Reward_cycle.total next))));
    require "payout stored wrong reserve"
      (run (S.get_meta store "emission_remaining") = Some (Z.to_string next.remaining));
    run (S.begin_epoch_batch store);
    let batch = run (S.get_batch_tree_hash store) in
    require "payout replay paid twice" (Result.is_error (run (apply store ledger (S.set_meta store))));
    require "payout replay changed state" (run (S.get_batch_tree_hash store) = batch);
    S.abort_epoch_batch store))

let test_issue_room () =
  let step prior burned issued = R.issue_room ~prior:(z prior) ~burned:(z burned) ~issued:(z issued) in
  List.iter (fun (prior, burned, issued) ->
    require "unfunded issuance accepted" (Result.is_error (step prior burned issued)))
    [0, 0, 1; 0, 7, 8; 3, 7, 11; -1, 1, 0; 1, -1, 0; 0, 0, -1];
  require "available issuance differs" (step 0 7 2 = Ok (z 5) && step 5 0 5 = Ok Z.zero)

let test_dispatch () = Test_workspace.with_dir "reward-dispatch" (fun directory ->
  let env = {env with X.epoch_ts = 360.} in
  let store = run (S.open_store (Filename.concat directory "live")) in
  Fun.protect ~finally:(fun () -> run (S.close store)) (fun () ->
    let ledger = setup store in
    run (S.set_meta store Octra_core.Reward_epoch.epoch_key "10");
    run (S.set_meta store Octra_core.Reward_epoch.pool_key "0");
    let backend store ledger = {(backend store ledger) with X.reward_policy = Some policy} in
    let close time through nonce index =
      let proof = T.sign_clock time ~key:(key index) ~now_ms:(z 1000000) ~through |> ok in
      transaction ~nonce index (Octra_core.Reward_close.encode {
        period = T.period_id time; through; signature = proof.bytes}) in
    let votes = List.init 3 (close initial 1 2) in
    let work = List.init 3 (fun index -> transaction index (message initial index)) in
    let execute store ledger = X.run ~backend:(backend store ledger) ~env
      ~txs:(work @ votes) ~process_tx:X.process_standard_tx in
    let before = run (S.state_hash store) in
    let preview = run (Octra_core.State_preview.with_state ~base_store:store ~base_ledger:ledger
      ~epoch_id:11 ~proposal_id:"reward-dispatch" execute) |> ok in
    require "dispatcher preview changed base" (run (S.state_hash store) = before);
    let path = Filename.concat directory "replay" in
    let expected_commit = run (S.get_commit_hash store) |> Option.get in
    run (S.create_compact_store store ~expected_commit ~target:path) |> ok |> ignore;
    let restored = run (S.open_store path) in
    let replay = Fun.protect ~finally:(fun () -> run (S.close restored)) (fun () ->
      run (execute restored (L.create restored)) |> ok) in
    let live = run (execute store ledger) |> ok in
    require "dispatcher preview live replay differ" (preview = live && replay = live);
    require "closing transaction rejected" (List.length live.artifacts.confirmed = 6 && live.artifacts.rejected = []);
    let time = run (S.get_meta store W.meta_key) |> W.load context |> ok in
    require "window did not close" (T.check_epoch time ~through:1 ~epoch_ts:360. = Error "reward clock cursor differs"
      && T.check_epoch time ~through:2 ~epoch_ts:360. = Ok ());
    require "duplicate close signature accepted"
      (Result.is_error (Octra_core.Reward_close.pending ~state:time ~votes:[] (List.hd votes)));
    require "security fees not held" (run (S.get_meta store Octra_core.Reward_epoch.pool_key) = Some "4320");
    for through = 2 to 4 do
      let time = run (S.get_meta store W.meta_key) |> W.load context |> ok in
      let txs = List.init 3 (close time through (through + 1)) in
      let env = {env with X.epoch_id = 10 + through} in
      if through = 4 then begin
        let count = ref 0 in
        let inspect store ledger =
          let base = backend store ledger in
          let write key value = incr count; base.set_meta key value in
          X.run ~backend:{base with set_meta = write} ~env ~txs ~process_tx:X.process_standard_tx in
        run (Octra_core.State_preview.with_state ~base_store:store ~base_ledger:ledger
          ~epoch_id:14 ~proposal_id:"reward-rollover" inspect) |> ok |> ignore;
        let before = run (S.state_hash store) and public = L.get_total_supply ledger in
        let saved = accounts ledger in
        for fail_at = 1 to !count do
          let writes = ref 0 in
          let base = backend store ledger in
          let write key value =
            incr writes;
            if !writes = fail_at then Lwt.fail_with "injected reward rollover write"
            else base.set_meta key value in
          let result = run (X.run ~backend:{base with set_meta = write} ~env ~txs
            ~process_tx:X.process_standard_tx) in
          require "rollover interruption accepted" (Result.is_error result);
          require "rollover interruption changed supply" (L.get_total_supply ledger = public);
          require "rollover interruption changed accounts" (accounts ledger = saved);
          require "rollover interruption changed state" (run (S.state_hash store) = before)
        done;
        Printf.printf "event = rollover_writes count = %d\n%!" !count
      end;
      let result = run (X.run ~backend:(backend store ledger) ~env ~txs ~process_tx:X.process_standard_tx) |> ok in
      require "next window vote rejected" (List.length result.artifacts.confirmed = 3)
    done;
    let next = run (S.get_meta store P.money_key) |> Option.get |> R.decode policy |> ok in
    require "period did not turn" ((Option.get next.period).id = 1L);
    require "dispatcher supply differs" ((Option.get (Octra_core.Reward_cycle.total next)) = z 9072000);
    require "dispatcher lost encrypted supply" (Z.sub (Option.get (Octra_core.Reward_cycle.total next)) (L.get_total_supply ledger) = z 600000);
    require "dispatcher exceeded cap" (Z.add (Option.get (Octra_core.Reward_cycle.total next)) next.remaining = Octra_core.Denomination.max_supply);
    require "future slot fees lost" (run (S.get_meta store Octra_core.Reward_epoch.pool_key) = Some "10800"
      && (L.find ledger P.escrow).balance = z 10800);
    let before = run (S.state_hash store) in
    let result = run (X.run ~backend:(backend store ledger) ~env:{env with epoch_id = 14}
      ~txs:[] ~process_tx:X.process_standard_tx) in
    require "dispatcher epoch replay accepted" (Result.is_error result);
    require "dispatcher epoch replay changed root" (run (S.state_hash store) = before);
    run (X.run ~backend:(backend store ledger) ~env:{env with epoch_id = 15}
      ~txs:[] ~process_tx:X.process_standard_tx) |> ok |> ignore;
    require "empty epoch issued reward" (run (S.get_meta store P.money_key) = Some (R.encode next))))

let test_work_epoch () = Test_workspace.with_dir "work-epoch" (fun directory ->
  let head = T.{height = 10L; root} in
  let shifted = T.schedule ~chain_id:chain ~origin_ms:(z 5000) ~window_ms:(z 60000)
    ~grace_ms:(z 120000) ~skew_ms:(z 2000) ~windows:4 |> ok in
  let state = T.create shifted ~period:3L ~first:0 ~opening:(String.make 64 'b') ~validators |> ok in
  let mark = T.sign_work state ~key:(key 0) ~now_ms:(z 800000) ~window:1 ~head |> ok in
  let note epoch_ts = T.note_at state ~epoch_ts ~window:1 ~head mark in
  require "work precedes shifted opening" (note 784.999 = Error "reward work window has not opened");
  require "shifted work edge differs" (note 785. = T.note state ~window:1 ~head mark);
  let store = run (S.open_store (Filename.concat directory "live")) in
  Fun.protect ~finally:(fun () -> run (S.close store)) (fun () ->
    let ledger = setup store in
    run (S.set_meta store Octra_core.Reward_epoch.epoch_key "10");
    run (S.set_meta store Octra_core.Reward_epoch.pool_key "0");
    let msg = W.prepare ~state:initial ~key:(key 0) ~address:(address 0) ~now_ms:(z 90000) ~head
      |> ok |> Option.get in
    let tx = transaction 0 msg in
    let mark = W.decode tx.message |> ok in
    let noted = T.note initial ~window:1 ~head {signer = address 0; bytes = mark.signature} |> ok in
    let inspect epoch_ts expected store ledger =
      let open Lwt.Syntax in
      let backend = {(backend store ledger) with X.reward_policy = Some policy} in
      let* result = X.run ~backend ~env:{env with epoch_ts} ~txs:[tx] ~process_tx:X.process_standard_tx in
      let artifacts = (ok result).artifacts in
      if expected then require "open work not confirmed" (List.map fst artifacts.confirmed = [tx]
        && artifacts.rejected = [] && artifacts.confirmed_fees = tx.ou)
      else require "early work not refused" (artifacts.confirmed = [] && artifacts.confirmed_fees = Z.zero
        && match artifacts.rejected with
        | [entry] -> entry.reason = "reward opening is not sealed" && not entry.charged
        | _ -> false);
      let* saved = S.get_meta store W.meta_key in
      require "work changed wrong account" ((L.find ledger (address 0)).nonce = (if expected then 1 else 0));
      require "work changed wrong window" (saved = Some (T.encode (if expected then noted else initial)));
      Lwt.return_ok () in
    List.iter (fun (stamp, expected) ->
      run (Octra_core.State_preview.with_state ~base_store:store ~base_ledger:ledger
        ~epoch_id:11 ~proposal_id:"work-epoch" (inspect stamp expected)) |> ok)
      [59.999, false; 60., false; 60.001, true; 121., true]))

let test_clock_epoch () = Test_workspace.with_dir "clock-epoch" (fun directory ->
  let store = run (S.open_store (Filename.concat directory "live")) in
  Fun.protect ~finally:(fun () -> run (S.close store)) (fun () ->
    let ledger = setup store in
    run (S.set_meta store Octra_core.Reward_epoch.epoch_key "10");
    run (S.set_meta store Octra_core.Reward_epoch.pool_key "0");
    let backend store ledger = {(backend store ledger) with X.reward_policy = Some policy} in
    let closing state nonce index through =
      let proof = T.sign_clock state ~key:(key index) ~now_ms:(z 1000000) ~through |> ok in
      transaction ~nonce index (Octra_core.Reward_close.encode {
        period = T.period_id state; through; signature = proof.bytes}) in
    let tx = closing initial 1 0 4 in
    let module Pool = Octra_node_runtime.Reward_pool in
    let pool = Ok (Some (Pool.Open {context; authority = None; work = (fun _ -> Ok validators); time = initial; epoch = 11L; root = None})) in
    require "pending close refused" (Pool.check pool tx = Ok ());
    let authority = T.authority ~since:0L (roster ~count:5 (z 100000)) |> ok in
    let closing = Ok (Some (Pool.Open {context; authority = Some authority; work = (fun _ -> Ok validators); time = initial; epoch = 11L; root = None})) in
    require "closing voters missing" (Result.map (List.mem (address 4)) (Pool.voters closing) = Ok true
      && Result.map (List.mem (address 4)) (Pool.voters pool) = Ok false);
    let inspect epoch_ts due view ledger =
      let open Lwt.Syntax in
      let* result = X.run ~backend:(backend view ledger) ~env:{env with epoch_ts}
        ~txs:[tx] ~process_tx:X.process_standard_tx in
      let result = ok result in
      if due then require "due close refused" (List.map fst result.artifacts.confirmed = [tx]
        && result.artifacts.rejected = [] && result.artifacts.confirmed_fees = tx.ou)
      else require "epoch close check differs" (result.artifacts.confirmed = [] && match result.artifacts.rejected with
          | [item] -> item.reason = "reward close time differs" && not item.charged
          | _ -> false);
      require "close changed wrong nonce" ((L.find ledger (address 0)).nonce = (if due then 1 else 0));
      let* raw = S.get_meta view Octra_core.Reward_close.meta_key in
      let saved = Octra_core.Reward_close.load initial raw |> ok in
      require "saved close differs" (List.map (fun item -> item.T.signature.signer, item.through) saved
        = (if due then [address 0, 4] else []));
      Lwt.return_ok () in
    List.iter (fun (stamp, due) ->
      run (Octra_core.State_preview.with_state ~base_store:store ~base_ledger:ledger
        ~epoch_id:11 ~proposal_id:"clock-epoch" (inspect stamp due)) |> ok)
      [359.999, false; 360., true];
    let saved = accounts ledger in
    run (S.begin_epoch_batch store); L.begin_journal ledger |> ok;
    let signatures = List.fold_left (fun votes index ->
      let signature = T.sign_clock initial ~key:(key index) ~now_ms:(z 1000000) ~through:4 |> ok in
      Octra_core.Reward_close.note initial votes ~through:4 signature |> ok) [] [0; 1; 2] in
    run (S.set_meta store Octra_core.Reward_close.meta_key (Octra_core.Reward_close.save signatures));
    let before = run (S.get_batch_tree_hash store) in
    let result = run (Lwt.catch (fun () -> Lwt.map (fun _ -> false) (footer (backend store ledger) [] Z.zero))
      (function Failure reason -> Lwt.return (reason = "reward close time differs") | error -> Lwt.fail error)) in
    require "footer close check differs" result;
    require "footer close changed state" (run (S.get_batch_tree_hash store) = before && accounts ledger = saved);
    S.abort_epoch_batch store; L.abort_journal ledger |> ok))

let test_clock_batch excluded = Test_workspace.with_dir "clock-batch" (fun directory ->
  let store = run (S.open_store (Filename.concat directory "live")) in
  Fun.protect ~finally:(fun () -> run (S.close store)) (fun () ->
    let ledger = setup store in
    run (S.set_meta store Octra_core.Reward_epoch.epoch_key "10");
    run (S.set_meta store Octra_core.Reward_epoch.pool_key "0");
    if excluded then save_cut store (cut_proof 3) 360.;
    let backend store ledger = {(backend store ledger) with X.reward_policy = Some policy} in
    let close state nonce index through =
      let proof = T.sign_clock state ~key:(key index) ~now_ms:(z 1000000) ~through |> ok in
      transaction ~nonce index (Octra_core.Reward_close.encode {
        period = T.period_id state; through; signature = proof.bytes}) in
    let work = List.init 3 (fun index -> transaction index (message initial index)) in
    let votes = List.mapi (fun index through -> close initial (if index < 3 then 2 else 1) index through)
      [3; 2; 2; 4] in
    let env = {env with X.epoch_ts = 360.} in
    let txs = work @ votes in
    let execute view ledger = X.run ~backend:(backend view ledger) ~env ~txs ~process_tx:X.process_standard_tx in
    let before = run (S.state_hash store) in
    let preview = run (Octra_core.State_preview.with_state ~base_store:store ~base_ledger:ledger
      ~epoch_id:11 ~proposal_id:"clock-batch" execute) |> ok in
    require "batch preview changed store" (run (S.state_hash store) = before);
    let path = Filename.concat directory "replay" in
    run (S.create_compact_store store ~expected_commit:(run (S.get_commit_hash store) |> Option.get) ~target:path)
      |> ok |> ignore;
    let restored = run (S.open_store path) in
    let replay = Fun.protect ~finally:(fun () -> run (S.close restored)) (fun () ->
      run (execute restored (L.create restored)) |> ok) in
    let live = run (execute store ledger) |> ok in
    require "batch routes differ" (preview = replay && live = replay);
    let state = run (S.get_meta store W.meta_key) |> W.load context |> ok in
    require "batch cursor differs" (T.check_epoch state ~through:2 ~epoch_ts:360. = Error "reward clock cursor differs"
      && T.check_epoch state ~through:3 ~epoch_ts:360. = Ok ());
    let saved = run (S.get_meta store Octra_core.Reward_close.meta_key)
      |> Octra_core.Reward_close.load state |> ok in
    require "batch lost remaining votes" (List.length saved = if excluded then 1 else 2);
    require "excluded clock accepted" (List.length live.artifacts.rejected = if excluded then 1 else 0);
    let txs = [close state 3 0 4; close state 3 1 4; close state 3 2 4] in
    run (X.run ~backend:(backend store ledger) ~env:{env with epoch_id = 12} ~txs
      ~process_tx:X.process_standard_tx) |> ok |> ignore;
    let next = run (S.get_meta store P.money_key) |> Option.get |> R.decode policy |> ok in
    require "batch did not turn period" ((Option.get next.period).id = 1L);
    require "batch lost private supply" (Z.sub (Option.get (Octra_core.Reward_cycle.total next)) (L.get_total_supply ledger) = z 600000);
    require "batch changed cap" (Z.add (Option.get (Octra_core.Reward_cycle.total next)) next.remaining = Octra_core.Denomination.max_supply);
    let future = z (720 * (3 + List.length live.artifacts.confirmed)) in
    require "batch consumed future fees" (run (S.get_meta store Octra_core.Reward_epoch.pool_key) = Some (Z.to_string future)
      && (L.find ledger P.escrow).balance = future);
    require "batch kept prior votes" (run (S.get_meta store Octra_core.Reward_close.meta_key) = Some "[]")))

let fee_record_faults store ledger =
  let module Book = Octra_core.Reward_fee_book in
  let module Settle = Octra_core.Reward_fee_settle in
  let module Vote = Octra_core.Reward_close in
  let module Epoch = Octra_core.Reward_epoch in
  let votes = List.fold_left (fun votes i ->
    let proof = T.sign_clock initial ~key:(key i) ~now_ms:(z 362000) ~through:4 |> ok in
    Vote.note initial votes ~through:4 proof |> ok) [] [0; 1; 2] in
  let refuse name raw reason =
    run (S.begin_epoch_batch store);
    L.begin_journal ledger |> ok;
    run (S.set_meta store Vote.meta_key (Vote.save votes));
    run (S.set_meta store name raw);
    let before = run (S.get_batch_tree_hash store), accounts ledger in
    let result = run (Epoch.apply ~voting_set:validators ~context ~policy ~store ~ledger ~write:(S.set_meta store)
      ~epoch:11 ~epoch_ts:362. ~proposer:(address 3) ~paid:[]) in
    require ("fee record refusal differs: " ^ reason) (result = Error reason);
    require "refused fee close changed state" ((run (S.get_batch_tree_hash store), accounts ledger) = before);
    S.abort_epoch_batch store;
    L.abort_journal ledger |> ok in
  refuse "supply_retired" "1" "reward epoch requires supply migration";
  refuse Book.scope "[]" "reward fee history differs";
  refuse (Book.key Z.zero) (Book.words ["9"; "7"]) "reward fee history differs";
  refuse (Book.key Z.zero) (Book.words ["0"; "0"]) "reward fee history differs";
  refuse (Book.key (z 3)) (Book.words ["8"; "21"]) "reward fee history differs";
  let book owned funds = Book.words ["stake_rate"; T.identity clock; "4000000000000000";
    "0"; "0"; "0"; "0"; "0"; owned; funds] in
  refuse Settle.key (Book.words [T.identity clock; "0"; "0"; "0"; "0"; "0"; "0"; "0"]) "invalid fee accounts";
  refuse Settle.key (Book.words ["stake_rate"; T.identity clock; "10"; "0"; "0"; "0"; "0"; "0"; "0"; "0"])
    "reward fee history differs";
  let row opening rounding = Book.words ["stake_rate"; T.identity clock; "4000000000000000";
    "0"; opening; rounding; "0"; "0"; "0"; "0"] in
  refuse Settle.key (row "3999999999999997" "0") "reward fee history differs";
  refuse Settle.key (row "0" "1") "reward fee history differs";
  refuse Settle.key (book "0" "1") "fee funds exceed escrow";
  refuse Settle.key (book "1" "0") "fee claims differ from escrow";
  refuse (Settle.credit_key (address 2)) "9" "fee credits exceed attributed ticks"

let test_outage () =
  let module V = Octra_core.Reward_close in
  let money_keys = [P.money_key; P.shares_key; P.burn_key; W.meta_key; V.meta_key;
    Octra_core.Reward_epoch.pool_key; Octra_core.Reward_fee_settle.key; Octra_core.Reward_fee_book.scope;
    "total_supply"; "emission_remaining"]
    @ List.init 4 (fun i -> P.credit_key (address i)) in
  let trial fast = Test_workspace.with_dir "reward-outage" (fun dir ->
    let store = run (S.open_store (Filename.concat dir "store")) in
    Fun.protect ~finally:(fun () -> run (S.close store)) (fun () ->
      let ledger = setup store in
      L.debit_amount_only ledger (address 3) (z 22) |> ok;
      L.add_account ledger P.escrow (z 22) |> ok;
      run (L.flush_dirty_lwt ledger);
      run (S.set_meta store Octra_core.Reward_epoch.pool_key "22");
      let book = List.fold_left (fun book (epoch_ts, amount) ->
        let slot = T.fee_slot clock ~epoch_ts |> ok in
        run (Octra_core.Reward_fee_book.fund (S.set_meta store) book slot (z amount)))
        None [30., 7; 250., 11; 430., 3; 490., 1] in
      run (Octra_core.Reward_fee_book.save (S.set_meta store) clock book);
      run (S.set_meta store Octra_core.Reward_epoch.epoch_key "10");
      if fast then fee_record_faults store ledger;
      let step epoch_id txs =
        let backend = {(backend store ledger) with X.reward_policy = Some policy} in
        let env = {env with X.epoch_ts = 1080.; epoch_id} in
        run (X.run ~backend ~env ~txs ~process_tx:X.process_standard_tx) |> ok in
      let work = List.init 3 (fun i -> transaction i (message initial i)) in
      let txs = List.mapi (fun i cut ->
        let through = if fast then cut else 4 in
        let now_ms = z (through * 60000 + 122000) in
        let raw = V.prepare ~state:initial ~votes:[] ~key:(key i) ~address:(address i) ~now_ms |> ok |> Option.get in
        let vote = V.decode (Some raw) |> ok in
        require "sender resume cursor differs" (vote.through = through);
        let tx = transaction ~nonce:(if i < 3 then 2 else 1) i raw in
        require "resume transaction route differs" (Result.is_ok (Octra_core.Tx_payload.admit ~timed:true tx)
          && Result.is_error (Octra_core.Tx_payload.admit tx));
        if through > 4 then begin
          require "outage tag ignored" (Result.is_error (V.pending ~state:initial ~votes:[]
            {tx with Tx.message = Some (V.encode vote)}));
          require "outage accepted before epoch cutoff" (Result.is_error (V.check ~epoch_ts:360.
            ~state:initial ~votes:[] tx))
        end;
        tx) [4; 12; 12; 16] in
      let result = step 11 (work @ txs) in
      require "outage rejected signed work or clock" (List.length result.artifacts.confirmed = 7
        && result.artifacts.rejected = []);
      let time () = run (S.get_meta store W.meta_key) |> W.load context |> ok in
      require "outage trusted a minority horizon" (T.period_id (time ()) = (if fast then 3L else 1L));
      require "outage kept votes from earlier opening" (run (S.get_meta store V.meta_key) = Some "[]");
      let fee_credit i = run (S.get_meta store (Octra_core.Reward_fee_settle.credit_key (address i))) in
      require "outage did not preserve funded fractions" (List.for_all (fun i -> fee_credit i = Some "3000000000000000") [0; 1; 2]
        && fee_credit 3 = None);
      if not fast then for i = 1 to 2 do
        let state = time () in
        let votes = List.fold_left (fun acc index ->
          let proof = T.sign_clock state ~key:(key index) ~now_ms:(z 1082000) ~through:4 |> ok in
          V.note state acc ~through:4 proof |> ok) [] [0; 1; 2] in
        run (S.set_meta store V.meta_key (V.save votes));
        ignore (step (11 + i) [])
      done;
      let total = run (S.get_meta store "total_supply") |> Option.get |> Z.of_string in
      let raw = run (S.get_meta store Octra_core.Reward_fee_settle.key) |> Option.get in
      require "skipped funded windows differ" (Octra_core.Reward_fee_book.parse raw
        = ["stake_rate"; T.identity clock; "4000000000000000"; "12"; "0"; "0"; "67000000000000000";
          "0"; "9000000000000000"; "3"]);
      require "outage changed private principal" (Z.sub total (L.get_total_supply ledger) = z 600000);
      accounts ledger, List.map (fun k -> run (S.get_meta store k)) money_keys)) in
  require "outage differs from individual empty periods" (trial true = trial false)

let reward_block ?stamp store ledger epoch_id prev_state_root txs =
  let open Lwt.Syntax in
  let module Profile = Octra_core.Reward_profile in
  let* raw = S.get_meta store Profile.key in
  let profile = Profile.select ~active:true ~chain_id:chain raw |> ok |> Option.get in
  let backend = {(backend store ledger) with X.reward_ready = Some profile.context;
    reward_policy = Some profile.policy; voting_set = Some (epoch_id, profile.context.validators)} in
  let epoch_ts = Option.value ~default:(float_of_int (349 + epoch_id)) stamp in
  let env = {env with X.epoch_id; epoch_ts; prev_state_root} in
  X.run ~backend ~env ~txs ~process_tx:X.process_standard_tx

let reward_step ?stamp store ledger epoch_id parent txs = run (reward_block ?stamp store ledger epoch_id parent txs)

let settle_stored dir parent wire =
  let tx = Yojson.Safe.from_string wire |> Tx.of_network_yojson |> ok in
  let store = run (S.open_store dir) in
  Fun.protect ~finally:(fun () -> run (S.close store)) (fun () ->
    require "reopened reward parent differs" (run (S.state_hash store) = parent);
    let result = reward_step store (L.create store) 12 parent [tx] |> ok in
    require "reopened reward transaction refused"
      (List.length result.artifacts.confirmed = 1 && result.artifacts.rejected = []))

let test_zero_rates () =
  let module Vote = Octra_core.Reward_close in
  let module Epoch = Octra_core.Reward_epoch in
  let trial (stake, capacity) = Test_workspace.with_dir "zero-rates" (fun directory ->
    let with_store name f =
      let store = run (S.open_store (Filename.concat directory name)) in
      Fun.protect ~finally:(fun () -> run (S.close store)) (fun () -> f store) in
    let policy = R.timed_policy ~clock ~scale:(z 10) ~year_seconds:(z 240)
      ~stake_rate:(z stake, Z.one) ~capacity_rate:(z capacity, Z.one) |> ok in
    let opening = start_money policy in
    let time = start_time opening in
    let seed store =
      let ledger = setup ~opening store in
      run (S.set_meta store Epoch.epoch_key "10");
      run (S.set_meta store Epoch.pool_key "0");
      ledger in
    let work = List.init 3 (fun i -> transaction i (message time i)) in
    let vote i =
      let raw = Vote.prepare ~state:time ~votes:[] ~key:(key i)
        ~address:(address i) ~now_ms:(z 362000) |> ok |> Option.get in
      transaction ~nonce:2 i raw in
    let execute store ledger epoch_id parent txs =
      let result = reward_step store ledger epoch_id parent txs |> ok in
      require "zero rate refused signed work" (List.length result.artifacts.confirmed = List.length txs
        && result.artifacts.rejected = []) in
    let paid store ledger =
      let next = run (S.get_meta store P.money_key) |> Option.get |> R.decode policy |> ok in
      let period = Option.get next.period in
      require "zero rate issued quota" ((Option.get opening.period).quota = Z.zero && period.quota = Z.zero);
      require "zero rate period did not turn" (period.id = 1L && period.closed = 0 && next.credit = Z.zero);
      List.iter (fun i -> require "zero rate paid future fees"
        ((L.find ledger (address i)).balance = z 1998000)) [0; 1; 2];
      require "zero rate proposer fee differs" ((L.find ledger (address 3)).balance = z 2000480);
      require "zero rate lost future fees" ((L.find ledger P.escrow).balance = z 4320
        && run (S.get_meta store Octra_core.Reward_epoch.pool_key) = Some "4320");
      require "zero rate supply differs" ((Option.get (Octra_core.Reward_cycle.total next)) = Z.sub supply (z 1200) && next.remaining = Z.add reserve (z 1200)
        && Z.sub (Option.get (Octra_core.Reward_cycle.total next)) (L.get_total_supply ledger) = z 600000) in
    with_store "single" (fun store ->
      let ledger = seed store in
      execute store ledger 11 root (work @ List.init 3 vote);
      paid store ledger);
    let first store =
      let ledger = seed store in
      execute store ledger 11 root (work @ [vote 0; vote 1]);
      ledger in
    let pending store ledger =
      let saved = run (S.get_meta store W.meta_key) |> W.load context |> ok in
      let votes = run (S.get_meta store Vote.meta_key) |> Vote.load saved |> ok in
      let senders = List.map (fun (v : T.clock_vote) -> v.signature.signer, v.through) votes in
      require "zero rate pending votes differ" (T.period_id saved = 0L
        && senders = List.sort compare [address 0, 4; address 1, 4]
        && Vote.target ~validators votes = None);
      require "zero rate pending fees differ" (run (S.get_meta store Epoch.pool_key) = Some "3600"
        && (L.find ledger P.escrow).balance = z 3600);
      run (S.state_hash store) in
    let finish store ledger parent =
      execute store ledger 12 parent [vote 2];
      paid store ledger;
      require "zero rate close votes retained" (run (S.get_meta store Vote.meta_key) = Some "[]");
      run (S.state_hash store), accounts ledger in
    let parent, expected = with_store "continuous" (fun store ->
      let ledger = first store in
      let parent = pending store ledger in
      parent, finish store ledger parent) in
    with_store "cold" (fun store ->
      let ledger = first store in
      require "reward process seed differs" (pending store ledger = parent));
    let image = Unix.realpath Sys.executable_name in
    let wire = Tx.to_yojson (vote 2) |> Yojson.Safe.to_string in
    let args = [|image; "--settle"; Filename.concat directory "cold"; parent; wire|] in
    require "reward process did not settle" (run (Lwt_process.exec (image, args)) = Unix.WEXITED 0);
    with_store "cold" (fun store ->
      let ledger = L.create store in
      require "reward process state differs" ((run (S.state_hash store), accounts ledger) = expected);
      paid store ledger);
    if stake = 0 && capacity = 0 then begin
      let marked store ledger =
        let state = run (S.get_meta store W.meta_key) |> W.load context |> ok in
        let head = T.{height = 12L; root = X.normalize_ready_state_root (fst expected)} in
        let txs = List.map (fun i ->
          let raw = W.prepare ~state ~key:(key i) ~address:(address i) ~now_ms:(z 390000) ~head |> ok |> Option.get in
          transaction ~nonce:((L.find ledger (address i)).nonce + 1) ~units:(if i = 3 then 1002 else 1000) i raw)
          [1; 2; 3] in
        let result = reward_step ~stamp:390. store ledger 13 (fst expected) txs |> ok in
        require "funded window marks refused" (List.map fst result.artifacts.confirmed = txs);
        let seal i =
          let proof = T.sign_clock state ~key:(key i) ~now_ms:(z 602000) ~through:4 |> ok in
          let raw = Vote.encode {period = 1L; through = 4; signature = proof.bytes} in
          transaction ~nonce:((L.find ledger (address i)).nonce + 1) i raw in
        run (S.state_hash store), List.map seal [1; 2; 3] in
      let settle store ledger parent txs =
        let open Lwt.Syntax in
        let balances = List.init 4 (fun i -> (L.find ledger (address i)).balance) in
        let* result = reward_block ~stamp:602. store ledger 14 parent txs in
        let result = ok result in
        require "funded close votes refused" (List.map fst result.artifacts.confirmed = txs);
        let* () = Lwt_list.iteri_s (fun i before ->
          let change = (if i = 0 then 0 else 1620 - 1000) + if i = 3 then 240 else 0 in
          require "funded window recipient differs" ((L.find ledger (address i)).balance = Z.add before (z change));
          let+ raw = S.get_meta store (Octra_core.Reward_fee_settle.credit_key (address i)) in
          require "funded window credit differs" (raw = if i = 0 then None else Some "1000000000000000")) balances in
        let* pool = S.get_meta store Epoch.pool_key in
        require "funded close escrow differs" ((L.find ledger P.escrow).balance = z 2161 && pool = Some "2160");
        let* old = S.get_meta store (Octra_core.Reward_fee_book.key Z.zero) in
        let* next = S.get_meta store (Octra_core.Reward_fee_book.key Z.one) in
        require "consumed fee receipt retained" (old = None);
        require "next fee receipt differs" (Option.map Octra_core.Reward_fee_book.parse next = Some ["10"; "8641"]);
        let* raw = S.get_meta store Octra_core.Reward_fee_settle.key in
        require "funded loss or rounding differs" (Octra_core.Reward_fee_book.parse (Option.get raw)
          = ["stake_rate"; T.identity clock; "4000000000000000"; "8"; "0"; "0"; "6481000000000000000";
            "0"; "3000000000000000"; "1"]);
        let+ root = S.state_hash store in Ok (root, accounts ledger) in
      let parent, txs, result = with_store "continuous" (fun store ->
        let ledger = L.create store in
        let parent, txs = marked store ledger in
        let preview = run (Octra_core.State_preview.with_state ~base_store:store ~base_ledger:ledger
          ~epoch_id:14 ~proposal_id:"fee-receipt" (fun view accounts -> settle view accounts parent txs)) |> ok in
        let live = run (settle store ledger parent txs) |> ok in
        require "funded fee preview differs" (live = preview);
        parent, txs, live) in
      with_store "cold" (fun store ->
        require "reopened fee marks differ" (marked store (L.create store) = (parent, txs)));
      let wire = Yojson.Safe.to_string (`List (List.map Tx.to_yojson txs)) in
      let args = [|image; "--fee-close"; Filename.concat directory "cold"; parent; wire|] in
      require "fee close process refused" (run (Lwt_process.exec (image, args)) = Unix.WEXITED 0);
      with_store "cold" (fun store ->
        require "fee close process payout differs" ((run (S.state_hash store), accounts (L.create store)) = result))
    end;
    with_store "restart" (fun store ->
      let ledger = first store in
      require "zero rate first root differs" (pending store ledger = parent));
    with_store "restart" (fun store ->
      let ledger = L.create store in
      require "zero rate reopened root differs" (pending store ledger = parent);
      require "zero rate reopened payout differs" (finish store ledger parent = expected));
    with_store "restart" (fun store ->
      let ledger = L.create store in
      let state () = run (S.state_hash store), accounts ledger in
      require "zero rate settled state differs" (state () = expected);
      let duplicate = reward_step store ledger 12 parent [] in
      require "zero rate repeated epoch refusal differs"
        (duplicate = Error (Printexc.to_string (Failure "reward epoch cursor differs")));
      require "zero rate refusal changed state" (state () = expected);
      execute store ledger 13 (fst expected) [];
      paid store ledger;
      require "zero rate epoch cursor differs" (run (S.get_meta store Epoch.epoch_key) = Some "13"))) in
  List.iter trial [0, 0; 0, 1; 1, 0]

let test_clock_votes () =
  require "clock signed early"
    (Result.is_error (T.sign_clock initial ~key:(key 0) ~now_ms:(z 181999) ~through:1));
  let votes = List.init 3 opening_vote in
  require "close without quorum" (Result.is_error (T.close_clocks initial ~through:1
    ~reward_hash:(R.commitment money) [List.hd votes]));
  require "close duplicate quorum" (Result.is_error (T.close_clocks initial ~through:1
    ~reward_hash:(R.commitment money) (List.init 3 (fun _ -> List.hd votes))));
  let time = List.fold_left (fun time index ->
    let proof = T.sign_work time ~key:(key index) ~now_ms:(z 30000) ~window:0
      ~head:{height = 10L; root} |> ok in
    T.note time ~window:0 ~head:{height = 10L; root} proof |> ok) initial [0; 1; 2] in
  let changed = R.burn money (z 123) |> ok in
  let _, progress = T.close_clocks time ~through:1 ~reward_hash:(R.commitment changed) votes |> ok in
  require "clock certificate lost work" (progress.eligible = 1);
  require "clock certificate used old money" (progress.reward_hash = R.commitment changed);
  let altered = T.create clock ~period:0L ~first:0 ~opening:(String.make 64 'd') ~validators |> ok in
  require "clock certificate reused opening"
    (Result.is_error (T.close_clocks altered ~through:1 ~reward_hash:(R.commitment money) votes));
  let broken = {(List.hd votes).signature with T.bytes = String.make 64 'x'} in
  require "bad clock signature accepted" (Result.is_error (T.check_clock initial ~through:1 broken))

let bond_policy =
  let module V = Octra_core.Validator_policy in
  V.Bonded {activation_epoch = 1; parameters;
    snapshot_interval = V.snapshot_interval; evidence_epochs = V.evidence_epochs; exit_wait = V.exit_wait;
    exit_window = V.exit_window}

let evidence_backend ?(chain = chain) store ledger =
  let module Profile = Octra_core.Reward_profile in
  let profile = L.run_s (S.get_meta store Profile.key)
    |> Profile.select ~active:true ~chain_id:chain |> ok in
  X.with_reward_profile {(backend ~chain ~enabled:false store ledger) with validator_policy = bond_policy} profile

let block_fees ?(charge_rejected = false) backend env txs =
  let module N = Octra_node_runtime in
  let module Shared = N.Consensus_epoch_apply_shared in
  let paid = ref [] and total = ref Z.zero in
  let confirmed = ref [] and rejected = ref [] in
  let prior = Octra_core.Rule_graph.Prior in
  let runtime = Shared.{consensus_mode = true; current_epoch = (fun () -> env.X.epoch_id);
    log_shared = (fun ~tx_count:_ -> ()); short = Fun.id; fatal = failwith;
    exit = (fun () -> failwith "unexpected sender exit");
    backend = (fun () -> backend); env = (fun () -> env);
    max_fhe_per_epoch = 0; max_stealth_per_epoch = 0;
    process_sender = (fun _ -> failwith "evidence bypassed consensus");
    confirm_tx = (fun item ~fee ->
      confirmed := item :: !confirmed;
      N.Consensus_epoch_apply_sender.charge ~total ~paid fee);
    reject_tx = (fun item ~fee tag reason ->
      rejected := (item, tag, reason) :: !rejected;
      Option.iter (fun n ->
        if charge_rejected then N.Consensus_epoch_apply_sender.charge ~total ~paid n
        else failwith "repeat evidence charged a fee") fee);
    notify_confirmed = (fun _ _ -> ()); notify_rejected = (fun _ _ -> ());
    program_trust = Octra_vm.Program_trust.empty; circle_mode = prior;
    wasm_compute_mode = prior; object_cost = false; owner_migration_mode = prior;
    cipher_mode = prior; proof_mode = prior; math = false;
    private_field_policy = Octra_core.Private_ledger.Unique_fields;
    legacy_replay = (fun ~epoch:_ ~address:_ ~cipher:_ -> failwith "unexpected cipher read");
    private_result_policy = (fun _ -> Octra_core.Private_result_policy.Recoverable);
    advance_validator_set = (fun () -> X.advance_validator_set ~backend ~env)} in
  let open Lwt.Syntax in
  let+ () = Shared.run_runtime runtime txs in
  !confirmed, !rejected, !paid, !total

let consensus_fees ?charge_rejected backend env txs = run (block_fees ?charge_rejected backend env txs)

let evidence_fees backend env tx repeat =
  let confirmed, rejected, paid, total = consensus_fees backend env [tx; repeat] in
  require "report fee differs" (confirmed = [tx] && paid = [z 1000] && total = z 1000);
  require "evidence counted twice"
    (rejected = [repeat, "validator_evidence_rejected", "validator bond not found"]);
  paid, total

let settle_evidence dir parent through wire =
  let tx = Yojson.Safe.from_string wire |> Tx.of_network_yojson |> ok in
  let store = run (S.open_store dir) in
  Fun.protect ~finally:(fun () -> run (S.close store)) (fun () ->
    require "evidence parent differs" (run (S.state_hash store) = parent);
    let env = {env with X.prev_state_root = parent; epoch_ts = float_of_int (through * 60 + 120);
      proposer_addr = address (if through = 4 then 3 else 0)} in
    let result = run (X.run ~backend:(evidence_backend store (L.create store)) ~env
      ~txs:[tx] ~process_tx:X.process_standard_tx) |> ok in
    require "reopened evidence refused" (List.map fst result.artifacts.confirmed = [tx]
      && result.artifacts.rejected = []))

let cut_block store ledger epoch_id epoch_ts txs =
  let open Lwt.Syntax in
  let* parent = S.state_hash store in
  let env = {env with X.epoch_id; epoch_ts; prev_state_root = parent} in
  let+ result = X.run ~backend:(evidence_backend store ledger) ~env ~txs ~process_tx:X.process_standard_tx in
  let result = ok result in
  let hashes rows = List.map Tx.hash rows |> List.sort String.compare in
  require "penalty ordering refused transaction" (hashes (List.map fst result.artifacts.confirmed) = hashes txs
    && result.artifacts.rejected = [])

let apply_close ?reward backend (env : X.env) txs =
  let open Lwt.Syntax in
  let store = backend.X.store and ledger = backend.ledger in
  let* () = S.begin_epoch_batch store in
  L.begin_journal ledger |> ok;
  let* backend = X.prepare_reward_period ~backend ~env in
  let* () = X.prepare_validator_penalties ~backend ~env in
  let ordered = Tx.consensus_order txs in
  let* confirmed, rejected, paid, total = block_fees backend env ordered in
  require "issue close votes refused" (List.rev confirmed = ordered && rejected = []);
  let* result = footer ?reward ~execution:env ~epoch:env.epoch_id ~epoch_ts:env.epoch_ts
    ~proposer:env.proposer_addr backend paid total in
  let* () = L.flush_dirty_lwt ledger in
  let+ () = S.commit_epoch_batch store "issue close" in
  L.commit_journal ledger |> ok;
  result, List.rev (List.combine confirmed paid)

let commit_close ?record backend env txs =
  let result, rows = run (apply_close backend env txs) in
  Option.iter (fun save -> save rows) record;
  result

let live_close store ledger epoch_id epoch_ts txs =
  let env = {env with X.epoch_id; epoch_ts; prev_state_root = run (S.state_hash store)} in
  commit_close (evidence_backend store ledger) env txs

let check_issue_cash store ledger time =
  let amount = run (S.get_meta store Octra_core.Reward_epoch.pool_key) |> Option.get |> Z.of_string in
  let signatures = List.map (fun i ->
    let signature = T.sign_clock time ~key:(key i) ~now_ms:(z 242000) ~through:2 |> ok in
    T.{through = 2; signature}) [1; 2; 3] in
  let before = run (S.state_hash store), accounts ledger in
  List.iter (fun change ->
    run (S.begin_epoch_batch store);
    L.begin_journal ledger |> ok;
    if change <> 0 then begin
      let src, dst = if change < 0 then P.escrow, address 3 else address 3, P.escrow in
      L.debit_amount_only ledger src Z.one |> ok;
      L.credit ledger dst Z.one |> ok
    end;
    run (Octra_core.Reward_assignment.note store ~ledger ~write:(S.set_meta store) ~clock ~epoch:13 ~epoch_ts:242. validators);
    let batch = run (S.get_batch_tree_hash store), accounts ledger in
    let result = run (P.apply_clock ~epoch:13 ~epoch_ts:242. ~fee_pool:amount
      ~context ~policy ~store ~ledger ~write:(S.set_meta store) ~through:2 ~signatures) in
    if change <> 0 then begin
      require "unexplained issue balance accepted" (result = Error "issuance credit differs from escrow");
      require "refused issue close changed state" ((run (S.get_batch_tree_hash store), accounts ledger) = batch)
    end else ignore (ok result);
    S.abort_epoch_batch store;
    L.abort_journal ledger |> ok;
    require "issue cash probe changed parent" ((run (S.state_hash store), accounts ledger) = before)) [0; -1; 1]

let replay_claims dir parent wire =
  let store = run (S.open_store dir) in
  Fun.protect ~finally:(fun () -> run (S.close store)) (fun () ->
    require "issue close parent differs" (run (S.state_hash store) = parent);
    let ledger = L.create store in
    Yojson.Safe.from_string wire |> Yojson.Safe.Util.to_list |> List.iter (function
      | `List [`Int epoch; `Float stamp; `List rows] ->
        run (cut_block store ledger epoch stamp (List.map (fun raw -> Tx.of_network_yojson raw |> ok) rows))
      | _ -> failwith "invalid issue test block"))

let test_escrow_deposits () =
  let trial deposited held = Test_workspace.with_dir "escrow-deposits" (fun dir ->
    let store = run (S.open_store (Filename.concat dir "live")) in
    Fun.protect ~finally:(fun () -> run (S.close store)) (fun () ->
      let ledger = setup store in
      let meta name = run (S.get_meta store name) in
      run (S.set_meta store Octra_core.Reward_epoch.epoch_key "10");
      run (S.set_meta store Octra_core.Reward_epoch.pool_key "0");
      let cash = z (held + if deposited then 1 else 0) in
      if Z.sign cash > 0 then begin
        L.debit_amount_only ledger (address 0) cash |> ok;
        L.add_account ledger P.escrow cash |> ok;
        run (L.flush_dirty_lwt ledger);
        if deposited then run (S.set_meta store P.surplus_key "1");
        if held > 0 then run (S.set_meta store "reward_held_fees" (string_of_int held))
      end;
      let parent = run (S.state_hash store) and cold = Filename.concat dir "replay" in
      let expected_commit = Option.get (run (S.get_commit_hash store)) in
      run (S.create_compact_store store ~expected_commit ~target:cold) |> ok |> ignore;
      let payment = transaction ~amount:(z 7) ~target:1 ~op_type:Tx.Standard 0 "" in
      let payment = if not deposited then payment else Octra_core.Tx_signature.sign
        (Octra_core.Tx_signature.Network chain) {payment with to_ = P.escrow} (Base64.encode_exn (E.priv_to_octets (key 0))) in
      let close i = transaction i (Octra_core.Reward_close.encode
        {period = 0L; through = 1; signature = (opening_vote i).signature.bytes}) in
      let blocks = [11, 35., [payment]; 12, 182., List.map close [1; 2; 3]] in
      let sample store ledger =
        let open Lwt.Syntax in
        let+ root = S.state_hash store in root, accounts ledger, (L.find ledger P.escrow).balance in
      let receipt = List.map (fun (height, stamp, txs) ->
        let preview = run (Octra_core.State_preview.with_state ~base_store:store ~base_ledger:ledger
          ~epoch_id:height ~proposal_id:"escrow-deposits" (fun view local ->
            let open Lwt.Syntax in
            let* () = cut_block view local height stamp txs in
            let+ saved = sample view local in Ok saved)) |> ok in
        let live = live_close store ledger height stamp txs in
        require "deposit preview differs" (run (sample store ledger) = preview);
        require "deposit accounting differs" (meta P.surplus_key = (if deposited then Some "8" else None));
        require "held fees changed at payout"
          (meta "reward_held_fees" = (if held = 0 then None else Some (string_of_int held)));
        require "deposit changed encrypted supply"
          (Z.sub (Z.of_string (Option.get (meta "total_supply"))) (L.get_total_supply ledger) = z 600000);
        if height = 11 then require "deposit counted as fees" (meta Octra_core.Reward_epoch.pool_key = Some "720"
          && (L.find ledger P.escrow).balance = z (held + if deposited then 728 else 720)
          && live.plan.base_reward = Z.zero && live.plan.fees_burned = z 200);
        live.plan, live.reward_recipients) blocks in
      let wire = List.map (fun (height, stamp, txs) ->
        `List [`Int height; `Float stamp; `List (List.map Tx.to_yojson txs)]) blocks in
      let image = Unix.realpath Sys.executable_name in
      let args = [|image; "--issue-close"; cold; parent; Yojson.Safe.to_string (`List wire)|] in
      require "deposit replay refused" (run (Lwt_process.exec (image, args)) = Unix.WEXITED 0);
      let copy = run (S.open_store cold) in
      Fun.protect ~finally:(fun () -> run (S.close copy)) (fun () ->
        require "deposit replay differs" (run (sample copy (L.create copy)) = run (sample store ledger)));
      let final_cash = (L.find ledger P.escrow).balance in
      if deposited then begin
        run (S.begin_epoch_batch store);
        let before = run (S.get_batch_tree_hash store), accounts ledger in
        let transfer src dst result () =
          L.debit_amount_only ledger src Z.one |> ok;
          L.credit ledger dst Z.one |> ok;
          Lwt.return result in
        let apply = P.with_deposit ~timed:true ~store ~ledger in
        let ignored = run (apply (transfer (address 2) P.escrow (Error "not committed"))) in
        require "refused posting counted as deposit" (ignored = Error "not committed" && meta P.surplus_key = Some "8");
        let refused = match run (apply (transfer P.escrow (address 2) (Ok ()))) with
          | exception Failure reason -> reason = "reward deposits decreased during transaction"
          | _ -> false in
        require "transaction spent reward deposits" (refused && meta P.surplus_key = Some "8"
          && (run (S.get_batch_tree_hash store), accounts ledger) = before);
        S.abort_epoch_batch store;
        L.debit_amount_only ledger P.escrow Z.one |> ok;
        L.credit ledger (address 2) Z.one |> ok;
        let before = run (sample store ledger) in
        let result = run (X.run ~backend:(evidence_backend store ledger)
          ~env:{env with epoch_id = 13; epoch_ts = 183.} ~txs:[] ~process_tx:X.process_standard_tx) in
        require "deposit hid missing funds"
          (result = Error (Printexc.to_string (Failure "reward escrow balance differs")));
        require "failed escrow check changed state" (run (sample store ledger) = before)
      end;
      final_cash, (receipt, meta P.money_key, meta P.burn_key, meta P.shares_key))) in
  let cash, rewards = trial false 0 in
  List.iter (fun (deposited, held) ->
    let final, actual = trial deposited held in
    require "protected funds altered reward distribution" (actual = rewards);
    require "protected funds spent at payout" (final = Z.add cash (z (held + if deposited then 8 else 0))))
    [true, 0; false, 13; true, 13]

let test_issue_dust ?(extra = 0) scale = Test_workspace.with_dir "issue-dust" (fun dir ->
  let store = run (S.open_store (Filename.concat dir "store")) in
  Fun.protect ~finally:(fun () -> run (S.close store)) (fun () ->
    let policy = R.timed_policy ~clock ~scale ~year_seconds:(z 240)
      ~stake_rate:(Z.one, z 3) ~capacity_rate:(Z.one, Z.one) |> ok in
    let weights = [100000; 100000; 100000; 100000 + extra] in
    let roster = List.map2 (fun member w -> member, z w) validators.validators weights
      |> Octra_consensus.C_types.make_weighted_validator_set |> ok in
    let opening = R.create policy ~supply ~remaining:reserve ~credit:Z.zero |> ok
      |> fun money -> R.start_period money ~id:0L ~stake:roster.total_weight |> ok in
    let ledger = setup ~opening ~backing:(roster, funded weights) store in
    let context = {context with validators = roster} in
    let meta name = run (S.get_meta store name) |> Option.get in
    let state () = W.load context (Some (meta W.meta_key)) |> ok in
    List.iter (fun (name, raw) -> run (S.set_meta store name raw))
      [Octra_core.Reward_epoch.epoch_key, "10"; Octra_core.Reward_epoch.pool_key, "0"];
    let work epoch now =
      let head = T.{height = Int64.of_int (epoch - 1); root = X.normalize_ready_state_root (run (S.state_hash store))} in
      let state = state () in
      let work i = W.prepare ~state ~key:(key i) ~address:(address i) ~now_ms:(z now) ~head
        |> ok |> Option.get |> transaction ~nonce:((L.find ledger (address i)).nonce + 1) i in
      List.init 4 work in
    for slot = 0 to 3 do
      let epoch = 11 + slot and now = 60000 * slot + 30000 in
      run (cut_block store ledger epoch (float_of_int (now / 1000)) (work epoch now))
    done;
    let before = Z.of_string (meta "total_supply") in
    let closes ms = let time = state () in List.init 3 (fun i ->
      let signature = T.sign_clock time ~key:(key i) ~now_ms:(z ms) ~through:4 |> ok in
      transaction ~nonce:((L.find ledger (address i)).nonce + 1) i (Octra_core.Reward_close.encode
        {period = T.period_id time; through = 4; signature = signature.bytes})) in
    let leader = address 3 in
    let balance = (L.find ledger leader).balance in
    let paid = live_close store ledger 15 362. (closes 362000) in
    let gain = Z.sub (L.find ledger leader).balance balance in
    let row = List.find (fun row -> row.Octra_core.Epochlog.reward_addr = leader) paid.reward_recipients in
    require "combined proposer receipt differs" (paid.plan.proposer_total = z 240 && Z.gt gain (z 240)
      && row.reward_role = "proposer_validator" && row.reward_amount = Z.to_string gain);
    require "full work issuance differs"
      (paid.plan.base_reward = Z.div roster.total_weight (z 3) && paid.plan.fees_burned = z 600);
    let after = Z.of_string (meta "total_supply") in
    let lost = Z.sub (Z.add before (Z.sub paid.plan.base_reward paid.plan.fees_burned)) after in
    require "funded rounding burned a whole unit" (Z.equal lost Z.zero);
    let burn = meta P.burn_key in
    require "full work rounding recorded for burn" (burn = "0");
    if extra <> 0 then begin
      let carry () =
        let money = R.decode policy (meta P.money_key) |> ok in
        Shares.decode money ~validators:roster (meta P.shares_key) |> ok |> Shares.opening_carry in
      require "funded issuance carry differs" (carry () = z 1316704);
      let parent = run (S.state_hash store) and cold = Filename.concat dir "replay" in
      let commit = run (S.get_commit_hash store) |> Option.get in
      run (S.create_compact_store store ~expected_commit:commit ~target:cold) |> ok |> ignore;
      let steps = List.map (fun (epoch, ms) ->
        let txs = work epoch ms and stamp = float_of_int ms /. 1000. in
        run (cut_block store ledger epoch stamp txs);
        epoch, stamp, txs) [16, 395000; 17, 455000] in
      let close = closes 602000 in
      let snapshot store ledger = run (S.state_hash store), accounts ledger in
      let preview = run (Octra_core.State_preview.with_state ~base_store:store ~base_ledger:ledger
        ~epoch_id:18 ~proposal_id:"issue-carry" (fun view ledger ->
          let open Lwt.Syntax in
          let* () = cut_block view ledger 18 602. close in
          let+ root = S.state_hash view in Ok (root, accounts ledger))) |> ok in
      ignore (live_close store ledger 18 602. close);
      require "issuance carry preview differs" (snapshot store ledger = preview);
      let rows = List.map (fun (epoch, stamp, txs) ->
        `List [`Int epoch; `Float stamp; `List (List.map Tx.to_yojson txs)]) (steps @ [18, 602., close]) in
      let image = Unix.realpath Sys.executable_name in
      let args = [|image; "--issue-close"; cold; parent; Yojson.Safe.to_string (`List rows)|] in
      require "issuance carry replay refused" (run (Lwt_process.exec (image, args)) = Unix.WEXITED 0);
      let copy = run (S.open_store cold) in
      Fun.protect ~finally:(fun () -> run (S.close copy)) (fun () ->
        require "issuance carry replay differs" (snapshot copy (L.create copy) = preview));
      let earned = Z.mul (z 100000) (Z.of_string "19999990000174994") in
      require "funded issuance not earned" (meta (P.credit_key (address 0)) = Z.to_string (Z.erem earned (Shares.precision policy))
        && carry () = z 1175042 && meta P.burn_key = "0")
    end))

let test_cut_order () =
  let trial stamp early = Test_workspace.with_dir "cut-order" (fun dir ->
    let store = run (S.open_store (Filename.concat dir "store")) in
    Fun.protect ~finally:(fun () -> run (S.close store)) (fun () ->
      let ledger = setup store in
      L.debit_amount_only ledger (address 3) (z 5000) |> ok;
      L.add_account_with_pubkey ledger (address 4) (z 5000) (Base64.encode_exn (public 4)) |> ok;
      run (L.flush_dirty_lwt ledger);
      run (S.set_meta store Octra_core.Reward_epoch.epoch_key "10");
      run (S.set_meta store Octra_core.Reward_epoch.pool_key "0");
      let parent () = run (S.state_hash store) in
      let step epoch stamp txs = run (cut_block store ledger epoch stamp txs) in
      let head = T.{height = 10L; root = X.normalize_ready_state_root (parent ())} in
      let work i = W.prepare ~state:initial ~key:(key i) ~address:(address i) ~now_ms:(z 30000) ~head
        |> ok |> Option.get |> transaction ~units:(if i = 1 then 1002 else 1000) i in
      let votes through =
        let state = run (S.get_meta store W.meta_key) |> W.load context |> ok in
        let period = T.period_id state in
        let now_ms = z ((Int64.to_int period * 4 + through) * 60000 + 122000) in
        List.map (fun i ->
          let proof = T.sign_clock state ~key:(key i) ~now_ms ~through |> ok in
          let nonce = (L.find ledger (address i)).nonce + 1 in
          transaction ~nonce i (Octra_core.Reward_close.encode {period; through; signature = proof.bytes}))
          [1; 2; 3] in
      step 11 35. (List.init 3 work);
      let first = live_close store ledger 12 (min 182. stamp) (if early then votes 1 else []) in
      require "issuance transferred before period close" ((L.find ledger (address 0)).balance = z 1999000);
      let at_close = parent () in
      let cold = Filename.concat dir "cold" in
      if early then begin
        require "pending issuance reported as payment" (first.plan.base_reward = z 100000
          && first.plan.total_reward = z 240 && List.map (fun row -> row.Octra_core.Epochlog.reward_addr)
            first.reward_recipients = [address 3]);
        require "partial issue claim differs" (run (S.get_meta store (P.credit_key (address 0)))
          = Some (Z.to_string (Z.mul (z 25000) (Shares.precision policy))));
        require "partial issue escrow differs" ((L.find ledger P.escrow).balance = z 103781);
        check_issue_cash store ledger (run (S.get_meta store W.meta_key) |> W.load context |> ok);
        let commit = run (S.get_commit_hash store) |> Option.get in
        run (S.create_compact_store store ~expected_commit:commit ~target:cold) |> ok |> ignore
      end;
      let report = transaction ~units:1005 ~target:0 ~op_type:Tx.ValidatorEvidence 4
        (Octra_core.Validator_evidence.message (evidence ())) in
      step 13 stamp [report];
      let prefix = if early then [] else votes 1 in
      step 14 192. prefix;
      let last = votes 4 in
      let before = parent () in
      let preview = run (Octra_core.State_preview.with_state ~base_store:store ~base_ledger:ledger
        ~epoch_id:15 ~proposal_id:"issue-close" (fun view ledger ->
          let open Lwt.Syntax in
          let* () = cut_block view ledger 15 362. last in
          let+ root = S.state_hash view in Ok (root, accounts ledger))) |> ok in
      require "issue preview changed parent" (parent () = before);
      let paid = live_close store ledger 15 362. last in
      let recipients = List.map (fun row -> row.Octra_core.Epochlog.reward_addr) paid.reward_recipients in
      require "issue close receipt differs" (List.mem (address 0) recipients = (stamp >= 60.));
      require "issue close differs from preview" (preview = (parent (), accounts ledger));
      if early then begin
        let rows = List.map (fun (epoch, stamp, txs) ->
          `List [`Int epoch; `Float stamp; `List (List.map Tx.to_yojson txs)])
          [13, stamp, [report]; 14, 192., prefix; 15, 362., last] in
        let image = Unix.realpath Sys.executable_name in
        let args = [|image; "--issue-close"; cold; at_close; Yojson.Safe.to_string (`List rows)|] in
        require "issue process did not settle" (run (Lwt_process.exec (image, args)) = Unix.WEXITED 0);
        let reopened = run (S.open_store cold) in
        Fun.protect ~finally:(fun () -> run (S.close reopened)) (fun () ->
          require "reopened issue close differs" (preview = (run (S.state_hash reopened), accounts (L.create reopened))))
      end;
      let meta key = run (S.get_meta store key) |> Option.get in
      let payment = Z.sub (L.find ledger (address 0)).balance (z 1999000) in
      require "signed penalty edge differs" (payment = if stamp < 60. then Z.zero else z 25540);
      let personal = Octra_core.Reward_fee_settle.credit_key (address 0) in
      let fee_credit () = Option.value ~default:"0" (run (S.get_meta store personal)) in
      let fraction = fee_credit () in
      require "vested fraction differs" (fraction = if stamp < 60. then "0" else "1000000000000000");
      step 16 602. (votes 4);
      require "vested fraction changed after rollover" (fee_credit () = fraction
        && Z.sub (L.find ledger (address 0)).balance (z 1999000) = payment);
      require "nonpublic balance changed" (Z.sub (Z.of_string (meta "total_supply"))
        (L.get_total_supply ledger) = z 600000);
      let names = [P.shares_key; P.money_key; P.burn_key; W.meta_key; "total_supply"; "emission_remaining";
        Octra_core.Reward_cut.key (address 0)] @ List.init 4 (fun i -> P.credit_key (address i)) in
      accounts ledger, L.find_opt ledger (address 4), List.map meta names)) in
  let first = trial 190. true in
  ignore (trial 59.999 false);
  ignore (trial 60. false);
  require "transfer depends on close timing" (first = trial 190. false)

let test_clock_payout through = Test_workspace.with_dir "clock-payout" (fun directory ->
  let store = run (S.open_store (Filename.concat directory "live")) in
  Fun.protect ~finally:(fun () -> run (S.close store)) (fun () ->
    let ledger = setup store in
    let epoch_ts = float_of_int (through * 60 + 120) in
    let leads = through <> 4 in
    let state = List.fold_left (fun state index ->
      let head = T.{height = 10L; root} in
      let proof = T.sign_work state ~key:(key index) ~now_ms:(z 30000) ~window:0 ~head |> ok in
      T.note state ~window:0 ~head proof |> ok) initial [0; 1; 2] in
    let report nonce = transaction ~nonce ~target:0 ~op_type:Tx.ValidatorEvidence 3
      (Octra_core.Validator_evidence.message (evidence ())) in
    let tx = report 1 in
    let module Cut = Octra_core.Reward_cut in
    let proof = cut_proof 0 in
    let cut = Cut.make proof ~epoch:11L ~epoch_ts |> ok in
    if through = 4 then run (S.set_meta store Octra_core.Emission_schedule.retired_key "0");
    let votes = List.fold_left (fun votes index ->
      let now_ms = Z.(add (mul (of_int through) (of_int 60000)) (of_int 122000)) in
      let proof = T.sign_clock state ~key:(key index) ~now_ms ~through |> ok in
      Octra_core.Reward_close.note state votes ~through proof |> ok) [] [1; 2; 3] in
    List.iter (fun (k, v) -> run (S.set_meta store k v)) [
      W.meta_key, T.encode state; Octra_core.Reward_close.meta_key, Octra_core.Reward_close.save votes;
      Octra_core.Reward_epoch.epoch_key, "10"; Octra_core.Reward_epoch.pool_key, "0"
    ];
    let before = run (S.state_hash store) in
    let env = {env with X.epoch_ts; proposer_addr = address (if leads then 0 else 3);
      prev_state_root = before} in
    let refuse key raw reason =
      run (S.begin_epoch_batch store);
      L.begin_journal ledger |> ok;
      run (S.set_meta store key raw);
      let start = run (S.get_batch_tree_hash store) and saved = accounts ledger in
      let result = run (X.process_standard_tx ~backend:(evidence_backend store ledger) ~env tx) in
      let actual = match result with
        | Ok _ -> "accepted"
        | Error (tag, why) -> tag ^ ": " ^ why in
      require ("slash refusal differs for " ^ key ^ ": expected " ^ reason ^ ", got " ^ actual)
        (result = Error ("validator_evidence_rejected", reason));
      require "rejected evidence changed accounts"
        (start = run (S.get_batch_tree_hash store) && saved = accounts ledger);
      S.abort_epoch_batch store;
      L.abort_journal ledger |> ok in
    refuse "supply_retired" "1" "validator slash supply envelope mismatch";
    refuse "supply_retired" "01" "invalid retired supply";
    refuse "supply_retired" "-1" "retired supply is negative";
    refuse (Cut.key (address 0)) (Cut.encode cut) "reward penalty marker is missing";
    refuse (Cut.penalty (address 0)) proof.id "reward penalty cut is missing";
    refuse "total_supply" ("0" ^ Z.to_string supply) "invalid total supply";
    refuse "emission_remaining" ("0" ^ Z.to_string reserve) "invalid emission remaining";
    refuse "emission_remaining" (Z.to_string (Z.succ reserve)) "validator slash supply envelope mismatch";
    run (S.begin_epoch_batch store);
    L.begin_journal ledger |> ok;
    run (S.set_meta store Octra_core.Emission_schedule.retired_key "0");
    let prior = {(backend ~enabled:false store ledger) with validator_policy = bond_policy} in
    require "historical evidence refused" (run (X.process_standard_tx ~backend:prior ~env tx) = Ok tx.ou);
    require "historical slash changed reserve"
      (run (S.get_meta store "emission_remaining") = Some (Z.to_string reserve)
       && run (S.get_meta store Octra_core.Emission_schedule.retired_key) = Some "100000");
    require "historical slash recorded window" (run (S.get_meta store (Cut.key (address 0))) = None);
    S.abort_epoch_batch store;
    L.abort_journal ledger |> ok;
    let expected = run (Octra_core.State_preview.with_state ~base_store:store ~base_ledger:ledger
      ~epoch_id:11 ~proposal_id:"clock-payout" (fun view ledger ->
        let open Lwt.Syntax in
        let* result = X.run ~backend:(evidence_backend view ledger) ~env ~txs:[tx] ~process_tx:X.process_standard_tx in
        let applied = ok result in
        require "evidence not confirmed during payout"
          (List.map fst applied.artifacts.confirmed = [tx] && applied.artifacts.rejected = []);
        let* root = S.state_hash view in
        Lwt.return_ok (root, accounts ledger))) |> ok in
    require "payout preview wrote to base" (before = run (S.state_hash store));
    let path = Filename.concat directory "replay" in
    let cold = Filename.concat directory "cold" in
    let commit = run (S.get_commit_hash store) |> Option.get in
    List.iter (fun target ->
      run (S.create_compact_store store ~expected_commit:commit ~target) |> ok |> ignore) [path; cold];
    let image = Unix.realpath Sys.executable_name in
    let args = [|image; "--evidence"; cold; before; string_of_int through;
      Tx.to_yojson tx |> Yojson.Safe.to_string|] in
    require "evidence process did not settle" (run (Lwt_process.exec (image, args)) = Unix.WEXITED 0);
    let reopened = run (S.open_store cold) in
    Fun.protect ~finally:(fun () -> run (S.close reopened)) (fun () ->
      require "evidence process payout differs"
        ((run (S.state_hash reopened), accounts (L.create reopened)) = expected));
    let check store ledger =
      let backend = evidence_backend store ledger in
      run (S.begin_epoch_batch store); L.begin_journal ledger |> ok;
      run (X.prepare_validator_penalties ~backend ~env);
      let paid, total = evidence_fees backend env tx (report 2) in
      let name = Cut.key (address 0) in
      require "applied penalty record differs" (run (S.get_meta store name) = Some (Cut.encode cut)
        && cut.stamp = Int64.of_int ((through * 60 + 120) * 1000));
      let history = run (S.get_meta store Registry.meta_key) |> Option.get |> Registry.of_string |> ok in
      let next stamp = Cut.prepare ~read:(S.get_meta store) ~records:(Registry.slashes history)
        {cut with epoch = Int64.succ cut.epoch; stamp} |> run in
      require "first penalty moved" (next (Int64.succ cut.stamp) = Ok None);
      require "penalty time reversed" (next (Int64.pred cut.stamp) = Error "reward penalty order differs");
      let refuse saved reason =
        run (S.set_meta store name saved);
        let before = run (S.get_batch_tree_hash store), accounts ledger in
        let close () = footer ~epoch_ts ~proposer:env.proposer_addr backend paid total in
        let result = run (Lwt.catch (fun () -> Lwt.map (fun _ -> None) (close ()))
          (function Failure error -> Lwt.return_some error | exn -> Lwt.fail exn)) in
        require ("penalty refusal differs: " ^ reason) (result = Some reason);
        require "invalid penalty changed payout" ((run (S.get_batch_tree_hash store), accounts ledger) = before) in
      refuse (Cut.encode {cut with address = address 1}) "invalid reward penalty cut";
      refuse (Cut.encode {cut with epoch = proof.evidence_epoch}) "reward penalty history differs";
      refuse (Cut.encode {cut with stamp = Int64.pred cut.stamp}) "reward penalty time differs";
      run (S.set_meta store name (Cut.encode cut));
      let result = run (footer ~epoch_ts ~proposer:env.proposer_addr backend paid total) in
      let leader = if leads then 0 else 80 in
      let module Log = Octra_core.Epochlog in
      let module Node = Octra_node_runtime in
      let reward_source = Node.Consensus_reward_attribution.full_set ~proposer_addr:env.proposer_addr
        ~validator_pubkeys:(List.init 4 (fun i -> address i, Base64.encode_exn (public i)))
        |> Node.Consensus_reward_attribution.to_source |> ok in
      let header = Node.Consensus_epoch_commit.epoch_header ~epoch_id:env.epoch_id
        ~state_root:(run (S.get_batch_tree_hash store) |> Option.get) ~prev_state_root:before ~parent_commit:""
        ~start_txid:0L ~tx_count:1 ~finalized_by:env.proposer_addr ~finalized_at:epoch_ts
        ~proposer:Log.{creator_addr = env.proposer_addr; commit_round = 0} ~confirmed_fees:total
        ~plan:result.plan ~reward_recipients:result.reward_recipients ~reward_source
        |> Log.epoch_to_json |> Log.epoch_of_json |> Option.get in
      require "recorded fee burn differs" (header.fees_burned = string_of_int (280 - leader)
        && header.fees_total = "1000" && result.plan.fees_rewarded = z (720 + leader));
      require "recorded proposer fee differs" (header.proposer_reward = string_of_int leader);
      let recipient = List.find (fun row -> row.Log.reward_addr = env.proposer_addr) header.reward_recipients in
      require "recorded proposer role differs" ((recipient.reward_role, recipient.reward_amount) =
        (if leads then "validator", "25000" else "proposer", "80"));
      require "late fee paid to earlier window" ((L.find ledger (address 0)).balance = z 2025000);
      require "report funds not retained" ((L.find ledger P.escrow).balance = z 720
        && run (S.get_meta store Octra_core.Reward_epoch.pool_key) = Some "720");
      let net_burn = z (25280 - leader) in
      require "payout credits differ" (result.plan.total_reward = z (75000 + leader)
        && result.plan.base_reward = z 100000 && result.plan.reward_burned = Z.add (z 100000) net_burn);
      require "payout recipient differs" (List.sort String.compare
        (List.map (fun row -> row.Octra_core.Epochlog.reward_addr) result.reward_recipients)
        = List.sort String.compare (List.map address (if leads then [0; 1; 2] else [0; 1; 2; 3])));
      require "bond not debited" ((L.find ledger Registry.escrow_address).balance = z 300000);
      require "participant payout differs" (List.for_all (fun index ->
        (L.find ledger (address index)).balance = z 2025000) [1; 2]);
      let reporter = L.find ledger (address 3) in
      require "reporter fee differs" (reporter.balance = z (1999000 + leader) && reporter.nonce = 1);
      require "slash changed retired supply" (run (S.get_meta store Octra_core.Emission_schedule.retired_key)
        = (if through = 4 then Some "0" else None));
      require "reserve differs after slash" (result.plan.new_emission_remaining = Z.add reserve net_burn);
      require "payout principal differs" (result.plan.new_total_supply = Some (Z.sub supply net_burn)
        && Z.sub (Option.get result.plan.new_total_supply) (L.get_total_supply ledger) = z 600000);
      let next = run (S.get_meta store W.meta_key) |> W.load context |> ok in
      require "footer resumed wrong period" (T.period_id next = Int64.of_int (through / T.windows clock));
      run (L.flush_dirty_lwt ledger); run (S.commit_epoch_batch store "epoch"); L.commit_journal ledger |> ok;
      run (S.state_hash store), accounts ledger in
    let replay = run (S.open_store path) in
    let restored = Fun.protect ~finally:(fun () -> run (S.close replay)) (fun () -> check replay (L.create replay)) in
    require "payout routes differ" (check store ledger = expected && restored = expected);
    let replay = run (S.open_store path) in
    Fun.protect ~finally:(fun () -> run (S.close replay)) (fun () ->
      require "reopened payout differs" ((run (S.state_hash replay), accounts (L.create replay)) = expected))))

let test_dispatch_faults () = Test_workspace.with_dir "reward-write" (fun directory ->
  let store = run (S.open_store (Filename.concat directory "store")) in
  Fun.protect ~finally:(fun () -> run (S.close store)) (fun () ->
    let ledger = setup store in
    run (S.set_meta store Octra_core.Reward_epoch.epoch_key "10");
    run (S.set_meta store Octra_core.Reward_epoch.pool_key "0");
    for fail_at = 1 to 5 do
      run (S.begin_epoch_batch store);
      L.begin_journal ledger |> ok;
      L.debit_amount_only ledger (address 0) (z 2) |> ok;
      let public = L.get_total_supply ledger in
      let saved = accounts ledger in
      let before = run (S.get_batch_tree_hash store) in
      let writes = ref 0 in
      let write name value =
        incr writes;
        if !writes = fail_at then Lwt.fail_with "injected reward dispatch write"
        else S.set_meta store name value in
      let result = run (Octra_core.Reward_epoch.apply ~voting_set:validators ~context ~policy ~store ~ledger ~write
        ~epoch:11 ~epoch_ts:env.epoch_ts ~proposer:(address 3) ~paid:[Z.one; Z.one]) in
      require "dispatcher write interruption accepted" (Result.is_error result);
      require "dispatcher write changed money" (L.get_total_supply ledger = public);
      require "dispatcher write changed accounts" (accounts ledger = saved);
      require "dispatcher write changed state" (run (S.get_batch_tree_hash store) = before);
      S.abort_epoch_batch store;
      L.abort_journal ledger |> ok
    done;
    let before = run (S.state_hash store) in
    let txs = [transaction 0 "paid"; transaction 1 "paid"] in
    let backend = {(backend store ledger) with X.reward_policy = Some policy} in
    let result = run (X.run_core ~reward:None ~preverify:None ~backend ~env ~txs ~process_tx:(fun ~backend ~env:_ tx ->
      let charged = backend.X.ops.debit tx.Tx.from Z.one tx.nonce |> ok in
      ignore charged;
      Lwt.return_ok (X.Rejected_after_fee {fee = Z.one; error_type = "program"; reason = "paid refusal"}))) in
    let result = ok result in
    require "paid failures lost receipts" (List.length result.artifacts.rejected = 2);
    require "fees rounded after aggregation"
      (run (S.get_meta store "total_supply") = Some (Z.to_string (Z.sub supply (z 2))));
    require "paid failure credited proposer" ((L.find ledger (address 3)).balance = z 2000000);
    require "dispatcher did not commit" (run (S.state_hash store) <> before);
    run (S.begin_epoch_batch store);
    L.begin_journal ledger |> ok;
    L.debit_amount_only ledger (address 0) (z 7) |> ok;
    run (S.set_meta store "total_supply" (Z.to_string (Z.sub supply (z 9))));
    run (S.set_meta store "emission_remaining" (Z.to_string (Z.add reserve (z 9))));
    let result = run (Octra_core.Reward_epoch.apply ~voting_set:validators ~context ~policy ~store ~ledger
      ~write:(S.set_meta store) ~epoch:12 ~epoch_ts:env.epoch_ts ~proposer:(address 3) ~paid:[]) |> ok in
    require "principal burn became issuance" (result.issued = Z.zero && result.burned = z 7);
    let money = run (S.get_meta store P.money_key) |> Option.get |> R.decode policy |> ok in
    require "principal burn lost encrypted supply" (Z.sub (Option.get (Octra_core.Reward_cycle.total money)) (L.get_total_supply ledger) = z 600000);
    S.abort_epoch_batch store;
    L.abort_journal ledger |> ok))

let pool_runtime state = Octra_node_runtime.Node_rest_facade.{
  signing = (fun () -> Octra_core.Tx_signature.Network chain);
  swarm_ref = ref None; duty = (fun () -> Ok {cfg = Octra_core.Set_fold.participating; point = Some (10L, Octra_core.Rule_graph.Active); marks = false});
  reward_state = state; proof_mode = (fun _ -> Ok Octra_core.Rule_graph.Prior);
  pin_duty = Test_workspace.no_duty_read;
  check_ingress = Test_workspace.without_table (Octra_core.Tx_envelope.check_compute ~settle:Prior Prior);
  queue_head = (fun () -> Some 10L);
  preverify_admit = (fun _ -> Ok ()); save_drops = ignore; find_drop = (fun _ -> None);
  drops_by_addr = (fun _ ~limit:_ ~offset:_ -> [])}

let test_auto_sender ?(rows = 0) ?(report = false) ?(resume = false) () = Test_workspace.with_dir "reward-sender" (fun directory ->
  let module Tree = S.Store.Tree in
  let stamp = Mtime_clock.now_ns in
  let store = run (S.open_store (Filename.concat directory "store")) in
  Fun.protect ~finally:(fun () -> Octra_core.Tx_staging.clear (); run (S.close store)) (fun () ->
    Octra_core.Tx_staging.clear ();
    let ledger = setup ~sealed:true store in
    run (S.set_meta store Octra_core.Reward_epoch.epoch_key "10");
    run (S.set_meta store Octra_core.Reward_epoch.pool_key "0");
    for i = 1 to rows do
      L.set_account_internal ledger ("account-" ^ string_of_int i) {L.empty_account with nonce = i}
    done;
    run (L.flush_dirty_lwt ledger);
    let now = ref (z 30000) in
    let current = ref None in
    let update epoch =
      run (S.tag_epoch store epoch);
      let stored_root = run (S.state_hash store) in
      current := Some Octra_core.Head_manifest.{schema_version = 3; generation = epoch;
        epoch_id = epoch; state_root = root; ledger_state_root = Some stored_root; irmin_commit = None;
        txid_hi = 0L; txlog_seg = None; txlog_off = None; epochlog_off = None;
        commit_id = "sender-head"; ts = 30.; quorum_cert_hash = None; epoch_index_hash = None; epoch_index_root = None} in
    update 10;
    let snapshot = run (Octra_node_runtime.Reward_pool.read_state ~store
      ~head:(fun () -> !current) ~chain_id:chain (Option.get !current)) |> ok |> Option.get in
    require "pool snapshot policy differs" (match snapshot with Open pool -> T.identity pool.context.clock = T.identity clock | Unopened _ -> false);
    require "pool accepted head change" (Result.is_error (run
      (Octra_node_runtime.Reward_pool.read_state ~store ~head:(fun () -> None)
        ~chain_id:chain (Option.get !current))));
    let sent = ref [] and entered = ref 0L and staged = ref 0L and signing = ref 0L in
    let runtime = pool_runtime (fun () ->
      L.run_s (Octra_node_runtime.Reward_pool.read_state ~store ~head:(fun () -> !current)
        ~chain_id:chain (Option.get !current))) in
    let send tx =
      entered := stamp ();
      let result = Octra_node_runtime.Node_rest_facade.add_tx_to_staging
        ~relay:false ~bft_mode:true runtime ledger tx in
      staged := stamp ();
      Lwt.return (Result.map (fun _ -> sent := tx :: !sent) result) in
    let create () = Octra_node_runtime.Ready_sender.create ~context ~store ~head:(fun () -> !current)
      ~address:(address 0) ~key:(key 0) ~now_ms:(fun () -> if !signing = 0L then signing := stamp (); !now)
      ~directory ~send ~warn:(fun reason -> failwith reason) in
    Tree.reset_counters ();
    let started = stamp () in
    let sender = create () in
    let rec drain count = if count = 0 then Lwt.return_unit else
      Lwt.bind (Lwt.pause ()) (fun () -> drain (count - 1)) in
    run (drain 100);
    require "automatic sender did not send work" (List.length !sent = 1);
    let work = List.hd !sent in
    let hash = Tx.hash work in
    let item = Octra_core.Tx_staging.find_by_hash hash |> Option.get in
    let reads = (Tree.counters ()).contents_find in
    let backend = {(backend store ledger) with X.reward_policy = Some policy} in
    let applied = run (X.run ~backend ~env ~txs:[item] ~process_tx:X.process_standard_tx) |> ok in
    let committed = stamp () in
    require "ready receipt differs" (List.map (fun (tx, _) -> Tx.hash tx) applied.artifacts.confirmed = [hash]
      && applied.artifacts.rejected = []);
    let mark = W.decode work.message |> ok in
    let disk = run (S.open_store ~readonly:true (Filename.concat directory "store")) in
    Fun.protect ~finally:(fun () -> run (S.close disk)) (fun () ->
      let state = run (S.get_meta disk W.meta_key) |> W.load context |> ok in
      require "ready committed root differs" (run (S.state_hash disk) = applied.post_state_root);
      require "ready committed mark differs" (T.work_guard state ~window:mark.window ~now_ms:!now
        && T.due state ~signer:work.from ~now_ms:!now = Ok None
        && T.due state ~signer:(address 1) ~now_ms:!now = Ok (Some mark.window)));
    require "ready measurement order differs"
      (started <= !signing && !signing <= !entered && !entered <= !staged && !staged <= committed);
    if report then Printf.printf
      "event = ready_sample rows = %d start_ns = %Ld sign_check_ns = %Ld send_ns = %Ld staged_ns = %Ld commit_ns = %Ld reads = %d tx = %s\n%!"
      rows started !signing !entered !staged committed reads hash;
    require "timed message enabled on old route" (Result.is_error (Octra_core.Tx_payload.admit work));
    require "timed message failed explicit route" (Result.is_ok (Octra_core.Tx_payload.admit ~timed:true work));
    let duplicate = try ignore (create ()); false with Unix.Unix_error _ -> true in
    require "two senders own one outbox" duplicate;
    Octra_core.Tx_staging.remove_processed [Tx.hash work];
    update 11;
    now := z (if resume then 1082000 else 300000);
    ignore (Octra_node_runtime.Ready_sender.wake sender);
    run (drain 100);
    ignore (Octra_node_runtime.Ready_sender.wake sender);
    run (drain 100);
    require "automatic sender did not send close" (List.length !sent = 2);
    let close = List.hd !sent in
    require "automatic close has wrong nonce" (close.Tx.nonce = 2);
    require "automatic close has wrong message" (Octra_core.Reward_close.is_close close.message);
    let vote = Octra_core.Reward_close.decode close.message |> ok in
    require "automatic close cursor differs" (vote.period = 0L && vote.through = (if resume then 16 else 2));
    run (Octra_node_runtime.Ready_sender.shutdown sender);
    let sender = create () in
    run (drain 100);
    require "automatic restart changed transaction" (List.hd !sent = close);
    run (Octra_node_runtime.Ready_sender.shutdown sender);
    reads))

let test_profile () =
  let module Profile = Octra_core.Reward_profile in
  let raw = Profile.encode {context; policy} in
  let decoded = Profile.decode ~chain_id:chain raw |> ok in
  require "profile changed policy" (R.policy_id decoded.policy = R.policy_id policy);
  require "profile changed clock" (T.identity decoded.context.clock = T.identity clock);
  require "profile accepted foreign network" (Result.is_error (Profile.decode ~chain_id:"other" raw));
  require "profile allowed absent parameters" (Result.is_error (Profile.select ~active:true ~chain_id:chain None));
  require "profile enabled from metadata" (Profile.select ~active:false ~chain_id:chain (Some raw) = Ok None);
  require "mainnet profile assigned" (Profile.active None ~chain_id:"octra-mainnet" ~epoch:max_int = Ok false);
  let tx = transaction 0 (message initial 0) in
  require "unassigned network accepted timed wire"
    (Result.is_error (Octra_core.Tx_envelope.check_epoch ~chain_id:chain ~epoch:11L [tx]));
  require "wire decoder lost timed message" (Octra_core.Tx_payload.decode_admit (Tx.to_yojson tx) = Ok tx)

let test_preview_parent () = Test_workspace.with_dir "preview-parent" (fun dir ->
  let module Profile = Octra_core.Reward_profile in
  let chain_id = "octra-mainnet" in
  let profile stamp =
    let clock = T.finalized_clock (schedule chain_id (z stamp)) in
    Profile.encode {context = {clock; validators}; policy = timed_policy clock} in
  let store = run (S.open_store (Filename.concat dir "store")) in
  Fun.protect ~finally:(fun () -> run (S.close store)) (fun () ->
    let save raw = run (S.set_meta store Profile.key raw); run (S.state_hash store) in
    let read expected = run (Octra_core.State_preview.with_state ~base_store:store ~epoch_id:11
      ~proposal_id:"reward-parent" ~expected_prev_root:expected (fun view _ ->
        let open Lwt.Syntax in
        let+ raw = S.get_meta view Profile.key in
        Profile.select ~active:true ~chain_id raw |> Result.map (Option.map Profile.encode))) in
    let first = profile 0 and next = profile 60000 in
    let parent = save first in
    let check root raw =
      let short = String.sub root 0 64 in
      let wire = Octra_node_runtime.Consensus_epoch_apply_guard.raw32_of_pre_root root in
      List.iter (fun expected -> require "reward preview chose another parent"
        (read expected = Ok (Some raw))) [root; short; wire] in
    check parent first;
    let head = save next in
    check head next;
    let refuse expected = require "reward preview accepted a different parent"
      (read expected = Error "preview_state_changed") in
    refuse parent;
    let last = String.length head - 1 in
    refuse (String.mapi (fun i c -> if i <> last then c else if c = 'a' then 'b' else 'a') head);
    for n = 0 to last do
      if n <> 64 then refuse (String.sub head 0 n)
    done;
    refuse (head ^ "0");
    require "reward preview changed stored profile" (run (S.state_hash store) = head)))

let test_pool () = Test_workspace.with_dir "reward-pool" (fun directory ->
  let module Pool = Octra_node_runtime.Reward_pool in
  let module Rest = Octra_node_runtime.Node_rest_facade in
  let module Staging = Octra_core.Tx_staging in
  let store = run (S.open_store (Filename.concat directory "store")) in
  Fun.protect ~finally:(fun () -> Staging.clear (); run (S.close store)) (fun () ->
    Staging.clear ();
    let ledger = setup store in
    let state = ref (Ok (Some (Pool.Open {context; authority = None; work = (fun _ -> Ok validators); time = initial; epoch = 11L; root = None}))) in
    let runtime = pool_runtime (fun () -> !state) in
    let tx = transaction 0 (message initial 0) in
    Ready_delivery.check ~directory ~chain_id:chain ~runtime ~ledger tx;
    let hash = Rest.add_tx_to_staging ~relay:false ~bft_mode:true runtime ledger tx |> ok in
    require "timed ready not staged" (Option.is_some (Staging.find_by_hash hash));
    require "pool accepted bad clock signature"
      (Result.is_error (Pool.check !state (transaction 0 (message initial 1))));
    state := Error "read interrupted";
    Rest.expire_duty runtime ();
    require "pool discarded on read failure" (Option.is_some (Staging.find_by_hash hash));
    let time, _ = T.close_clocks initial ~through:1 ~reward_hash:(R.commitment money) (List.init 3 opening_vote) |> ok in
    state := Ok (Some (Pool.Open {context; authority = None; work = (fun _ -> Ok validators); time; epoch = 1000011L; root = None}));
    Rest.expire_duty runtime ();
    require "pool retained closed window" (Staging.find_by_hash hash = None);
    state := Ok (Some (Pool.Open {context; authority = None; work = (fun _ -> Ok validators); time = initial; epoch = 1000011L; root = None}));
    require "pool used epoch age for timed work" (Result.is_ok (Pool.check !state tx));
    state := Ok None;
    require "pool enabled timed work without profile"
      (Result.is_error (Rest.add_tx_to_staging ~relay:false ~bft_mode:true runtime ledger tx))))

let test_pool_memo () =
  let module Pool = Octra_node_runtime.Reward_pool in
  let key = ref 1 and reads = ref 0 and answer = ref (Ok "head") in
  let fetch () = incr reads; Lwt.return (Result.map (fun text -> text ^ string_of_int !reads) !answer) in
  let memo = Pool.keyed (fun () -> !key) fetch in
  let first = run (memo ()) in
  require "pool memo reread one head" (run (memo ()) == first && first = Ok "head1" && !reads = 1);
  key := 2;
  require "pool memo kept a replaced head" (run (memo ()) = Ok "head2" && run (memo ()) = Ok "head2" && !reads = 2);
  answer := Error "read interrupted";
  key := 3;
  require "pool memo lost a read failure" (run (memo ()) = Error "read interrupted");
  require "pool memo kept a read failure" (run (memo ()) = Error "read interrupted" && !reads = 4);
  let pending, wake = Lwt.wait () in
  let delayed = Pool.keyed (fun () -> !key) (fun () -> incr reads; pending) in
  let started = delayed () in
  key := 4;
  Lwt.wakeup wake (Ok "moved");
  require "pool memo lost a moved read" (run started = Ok "moved");
  key := 3;
  require "pool memo kept a read across heads" (run (delayed ()) = Ok "moved" && !reads = 6)

let test_ready_gossip () = Test_workspace.with_dir "reward-gossip" (fun directory ->
  let module N = Octra_node_runtime in
  let module Staging = Octra_core.Tx_staging in
  let store = run (S.open_store (Filename.concat directory "store")) in
  Fun.protect ~finally:(fun () -> Staging.clear (); run (S.close store)) (fun () ->
    let ledger = setup store in
    let state = ref (Ok (Some (N.Reward_pool.Open {context; authority = None; work = (fun _ -> Ok validators); time = initial; epoch = 11L; root = None}))) in
    let head = ref 10L in
    let runtime = {(pool_runtime (fun () -> !state)) with duty = (fun () -> Ok {cfg = Octra_core.Set_fold.participating; point = Some (!head, Octra_core.Rule_graph.Active); marks = false})} in
    let receive tx =
      Staging.clear ();
      let count = ref 0 in
      let hash = Tx.hash tx in
      let payload = Octra_net.P2p_tx_gossip.encode (Octra_net.P2p_tx_gossip.Tx {
        hash; tx_json = Yojson.Safe.to_string (Tx.to_yojson tx)}) in
      let io = N.P2p_tx_handler.{
        timed = (fun () -> N.Reward_pool.timed !state); signing = runtime.signing;
        guard = Octra_net.P2p_tx_gossip_guard.create (); payload; peer_id = "reward-peer";
        has_tx = (fun hash -> Option.is_some (Staging.find_by_hash hash));
        find_tx = Staging.find_by_hash;
        sender_pk = (fun tx -> Option.bind (L.find_opt ledger tx.Tx.from) (fun account -> account.public_key));
        find_account = L.find_opt ledger;
        add_tx = N.Node_rest_facade.stage_tx ~relay:false ~bft_mode:true runtime ledger;
        send_payload = ignore; send_batch = ignore;
        broadcast_payload = (fun _ -> incr count);
        report_bad_peer = (fun _ -> failwith "ready gossip punished peer");
        close_peer = (fun () -> failwith "ready gossip closed peer");
        now = (fun () -> 1000.); max_drift = 300.;
      } in
      run (N.P2p_tx_handler.handle ~duty:(ok (runtime.duty ())).point ~bft_mode:true io);
      Option.is_some (Staging.find_by_hash hash) && !count = 1 in
    let reg = funded (List.init 5 (fun _ -> 100000)) in
    L.debit_amount_only ledger (address 3) (z 110000) |> ok;
    L.credit ledger Registry.escrow_address (z 100000) |> ok;
    L.add_account_with_pubkey ledger (address 4) (z 10000) (Base64.encode_exn (public 4)) |> ok;
    run (L.flush_dirty_lwt ledger);
    run (S.set_meta store Registry.meta_key (Registry.to_string reg));
    let fields = ["consensus_pubkey", `String (Base64.encode_exn (public 4)); "head_epoch", `String "10";
      "head_proposal_id", `String (String.make 64 'b'); "state_root", `String root; "chain_id", `String chain;
      "config_hash", `String (String.make 64 'c'); "catchup_head_epoch", `String "10"] in
    let submit fields = transaction 4 (Yojson.Safe.to_string (`Assoc fields)) in
    let enrolled = submit fields in
    require "wire lost signed bonded enrollment" (receive enrolled);
    let other_chain = submit (("chain_id", `String "other-chain") :: List.remove_assoc "chain_id" fields) in
    require "enrollment for another network staged" (not (receive other_chain));
    require "current enrollment not restored to pool" (receive enrolled);
    let prune () = N.Node_rest_facade.expire_duty runtime (); Staging.find_by_hash (Tx.hash enrolled) in
    head := 12L;
    require "bonded enrollment expired too early" (Option.is_some (prune ()));
    head := 13L;
    require "expired bonded enrollment retained" (prune () = None);
    require "expired bonded enrollment admitted" (Result.is_error
      (N.Node_rest_facade.add_tx_to_staging ~relay:false ~bft_mode:true runtime ledger enrolled));
    head := 10L;
    let module Payload = Octra_core.Tx_payload in
    let mixed = submit (("reward_window", `Null) :: fields) in
    require "historical enrollment decode changed" (Payload.decode_admit (Tx.to_yojson mixed) = Ok mixed
      && Payload.admit mixed = Ok ());
    require "timed wire accepted mixed ready fields" (Result.is_error (Payload.admit ~timed:true mixed)
      && not (receive mixed));
    let required = List.remove_assoc "head_proposal_id" fields in
    let replace name value = (name, value) :: List.remove_assoc name required in
    require "six enrollment fields refused" (Payload.bonded_message (submit required).message
      && Payload.bonded_message (submit (replace "state_root" (`String (String.make 128 'f')))).message);
    let refuse fields =
      let tx = submit fields in not (Payload.bonded_message tx.message)
      && Result.is_error (Payload.admit ~timed:true tx) && Result.is_error (N.Reward_pool.check !state tx) in
    require "inexact enrollment fields admitted" (List.for_all refuse
      (List.map (fun (name, _) -> List.remove_assoc name required) required
       @ List.map (fun kv -> kv :: fields) fields
       @ List.map (fun name -> (name, `String "x") :: required)
           ["duty_marks"; "duty_vote"; "duty_commit"; "binary_hash"; "shadow_epochs"; "fingerprint"]
       @ [replace "head_epoch" (`Int 10); replace "head_epoch" (`String "010");
          replace "catchup_head_epoch" (`String "11"); replace "consensus_pubkey" (`String "AAAA");
          replace "config_hash" (`String (String.make 64 'A')); replace "state_root" (`String "ab");
          replace "chain_id" (`String ""); ("head_proposal_id", `Null) :: required]));
    let other = submit ["fingerprint", `String root; "head_epoch", `String "10"; "state_root", `String root] in
    require "timed enrollment used prior ready" (Result.is_ok (Payload.admit other)
      && Result.is_error (Payload.admit ~timed:true other));
    require "bonded enrollment lost signature gate"
      (Result.is_error (N.Reward_pool.check !state {enrolled with signature = ""}));
    let tx = transaction 0 (message initial 0) in
    require "gossip rejected current timed work" (receive tx);
    require "gossip accepted bad inner signature" (not (receive (transaction 0 (message initial 1))));
    let time, _ = T.close_clocks initial ~through:1 ~reward_hash:(R.commitment money) (List.init 3 opening_vote) |> ok in
    state := Ok (Some (N.Reward_pool.Open {context; authority = None; work = (fun _ -> Ok validators); time; epoch = 1000011L; root = None}));
    require "gossip accepted closed window" (not (receive tx));
    state := Ok None;
    require "gossip enabled timed profile" (not (receive tx))))

let test_live_footer () = Test_workspace.with_dir "reward-footer" (fun directory ->
  let module N = Octra_node_runtime in
  let module Sender = N.Consensus_epoch_apply_sender in
  let module Shared = N.Consensus_epoch_apply_shared in
  let store = run (S.open_store (Filename.concat directory "live")) in
  Fun.protect ~finally:(fun () -> run (S.close store)) (fun () ->
    let ledger = setup store in
    run (S.set_meta store Octra_core.Reward_epoch.epoch_key "10");
    run (S.set_meta store Octra_core.Reward_epoch.pool_key "0");
    let txs = List.init 3 (fun index -> transaction index (message initial index)) in
    let make store ledger = {(backend store ledger) with X.reward_policy = Some policy} in
    let execute store ledger = X.run ~backend:(make store ledger) ~env ~txs ~process_tx:X.process_standard_tx in
    let before = run (S.state_hash store) in
    let preview = run (Octra_core.State_preview.with_state ~base_store:store ~base_ledger:ledger
      ~epoch_id:11 ~proposal_id:"live-footer" (fun store ledger ->
        let open Lwt.Syntax in
        let* result = execute store ledger in
        let* root = S.state_hash store in
        Lwt.return (Result.map (fun result -> result, root, accounts ledger) result))) |> ok in
    require "footer preview changed base" (run (S.state_hash store) = before);
    let path = Filename.concat directory "replay" in
    let expected_commit = run (S.get_commit_hash store) |> Option.get in
    run (S.create_compact_store store ~expected_commit ~target:path) |> ok |> ignore;
    let live store ledger =
      let backend = make store ledger in
      run (S.begin_epoch_batch store); L.begin_journal ledger |> ok;
      let paid = ref [] and total = ref Z.zero in
      let sink = Sender.make_tx_sink {
        pending_tx_saves = ref []; total_tx_count = ref 0; confirmed_fees = total;
        paid_fees = paid; processed_hashes = ref [];
      } {now = (fun () -> env.epoch_ts); epoch = (fun () -> env.epoch_id);
        save_rejected = ignore; save_tx = (fun _ ~epoch_id:_ -> ()); record_tx = ignore; warn_rejected = ignore} in
      run (X.prepare_validator_penalties ~backend ~env);
      run (Shared.run {
        process = (fun tx -> X.confirmed_process X.process_standard_tx ~backend ~env tx);
        confirm = sink.confirm_paid;
        reject = (fun _ ~error_type ~reason -> failwith (error_type ^ ": " ^ reason));
        reject_after_fee = (fun _ ~fee ~error_type:_ ~reason:_ -> Sender.charge ~total ~paid fee);
      } txs);
      run (X.advance_validator_set ~backend ~env);
      let footer = run (footer backend (List.rev !paid) !total) in
      require "live footer lost fee receipts" (!paid = List.init 3 (fun _ -> z 1000));
      require "live footer used old fee split" (footer.plan.fees_burned = z 600);
      require "live footer lost payment record" (footer.reward_recipients = [Octra_core.Epochlog.{
        reward_addr = address 3; reward_role = "proposer"; reward_amount = "240"}]);
      run (L.flush_dirty_lwt ledger); run (S.commit_epoch_batch store "epoch");
      L.commit_journal ledger |> ok;
      run (S.state_hash store), accounts ledger in
    let restored = run (S.open_store path) in
    let replay = Fun.protect ~finally:(fun () -> run (S.close restored)) (fun () -> live restored (L.create restored)) in
    let actual = live store ledger in
    let _, expected_root, expected_accounts = preview in
    require "production footer diverged from preview" (actual = (expected_root, expected_accounts));
    require "production footer replay diverged" (actual = replay);
    let total = run (S.get_meta store "total_supply") |> Option.get |> Z.of_string in
    require "production footer excluded encrypted" (Z.sub total (L.get_total_supply ledger) = z 600000)))

let test_paid_receipts () = Test_workspace.with_dir "reward-paid" (fun directory ->
  let module N = Octra_node_runtime in
  let module Sender = N.Consensus_epoch_apply_sender in
  let store = run (S.open_store (Filename.concat directory "store")) in
  Fun.protect ~finally:(fun () -> S.abort_epoch_batch store; run (S.close store)) (fun () ->
    let ledger = setup store in
    run (S.set_meta store Octra_core.Reward_epoch.epoch_key "10");
    run (S.set_meta store Octra_core.Reward_epoch.pool_key "0");
    run (S.begin_epoch_batch store); L.begin_journal ledger |> ok;
    let paid = ref [] and total = ref Z.zero in
    let sink = Sender.make_tx_sink {
      pending_tx_saves = ref []; total_tx_count = ref 0; confirmed_fees = total;
      paid_fees = paid; processed_hashes = ref [];
    } {now = (fun () -> env.epoch_ts); epoch = (fun () -> 11);
      save_rejected = ignore; save_tx = (fun _ ~epoch_id:_ -> ()); record_tx = ignore; warn_rejected = ignore} in
    let txs = List.init 2 (fun index -> transaction index (message initial index)) in
    run (N.Consensus_epoch_apply_shared.run {
      process = (fun tx ->
        L.debit_amount_only ledger tx.Tx.from Z.one |> ok;
        Lwt.return_ok (if tx.from = address 0 then X.Confirmed Z.one else
          X.Rejected_after_fee {fee = Z.one; error_type = "program_exec_failed"; reason = "paid refusal"}));
      confirm = sink.confirm_paid;
      reject = (fun _ ~error_type:_ ~reason -> failwith reason);
      reject_after_fee = (fun _ ~fee ~error_type:_ ~reason:_ -> Sender.charge ~total ~paid fee);
    } txs);
    require "runtime lost individual fee" (!paid = [Z.one; Z.one] && !total = z 2);
    let backend = {(backend store ledger) with X.reward_policy = Some policy} in
    let before = run (S.get_batch_tree_hash store) and saved = accounts ledger in
    let failed work = run (Lwt.catch (fun () -> Lwt.map (fun _ -> false) (work ()))
      (fun _ -> Lwt.return true)) in
    require "footer accepted missing fee" (failed (fun () -> footer backend [Z.one] !total));
    List.iter (fun name ->
      let write key value = if key = name then Lwt.fail_with "injected footer marker write"
        else S.set_meta store key value in
      require "footer marker failure accepted"
        (failed (fun () -> footer {backend with set_meta = write} !paid !total));
      require "footer marker failure changed state" (run (S.get_batch_tree_hash store) = before);
      require "footer marker failure changed accounts" (accounts ledger = saved)) ["last_epoch"; "current_epoch"];
    let result = run (footer backend !paid !total) in
    require "live footer aggregated small fees" (result.plan.fees_burned = z 2);
    let total = run (S.get_meta store "total_supply") |> Option.get |> Z.of_string in
    require "paid footer changed encrypted supply" (Z.sub total (L.get_total_supply ledger) = z 600000);
    S.abort_epoch_batch store; L.abort_journal ledger |> ok))

let member_context ?(chain = chain) ?(parameters = parameters) store ledger epoch_id epoch_ts prev_state_root
    (set : Octra_consensus.C_types.validator_set) =
  let module C = Octra_consensus.C_types in
  let module V = Octra_core.Validator_policy in
  let backend = {(evidence_backend ~chain store ledger) with X.voting_set = Some (epoch_id, set);
    validator_policy = V.Bonded {activation_epoch = 1; parameters; snapshot_interval = 4L;
      evidence_epochs = V.evidence_epochs; exit_wait = V.exit_wait; exit_window = V.exit_window}} in
  backend, {env with X.chain_id = chain; epoch_id; epoch_ts; prev_state_root;
    validator_addrs = List.map (fun m -> m.C.address) set.validators;
    validator_pubkeys = List.map (fun m -> m.C.address, Base64.encode_exn m.pubkey) set.validators}

let member_step (backend, env) txs =
  let open Lwt.Syntax in
  let+ result = X.run ~backend ~env ~txs ~process_tx:X.process_standard_tx in
  let result = ok result in
  List.iter (fun (row : X.tx_reject) -> failwith row.reason) result.artifacts.rejected;
  let ids rows = List.map Tx.hash rows |> List.sort String.compare in
  require "membership block refused" (ids (List.map fst result.artifacts.confirmed) = ids txs
    && result.artifacts.rejected = [])

let active_context epoch stamp store ledger parent =
  let module U = Octra_core.Validator_set_update in
  let raw = L.run_s (S.get_meta store U.active_meta_key) |> Option.get in
  let set = U.of_string raw |> ok |> U.validator_set |> ok in
  member_context store ledger epoch stamp parent set

let member_close = active_context 15 362.
let owner_work = active_context 15 91.
let owner_partial = active_context 16 242.
let owner_final = active_context 17 362.

let member_paths ?replay_args label dir store ledger epoch close txs =
  let parent = run (S.state_hash store) and saved = accounts ledger in
  let cold = Filename.concat dir (label ^ "-replay-" ^ string_of_int epoch) in
  let commit = run (S.get_commit_hash store) |> Option.get in
  run (S.create_compact_store store ~expected_commit:commit ~target:cold) |> ok |> ignore;
  let snapshot store ledger =
    let open Lwt.Syntax in
    let+ root = S.state_hash store in root, accounts ledger, L.find_opt ledger (address 4) in
  let preview = run (Octra_core.State_preview.with_state ~base_store:store ~base_ledger:ledger
    ~epoch_id:epoch ~proposal_id:label (fun view ledger ->
      let open Lwt.Syntax in
      let* () = member_step (close view ledger parent) txs in
      let+ state = snapshot view ledger in Ok state)) |> ok in
  require "member preview changed parent" (run (S.state_hash store) = parent && accounts ledger = saved);
  let image = Unix.realpath Sys.executable_name in
  let wire = Yojson.Safe.to_string (`List (List.map Tx.to_yojson txs)) in
  let args = match replay_args with
    | None -> [|image; "--" ^ label; cold; parent; wire|]
    | Some make ->
        let root, _, _ = preview in
        Array.of_list (image :: make cold wire root) in
  require "member replay refused" (run (Lwt_process.exec (image, args)) = Unix.WEXITED 0);
  let copy = run (S.open_store cold) in
  Fun.protect ~finally:(fun () -> run (S.close copy)) (fun () ->
    require "member replay differs" (run (snapshot copy (L.create copy)) = preview));
  let backend, env = close store ledger parent in
  ignore (commit_close backend env txs);
  require "member live close differs" (run (snapshot store ledger) = preview)

let idle_members weights =
  let module C = Octra_consensus.C_types in
  List.map (fun (i, weight) -> C.{address = address i; pubkey = public i}, z weight) weights
  |> C.make_weighted_validator_set |> ok

let idle_successor () = idle_members [4, 10; 5, 11; 1, 7; 2, 8; 3, 8]

let idle_context store ledger epoch stamp parent set =
  let backend, env = member_context store ledger epoch stamp parent set in
  {backend with validator_policy = Octra_core.Validator_policy.Inactive}, env

let idle_close store ledger parent = idle_context store ledger 15 1081. parent (idle_successor ())

let test_idle_change () = Test_workspace.with_dir "idle-change" (fun dir ->
  let module V = Octra_core.Reward_close in
  let module F = Octra_core.Reward_fee_settle in
  let store = run (S.open_store (Filename.concat dir "store")) in
  Fun.protect ~finally:(fun () -> run (S.close store)) (fun () ->
    let ledger = setup store in
    let meta name = run (S.get_meta store name) |> Option.get in
    let next = idle_successor () and middle = idle_members [0, 7; 1, 7; 2, 7; 3, 7] in
    let carry = z 1316704 and scale = Shares.precision policy in
    let personal = Z.add (Z.sub scale carry) (z 1000) in
    let credits = List.init 4 (fun i -> address i, if i = 0 then personal else Z.zero) in
    let shares = Shares.start ~carry money ~validators ~credits |> ok in
    L.debit_amount_only ledger (address 0) (z 23) |> ok;
    L.add_account ledger P.escrow (z 2) |> ok;
    List.iter (fun (name, value) -> run (S.set_meta store name value)) [
      P.backing_key, "2"; P.shares_key, Shares.encode shares; P.credit_key (address 0), Z.to_string personal;
      P.burn_key, Z.to_string (Z.sub scale (z 1000))];
    L.credit ledger Registry.escrow_address (z 21) |> ok;
    run (L.flush_dirty_lwt ledger);
    run (S.set_meta store Registry.meta_key (Registry.to_string (funded [100000; 100000; 100000; 100000; 10; 11])));
    run (S.set_meta store Octra_core.Reward_epoch.epoch_key "10");
    run (S.set_meta store Octra_core.Reward_epoch.pool_key "0");
    let step epoch stamp set txs =
      run (member_step (idle_context store ledger epoch stamp (run (S.state_hash store)) set) txs) in
    List.iter (fun (epoch, stamp, set, units) ->
      let pay = transaction ~nonce:(epoch - 10) ~units ~amount:Z.one ~target:3 ~op_type:Tx.Standard 0 "" in
      step epoch stamp set [pay]) [11, 250., validators, 1000; 12, 300., middle, 1001; 13, 420., next, 1007];
    require "idle fee lots differ" (meta Octra_core.Reward_epoch.pool_key = "2165");
    let vote i =
      let proof = T.sign_clock initial ~key:(key i) ~now_ms:(z 1082000) ~through:12 |> ok in
      transaction i (V.encode ~resume:true {period = 0L; through = 12; signature = proof.bytes}) in
    step 14 1080. next (List.map vote [1; 2]);
    let pending = V.load initial (Some (meta V.meta_key)) |> ok in
    let spans = run (Octra_core.Reward_assignment.spans store ~clock ~epoch:14 ~start:(z 4) ~stop:(z 12)) in
    require "idle history weights differ" (spans = [z 5, z 400000; z 7, z 28; z 12, z 44]);
    require "minority settled idle periods" (T.period_id (W.load context (Some (meta W.meta_key)) |> ok) = 0L
      && List.length pending = 2 && V.target ~validators pending = None);
    let last = vote 3 in
    let votes = V.pending ~state:initial ~votes:pending last |> ok in
    require "closing rosters do not distinguish the quorum"
      (V.target ~validators votes = Some 12 && V.target ~validators:next votes = None);
    member_paths "idle-close" dir store ledger 15 idle_close [last];
    require "opening quorum did not close the period" (meta V.meta_key = "[]");
    let c = run (F.load store clock (z 12)) in
    require "idle fees used another window's stake"
      (c.opening = z 8 && c.rounding = Z.zero && c.missed = Z.of_string "8659999999999999992"
        && c.funds = Z.one && c.penalty = Z.zero && c.owned = Z.zero);
    let profile = Octra_core.Reward_profile.decode ~chain_id:chain (meta Octra_core.Reward_profile.key) |> ok in
    let p = W.load profile.context (Some (meta W.meta_key)) |> ok in
    let cash = R.decode policy (meta P.money_key) |> ok in
    let shares = Shares.decode cash ~validators:next (meta P.shares_key) |> ok in
    let left = Shares.opening_carry shares in
    require ("idle issuance carry differs: " ^ Z.to_string left) (left = z 84);
    require "idle issuance burn credit differs" (meta P.burn_key = "1315620");
    require "idle issuance charged another account" (meta (P.credit_key (address 0)) = Z.to_string personal
      && meta P.absent_key = Z.to_string personal);
    let fee_cash = Z.add c.funds (Z.of_string (meta F.pool_key)) in
    require "idle issuance custody differs" (Z.sub (L.find ledger P.escrow).balance fee_cash = Z.one);
    Printf.printf "event = idle_issue carry = %s burn_credit = %s private = %s\n%!"
      (Z.to_string left) (meta P.burn_key) (Z.to_string (Z.sub (Option.get (Octra_core.Reward_cycle.total cash)) (L.get_total_supply ledger)));
    require "idle close changed private supply or resumed the wrong period"
      (Octra_consensus.C_types.same_voting_set profile.context.validators next && T.period_id p = 3L
        && List.for_all (fun i -> meta (P.credit_key (address i)) = "0") [4; 5]
        && Z.sub (Z.of_string (meta "total_supply")) (L.get_total_supply ledger) = z 600000)))

let funded_members ?(weights = [100000; 100000; 100000; 100000]) store =
  let set = idle_members (List.mapi (fun i weight -> i, weight) weights) in
  let ledger = setup ~backing:(set, funded weights) store in
  let registry = List.fold_left (fun reg i ->
    Registry.mark_ready ~epoch:2L ~address:(address i)
      ~consensus_pubkey_b64:(Base64.encode_exn (public i)) reg |> ok)
    (funded (weights @ [100000])) (List.init 5 Fun.id) in
  L.debit_amount_only ledger (address 3) (z 100000) |> ok;
  L.credit ledger Registry.escrow_address (z 100000) |> ok;
  run (L.flush_dirty_lwt ledger);
  List.iter (fun (k, v) -> run (S.set_meta store k v)) [
    Registry.meta_key, Registry.to_string registry;
    Octra_core.Reward_epoch.epoch_key, "10"; Octra_core.Reward_epoch.pool_key, "0"];
  ledger

let test_window_owner () = Test_workspace.with_dir "window-owner" (fun dir ->
  let module C = Octra_consensus.C_types in
  let module U = Octra_core.Validator_set_update in
  let module Pool = Octra_node_runtime.Reward_pool in
  let module Sender = Octra_node_runtime.Ready_sender in
  let store = run (S.open_store (Filename.concat dir "store")) in
  Fun.protect ~finally:(fun () -> run (S.close store)) (fun () ->
    let ledger = funded_members store in
    let meta name = run (S.get_meta store name) |> Option.get in
    let issue_unit = Z.of_string "40000000000000000" and fee_unit = Z.of_string "4000000000000000" in
    let injected_return = Z.div issue_unit (z 2) and injected_absent = Z.div issue_unit (z 4) in
    L.debit_amount_only ledger (address 3) Z.one |> ok;
    L.add_account ledger P.escrow Z.one |> ok;
    run (L.flush_dirty_lwt ledger);
    List.iter (fun (name, ticks) -> run (S.set_meta store name (Z.to_string ticks)))
      [P.backing_key, Z.one; P.burn_key, Z.sub issue_unit (Z.add injected_return injected_absent);
       P.credit_key (address 4), injected_return; P.credit_key (address 5), injected_absent;
       P.absent_key, Z.add injected_return injected_absent];
    let nonce i = (L.find ledger (address i)).nonce + 1 in
    let parent () = run (S.state_hash store) in
    let step epoch stamp set txs = run (member_step (member_context store ledger epoch stamp (parent ()) set) txs) in
    let pin epoch ts =
      run (S.tag_epoch store epoch);
      let state_root = parent () in
      Octra_core.Head_manifest.{schema_version = 3; generation = epoch; epoch_id = epoch; state_root;
        ledger_state_root = Some state_root; irmin_commit = None; txid_hi = 0L; txlog_seg = None; txlog_off = None;
        epochlog_off = None; commit_id = "window-owner"; ts; quorum_cert_hash = None;
        epoch_index_hash = None; epoch_index_root = None} in
    let draft point = run (Sender.prepare ~context ~store ~head:(fun () -> Some point) ~address:(address 4)
      ~key:(key 4) ~now_ms:(fun () -> z 90000)) |> ok in
    let pool point = run (Pool.read_state ~store ~head:(fun () -> Some point) ~chain_id:chain point) in
    let h = T.{height = 10L; root = X.normalize_ready_state_root (parent ())} in
    let mark i = W.prepare ~state:initial ~key:(key i) ~address:(address i) ~now_ms:(z 30000) ~head:h
      |> ok |> Option.get |> transaction i in
    step 11 35. validators (List.init 3 mark @
      [transaction ~amount:(z 40000) ~units:1002 ~target:4 ~op_type:Tx.Standard 3 ""]);
    let amount = z 25000 and pubkey = public 4 in
    let proof = Registry.bond_message ~chain_id:chain ~address:(address 4) ~amount ~nonce:(nonce 4) ~pubkey
      |> E.sign ~key:(key 4) |> Base64.encode_exn in
    let bond = Yojson.Safe.to_string (`Assoc ["consensus_pubkey", `String (Base64.encode_exn pubkey);
      "proof", `String proof]) in
    step 12 45. validators [transaction ~op_type:Tx.ValidatorExit ~nonce:(nonce 0) 0 "{}";
      transaction ~op_type:Tx.ValidatorBond ~amount ~nonce:(nonce 4) 4 bond];
    let update = U.of_string (meta U.pending_meta_key) |> ok in
    let next = U.validator_set update |> ok in
    require "window successor differs" (update.activate_epoch = 13L && C.pubkey_of_addr next (address 0) = None
      && C.pubkey_of_addr next (address 4) = Some (public 4) && next.total_weight = z 425000
      && C.weight_of_addr next (address 4) = Some (z 125000));
    step 13 60. next [];
    let edge = pin 13 60. in
    let head13 = T.{height = 13L; root = X.normalize_ready_state_root edge.state_root} in
    let early = W.prepare_with ~validators:next ~state:initial ~key:(key 4) ~address:(address 4)
      ~now_ms:(z 90000) ~head:head13 |> ok |> Option.get |> transaction ~nonce:(nonce 4) 4 in
    let status point tx = run (Sender.status ~context ~store ~head:(fun () -> Some point) tx) in
    require "unsealed assignment was admitted" (draft edge = None && Result.is_error (Pool.check (pool edge) early));
    require "unsealed assignment discarded signed work" (status edge early = Octra_node_runtime.Ready_actor.Occupied);
    step 14 65. next [];
    let head = pin 14 65. in
    let tx = draft head |> Option.get in
    let mark = W.decode tx.message |> ok in
    let snapshot = pool head in
    require "sealed assignment did not release signed work" (status head early = Octra_node_runtime.Ready_actor.Current);
    require "assigned mark not admitted" (mark.window = 1 && mark.head.height = 14L
      && Pool.check snapshot tx = Ok () && Pool.check snapshot early = Ok ()
      && status head tx = Octra_node_runtime.Ready_actor.Current);
    let opening_mark i =
      let message = W.prepare ~state:initial ~key:(key i) ~address:(address i) ~now_ms:(z 90000) ~head:mark.head
        |> ok |> Option.get in
      transaction ~nonce:((L.find ledger (address i)).nonce + 1) i message in
    List.iter (fun i ->
      let bad = opening_mark i in
      let backend, env = owner_work store ledger (parent ()) in
      let before = parent (), accounts ledger in
      let denied = run (X.process_standard_tx ~backend ~env bad) in
      require "old assignment authorized work" (Result.is_error (Pool.check snapshot bad)
        && Result.is_error denied && before = (parent (), accounts ledger))) [0; 1];
    let before = (L.find ledger (address 4)).balance in
    let assigned i =
      let message = W.prepare_with ~validators:next ~state:initial ~key:(key i) ~address:(address i)
        ~now_ms:(z 90000) ~head:mark.head |> ok |> Option.get in
      transaction ~nonce:(nonce i) ~units:(if i = 1 then 1002 else 1000) i message in
    member_paths "owner-work" dir store ledger 15 owner_work [assigned 1; assigned 2; tx];
    let raw = meta W.meta_key in
    let saved = run (W.load_at store ~epoch:15 context (Some raw)) |> ok in
    require "assigned mark was not retained" (T.encode saved = raw
      && status (pin 15 91.) tx = Octra_node_runtime.Ready_actor.Consumed
      && T.due ~validators:next saved ~signer:(address 4) ~now_ms:(z 90000) = Ok None
      && (L.find ledger (address 4)).balance = Z.sub before tx.ou && (L.find ledger (address 4)).nonce = tx.nonce);
    let wrong = run (W.load_using ~lookup:(fun _ -> Lwt.return_ok validators) context (Some raw)) in
    require "saved mark trusted another assignment" (Result.is_error wrong
      && Result.is_error (W.load context (Some raw)));
    let shared = T.sign_work initial ~key:(key 1) ~now_ms:(z 90000) ~window:1 ~head:mark.head |> ok in
    let legacy = T.note initial ~window:1 ~head:mark.head shared |> ok |> T.encode in
    require "overlapping signer hid the changed set" (Result.is_ok (W.load context (Some legacy))
      && Result.is_error (run (W.load_at store ~epoch:15 context (Some legacy))));
    require "work assignment authorized closing" (Result.is_error
      (T.sign_clock saved ~key:(key 4) ~now_ms:(z 362000) ~through:4));
    let votes = List.map (fun i -> T.{through = 2;
      signature = T.sign_clock saved ~key:(key i) ~now_ms:(z 362000) ~through:2 |> ok}) [1; 2; 3] in
    require "changed work was settled with opening weights"
      (T.close_clocks saved ~through:2 ~reward_hash:(String.make 64 'a') votes
        = Error "reward close does not support changed work sets");
    let close label epoch execute state through now =
      let votes = List.map (fun i ->
        let proof = T.sign_clock state ~key:(key i) ~now_ms:(z now) ~through |> ok in
        transaction ~nonce:(nonce i) i (Octra_core.Reward_close.encode
          {period = 0L; through; signature = proof.bytes})) [0; 1; 2] in
      member_paths label dir store ledger epoch execute votes in
    let amounts unit first second i =
      let portion amount weight stake = Z.mul (z weight) (Z.div (Z.mul (z amount) unit) (z stake)) in
      let opening = if i < 3 then portion first 100000 400000 else Z.zero in
      let rotated = match i with
        | 1 | 2 -> portion second 100000 425000
        | 4 -> portion second 125000 425000
        | _ -> Z.zero in
      Z.add opening rotated in
    let issue i = Z.add (amounts issue_unit 100000 100000 i) (if i = 4 then injected_return else Z.zero) in
    let fee i = amounts fee_unit 4321 2161 i in
    let balances () = List.init 5 (fun i -> (L.find ledger (address i)).balance) in
    let cash = balances () in
    let vote_cash i = if i < 3 then z (-1000) else if i = 3 then z 240 else Z.zero in
    let check_credits final =
      let ticks unit ticks = if final then Z.erem ticks unit else ticks in
      List.iteri (fun i _ ->
        let receipt name = run (S.get_meta store name) |> Option.fold ~none:Z.zero ~some:Z.of_string in
        require "mixed issue credit differs" (receipt (P.credit_key (address i)) = ticks issue_unit (issue i));
        require "mixed fee credit differs" (receipt (Octra_core.Reward_fee_settle.credit_key (address i))
          = ticks fee_unit (fee i))) cash;
      require "unrelated absent credit changed" (Z.of_string (meta (P.credit_key (address 5))) = injected_absent);
      let outside = if final then Z.erem (issue 0) issue_unit else issue 4 in
      require "mixed absent credit differs" (Z.of_string (meta P.absent_key) = Z.add injected_absent outside) in
    close "owner-partial" 16 owner_partial saved 2 242000;
    check_credits false;
    require "partial close released cash" (balances () = List.mapi (fun i value -> Z.add value (vote_cash i)) cash);
    let partial = run (W.load_at store ~epoch:16 context (Some (meta W.meta_key))) |> ok in
    require "mixed partial close cursor differs" (T.period_id partial = 0L && T.first_open partial = z 2);
    let check_opening height expected = List.iter (fun read ->
      require "reader used the current window roster"
        (C.same_voting_set (ok read).W.validators expected)) (Opening_chain.readers ~chain store height) in
    check_opening 16 validators;
    let cash = balances () in
    close "owner-final" 17 owner_final partial 4 362000;
    check_opening 17 next;
    check_credits true;
    let profile = Octra_core.Reward_profile.decode ~chain_id:chain (meta Octra_core.Reward_profile.key) |> ok in
    require "mixed close did not roll over" (C.same_voting_set profile.context.validators next
      && T.period_id (W.load profile.context (Some (meta W.meta_key)) |> ok) = 1L);
    require "mixed historical payout differs" (balances () = List.mapi (fun i value ->
      Z.add value (Z.add (vote_cash i) (Z.add (Z.div (issue i) issue_unit) (Z.div (fee i) fee_unit)))) cash);
    require "work acceptance changed private supply"
      (Z.sub (Z.of_string (meta "total_supply")) (L.get_total_supply ledger) = z 600000)))

let test_withdrawn_work withdraw = Test_workspace.with_dir "withdrawn-work" (fun dir ->
  let module C = Octra_consensus.C_types in
  let module U = Octra_core.Validator_set_update in
  let store = run (S.open_store (Filename.concat dir "store")) in
  Fun.protect ~finally:(fun () -> run (S.close store)) (fun () ->
    let ledger = funded_members store in
    let meta k = run (S.get_meta store k) |> Option.get in
    let balance i = (L.find ledger (address i)).balance in
    let nonce i = (L.find ledger (address i)).nonce + 1 in
    let step epoch stamp set txs =
      run (member_step (member_context store ledger epoch stamp (run (S.state_hash store)) set) txs) in
    let votes through now =
      let time = W.load context (Some (meta W.meta_key)) |> ok in
      List.map (fun i ->
        let proof = T.sign_clock time ~key:(key i) ~now_ms:(z now) ~through |> ok in
        transaction ~nonce:(nonce i) i (Octra_core.Reward_close.encode
          {period = T.period_id time; through; signature = proof.bytes})) [1; 2; 3] in
    let head = T.{height = 10L; root = X.normalize_ready_state_root (run (S.state_hash store))} in
    let mark i = W.prepare ~state:initial ~key:(key i) ~address:(address i) ~now_ms:(z 30000) ~head
      |> ok |> Option.get |> transaction i in
    step 11 35. validators (List.init 3 mark);
    step 12 182. validators (transaction ~op_type:Tx.ValidatorExit ~nonce:(nonce 0) 0 "{}" :: votes 1 182000);
    let vested = Z.mul (z 25000) (Shares.precision policy) in
    require "departing member credit differs" (meta (P.credit_key (address 0)) = Z.to_string vested);
    let update = U.of_string (meta U.pending_meta_key) |> ok in
    let next = U.validator_set update |> ok in
    require "successor set differs" (update.activate_epoch = 13L && next.n = 4
      && C.pubkey_of_addr next (address 0) = None && C.pubkey_of_addr next (address 4) = Some (public 4));
    step 13 185. next [];
    require "successor set not promoted" (U.of_string (meta U.active_meta_key) = Ok update);
    let principal = balance 0 in
    step 14 190. next (if withdraw then [transaction ~op_type:Tx.ValidatorWithdraw ~nonce:(nonce 0) 0 "{}"] else []);
    let entry = Registry.find (address 0) (Registry.of_string (meta Registry.meta_key) |> ok) in
    require "departing principal differs" (balance 0 = Z.add principal (if withdraw then z 99000 else Z.zero)
      && (if withdraw then entry = None else Option.fold ~none:false
        ~some:(fun row -> row.Octra_core.Validator_entry.exit_epoch = Some 12L) entry)
      && meta (P.credit_key (address 0)) = Z.to_string vested);
    let before = balance 0 in
    let txs = votes 4 362000 in
    member_paths "member-close" dir store ledger 15 member_close txs;
    let opened = Octra_core.Reward_profile.decode ~chain_id:chain (meta Octra_core.Reward_profile.key) |> ok in
    require "new period did not use assigned members" (C.same_voting_set opened.context.validators next
      && T.period_id (W.load opened.context (Some (meta W.meta_key)) |> ok) = 1L
      && meta (P.credit_key (address 4)) = "0");
    require "withdrawal changed past work" (Z.sub (balance 0) before = z 25540
      && meta (P.credit_key (address 0)) = "0"
      && Z.sub (Z.of_string (meta "total_supply")) (L.get_total_supply ledger) = z 600000);
    let paid = balance 0 in
    let backend, env = member_context store ledger 16 365. (run (S.state_hash store)) next in
    let repeated = run (X.run ~backend ~env ~txs ~process_tx:X.process_standard_tx) |> ok in
    require "member work paid twice" (repeated.artifacts.confirmed = []
      && List.length repeated.artifacts.rejected = List.length txs && balance 0 = paid
      && meta (P.credit_key (address 0)) = "0")))

let rebond_config = String.make 64 'e'

let pulse_by id ?(chain = chain) ?policy ?stamp ?(receipts = []) ?(first_key = 0) ?(key_count = 5) ?(first_txid = 0L) ?(execute = fun _ -> true) ?(work_vote = true)
    ?check_by ?(prevote = fun _ -> ()) ?(precommit = fun _ _ -> ()) ~fixed parent epoch set before after txs =
  let module C = Octra_consensus.C_types in
  let module H = Octra_consensus.C_hash in
  let module B = Octra_consensus.C_engine in
  let epoch_id = Int64.of_int epoch in
  let sign i = E.sign ~key:(key i) in
  let raw = Octra_node_runtime.Consensus_epoch_apply_guard.raw32_of_pre_root in
  let members = List.init key_count (fun i -> first_key + (epoch + i) mod key_count)
    |> List.filter (fun i -> C.is_validator set (address i)) in
  let policy = Option.value policy ~default:(Octra_consensus.C_quorum_policy.for_chain chain) in
  let nodes = List.map (fun i -> i, B.create_for_policy policy ~chain_id:chain ~my_addr:(address i)
    ~validator_set:set ~start_height:epoch_id ~can_vote:(fun () -> true)) members in
  let i, proposer = List.find (fun (_, node) -> B.am_i_leader node) nodes in
  let hashes = List.map (fun tx -> raw (id tx)) txs in
  let header = C.{proto_version = Octra_consensus.C_protocol.version_for_epoch epoch_id;
    chain_id = chain; epoch_id; creator_addr = address i; prev_state_root = raw before;
    proposed_state_root = raw after; tx_list_hash = B.tx_list_hash_for_header hashes;
    parent_commit_hash = H.parent_commit_hash_opt parent; receipt_root = H.receipt_root receipts;
    txid_hi = Int64.add (Int64.of_int (List.length hashes)) (Option.fold ~none:first_txid
      ~some:(fun (p : C.parent_commit) -> p.certificate.header.txid_hi) parent);
    ts = Option.value stamp ~default:(float_of_int epoch)} in
  B.do_propose ?parent_commit:parent proposer header hashes ~sign_fn:(sign i);
  let first = B.drain_outputs proposer in
  let proposal = List.find_map (function B.SendPropose p -> Some p | _ -> None) first |> Option.get in
  let verify_fn addr bytes sig_ = match C.pubkey_of_addr set addr with
    | None -> false
    | Some bytes_key -> E.verify ~key:(E.pub_of_octets bytes_key |> Result.get_ok) sig_ ~msg:bytes in
  require "pulse proposal signature differs" (H.verify_propose ~pubkey_raw:(public i) proposal);
  let check_by = Option.value check_by ~default:(fun _ -> execute) in
  List.iter (fun (j, node) -> if i <> j then
    B.on_propose node proposal ~verify_fn ~sign_fn:(sign j)
      ~execute_fn:(fun p -> p.header = header && p.tx_hashes = hashes && p.parent_commit = parent && check_by (address j) p)) nodes;
  let drain () = List.concat_map (fun (_, node) -> B.drain_outputs node) nodes in
  let votes kind output = List.filter_map (function
    | B.SendVote (v, _) when v.vote_type = kind ->
      require "pulse vote differs" (v.proposal_id = H.proposal_id header
        && H.verify_vote ~pubkey_raw:(Option.get (C.pubkey_of_addr set v.validator)) v);
      Some v
    | _ -> None) output in
  let deliver kind output =
    let sent = votes kind output in
    let joining, others = List.partition (fun (v : C.vote) -> v.validator = address 4) sent in
    let sent = if kind = C.Precommit && not work_vote then others else joining @ others in
    List.iter (fun vote -> (if kind = C.Precommit then precommit proposal vote else prevote vote);
      List.iter (fun (j, node) ->
      B.on_vote node vote ~sign_fn:(sign j)) nodes) sent in
  deliver C.Prevote (first @ drain ());
  deliver C.Precommit (drain ());
  let support = if fixed then List.sort (fun (i, _) (j, _) -> Int.compare i j) nodes else nodes in
  let _, witness = List.find (fun (i, _) -> i <> 4) support in
  let final = List.find_map (function B.Finalized {finalize; _} -> Some finalize | _ -> None)
    (B.drain_outputs witness) |> Option.get in
  let commit = C.{validator_set = set; certificate = certificate_of_finalize final} in
  let module P = Octra_consensus.C_parent_commit in
  let expected = P.{chain_id = chain; epoch_id; proposal_id = H.proposal_id header; state_root = raw after;
    validator_set_hash = Octra_consensus.C_config.validator_set_hash set} in
  require "pulse certificate differs" (P.validate ~policy expected commit = P.Valid);
  require "pulse final lost member vote" (List.mem (address 4) (P.participants commit)
    = (work_vote && C.is_validator set (address 4)));
  commit

let pulse_final ?chain = pulse_by Tx.hash ?chain

let duty_policy = Octra_consensus.C_quorum_policy.make ~count_epoch:0L ~stake_epoch:(Some 1L) ~round_epoch:None

let entry_authority store epoch root (parent : Octra_consensus.C_types.parent_commit) clock =
  Octra_core.Reward_assignment.certified store ~clock ~policy:duty_policy ~epoch ~state_root:root
    ~proposal:parent.certificate.proposal_id ~set_hash:(Octra_consensus.C_config.validator_set_hash parent.validator_set) parent

let entry_context ?source ~chain ~parameters store ledger height stamp before set parent =
  let module C = Octra_consensus.C_types in
  let module F = Octra_core.Set_fold in
  let _, _, members = F.read_parent ~chain_id:chain parent |> ok in
  let backend, env = member_context ~chain ~parameters store ledger height stamp before set in
  let active = Octra_core.Rule_graph.Active in
  let fold at = Result.map (fun (ctx : X.fold_ctx) -> {ctx with mode = active; ready_mode = active;
    ready_ref_mode = active; ready_exec_mode = active; standard_mode = active; plan_mode = active;
    live_mode = active; seat_mode = active; open_mode = active; duty_marks = active; cap_mode = F.Prune;
    ready_config_hash = Some rebond_config; start = 11L; profile_start = 11L;
    parent = Some parent; members}) (backend.fold at) in
  let closing_source = if chain <> "octra-mainnet" then backend.closing_source else
    Some X.{quorum_at = Some duty_policy; parent = (fun clock -> Lwt_result.map (fun active -> active, None)
      (entry_authority (Option.value source ~default:store) (height - 1) before parent clock))} in
  {backend with fold; closing_source}, {env with X.proposer_addr = (C.leader_of set ~epoch_id:(Int64.of_int height) ~round:0).address}

let entry_members read height initial =
  let module U = Octra_core.Validator_set_update in
  [U.active_meta_key; U.pending_meta_key] |> List.filter_map (fun key ->
    Option.map (fun raw -> U.of_string raw |> ok) (run (read key)))
  |> List.filter (fun (u : U.t) -> u.activate_epoch <= Int64.of_int height)
  |> List.sort (fun (a : U.t) b -> Int64.compare b.activate_epoch a.activate_epoch)
  |> function [] -> initial | u :: _ -> U.validator_set u |> ok

let entry_set store = entry_members (S.get_meta store)

let saved_context store ledger height stamp before set =
  let backend, env = member_context store ledger height stamp before set in
  let leader = Octra_consensus.C_types.leader_of set ~epoch_id:(Int64.of_int height) ~round:0 in
  backend, {env with X.proposer_addr = leader.address}

let test_saved_close () = Test_workspace.with_dir "saved-close" (fun directory ->
  let module C = Octra_consensus.C_types in
  let module H = Octra_consensus.C_hash in
  let module V = Octra_core.Reward_close in
  let weights = [160000; 80000; 80000; 80000] in
  let opening = idle_members (List.mapi (fun i weight -> i, weight) weights) in
  let store = run (S.open_store (Filename.concat directory "store")) in
  Fun.protect ~finally:(fun () -> run (S.close store)) (fun () ->
    let ledger = funded_members ~weights store in
    let state = start_time ~validators:opening money in
    let meta name = run (S.get_meta store name) in
    let root () = run (S.state_hash store) in
    let balance () = (L.find ledger (address 0)).balance in
    let nonce i = (L.find ledger (address i)).nonce + 1 in
    let vote seconds i =
      let proof = T.sign_clock state ~key:(key i) ~now_ms:(z (seconds * 1000)) ~through:4 |> ok in
      transaction ~nonce:(nonce i) ~stamp:(float_of_int seconds) i
        (V.encode {period = 0L; through = 4; signature = proof.bytes}) in
    let parent = ref (pulse_final ~stamp:0. ~fixed:true None 10 opening (root ()) (root ()) []) in
    let step height stamp txs =
      let set = entry_set store height opening and before = root () in
      let txs = Tx.consensus_order txs in
      List.iter (fun tx -> require "saved close transaction signature differs"
        (Octra_core.Tx_signature.check (Network chain) tx = Ok ())) txs;
      let previous = !parent in
      let module Time = Octra_consensus.Epoch_time in
      let rule = Octra_consensus.C_epoch_time_policy.rule_for_epoch ~chain_id:chain ~epoch_id:(Int64.of_int height) in
      let now = if height = 11 then 36. else 363. +. 10. *. float_of_int (height - 12) in
      let prior = Some (Time.of_seconds previous.certificate.header.ts |> ok) in
      require "saved close proposal clock differs" (Result.is_ok
        (Time.check_proposal ~rule ~kind:Time.Fresh ~now ~previous:prior ~entry:stamp));
      let prepare store ledger before = saved_context store ledger height stamp before set in
      let certify after = pulse_final ~stamp ~fixed:true (Some previous) height set before after txs in
      if height = 19 then begin
        let replay_args path wire after =
          parent := certify after;
          let encode p = Base64.encode_exn (Octra_consensus.C_codec.encode_parent_commit p) in
          ["--saved-block"; path; encode previous; encode !parent; wire] in
        member_paths ~replay_args "saved-close" directory store ledger height prepare txs
      end else begin
        run (member_step (prepare store ledger before) txs);
        parent := certify (root ())
      end;
      let header = !parent.certificate.header in
      let raw = Octra_node_runtime.Consensus_epoch_apply_guard.raw32_of_pre_root in
      require "saved close certified history differs" (header.parent_commit_hash = H.parent_commit_hash_opt (Some previous)
        && header.prev_state_root = previous.certificate.header.proposed_state_root
        && header.proposed_state_root = raw (root ()) && header.ts = stamp
        && header.epoch_id = Int64.succ previous.certificate.epoch_id)
    in
    let head = T.{height = 10L; root = X.normalize_ready_state_root (root ())} in
    let mark i = W.prepare ~state ~key:(key i) ~address:(address i) ~now_ms:(z 30000) ~head
      |> ok |> Option.get |> transaction i in
    step 11 35. (List.map mark [0; 1; 2]);
    step 12 362. [vote 362 0];
    let saved = meta V.meta_key in
    let votes = V.load state saved |> ok in
    require "prior close vote not recorded" (match votes with
      | [v] -> v.through = 4 && v.signature.signer = address 0
      | _ -> false);
    step 13 372. [transaction ~op_type:Tx.ValidatorExit ~nonce:(nonce 0) ~stamp:372. 0 "{}"];
    List.iter (fun (height, stamp) -> step height stamp []) [14, 382.; 15, 392.; 16, 402.; 17, 412.];
    let held = balance () in
    step 18 422. [transaction ~op_type:Tx.ValidatorWithdraw ~nonce:(nonce 0) ~stamp:422. 0 "{}"];
    let set = !parent.validator_set in
    let remaining = List.fold_left (fun sum (id, weight) ->
      if C.is_validator set id then Z.add sum weight else sum) Z.zero opening.weights in
    let registry = Registry.of_string (Option.get (meta Registry.meta_key)) |> ok in
    require "departure did not release principal" (Registry.find (address 0) registry = None
      && balance () = Z.add held (z 159000) && not (C.is_validator set (address 0))
      && C.is_validator set (address 4) && remaining = z 240000 && opening.quorum_weight = z 266667);
    require "withdrawal changed saved clock vote" (meta V.meta_key = saved);
    let cash = balance () in
    step 19 432. [vote 432 1; vote 432 2];
    let profile = Octra_core.Reward_profile.decode ~chain_id:chain (Option.get (meta Octra_core.Reward_profile.key)) |> ok in
    let final = W.load profile.context (meta W.meta_key) |> ok in
    let paid = Z.sub (balance ()) cash in
    require "saved vote did not complete payment" (T.period_id final = 1L && meta V.meta_key = Some "[]"
      && paid = z 40864 && meta (P.credit_key (address 0)) = Some "0"
      && Z.sub (Z.of_string (Option.get (meta "total_supply"))) (L.get_total_supply ledger) = z 600000);
    Printf.printf "event = saved_close epoch = %Ld remaining_weight = %s threshold = %s paid = %s\n%!"
      !parent.certificate.epoch_id (Z.to_string remaining) (Z.to_string opening.quorum_weight) (Z.to_string paid)))

let replay_entry ~chain ~prepare path previous current wire =
  let module C = Octra_consensus.C_types in
  let module H = Octra_consensus.C_hash in
  let module F = Octra_core.Set_fold in
  let raw = Octra_node_runtime.Consensus_epoch_apply_guard.raw32_of_pre_root in
  let decode encoded = Octra_consensus.C_codec.decode_parent_commit (Base64.decode_exn encoded) in
  let parent = decode previous and block = decode current in
  let txs = Yojson.Safe.Util.to_list (Yojson.Safe.from_string wire)
    |> List.map (fun tx -> Tx.of_network_yojson tx |> ok) in
  let header = block.certificate.header in
  let height = Int64.to_int header.epoch_id in
  let store = run (S.open_store path) in
  Fun.protect ~finally:(fun () -> run (S.close store)) (fun () ->
    let ledger = L.create store and before = run (S.state_hash store) in
    let raw_profile = Option.get (run (S.get_meta store Octra_core.Reward_profile.key)) in
    let profile = Octra_core.Reward_profile.decode ~chain_id:chain raw_profile |> ok in
    if T.uses_finalized_clock profile.context.clock then run (S.tag_epoch store (height - 1));
    let set = entry_set store height profile.context.validators in
    ignore (F.read_parent ~chain_id:chain parent |> ok);
    ignore (F.read_parent ~chain_id:chain block |> ok);
    let hashes = List.map (fun tx -> raw (Tx.hash tx)) txs in
    require "operator block inputs differ" (header.epoch_id = Int64.succ parent.certificate.epoch_id
      && header.parent_commit_hash = H.parent_commit_hash_opt (Some parent)
      && header.txid_hi = Int64.add parent.certificate.header.txid_hi (Int64.of_int (List.length hashes))
      && parent.certificate.header.proposed_state_root = raw before && header.prev_state_root = raw before
      && C.same_voting_set parent.validator_set (entry_set store (height - 1) profile.context.validators)
      && C.same_voting_set block.validator_set set
      && header.tx_list_hash = Octra_consensus.C_engine.tx_list_hash_for_header hashes);
    let backend, env = prepare store ledger height header.ts before set parent in
    require "operator replay leader differs" (header.creator_addr = env.X.proposer_addr);
    run (member_step (backend, env) txs);
    require "operator replay root differs" (raw (run (S.state_hash store)) = header.proposed_state_root))

type window_marks = All_marks | Other_marks | One_mark

let test_join_pulses ?payment ?mailbox ?receipt ?(work_vote = true) fixed marks = Test_workspace.with_dir "join-pulses" (fun dir ->
  let module C = Octra_consensus.C_types in
  let module F = Octra_core.Set_fold in
  let module U = Octra_core.Validator_set_update in
  let module N = Octra_node_runtime in
  let module A = N.Set_actor in
  let wallet = address 4 and pubkey = Base64.encode_exn (public 4) in
  let chain, weight, origin, parameters = match payment, mailbox with
    | None, None -> chain, z 100000, 0., parameters
    | tx, _ ->
      let origin = match tx with Some (p : Tx.t) -> ceil p.timestamp -. 24.
        | None -> floor (Unix.gettimeofday ()) -. 23. in
      "octra-mainnet", Octra_core.Validator_policy.min_bond, origin,
      {parameters with min_bond = Octra_core.Validator_policy.min_bond} in
  let transaction = transaction ~signing:(Octra_core.Tx_signature.Network chain) in
  let payment = ref payment and complete = ref None and delay = ref 0. and records = ref [] in
  let now ms = Z.add (Z.of_float (origin *. 1000.)) (z ms) in
  let clock = schedule chain (now 0) and validators = roster weight in
  let clock = if chain = "octra-mainnet" then T.finalized_clock clock else clock in
  let supply = Z.add (Z.sub supply context.validators.total_weight) validators.total_weight in
  let context = W.{clock; validators} in
  let opening = R.create (timed_policy clock) ~supply ~remaining:(Z.sub Octra_core.Denomination.max_supply supply)
    ~credit:Z.zero |> ok |> fun state -> R.start_period state ~id:0L ~stake:validators.total_weight |> ok in
  let registry = funded ~chain ~parameters (List.init 4 (fun _ -> Z.to_int weight)) in
  let store = run (S.open_store (Filename.concat dir "store")) in
  Fun.protect ~finally:(fun () -> run (S.close store)) (fun () ->
    let incumbents = List.fold_left (fun reg i -> Registry.mark_ready ~epoch:2L ~address:(address i)
      ~consensus_pubkey_b64:(Base64.encode_exn (public i)) reg |> ok) registry [0; 1; 2; 3] in
    let ledger = setup ~origin ~clock ~opening ~backing:(validators, incumbents) store in
    run (S.set_meta store Octra_core.Reward_epoch.epoch_key "10");
    run (S.set_meta store Octra_core.Reward_epoch.pool_key "0");
    let principal = Z.add weight (z 400000) in
    L.debit_amount_only ledger (address 3) principal |> ok;
    L.add_account_with_pubkey ledger wallet principal pubkey |> ok;
    run (L.flush_dirty_lwt ledger);
    let meta name = run (S.get_meta store name) in
    let state_root () = run (S.state_hash store) in
    require "unexpected opening pulse history" (meta F.meta_key = None);
    let load_set name = Option.map (fun raw -> U.of_string raw |> ok) (meta name) in
    let effective height = entry_set store height validators in
    let view = ref None and inputs = ref [] and faults = ref [] in
    let point () = Option.get !view in
    let qualify (snapshot : N.Status_read_rpc.enrollment_snapshot) =
      N.Set_control.qualifying ~address:wallet ~pubkey ~epoch:(snapshot.head_epoch + 1) snapshot in
    let actor = A.create {
      sample = (fun () -> let snapshot, _, set = point () in
        A.{epoch = Int64.of_int (snapshot.N.Status_read_rpc.head_epoch + 1);
          active = C.is_validator set wallet; bonded = qualify snapshot});
      read = (fun ~epoch -> let snapshot, _, _ = point () in
        require "pulse read moved" (epoch = Int64.of_int (snapshot.head_epoch + 1));
        Lwt.return_ok (Option.get snapshot.duty));
      peers = (fun () -> List.length validators.validators);
      warn = (fun _ reason -> faults := reason :: !faults);
      send = (fun ~epoch action ->
        let snapshot, (parent : C.parent_commit), _ = point () in
        require "unexpected joining duty" (action = A.Pulse && epoch = Int64.succ parent.certificate.epoch_id);
        let head = `String (string_of_int snapshot.head_epoch) in
        let msg = Yojson.Safe.to_string (`Assoc ["consensus_pubkey", `String pubkey;
          "head_epoch", head; "catchup_head_epoch", head; "state_root", `String snapshot.state_root;
          "config_hash", `String snapshot.config_hash; "chain_id", `String snapshot.chain_id;
          "head_proposal_id", `String (N.Text.raw_to_hex parent.certificate.proposal_id)]) in
        let nonce = (L.find ledger wallet).nonce + 1 in
        let signing = Octra_core.Tx_signature.Network chain in
        let draft = transaction ~nonce ~stamp:(origin +. Int64.to_float epoch) 4 msg in
        let tx = N.Set_delivery.sign ~timed:true ~at:None ~signing
          ~key:(Base64.encode_exn (E.priv_to_octets (key 4))) draft |> ok in
        require "pulse signature differs" (Octra_core.Tx_signature.verify signing tx pubkey);
        inputs := tx :: !inputs;
        Lwt.return_ok ())} in
    Fun.protect ~finally:(fun () -> run (A.shutdown actor)) (fun () ->
      let start = state_root () in
      let parent = ref (pulse_final ~chain ~stamp:(origin +. 10.) ~fixed None 10 validators start start []) in
      let starts = ref None in
      let opening = ref None and fee = ref Z.zero in
      let balance () = (L.find ledger wallet).balance in
      let credit name = Option.fold ~none:Z.zero ~some:Z.of_string (meta (name wallet)) in
      let stamp height = origin +. (match height with 103 -> 120. | 104 -> 123. | 105 -> 125. | 106 -> 362.
        | at -> float_of_int at +. (if at >= 24 && at < 103 then !delay else 0.)) in
      for height = 11 to 106 do
        let epoch = Int64.of_int height and before = state_root () in
        let due = Option.fold ~none:false ~some:(fun at -> epoch >= at) !starts in
        let set = effective height in
        require "pulse voting height differs" (C.is_validator set wallet = due);
        inputs := [];
        let h = height - 1 in
        if height >= 24 || T.uses_finalized_clock clock then run (S.tag_epoch store h);
        if height >= 24 then begin
          let commit, txid = if height = 24 && Option.is_some mailbox then
            run (S.get_commit_hash store), !parent.certificate.header.txid_hi else None, 0L in
          let head = Octra_core.Head_manifest.{schema_version = 3; generation = h; epoch_id = h;
            state_root = before; ledger_state_root = Some before; irmin_commit = commit; txid_hi = txid;
            txlog_seg = None; txlog_off = None; epochlog_off = None;
            commit_id = N.Text.raw_to_hex !parent.certificate.proposal_id; ts = stamp h;
            quorum_cert_hash = None; epoch_index_hash = None; epoch_index_root = None} in
          let snapshot = run (N.Status_read_rpc.load_validator_enrollment ~store ~head:(Some head)
            ~validator_address:wallet ~chain_id:chain ~config_hash:rebond_config ~automatic:true) |> ok in
          let read (point : Octra_core.Head_manifest.t) = entry_authority store point.epoch_id point.state_root !parent in
          if height = 24 then Option.iter (fun path ->
            let header = !parent.certificate.header in
            require "operator parent is not finalized" (header.epoch_id = 23L
              && header.chain_id = chain && header.ts = head.ts && header.proposed_state_root =
                N.Consensus_epoch_apply_guard.raw32_of_pre_root before);
            let account = Option.get (run (S.get_account store wallet)) in
            Operator_bond_lab.certificate path !parent;
            let tx, reply = Operator_bond_lab.receive path ~parent:read ~head ~snapshot ~store ~ledger ~account ~pubkey ~address:wallet in
            require "operator parent moved while signing" (state_root () = before
              && run (S.get_commit_hash store) = head.irmin_commit);
            delay := ceil tx.timestamp -. (origin +. 24.);
            payment := Some tx; complete := Some reply) mailbox;
          require "pulse permission differs" (qualify snapshot = Ok (height > 24 && not due));
          if height = 25 then begin
            require "pulse accepted other key" (Result.is_error (N.Set_control.qualifying ~address:wallet
              ~pubkey:(Base64.encode_exn (public 0)) ~epoch:height snapshot));
            require "pulse accepted other head" (Result.is_error (N.Set_control.qualifying ~address:wallet
              ~pubkey ~epoch:(height + 1) snapshot))
          end;
          view := Some (snapshot, !parent, set);
          require "pulse notice refused" (A.wake actor ~head:h = A.Accepted);
          run (Lwt.pause ());
          ignore (run (A.stats actor));
          List.iter failwith !faults;
          require "pulse cadence differs"
            (List.length !inputs = if height >= 25 && not due && (height - 25) mod 4 = 0 then 1 else 0);
          let draft member ms = run (N.Ready_sender.read_duty ~parent:read ~profile:(N.Ready_sender.fixed context)
            ~store ~head:(fun () -> Some head) ~address:(address member) ~now_ms:(fun () -> now ms)
            (N.Ready_sender.draft ~address:(address member) ~key:(key member))) |> ok in
          if height = 103 then require "entrant earned earlier window" (draft 4 102000 = None);
          if height = 105 then begin
            let roster = Option.get !opening in
            let members = List.init 5 Fun.id |> List.filter (fun who -> C.is_validator roster (address who)) in
            let signers = match marks with All_marks -> members
              | Other_marks -> List.filter ((<>) 4) members | One_mark -> [4] in
            let pool = run (N.Reward_pool.read_state ~parent:read ~store ~head:(fun () -> Some head) ~chain_id:chain head) |> ok |> Option.get in
            let pool = match pool with Open pool -> pool | Unopened _ -> failwith "expected open period" in
            require "work set differs from certified opening" (C.same_voting_set roster (pool.work 2 |> ok)
              && List.length members = roster.n && List.mem 4 members
              && List.for_all (fun who -> C.weight_of_addr roster (address who) = Some weight) members
              && (Z.geq (Z.mul weight (z (List.length signers))) roster.quorum_weight) = (marks <> One_mark));
            inputs := List.map (fun who ->
              let tx = match draft who 125000 with
                | Some tx -> tx | None -> failwith "member did not prepare work for certified opening" in
              let mark = W.decode tx.message |> ok in
              require "work mark has another opening" (mark.period = 0L && mark.window = 2
                && mark.head.height = 104L && mark.head.root = X.normalize_ready_state_root before);
              let after_burn = Z.sub tx.ou (Z.ediv (Z.add tx.ou (z 4)) (z 5)) in
              fee := Z.add !fee (Z.sub after_burn (Z.ediv after_burn (z 10)));
              tx) signers |> Tx.consensus_order;
            if Option.is_some !payment && Option.is_none mailbox then begin
              let i = List.find (fun i -> not (List.mem i members)) [0; 1; 2; 3] in
              let nonce = (L.find ledger (address i)).nonce + 1 in
              let tx = transaction ~nonce ~units:1002 ~amount:Z.one ~stamp:(stamp height)
                ~target:4 ~op_type:Tx.Standard i "" in
              inputs := Tx.consensus_order (tx :: !inputs);
              fee := Z.add !fee (z 721)
            end
          end;
          if height = 106 then begin
            let time = run (W.load_at store ~epoch:h context (meta W.meta_key)) |> ok in
            let authority = if T.uses_finalized_clock clock then Some (run (read head clock) |> ok) else None in
            let signers = match authority with None -> [0; 1; 2] | Some active ->
              let voters = T.closing_members active in
              List.filter (fun i -> C.is_validator voters (address i)) [0; 1; 2; 3] in
            require "closing signers differ" (List.length signers = 3);
            inputs := List.map (fun i ->
              let body = Octra_core.Reward_close.prepare_with authority ~state:time ~votes:[] ~key:(key i)
                ~address:(address i) ~now_ms:(now 362000) |> ok |> Option.get in
              transaction ~stamp:(stamp height) ~nonce:((L.find ledger (address i)).nonce + 1) i body)
              signers |> Tx.consensus_order
          end
        end;
        if height = 24 then inputs := [match !payment with
          | Some tx -> tx
          | None ->
            let proof = Registry.bond_message ~chain_id:chain ~address:wallet ~amount:weight ~nonce:1 ~pubkey:(public 4)
              |> E.sign ~key:(key 4) |> Base64.encode_exn in
            transaction ~op_type:Tx.ValidatorBond ~amount:weight 4
              (Yojson.Safe.to_string (`Assoc ["consensus_pubkey", `String pubkey; "proof", `String proof]))];
        let previous = !parent in
        let prepare view ledger = entry_context ~source:store ~chain ~parameters view ledger height (stamp height) before set previous in
        let backend, env = prepare store ledger in
        let cash = if height = 106 then balance () else Z.zero in
        List.iter (fun tx -> require "join signature differs"
          (Octra_core.Tx_signature.check (Octra_core.Tx_signature.Network chain) tx = Ok ())) !inputs;
        let copy = if Option.is_some !payment && (height = 24 || height = 106) then begin
          let path = Filename.concat dir ("replay-" ^ string_of_int height) in
          let commit = Option.get (run (S.get_commit_hash store)) in
          run (S.create_compact_store store ~expected_commit:commit ~target:path) |> ok |> ignore;
          let preview = run (Octra_core.State_preview.with_state ~base_store:store ~base_ledger:ledger
            ~expected_prev_root:before ~epoch_id:height ~proposal_id:"operator-entry" (fun view ledger ->
              let open Lwt.Syntax in
              let* () = member_step (prepare view ledger) !inputs in
              let+ root = S.state_hash view in Ok root)) |> ok in
          require "operator preview wrote to parent" (state_root () = before && run (S.get_commit_hash store) = Some commit);
          let record = if height = 24 && Option.is_some mailbox then Some (fun rows -> records := rows) else None in
          ignore (commit_close ?record backend env !inputs);
          require "operator footer differs from preview" (state_root () = preview);
          Some path
        end else begin
          let result = run (X.run ~backend ~env ~txs:!inputs ~process_tx:X.process_standard_tx) |> ok in
          List.iter (fun (row : X.tx_reject) -> failwith row.reason) result.artifacts.rejected;
          require "pulse transaction not confirmed" (List.map fst result.artifacts.confirmed = !inputs);
          None
        end in
        let state = F.of_string (Option.get (meta F.meta_key)) |> ok in
        let entry = Registry.of_string (Option.get (meta Registry.meta_key)) |> ok |> Registry.find wallet in
        if height >= 24 then require "pulse readiness height differs"
          ((Option.get entry).ready_epoch = if height < 89 then None else Some 89L);
        if not due then require "pulse span differs"
          (F.allows F.participating ~start:11L ~source:epoch ~address:wallet state = (height >= 89));
        begin match !starts, load_set U.pending_meta_key with
        | None, Some u when C.is_validator (U.validator_set u |> ok) wallet ->
          require "pulse schedule precedes eligibility" (height >= 89 && u.source_epoch = Some epoch);
          require "pulse activation delay differs" (u.activate_epoch = Int64.add epoch 8L);
          starts := Some u.activate_epoch
        | _ -> ()
        end;
        let installed = Option.fold ~none:false ~some:(fun u ->
          C.is_validator (U.validator_set u |> ok) wallet) (load_set U.active_meta_key) in
        require "installed voting roster differs" (installed = due);
        let vote = height <> 105 || work_vote in
        parent := pulse_final ~chain ~stamp:(stamp height) ~work_vote:vote ~fixed
          (Some previous) height set before (state_root ()) !inputs;
        if height = 24 then Option.iter (fun (tx : Tx.t) ->
          let header = !parent.certificate.header in
          let hash = Octra_node_runtime.Consensus_epoch_apply_guard.raw32_of_pre_root (Tx.hash tx) in
          require "operator payment not certified" (header.tx_list_hash = Octra_consensus.C_engine.tx_list_hash_for_header [hash]
            && header.chain_id = chain && header.epoch_id = 24L && (Option.get entry).bond = weight
            && tx.timestamp <= header.ts && header.ts -. tx.timestamp < 1.
            && (L.find ledger wallet).nonce = tx.nonce && balance () = Z.sub principal (Z.add weight tx.ou)
            && (L.find ledger Registry.escrow_address).balance = Z.add validators.total_weight weight);
          Printf.printf "event = operator_payment tx = %s amount = %s fee = %s epoch = %Ld\n%!"
            (Tx.hash tx) (Z.to_string tx.amount) (Z.to_string tx.ou) header.epoch_id) !payment;
        Option.iter (fun path ->
          let encode commit = Base64.encode_exn (Octra_consensus.C_codec.encode_parent_commit commit) in
          let wire = Yojson.Safe.to_string (`List (List.map Tx.to_yojson !inputs)) in
          let image = Unix.realpath Sys.executable_name in
          let args = [|image; "--replay-entry"; path; encode previous; encode !parent; wire|] in
          require "operator replay failed" (run (Lwt_process.exec (image, args)) = Unix.WEXITED 0);
          let cold = run (S.open_store path) in
          Fun.protect ~finally:(fun () -> run (S.close cold)) (fun () ->
            require "operator persisted replay differs" (run (S.state_hash cold) = state_root ()));
          Printf.printf "event = operator_replay epoch = %d root = %s\n%!" height (state_root ());
          if height = 24 then Option.iter (fun reply ->
            Option.iter (fun dir -> Operator_bond_lab.certificate dir !parent) mailbox;
            reply !parent !records) !complete) copy;
        if !starts = Some epoch then Option.iter (fun dir -> Operator_bond_lab.certificate dir !parent) mailbox;
        if height = 103 then opening := Some !parent.validator_set;
        if height = 106 then begin
          let stake = (Option.get !opening).total_weight in
          let unit = Z.mul (z 4) Octra_core.Denomination.max_supply in
          let share precision amount =
            let ticks = Z.mul weight (Z.ediv (Z.mul precision amount) stake) in
            Z.ediv_rem ticks precision in
          let worked = marks = All_marks in
          let issued, remain = share (Z.mul (z 10) unit) (if worked then weight else Z.zero) in
          let fees, dust = share unit (if worked then !fee else Z.zero) in
          let leader = if env.proposer_addr = wallet then z 240 else Z.zero in
          let report = Printf.sprintf "entrant payout: cash %s issue %s fee %s leader %s stake %s issue credit %s/%s fee credit %s/%s"
            (Z.to_string (Z.sub (balance ()) cash)) (Z.to_string issued) (Z.to_string fees) (Z.to_string leader)
            (Z.to_string stake) (Z.to_string (credit P.credit_key)) (Z.to_string remain)
            (Z.to_string (credit Octra_core.Reward_fee_settle.credit_key)) (Z.to_string dust) in
          require report
            (balance () = Z.add cash (Z.add leader (Z.add issued fees))
            && credit P.credit_key = remain && credit Octra_core.Reward_fee_settle.credit_key = dust
            && (Z.sign issued > 0) = worked);
          require "entrant payout changed private supply"
            (Z.sub (Z.of_string (Option.get (meta "total_supply"))) (L.get_total_supply ledger) = z 600000);
          let profile = Octra_core.Reward_profile.decode ~chain_id:chain
            (Option.get (meta Octra_core.Reward_profile.key)) |> ok in
          require "entrant period did not close" (T.period_id (W.load profile.context (meta W.meta_key) |> ok) = 1L);
          Option.iter (fun record ->
            require "fee fraction differs" (Z.equal (Z.mul (z 4) dust) unit);
            let rows = List.init 5 (fun i ->
              let addr = address i in
              (L.find ledger addr).balance, meta (P.credit_key addr), meta (Octra_core.Reward_fee_settle.credit_key addr)) in
            record previous !parent rows) receipt;
          Option.iter (fun dir -> Operator_bond_lab.certificate dir !parent) mailbox;
          Printf.printf "event = entrant_payout marks = %s cash = %s issue = %s fee = %s leader = %s stake = %s issue_credit = %s fee_credit = %s\n%!"
            (match marks with All_marks -> "all" | Other_marks -> "others" | One_mark -> "one")
            (Z.to_string (Z.sub (balance ()) cash)) (Z.to_string issued) (Z.to_string fees)
            (Z.to_string leader) (Z.to_string stake) (Z.to_string remain) (Z.to_string dust)
        end
      done;
      require "first vote not reached" (C.is_validator !parent.validator_set wallet);
      Printf.printf "event = first_precommit epoch = %Ld witness = %s\n%!" (Option.get !starts)
        (if fixed then "fixed" else "rotating"))))

let operator_payment value =
  let field = Yojson.Safe.Util.member in
  let tx = Tx.of_network_yojson (field "tx" value) |> ok in
  require "operator payment identity differs" (field "tx_hash" value = `String (Tx.hash tx)
    && tx.from = address 4 && tx.to_ = Registry.escrow_address && tx.amount = Octra_core.Validator_policy.min_bond
    && tx.op_type = Tx.ValidatorBond && tx.nonce = 1 && Z.geq tx.ou (Tx.ou_cost tx)
    && tx.public_key = Some (Base64.encode_exn (public 4))
    && Octra_core.Tx_signature.check (Network "octra-mainnet") tx = Ok ());
  let module Q = Octra_consensus.C_parent_commit in
  let observe work_vote =
    let seen = ref None in
    let receipt parent child rows = seen := Some (parent, child, rows) in
    test_join_pulses ~payment:tx ~work_vote ~receipt true All_marks;
    Option.get !seen in
  let left, first, earned = observe true in
  let right, second, paid = observe false in
  require "work certificate pair differs" (Q.same_block left right && Q.hash left <> Q.hash right
    && List.mem (address 4) (Q.participants left) && not (List.mem (address 4) (Q.participants right)));
  let a = first.certificate.header and b = second.certificate.header in
  require "payment parent differs" (a.parent_commit_hash = Q.hash left && b.parent_commit_hash = Q.hash right);
  require "payment inputs differ" (a.epoch_id = 106L && b.epoch_id = a.epoch_id && a.ts = b.ts
    && a.creator_addr = b.creator_addr && a.tx_list_hash = b.tx_list_hash);
  require "payment depends on closing voters" (earned = paid)

let operator_command binary = Test_workspace.with_dir "operator-payment" (fun dir ->
  let path = Filename.concat dir "wallet.json" in
  let wallet = `Assoc ["address", `String (address 4); "pub", `String (Base64.encode_exn (public 4));
    "priv", `String (Base64.encode_exn (E.priv_to_octets (key 4)))] in
  let file = open_out_gen [Open_wronly; Open_creat; Open_excl; Open_binary] 0o600 path in
  Fun.protect ~finally:(fun () -> close_out file) (fun () -> Yojson.Safe.to_channel file wallet);
  let args = [|binary; "--prepare"; "--wallet"; path; "--rpc"; "http://127.0.0.1:0";
    "--chain-id"; "octra-mainnet"; "--op"; "validator_bond"; "--amount"; "1000000"; "--nonce"; "1"|] in
  let raw = run (Lwt_process.with_process_in ~timeout:10. (binary, args) (fun child ->
    let open Lwt.Syntax in
    let* raw = Lwt_io.read child#stdout in
    let+ status = child#status in
    require "operator preparation failed" (status = Unix.WEXITED 0);
    raw)) in
  operator_payment (Yojson.Safe.from_string raw))

let test_entry_cash () =
  List.iter (fun fixed -> test_join_pulses fixed All_marks) [false; true];
  List.iter (test_join_pulses true) [Other_marks; One_mark]

let rebond_rules ((backend : X.backend), env) =
  let fold epoch = Result.map (fun (ctx : X.fold_ctx) ->
    {ctx with ready_mode = Octra_core.Rule_graph.Active; ready_ref_mode = Octra_core.Rule_graph.Active;
      ready_config_hash = Some rebond_config}) (backend.fold epoch) in
  {backend with fold}, env

let rebond_close store ledger parent = rebond_rules (active_context 20 362. store ledger parent)
let return_close store ledger parent = rebond_rules (active_context 32 842. store ledger parent)

let wallet_block ~stamp store ledger parent height set txs =
  let module C = Octra_consensus.C_types in
  let module F = Octra_core.Set_fold in
  let _, _, members = F.read_parent ~chain_id:chain parent |> ok in
  let backend, env = rebond_rules (member_context store ledger height
    stamp (run (S.state_hash store)) set) in
  let fold epoch = Result.map (fun (ctx : X.fold_ctx) -> {ctx with mode = Octra_core.Rule_graph.Active;
    ready_exec_mode = Octra_core.Rule_graph.Active; start = 13L; parent = Some parent; members})
    (backend.fold epoch) in
  let env = {env with X.proposer_addr = (C.leader_of set ~epoch_id:(Int64.of_int height) ~round:0).address} in
  let applied = run (X.run ~backend:{backend with fold} ~env ~txs ~process_tx:X.process_standard_tx) |> ok in
  let confirmed = List.map fst applied.artifacts.confirmed in
  require "wallet block receipts differ" (confirmed = txs && applied.artifacts.rejected = []
    && applied.post_state_root = run (S.state_hash store));
  pulse_final ~stamp ~fixed:true (Some parent) height set env.prev_state_root applied.post_state_root confirmed

let wallet_open store =
  let module U = Octra_core.Validator_set_update in
  let registry = List.fold_left (fun reg i -> Registry.mark_ready ~epoch:2L ~address:(address i)
    ~consensus_pubkey_b64:(Base64.encode_exn (public i)) reg |> ok)
    (funded (List.init 5 (fun _ -> 100000))) [1; 2; 3; 4] in
  let ledger = setup store in
  L.debit_amount_only ledger (address 3) (z 100000) |> ok;
  L.credit ledger Registry.escrow_address (z 100000) |> ok;
  run (L.flush_dirty_lwt ledger);
  run (S.set_meta store Registry.meta_key (Registry.to_string registry));
  run (S.set_meta store Octra_core.Reward_epoch.epoch_key "10");
  run (S.set_meta store Octra_core.Reward_epoch.pool_key "0");
  let root () = run (S.state_hash store) in
  let parent = pulse_final ~fixed:true None 10 validators (root ()) (root ()) [] in
  let advance parent height =
    let before = root () in
    run (member_step (member_context store ledger height (float_of_int height) before validators) []);
    pulse_final ~fixed:true (Some parent) height validators before (root ()) [] in
  let parent = advance (advance parent 11) 12 in
  let next = run (S.get_meta store U.pending_meta_key) |> Option.get |> U.of_string |> ok in
  require "wallet roster delay differs" (next.activate_epoch = 13L);
  let set = U.validator_set next |> ok in
  wallet_block ~stamp:13. store ledger parent 13 set []

type wallet_race = Release | Spend | Clock_first

let wallet_owner race dir store (parent : Octra_consensus.C_types.parent_commit) prior =
  let module N = Octra_node_runtime in
  let module Owner = N.Ready_sender in
  let module A = N.Ready_actor in
  let module Pool = Octra_core.Tx_staging in
  let module F = Octra_core.Set_fold in
  let ledger = L.create store and wallet = address 0 in
  let pubkey = Base64.encode_exn (public 0) in
  let nonce () = (L.find ledger wallet).nonce in
  let first = nonce () + 1 in
  let now_ms () = z 242000 in
  let pin (commit : Octra_consensus.C_types.parent_commit) =
    let cert = commit.certificate in
    let epoch = Int64.to_int cert.epoch_id in
    let state_root = run (S.state_hash store) in
    require "wallet certified root differs"
      (cert.header.proposed_state_root = N.Consensus_epoch_apply_guard.raw32_of_pre_root state_root);
    run (S.tag_epoch store epoch);
    Octra_core.Head_manifest.{schema_version = 3; generation = epoch; epoch_id = epoch; state_root;
      ledger_state_root = Some state_root; irmin_commit = None; txid_hi = cert.header.txid_hi; txlog_seg = None;
      txlog_off = None; epochlog_off = None; commit_id = N.Text.raw_to_hex cert.proposal_id; ts = cert.header.ts;
      quorum_cert_hash = None; epoch_index_hash = None; epoch_index_root = None} in
  let head = ref (pin parent) in
  let current () = Some !head in
  let read_pool () = run (N.Reward_pool.read_state ~store ~head:current ~chain_id:chain !head) in
  let pool = ref (read_pool ()) in
  let profile ~epoch = Some (N.Reward_pool.view_profile ?rules:None ~chain_id:chain ~epoch:(epoch - 1)) in
  let reward = run (Owner.prepare_using ~profile ~store ~head:current ~address:wallet ~key:(key 0) ~now_ms)
    |> ok |> Option.get in
  require "opening wallet has no clock vote" (reward.nonce = first && Octra_core.Reward_close.is_close reward.message
    && N.Reward_pool.check !pool reward = Ok ());
  let read_enrollment (cert : Octra_consensus.C_types.parent_commit) =
    let state = run (N.Status_read_rpc.load_validator_enrollment ~store ~head:(current ())
      ~validator_address:wallet ~chain_id:chain ~config_hash:rebond_config ~automatic:true) |> ok in
    {state with head_proposal_id = Some (N.Text.raw_to_hex cert.certificate.proposal_id)} in
  let snapshot = ref (read_enrollment parent) in
  require "wallet cannot enroll" (N.Set_control.qualifying ~address:wallet ~pubkey ~epoch:14 !snapshot = Ok true
    && !snapshot.duty <> None);
  let bond = (Option.get !snapshot.entry).bonded_epoch in
  let active = Octra_core.Rule_graph.Active in
  let runtime = {(pool_runtime (fun () -> !pool)) with
    duty = (fun () -> Ok {cfg = Octra_core.Set_fold.participating; point = Some (Int64.of_int !head.epoch_id, active); marks = false});
    queue_head = (fun () -> Some (Int64.of_int !head.epoch_id))} in
  let stage = N.Node_rest_facade.add_tx_to_staging ~relay:false ~bft_mode:true runtime ledger in
  let blocked = ref 0 and posts = ref [] and rewards = ref [] and warnings = ref [] in
  let available ~nonce:n ~hash =
    let free = n = nonce () + 1 && (Pool.duty_nonce wallet (nonce ()) = Some n
      || Option.fold ~none:false ~some:(fun id -> Option.is_some (Pool.find_by_hash id)) hash) in
    if not free && Option.is_some hash then incr blocked;
    free in
  let check generation tx = N.Set_control.eligible ~pulse:true ~marks:true ~mode:active
    ~head:(Int64.of_int !head.epoch_id) ~bonded_epoch:generation ~snapshot:(Ok !snapshot) tx in
  let record sent tx = Lwt.return (Result.map (fun id -> sent := id :: !sent) (stage tx)) in
  let attempts = ref [] in
  let post ~current generation tx =
    attempts := Tx.hash tx :: !attempts;
    if generation <> bond || not (current ()) then Lwt.return_error "wallet post lost ownership"
    else record posts tx in
  let request () : Owner.request =
    let height = `String (string_of_int !snapshot.head_epoch) and proposal = !head.commit_id in
    let message = Yojson.Safe.to_string (`Assoc ["consensus_pubkey", `String pubkey; "head_epoch", height;
      "catchup_head_epoch", height; "config_hash", `String rebond_config; "chain_id", `String chain;
      "state_root", `String !snapshot.state_root; "head_proposal_id", `String proposal]) in
    {height = Int64.of_int (!snapshot.head_epoch + 1); root = !snapshot.state_root; bond;
      proposal = Some proposal; message} in
  let signed = ref 0 in
  let sign row ~nonce =
    incr signed;
    let allowed = if race = Clock_first then prior <> None && !head.epoch_id = 14 && nonce = first + 1
      else prior = None && nonce = first in
    if not allowed || row <> request () then Error "unexpected wallet signature" else
    let tx = Tx.{from = wallet; to_ = wallet; amount = Z.zero; nonce; ou = Z.zero;
      timestamp = Z.to_float (now_ms ()) /. 1000.; signature = ""; public_key = Some pubkey;
      message = Some row.message; op_type = ValidatorReady; encrypted_data = None} in
    N.Set_delivery.sign ~timed:true ~at:None ~signing:(runtime.signing ())
      ~key:(Base64.encode_exn (E.priv_to_octets (key 0))) tx |> Result.map Option.some in
  let control : Owner.control = {rewards = true; available; check; sign; post} in
  let _, restore = Owner.journal ~directory:(Filename.concat dir "reward_sender") ~chain_id:chain ~address:wallet in
  let journal () = run (restore ()) |> ok in
  let saved id = match journal () with
    | Some (Owner.Enrollment (generation, tx)) -> race <> Clock_first && generation = bond && Tx.hash tx = id
    | Some (Owner.Reward tx) -> race = Clock_first && Tx.hash tx = id && tx = reward
    | _ -> false in
  let await_io label f =
    let open Lwt.Syntax in
    let rec wait () = let* ready = f () in
      if ready then Lwt.return_unit else let* () = Lwt_unix.sleep 0.001 in wait () in
    try run (Lwt_unix.with_timeout 2. wait) with Lwt_unix.Timeout -> failwith label in
  let await label f = await_io label (fun () -> Lwt.return (f ())) in
  let rival = transaction ~nonce:first ~op_type:Tx.Standard ~amount:Z.one ~target:1 0 "" in
  Option.iter (fun id ->
    require "cold journal differs" (saved id && (id = Tx.hash reward) = (race = Clock_first) && id <> Tx.hash rival);
    require "competing transaction not staged" (stage rival = Ok (Tx.hash rival))) prior;
  let visible = ref (Option.is_some prior) in
  let owner = Owner.launch ~control ~profile ~chain_id:chain ~store
    ~head:(fun () -> if !visible then current () else None) ~address:wallet ~key:(key 0) ~directory:dir
    ~now_ms ~send:(record rewards) ~warn:(fun reason -> warnings := reason :: !warnings) in
  Fun.protect ~finally:(fun () -> run (Owner.shutdown owner); Pool.clear ()) (fun () ->
    let pulse () = run (S.get_meta store F.meta_key) |> Option.get |> F.of_string |> ok |> F.receipt ~address:wallet in
    let finalize previous tx stamp =
      let height = !head.epoch_id + 1 in
      let staged = Option.get (Pool.find_by_hash (Tx.hash tx)) in
      require "wallet finalized a different input" (staged = tx
        && Octra_core.Tx_signature.verify (runtime.signing ()) staged pubkey);
      let commit = wallet_block ~stamp store ledger previous height previous.validator_set [staged] in
      let header = commit.certificate.header in
      let expected = N.Consensus_epoch_apply_guard.raw32_of_pre_root (Tx.hash staged) in
      require "wallet certificate differs from staged operation"
        (header.tx_list_hash = Octra_consensus.C_engine.tx_list_hash_for_header [expected]
        && header.parent_commit_hash = Octra_consensus.C_hash.parent_commit_hash_opt (Some previous)
        && header.prev_state_root = previous.certificate.header.proposed_state_root
        && header.txid_hi = Int64.succ previous.certificate.header.txid_hi && header.ts = stamp);
      Pool.remove_processed [Tx.hash staged];
      head := pin commit;
      pool := read_pool ();
      snapshot := read_enrollment commit;
      commit in
    let retired () =
      require "spent wallet stopped" (Owner.wake owner);
      await_io "spent journal retained" (fun () -> Lwt.map (fun item -> ok item = None) (restore ())) in
    let clock_receipt tx =
      let module Close = Octra_core.Reward_close in
      let vote = Close.decode tx.Tx.message |> ok in
      let time = match Option.get (ok !pool) with Open pool -> pool.time | Unopened _ -> failwith "expected open period" in
      let votes = Close.load time (run (S.get_meta store Close.meta_key)) |> ok in
      require "wallet clock receipt differs" (match votes with
        | [v] -> v.T.through = vote.through && v.signature.signer = wallet && v.signature.bytes = vote.signature
        | _ -> false) in
    match prior with
    | None when race = Clock_first ->
      visible := true;
      require "clock wallet did not wake" (Owner.wake owner);
      await "opening clock not staged" (fun () -> !rewards <> []);
      let id = Tx.hash reward in
      require "wallet lost opening clock" (!rewards = [id] && !attempts = [] && !signed = 0
        && saved id && nonce () = first - 1);
      id
    | None ->
      visible := true;
      require "wallet offer refused" (Owner.offer owner (request ()));
      await "enrollment not posted" (fun () -> !posts <> []);
      let id = List.hd !posts in
      let tx = Option.get (Pool.find_by_hash id) in
      require "wallet lost pending enrollment" (saved id && !signed = 1 && !rewards = [] && !warnings = []
        && id <> Tx.hash reward && tx.nonce = reward.nonce && nonce () = first - 1
        && Octra_core.Tx_signature.verify (runtime.signing ()) tx pubkey);
      id
    | Some id ->
      await "restore missed nonce conflict" (fun () -> !blocked > 0);
      if race = Clock_first then begin
        let before = !blocked in
        require "clock wallet refused enrollment" (Owner.offer owner (request ()));
        await "offer did not recheck restored vote" (fun () -> !blocked > before)
      end;
      for _turn = 1 to 9 do
        let before = !blocked in
        require "occupied wallet stopped" (Owner.wake owner);
        await "occupied wallet did not recheck" (fun () -> !blocked > before);
        require "occupied wallet replaced journal" (saved id && !attempts = [] && !signed = 0 && !rewards = []
          && Pool.find_by_hash (Tx.hash rival) = Some rival && nonce () = first - 1)
      done;
      require "occupied wallet reported a fault" (!warnings = []);
      let old = Option.get (journal ()) in
      let commit = if race = Spend then begin
        let old_pulse = (pulse ()).pulse and paid = (L.find ledger (address 1)).balance in
        let commit = finalize parent rival 242. in
        require "transfer credited enrollment" (nonce () = first && old_pulse = None && (pulse ()).pulse = None
          && (Option.get !snapshot.entry).ready_epoch = None && Z.equal (L.find ledger (address 1)).balance (Z.succ paid)
          && !attempts = [] && Pool.find_by_hash id = None);
        commit
      end else begin
        Pool.remove_processed [Tx.hash rival];
        require "free wallet stopped" (Owner.wake owner);
        let sent = if race = Clock_first then rewards else posts in
        await "restored duty not posted" (fun () -> !sent <> []);
        require "wallet replaced restored duty" (!sent = [id] && !signed = 0 && saved id && nonce () = first - 1);
        let tx = Option.get (Pool.find_by_hash id) in
        let commit = finalize parent tx 242. in
        require "wallet receipt nonce differs" (nonce () = first);
        if race = Clock_first then begin
          clock_receipt tx;
          require "restored clock credited enrollment" ((pulse ()).pulse = None && !attempts = [])
        end else require "wallet enrollment did not confirm" ((pulse ()).pulse = Some 14L);
        commit
      end in
      require "finalized nonce was not consumed"
        (run (Owner.status_item ~profile ~store ~head:current control old) = A.Consumed);
      retired ();
      if race = Clock_first then begin
        require "wallet no longer qualifies" (N.Set_control.qualifying ~address:wallet ~pubkey ~epoch:15 !snapshot = Ok true);
        require "fresh enrollment refused" (Owner.offer owner (request ()));
        await "next enrollment missing" (fun () -> !posts <> []);
        let tx = Option.get (Pool.find_by_hash (List.hd !posts)) in
        require "next enrollment differs" (tx.nonce = first + 1 && tx.message = Some (request ()).message
          && !attempts = [Tx.hash tx] && !signed = 1 && !rewards = [id]
          && journal () = Some (Owner.Enrollment (bond, tx)));
        ignore (finalize commit tx 243.);
        require "next enrollment not confirmed" ((pulse ()).pulse = Some 15L && nonce () = first + 1);
        clock_receipt reward
      end else begin
        require "next wallet duty stopped" (Owner.wake owner);
        await "next wallet duty missing" (fun () -> !rewards <> []);
        let next = Option.get (Pool.find_by_hash (List.hd !rewards)) in
        require "next wallet vote differs" (!attempts = (if race = Spend then [] else [id])
          && !signed = 0 && next.nonce = first + 1 && next.message = reward.message
          && Octra_core.Tx_signature.verify (runtime.signing ()) next pubkey && journal () = Some (Owner.Reward next));
        if race = Spend then begin
          ignore (finalize commit next 243.);
          clock_receipt next;
          require "spent enrollment was posted" (!attempts = [] && (pulse ()).pulse = None && nonce () = first + 1)
        end
      end;
      require "wallet reported duty failure" (!warnings = []);
      id)

let wallet_nonce_trial race = Test_workspace.with_dir "wallet-nonce" (fun dir ->
  let path = Filename.concat dir "store" in
  let store = run (S.open_store path) in
  let parent, id = Fun.protect ~finally:(fun () -> run (S.close store)) (fun () ->
    let parent = wallet_open store in
    parent, wallet_owner race dir store parent None) in
  let image = Unix.realpath Sys.executable_name in
  let certificate = Octra_consensus.C_codec.encode_parent_commit parent |> Base64.encode_exn in
  let mode = match race with Release -> "release" | Spend -> "spend" | Clock_first -> "clock" in
  require ("cold wallet refused: " ^ mode) (run (Lwt_process.exec (image,
    [|image; "--wallet-owner"; mode; dir; certificate; id|])) = Unix.WEXITED 0))

let test_wallet_nonce () = List.iter wallet_nonce_trial [Release; Clock_first; Spend]

let test_wallet_rebond () = Test_workspace.with_dir "wallet-rebond" (fun dir ->
  let module C = Octra_consensus.C_types in
  let module U = Octra_core.Validator_set_update in
  let module F = Octra_core.Reward_fee_settle in
  let store = run (S.open_store (Filename.concat dir "store")) in
  Fun.protect ~finally:(fun () -> run (S.close store)) (fun () ->
    let ledger = funded_members store in
    let wallet = address 0 in
    let balance who = (L.find ledger who).balance in
    let nonce i = (L.find ledger (address i)).nonce + 1 in
    let meta name = run (S.get_meta store name) |> Option.get in
    let entry () = Registry.find wallet (Registry.of_string (meta Registry.meta_key) |> ok) in
    let root () = run (S.state_hash store) in
    let head epoch = T.{height = Int64.of_int (epoch - 1); root = X.normalize_ready_state_root (root ())} in
    let step epoch stamp set txs =
      let backend, env = rebond_rules (member_context store ledger epoch stamp (root ()) set) in
      let result = run (X.run ~backend ~env ~txs ~process_tx:X.process_standard_tx) |> ok in
      match result.artifacts.rejected with
      | row :: _ -> failwith (Printf.sprintf "rebond epoch %d: %s" epoch row.reason)
      | [] ->
        let hashes xs = List.map Tx.hash xs |> List.sort String.compare in
        require "rebond transaction not confirmed" (hashes (List.map fst result.artifacts.confirmed) = hashes txs) in
    let marks ?(state = initial) epoch now set ids =
      let head = head epoch in
      List.map (fun i ->
        W.prepare_with ~validators:set ~state ~key:(key i) ~address:(address i) ~now_ms:(z now) ~head
        |> ok |> Option.get |> transaction ~nonce:(nonce i) i) ids in
    let scheduled height =
      let update = U.of_string (meta U.pending_meta_key) |> ok in
      require "rebond snapshot height differs" (update.activate_epoch = Int64.of_int height);
      update, U.validator_set update |> ok in
    let promoted update = require "rebond set was not promoted" (U.of_string (meta U.active_meta_key) = Ok update) in
    step 11 35. validators (marks 11 30000 validators [0; 1; 2]);
    step 12 45. validators [transaction ~op_type:Tx.ValidatorExit ~nonce:(nonce 0) 0 "{}"];
    require "exit did not retain bonded principal" ((Option.get (entry ())).exit_epoch = Some 12L);
    let leaving, away = scheduled 13 in
    require "exiting wallet still assigned" (C.pubkey_of_addr away wallet = None && away.total_weight = z 400000);
    step 13 60. away [];
    promoted leaving;
    let cash = balance wallet and held = balance Registry.escrow_address in
    step 14 90. away (transaction ~op_type:Tx.ValidatorWithdraw ~nonce:(nonce 0) 0 "{}" ::
      marks 14 90000 away [1; 2; 3]);
    require "principal withdrawal not applied" (entry () = None && balance wallet = Z.add cash (z 99000)
      && balance Registry.escrow_address = Z.sub held (z 100000));
    let amount = z 125000 and pubkey = public 0 in
    let bond () =
      let n = nonce 0 in
      let proof = Registry.bond_message ~chain_id:chain ~address:wallet ~amount ~nonce:n ~pubkey
        |> E.sign ~key:(key 0) |> Base64.encode_exn in
      let body = Yojson.Safe.to_string (`Assoc ["consensus_pubkey", `String (Base64.encode_exn pubkey);
        "proof", `String proof]) in
      transaction ~op_type:Tx.ValidatorBond ~amount ~nonce:n 0 body in
    let cash = balance wallet and held = balance Registry.escrow_address in
    step 15 105. away [bond ()];
    let new_entry = Option.get (entry ()) in
    require "rebond reused exiting registration" (new_entry.pubkey = pubkey && new_entry.bond = amount
      && new_entry.bonded_epoch = 15L && new_entry.ready_epoch = None && new_entry.exit_epoch = None
      && balance wallet = Z.sub cash (Z.add amount (z 1000)) && balance Registry.escrow_address = Z.add held amount);
    let enrollment height =
      let at = `String (string_of_int (height - 1)) in
      ["consensus_pubkey", `String (Base64.encode_exn pubkey);
        "head_epoch", at; "state_root", `String (head height).root; "chain_id", `String chain;
        "config_hash", `String rebond_config; "catchup_head_epoch", at] in
    let fields = enrollment 16 in
    let registration fields = transaction ~nonce:(nonce 0) 0 (Yojson.Safe.to_string (`Assoc fields)) in
    let valid = registration fields in
    let old_marks = meta W.meta_key and old_votes = run (S.get_meta store Octra_core.Reward_close.meta_key) in
    let backend, env = rebond_rules (member_context store ledger 16 115. (root ()) away) in
    List.iter (fun (label, tx) ->
      run (S.begin_epoch_batch store);
      L.begin_journal ledger |> ok;
      let before = run (S.get_batch_tree_hash store) and saved = accounts ledger in
      let result = run (Octra_core.Tx_savepoint.run ~ledger ~store (fun () ->
        X.process_standard_tx ~backend ~env tx)) in
      require label (Result.is_error result && run (S.get_batch_tree_hash store) = before && accounts ledger = saved);
      S.abort_epoch_batch store;
      L.abort_journal ledger |> ok) [
        "different enrollment signature accepted", {valid with Tx.signature = Base64.encode_exn (String.make 64 'x')};
        "different enrollment profile accepted", registration (("config_hash", `String (String.make 64 'f'))
          :: List.remove_assoc "config_hash" fields);
        "mixed enrollment accepted", registration (("reward_window", `List []) :: fields)];
    step 16 115. away [valid];
    require "enrollment marked paid work" (meta W.meta_key = old_marks
      && run (S.get_meta store Octra_core.Reward_close.meta_key) = old_votes);
    require "signed enrollment not recorded" ((Option.get (entry ())).ready_epoch = Some 16L);
    let joining, back = scheduled 17 in
    require "rebond omitted or inherited old weight" (C.pubkey_of_addr back wallet = Some pubkey
      && C.weight_of_addr back wallet = Some amount && back.total_weight = z 525000);
    step 17 120. back [];
    promoted joining;
    step 18 150. back (marks 18 150000 back [0; 1; 2; 3]);
    let profile () = Octra_core.Reward_profile.decode ~chain_id:chain (meta Octra_core.Reward_profile.key) |> ok in
    let time epoch = run (W.load_at store ~epoch (profile ()).context (Some (meta W.meta_key))) |> ok in
    let votes ?(ids = [1; 2; 3]) epoch through now =
      let time = time epoch in
      List.map (fun i ->
        let proof = T.sign_clock time ~key:(key i) ~now_ms:(z now) ~through |> ok in
        transaction ~nonce:(nonce i) i (Octra_core.Reward_close.encode
          {period = T.period_id time; through; signature = proof.bytes})) ids in
    let cash = balance wallet in
    step 19 242. back (votes 18 2 242000);
    let issue () = Z.of_string (meta (P.credit_key wallet)) and fee () = Z.of_string (meta (F.credit_key wallet)) in
    require "absent window earned or released wallet credit" (balance wallet = cash
      && issue () = Z.of_string "1000000000000000000000" && fee () = Z.of_string "2880000000000000000");
    member_paths "wallet-rebond-close" dir store ledger 20 rebond_close (votes 19 4 362000);
    require "rebond work cash or remainder differs" (Z.sub (balance wallet) cash = z 50214
      && issue () = Z.of_string "20952380952375000" && fee () = Z.of_string "2857142857125000");
    require "rebond close did not roll over" (C.same_voting_set (profile ()).context.validators back
      && T.period_id (time 20) = 1L);
    let saved_issue = issue () and saved_fee = fee () in
    step 21 365. back [];
    step 22 390. back [];
    step 23 410. back [transaction ~nonce:(nonce 3) ~op_type:Tx.Standard ~target:4 ~amount:(z 50000) 3 ""];
    step 24 420. back [transaction ~op_type:Tx.ValidatorExit ~nonce:(nonce 0) 0 "{}"];
    let leaving, outside = scheduled 25 in
    require "wallet did not leave again" (C.same_voting_set outside away);
    step 25 450. outside [];
    promoted leaving;
    let cash = balance wallet and held = balance Registry.escrow_address in
    step 26 602. outside (transaction ~op_type:Tx.ValidatorWithdraw ~nonce:(nonce 0) 0 "{}"
      :: votes ~ids:[1; 2; 3; 4] 25 4 602000);
    let absent () = Z.of_string (meta P.absent_key) in
    require "withdrawn credit differs" (entry () = None && T.period_id (time 26) = 2L
      && C.same_voting_set (profile ()).context.validators outside && issue () = saved_issue && fee () = saved_fee
      && absent () = saved_issue && balance wallet = Z.add cash (Z.sub amount (z 1000))
      && balance Registry.escrow_address = Z.sub held amount);
    step 27 611. outside [bond ()];
    step 28 620. outside [registration (enrollment 28)];
    let joining, returned = scheduled 29 in
    require "return weight differs" (C.same_voting_set returned back);
    step 29 630. returned [];
    promoted joining;
    step 30 667. returned [];
    let time = time 30 in
    require "registration released credit" (T.period_id time = 2L && issue () = saved_issue
      && fee () = saved_fee && absent () = saved_issue);
    step 31 680. returned (marks ~state:time 31 680000 returned [0; 1; 2; 3]);
    let txs = votes 31 4 842000 in
    let cash = List.init 5 (fun i -> balance (address i)) in
    member_paths "return-close" dir store ledger 32 return_close txs;
    let read name i = Option.fold ~none:Z.zero ~some:Z.of_string (run (S.get_meta store (name (address i)))) in
    let credits () = List.init 5 (fun i -> read P.credit_key i, read F.credit_key i) in
    let rows = List.mapi (fun i before ->
      let charged = if List.mem i [1; 2; 3] then 1000 else 0 in
      let leader = if i = 3 then 240 else 0 in
      Z.add (Z.sub (balance (address i)) before) (z (charged - leader)), read P.credit_key i, read F.credit_key i) cash in
    let other = z 19597, Z.of_string "9523809523800000", Z.of_string "571428571400000" in
    let own = z 24496, Z.of_string "1904761904750000", Z.of_string "1714285714250000" in
    require "returned wallet payment differs" (rows = [own; other; other; other; (Z.zero, Z.zero, Z.zero)]
      && absent () = Z.zero && C.same_voting_set (profile ()).context.validators returned
      && Z.sub (Z.of_string (meta "total_supply")) (L.get_total_supply ledger) = z 600000);
    List.iteri (fun i (paid, mint, fees) ->
      Printf.printf "event = returned_cash member = %d paid = %s issue_credit = %s fee_credit = %s\n%!"
        i (Z.to_string paid) (Z.to_string mint) (Z.to_string fees)) rows;
    let stored = credits () and cash = balance wallet in
    let backend, env = rebond_rules (member_context store ledger 33 844. (root ()) returned) in
    let again = run (X.run ~backend ~env ~txs ~process_tx:X.process_standard_tx) |> ok in
    require "repeated close changed credit" (again.artifacts.confirmed = [] && List.length again.artifacts.rejected = 3
      && credits () = stored && balance wallet = cash && absent () = Z.zero);
    step 34 1082. returned (votes ~ids:[1; 2; 3; 4] 33 4 1082000);
    require "empty period changed settled credit" (credits () = stored && balance wallet = cash && absent () = Z.zero
      && T.period_id (W.load (profile ()).context (Some (meta W.meta_key)) |> ok) = 4L)))

let test_reserve report =
  let signer i = key i, Octra_consensus.C_types.{address = address i; pubkey = public i} in
  Test_reserve_payout.check ~clock ~signer ~funded:(funded ~epoch:0L) report

let test_first_roster () = Test_workspace.with_dir "first-roster" (fun dir ->
  let module A = Octra_core.Reward_assignment in
  let clock = schedule chain (z 60000) in
  let store = run (S.open_store (Filename.concat dir "store")) in
  Fun.protect ~finally:(fun () -> run (S.close store)) (fun () ->
    let ledger = L.create store in
    L.add_account ledger Registry.escrow_address validators.total_weight |> ok;
    run (L.flush_dirty_lwt ledger);
    let bond epoch = run (S.set_meta store Registry.meta_key
      (Registry.to_string (funded ~epoch [100000; 100000; 100000; 100000]))) in
    let write = S.set_meta store in
    let seed epoch_ts = run (A.seed store ~ledger ~write ~clock ~epoch:10 ~epoch_ts validators) in
    let refused reason f =
      let root = run (S.state_hash store) in
      match f () with
      | () -> failwith ("accepted " ^ reason)
      | exception Failure actual -> require "opening refusal differs" (actual = reason && run (S.state_hash store) = root) in
    bond 10L;
    refused "reward opening predates assignment" (fun () -> seed 60.125);
    bond 11L;
    refused "reward assignment bond follows epoch" (fun () -> seed 60.);
    bond 10L;
    seed 60.;
    let smaller = List.map (fun member -> member, z 7) validators.validators
      |> Octra_consensus.C_types.make_weighted_validator_set |> ok in
    let note () = run (A.note store ~ledger ~write ~clock ~epoch:11 ~epoch_ts:61. smaller) in
    bond 12L;
    refused "reward assignment bond follows epoch" note;
    bond 11L;
    note ();
    let _, first = run (A.at store ~clock ~epoch:11 ~slot:Z.zero) in
    require "first work roster differs" (Octra_consensus.C_types.same_voting_set first validators)))

let test_opening_bonds () =
  let module A = Octra_core.Reward_assignment in
  let module C = Octra_consensus.C_types in
  let clock = schedule chain (z 35000) in
  let first = roster (z 70000) in
  let rows = List.map (fun (member : C.validator_info) ->
    member, z (if member.address = address 0 then 70000 else 60000)) first.validators in
  let changed = C.make_weighted_validator_set rows |> ok in
  let remaining = List.filter (fun (member, _) -> member.C.address <> address 0) rows
    |> C.make_weighted_validator_set |> ok in
  let trial started = Test_workspace.with_dir "opening-bonds" (fun dir ->
    let store = run (S.open_store (Filename.concat dir "store")) in
    Fun.protect ~finally:(fun () -> run (S.close store)) (fun () ->
      let ledger = L.create store and write = S.set_meta store in
      L.add_account ledger Registry.escrow_address validators.total_weight |> ok;
      run (L.flush_dirty_lwt ledger);
      run (write Registry.meta_key (Registry.to_string registry));
      let seed epoch epoch_ts set = run (A.seed store ~ledger ~write ~clock ~epoch ~epoch_ts set) in
      let note epoch epoch_ts set = run (A.note store ~ledger ~write ~clock ~epoch ~epoch_ts set) in
      if started then seed 10 30. first;
      ignore (record_slash store ledger);
      let saved = run (S.get_meta store Registry.meta_key) |> Option.get |> Registry.of_string |> ok in
      let held = (L.find ledger Registry.escrow_address).balance in
      require "escrow after bond burn differs" (Registry.find (address 0) saved = None
        && held = z 300000 && Z.geq held changed.total_weight);
      let expected = if started then (note 11 35. changed; changed) else begin
        let root = run (S.state_hash store) in
        (match seed 11 35. changed with
        | () -> failwith "spent bond opened first roster"
        | exception Failure reason -> require "opening bond refusal differs"
          (reason = "initial reward bond differs" && run (S.state_hash store) = root));
        seed 11 35. remaining; remaining
      end in
      note 12 35.001 expected;
      let _, actual = run (A.at store ~clock ~epoch:12 ~slot:Z.zero) in
      require "sealed opening bond roster differs" (C.same_voting_set actual expected))) in
  trial false; trial true

let test_assignment_edges () = Test_workspace.with_dir "assignment-edges" (fun dir ->
  let module A = Octra_core.Reward_assignment in
  let module C = Octra_consensus.C_types in
  let store = run (S.open_store (Filename.concat dir "store")) in
  Fun.protect ~finally:(fun () -> run (S.close store)) (fun () ->
    let ledger = setup store in
    let weight n = List.map (fun m -> m, z n) validators.validators |> C.make_weighted_validator_set |> ok in
    let a = validators and b = weight 7 and c = weight 9 in
    let note epoch epoch_ts set = run (A.note store ~ledger ~write:(S.set_meta store) ~clock ~epoch ~epoch_ts set) in
    let at epoch slot = run (A.at store ~clock ~epoch ~slot:(z slot)) in
    let rejects reason f =
      match f () with
      | _ -> failwith ("assignment accepted: " ^ reason)
      | exception Failure actual -> require "assignment refusal differs" (actual = reason) in
    note 11 35. a; note 12 60. b;
    rejects "reward opening is not sealed" (fun () -> at 12 1);
    note 13 60. c; note 14 60.125 b;
    require "equal clock lost chain order" (at 14 0 = (0, a) && at 14 1 = (1, c));
    rejects "reward opening is not sealed" (fun () -> at 14 2);
    rejects "reward assignment height or time differs" (fun () -> note 16 125. b);
    rejects "reward assignment height or time differs" (fun () -> note 15 59. a);
    rejects "reward assignment bond differs" (fun () -> note 15 125. (weight 100001));
    run (S.begin_epoch_batch store);
    Fun.protect ~finally:(fun () -> S.abort_epoch_batch store) (fun () ->
      List.iter (fun m -> run (S.set_meta store (Octra_core.Reward_cut.penalty m.C.address) "absent"))
        validators.validators;
      rejects "reward penalty cut is missing" (fun () -> note 15 125. (weight 100001)));
    note 15 125. b; note 16 181. a; note 17 185. c; note 18 241. c;
    require "between-edge assignment differs" (at 18 1 = (1, c) && at 18 2 = (2, b)
      && at 18 3 = (2, b) && at 18 4 = (3, c));
    rejects "reward assignment height differs" (fun () -> at 17 4);
    note 19 245. a; note 20 246. c; note 21 301. c;
    require "temporary change split an unchanged assignment" (at 21 4 = at 21 5);
    let cursor = "reward_assignments" in
    let fields () = run (S.get_meta store cursor) |> Option.get |> Yojson.Safe.from_string |> Yojson.Safe.Util.to_list in
    let prior = fields () in
    note 22 310. b; note 23 361. b;
    require "following assignment lost its edge" (at 23 5 = (3, c) && at 23 6 = (4, b));
    let spans epoch start stop = run (A.spans store ~clock ~epoch ~start:(z start) ~stop:(z stop)) in
    let expect epoch start stop rows = require "assignment spans differ"
      (spans epoch start stop = List.map (fun (finish, weight) -> z finish, z weight) rows) in
    expect 23 1 6 [2, 36; 4, 28; 6, 36];
    expect 23 3 5 [4, 28; 5, 36];
    expect 23 6 7 [7, 28];
    rejects "reward opening is not sealed" (fun () -> spans 23 1 8);
    rejects "reward assignment height differs" (fun () -> spans 22 1 2);
    List.iter (fun (left, right) ->
      rejects "invalid reward assignment range" (fun () -> spans 23 left right)) [-1, 1; 2, 2; 2, 1];
    run (S.begin_epoch_batch store);
    Fun.protect ~finally:(fun () -> S.abort_epoch_batch store) (fun () ->
      let short = match fields (), prior with
        | s :: h :: t :: _, _ :: _ :: _ :: row -> `List (s :: h :: t :: row)
        | _ -> failwith "assignment test cursor differs" in
      run (S.set_meta store cursor (Yojson.Safe.to_string short));
      rejects "reward assignment tip has a successor" (fun () -> spans 23 0 2);
      rejects "reward assignment tip has a successor" (fun () -> at 23 6);
      rejects "reward assignment tip has a successor" (fun () -> note 24 365. c));
    run (S.begin_epoch_batch store);
    run (S.remove_path store ["meta"; "reward_assignment:1"]);
    Fun.protect ~finally:(fun () -> S.abort_epoch_batch store) (fun () ->
      rejects "reward assignment record is missing" (fun () -> at 23 1));
    run (S.begin_epoch_batch store);
    Fun.protect ~finally:(fun () -> S.abort_epoch_batch store) (fun () ->
      run (S.set_meta store "reward_members:2" (Base64.encode_exn "different"));
      expect 23 1 2 [2, 36];
      rejects "reward member hash differs" (fun () -> spans 23 1 6));
    note 24 60000000. b;
    expect 24 5 1000000 [6, 36; 1000000, 28]))

let test_transient_members () = Test_workspace.with_dir "transient-members" (fun dir ->
  let module A = Octra_core.Reward_assignment in
  let trial name middle =
    let store = run (S.open_store (Filename.concat dir name)) in
    Fun.protect ~finally:(fun () -> run (S.close store)) (fun () ->
      let ledger = setup store in
      let note epoch epoch_ts set = run (A.note store ~ledger ~write:(S.set_meta store) ~clock ~epoch ~epoch_ts set) in
      note 11 35. middle; note 12 45. validators; note 13 65. validators;
      run (S.state_hash store)) in
  let other = List.map (fun m -> m, z 17) validators.validators
    |> Octra_consensus.C_types.make_weighted_validator_set |> ok in
  require "unused membership remains in the state" (trial "changed" other = trial "untouched" validators))

let restored_clock path epoch root proposal set_hash wire proof =
  let module A = Octra_core.Reward_assignment in
  let module P = Octra_core.Reward_profile in
  let store = run (S.open_store path) in
  Fun.protect ~finally:(fun () -> run (S.close store)) (fun () ->
    let view = run (S.capture_read_snapshot_at store ~epoch_id:(Int64.of_int epoch) ~state_root:root) |> ok in
    let read key = run (S.read_snapshot view ["meta"; key]) in
    let source = P.decode ~chain_id:chain (read P.key |> Option.get) |> ok in
    let time = W.load source.context (read W.meta_key) |> ok in
    let policy = Octra_consensus.C_quorum_policy.for_chain chain in
    let bytes = Base64.decode_exn in
    let parent = Octra_consensus.C_parent_commit.decode (bytes wire) in
    let authority = run (A.certified store ~clock:source.context.clock ~policy ~epoch ~state_root:root
      ~proposal:(bytes proposal) ~set_hash:(bytes set_hash) parent) |> ok in
    T.check_clock ~authority time ~through:1 T.{signer = address 0; bytes = bytes proof})

let test_clock_parent () = Test_workspace.with_dir "clock-parent" (fun dir ->
  let module A = Octra_core.Reward_assignment in
  let module C = Octra_consensus.C_types in
  let module I = Octra_core.Epoch_index_commitment in
  let selected = T.finalized_clock clock in
  require "reward schedule identity did not change" (T.identity selected <> T.identity clock
    && T.finalized_clock selected = selected && T.decode_schedule (T.encode_schedule selected) = Ok selected);
  let opening = start_money (timed_policy selected) in
  let time = start_time ~clock:selected opening in
  let sign ?authority () = T.sign_clock ?authority time ~key:(key 0) ~now_ms:(z 182000) ~through:1 in
  require "parentless clock signed" (Result.is_error (sign ()));
  let path = Filename.concat dir "store" in
  let with_store inspect =
    let store = run (S.open_store path) in
    Fun.protect ~finally:(fun () -> run (S.close store)) (fun () -> inspect store) in
  let policy = Octra_consensus.C_quorum_policy.for_chain chain in
  let hash = Octra_consensus.C_config.validator_set_hash in
  let prove ?index_root ?(set_hash = hash validators) store epoch root (commit : C.parent_commit) =
    run (A.certified ?index_root store ~clock:selected ~policy ~epoch ~state_root:root ~set_hash
      ~proposal:commit.certificate.proposal_id commit) in
  let first, last = with_store (fun store ->
    let ledger = setup ~clock:selected ~opening store in
    let snap epoch =
      run (S.set_meta store "last_epoch" (string_of_int epoch));
      run (S.tag_epoch store epoch);
      run (S.state_hash store) in
    let root = snap 10 in
    let parent = pulse_final ~fixed:true None 10 validators root root [] in
    let active = prove store 10 root parent |> ok in
    let signed = sign ~authority:active () |> ok in
    let note epoch stamp set = run (A.note store ~ledger ~write:(S.set_meta store)
      ~clock:selected ~epoch ~epoch_ts:stamp set); snap epoch in
    let other = roster (z 17) in
    let middle = note 11 35. other in
    let back = note 12 45. validators in
    let next = note 13 65. validators in
    let cert set before after epoch = pulse_final ~fixed:true None epoch set before after [] in
    let step prior epoch set before after = pulse_final ~fixed:true (Some prior) epoch set before after [] in
    let second = step parent 11 other root middle in
    let rotated = step second 12 validators middle back in
    let stable = step rotated 13 validators back next in
    let check authority = T.check_clock ~authority time ~through:1 in
    let new_set = prove store 12 back rotated |> ok in
    let vote = sign ~authority:new_set () |> ok in
    require "prior term signed after return" (Result.is_error (check new_set signed));
    require "changing height split one term" (check (prove store 13 next stable |> ok) vote = Ok ());
    require "tagged parent was replaced" (check (prove store 10 root parent |> ok) signed = Ok ());
    let refuse label result = require label (Result.is_error result) in
    refuse "different snapshot accepted" (prove store 13 back stable);
    refuse "different closing height accepted" (prove store 13 next rotated);
    refuse "different certified root accepted" (prove store 13 next (cert validators back middle 13));
    refuse "different voting weights accepted" (prove ~set_hash:(hash other) store 13 next (cert other back next 13));
    refuse "different pinned set accepted" (prove ~set_hash:(hash other) store 13 next stable);
    let foreign = pulse_final ~chain:"another-chain" ~fixed:true None 13 validators back next [] in
    refuse "different closing network accepted" (prove store 13 next foreign);
    refuse "unsigned closing parent accepted" (prove store 13 next
      {stable with certificate = {stable.certificate with precommits = []}});
    refuse "different closing proposal accepted" (run (A.certified store ~clock:selected ~policy ~set_hash:(hash validators) ~epoch:13
      ~state_root:next ~proposal:parent.certificate.proposal_id stable));
    let index_root = String.make 64 'a' in
    let folded = I.folded_state_root ~ledger_state_root:next ~epoch_index_root:index_root in
    let combined = cert validators back folded 13 in
    require "indexed closing root differs" (check (prove ~index_root store 13 folded combined |> ok) vote = Ok ());
    refuse "different closing index accepted" (prove ~index_root:(String.make 64 'b') store 13 folded combined);
    let _ = note 14 66. validators in
    let cursor = "reward_assignments" in
    let raw = run (S.get_meta store cursor) |> Option.get |> Yojson.Safe.from_string |> Yojson.Safe.Util.to_list in
    let change = function
      | a :: b :: c :: d :: _ :: row -> fun extra -> Yojson.Safe.to_string (`List ([a; b; c; d] @ extra @ row))
      | _ -> failwith "closing cursor is incomplete" in
    List.iter (fun extra ->
      run (S.set_meta store cursor (change raw extra));
      let broken = snap 14 in
      refuse "invalid stored term accepted" (prove store 14 broken (cert validators next broken 14)))
      [[]; [`String "9"]; [`String "15"]; [`String "012"]];
    (10, root, parent, signed), (13, next, stable, vote)) in
  let image = Unix.realpath Sys.executable_name in
  let reopen (epoch, root, (parent : C.parent_commit), _) (vote : T.signature) =
    let bytes = Base64.encode_exn in
    let args = [|image; "--closing-parent"; path; string_of_int epoch; root; bytes parent.certificate.proposal_id;
      bytes (hash validators); bytes (Octra_consensus.C_parent_commit.encode parent); bytes vote.bytes|] in
    run (Lwt_process.exec (image, args)) in
  let _, _, _, old_vote = first and _, _, _, fresh = last in
  require "restored closing vote differs" (reopen first old_vote = Unix.WEXITED 0 && reopen last fresh = Unix.WEXITED 0);
  require "restored former vote accepted" (reopen last old_vote = Unix.WEXITED 3))

let duty_data dir action =
  let module D = Octra_core.Store_chaindata in
  let data = D.open_chaindata (Filename.concat dir "chaindata") in
  Fun.protect ~finally:(fun () -> D.close data) (fun () -> action data)

let duty_floor dir () = duty_data dir Octra_core.Store_chaindata.history_floor

let duty_read store dir =
  Octra_node_runtime.Reward_pool.closing_reader ~rules:None ~store ~policy:(fun () -> Some duty_policy) ~chain_id:chain ~data_dir:dir
    ~read_floor:(duty_floor dir)

let duty_block read point cert set stamp store ledger _ =
  let module H = Octra_core.Head_manifest in
  let epoch = point.H.epoch_id + 1 in
  let backend, env = member_context store ledger epoch stamp point.state_root set in
  let source = Octra_node_runtime.Reward_pool.block_parent ~policy:(fun () -> Some duty_policy) read ~head:(fun () -> Some point)
    ~epoch ~root:point.state_root (Some cert) in
  {backend with X.closing_source = Some source; validator_policy = Octra_core.Validator_policy.Inactive}, env

let duty_replay path journal raw stamp wire =
  let point = Octra_core.Head_manifest.of_json raw in
  let store = run (S.open_store path) in
  Fun.protect ~finally:(fun () -> run (S.close store)) (fun () ->
    require "restored duty parent differs" (run (S.state_hash store) = Octra_core.Head_manifest.ledger_state_root point);
    run (S.tag_epoch store point.epoch_id);
    let cert = Octra_node_runtime.Consensus_parent_commit.parent_at_head
      ~policy:duty_policy ~chain_id:chain ~data_dir:journal
      ~read_floor:(duty_floor journal) ~epoch_id:(Int64.of_int point.epoch_id) point |> ok in
    let set = idle_members [4, 160000; 1, 80000; 2, 80000; 3, 80000] in
    let pair = duty_block (duty_read store journal) point cert set stamp store (L.create store) point.state_root in
    let txs = Yojson.Safe.from_string wire |> Yojson.Safe.Util.to_list |> List.map (fun row -> Tx.of_network_yojson row |> ok) in
    run (member_step pair txs))

let test_closing_duty () = Test_workspace.with_dir "closing-duty" (fun dir ->
  let module C = Octra_consensus.C_types in
  let module N = Octra_node_runtime in
  let module J = N.Consensus_finality_journal in
  let module A = Octra_core.Reward_assignment in
  let module H = Octra_core.Head_manifest in
  let clock = T.finalized_clock clock in
  let opening = start_money (timed_policy clock) in
  let old = idle_members [0, 160000; 1, 80000; 2, 80000; 3, 80000] in
  let next = idle_members [4, 160000; 1, 80000; 2, 80000; 3, 80000] in
  let store = run (S.open_store (Filename.concat dir "store")) in
  Fun.protect ~finally:(fun () -> run (S.close store)) (fun () ->
    let ledger = setup ~clock ~opening ~backing:(old, funded [160000; 80000; 80000; 80000]) store in
    L.debit_amount_only ledger (address 3) (z 260000) |> ok;
    L.credit ledger Registry.escrow_address (z 160000) |> ok;
    L.add_account_with_pubkey ledger (address 4) (z 100000) (Base64.encode_exn (public 4)) |> ok;
    run (L.flush_dirty_lwt ledger);
    run (S.set_meta store Registry.meta_key (Registry.to_string (funded [160000; 80000; 80000; 80000; 160000])));
    let head = ref None and prior = ref None in
    let current () = !head in
    let read = duty_read store dir in
    let reader = N.Reward_pool.wallet_parent read in
    let profile ~epoch = Some (N.Reward_pool.view_profile ?rules:None ~chain_id:chain ~epoch:(epoch - 1)) in
    let publish ~floor epoch ts set txs =
      let before = Option.fold ~none:(run (S.state_hash store)) ~some:(fun p -> p.H.state_root) !head in
      run (S.set_meta store "last_epoch" (string_of_int epoch));
      run (S.tag_epoch store epoch);
      let ledger_root = run (S.state_hash store) and index = String.make 64 'a' in
      let root = Octra_core.Epoch_index_commitment.folded_state_root ~ledger_state_root:ledger_root ~epoch_index_root:index in
      let parent = pulse_final ~fixed:true ~stamp:ts !prior epoch set before root txs in
      let c = parent.certificate in
      let finalize = C.{chain_id = chain; epoch_id = c.epoch_id; commit_round = c.commit_round; header = c.header;
        proposal_id = c.proposal_id; precommits = c.precommits; parent_commit = !prior} in
      let point = H.{schema_version = 3; generation = epoch; epoch_id = epoch; state_root = root;
        ledger_state_root = Some ledger_root; irmin_commit = None; txid_hi = c.header.txid_hi; txlog_seg = None;
        txlog_off = None; epochlog_off = None; commit_id = string_of_int epoch; ts; quorum_cert_hash = None;
        epoch_index_hash = Some index; epoch_index_root = Some index} in
      head := Some point; prior := Some parent;
      require "missing finality started sender" (Result.is_error (run (reader point clock)));
      if floor then begin
        let validator_set_hash = Octra_consensus.C_config.validator_set_hash set |> Octra_bootstrap.State_sync_checkpoint.raw_to_hex in
        let checkpoint = Octra_core.History_floor.create ~rules:None ~chain_id:chain ~epoch ~state_root:root ~ledger_state_root:ledger_root
          ~txid_hi:c.header.txid_hi ~config_hash:(String.make 64 'c') ~validator_set_hash ~epoch_index_hash:index
          ~epoch_index_root:index ~parent_commit:parent |> ok in
        duty_data dir (fun data -> Octra_core.Store_chaindata.seed_history_floor data checkpoint |> ok)
      end else begin
        J.persist_certificate dir ~validator_set:set finalize;
        let raw = N.Consensus_epoch_apply_guard.raw32_of_pre_root in
        J.persist_bundle dir finalize {tx_hashes = List.map (fun tx -> raw (Tx.hash tx)) txs; txs = List.map (fun tx -> Tx.Exact tx) txs; receipts_json = []};
        J.promote dir
      end;
      point in
    let snapshot epoch ts set =
      run (A.note store ~ledger ~write:(S.set_meta store) ~clock ~epoch ~epoch_ts:ts set);
      run (S.set_meta store Octra_core.Reward_epoch.epoch_key (string_of_int epoch));
      run (S.set_meta store Octra_core.Reward_epoch.pool_key "0");
      publish ~floor:false epoch ts set [] in
    let pool point = run (N.Reward_pool.read_state ~parent:reader ~store ~head:current ~chain_id:chain point) in
    let draft_at ms i = run (N.Ready_sender.read_duty ~parent:reader ~profile ~store ~head:current
      ~address:(address i) ~now_ms:(fun () -> z ms) (N.Ready_sender.draft ~address:(address i) ~key:(key i))) |> ok in
    let draft = draft_at 362000 in
    let classify point tx = match pool point |> ok |> Option.get with
      | N.Reward_pool.Open p -> N.Ready_sender.classify N.Ready_sender.reward_only (Open p) (Some 0) (Reward tx)
      | _ -> failwith "expected open clock" in
    let a = snapshot 11 30. old in
    let former = draft 0 |> Option.get in
    require "first closing duty refused" (N.Reward_pool.check (pool a) former = Ok ());
    let b = snapshot 12 45. next in
    let joined = match draft 4 with Some tx -> tx | None -> failwith "joining member did not sign close" in
    require "departed member signed new close" (draft 0 = None);
    require "joining close refused" (N.Reward_pool.check (pool b) joined = Ok ()
      && classify b joined = Ok N.Ready_actor.Current);
    require "retired closing duty current" (Result.is_error (N.Reward_pool.check (pool b) former)
      && classify b former = Ok N.Ready_actor.Expired);
    let bad = {b with H.txid_hi = Int64.succ b.txid_hi} in
    require "cached another finalized head" (Result.is_error (run (reader bad clock)));
    let clock_vote = Octra_core.Reward_close.scoped former.message |> ok in
    let resume, vote, term = clock_vote in
    let replaced = Octra_core.Reward_close.encode ~resume ?term {vote with signature = String.make 64 'x'} in
    let invalid = transaction 0 replaced in
    require "invalid retired vote discarded" (classify b invalid = Error "invalid reward time signature");
    let returned = snapshot 13 65. old in
    List.iter (fun (ms, through) ->
      let tx = draft_at ms 1 |> Option.get in
      let _, vote, term = Octra_core.Reward_close.scoped tx.message |> ok in
      require "wallet signed another closing window" (vote.period = 0L && vote.through = through && Option.is_some term
        && N.Reward_pool.check (pool returned) tx = Ok ()))
      [270000, 2; 330000, 3; 361999, 3; 362000, 4];
    let fresh = draft 0 |> Option.get in
    require "returned wallet reused former duty" (fresh.message <> former.message
      && classify returned former = Ok N.Ready_actor.Expired && classify returned fresh = Ok N.Ready_actor.Current
      && Result.is_error (N.Reward_pool.check (pool returned) joined)
      && N.Reward_pool.check (pool returned) fresh = Ok ());
    let step label point stamp txs =
      let cert = Option.get !prior in
      let replay_args cold wire _ =
        ["--duty-replay"; cold; dir; H.to_json point; string_of_float stamp; wire] in
      member_paths ~replay_args label dir store ledger (point.epoch_id + 1)
        (duty_block read point cert next stamp) (Tx.consensus_order txs) in
    let cert = Option.get !prior in
    let rejected point parent policy =
      let source = N.Reward_pool.block_parent ~policy:(fun () -> Some policy) read ~head:(fun () -> Some returned)
        ~epoch:14 ~root:point.H.state_root (Some parent) in
      let backend, env = duty_block read returned cert next 362. store ledger returned.state_root in
      let before = run (S.state_hash store), accounts ledger in
      let result = run (Lwt.catch (fun () -> Lwt.map (fun _ -> false)
        (X.prepare_reward_period ~backend:{backend with closing_source = Some source} ~env))
        (function Failure _ -> Lwt.return_true | e -> Lwt.fail e)) in
      result && (run (S.state_hash store), accounts ledger) = before in
    require "wrong child parent accepted" (rejected b cert duty_policy);
    require "unsigned duty parent accepted" (rejected returned {cert with certificate = {cert.certificate with precommits = []}} duty_policy);
    require "different duty policy accepted" (rejected returned cert (Octra_consensus.C_quorum_policy.for_chain chain));
    let resume, vote, _ = Octra_core.Reward_close.scoped fresh.message |> ok in
    let prior_scope = Octra_core.Reward_close.encode ~resume ?term vote |> transaction 0 in
    require "retagged closing signature accepted" (Result.is_error (N.Reward_pool.check (pool returned) prior_scope));
    let bad_votes = Octra_core.Reward_close.save [T.{through = vote.through;
      signature = {signer = address 0; bytes = String.make 64 'x'}}] in
    let result = run (Octra_core.State_preview.with_state ~base_store:store ~base_ledger:ledger
      ~epoch_id:14 ~proposal_id:"duty-row" (fun view ledger ->
        let open Lwt.Syntax in
        let* () = S.set_meta view Octra_core.Reward_close.meta_key bad_votes in
        let backend, env = duty_block read returned cert next 362. view ledger returned.state_root in
        let+ checked = X.run ~backend ~env ~txs:[] ~process_tx:X.process_standard_tx in
        Ok (Result.map (fun _ -> ()) checked))) |> ok in
    require "invalid saved duty discarded" (result = Error (Printexc.to_string (Failure "invalid reward time signature")));
    let state = start_time ~clock ~validators:old opening in
    let mark i = W.prepare_with ~validators:old ~state ~key:(key i) ~address:(address i) ~now_ms:(z 150000)
      ~head:{height = 13L; root = X.normalize_ready_state_root returned.state_root} |> ok |> Option.get |> transaction i in
    let marks = List.map mark [0; 2; 3] in
    let partial = Option.get (draft 1) :: marks in
    step "duty-turn" returned 362. partial;
    require "retired votes survived roster change" (run (S.get_meta store Octra_core.Reward_close.meta_key) = Some "[]");
    let b = publish ~floor:true 14 362. next (Tx.consensus_order partial) in
    let close = List.map (fun i -> Option.get (draft i)) [4; 1; 2] in
    let balance i = (L.find ledger (address i)).balance in
    let departed = balance 0 and joined = balance 4 in
    step "duty-close" b 363. close;
    let money = run (S.get_meta store P.money_key) |> Option.get |> R.decode (timed_policy clock) |> ok in
    require "successor did not close opening period" ((Option.get money.period).id = 1L);
    require "departed member lost earnings" (Z.sub (balance 0) departed = z 40000);
    let newcomer = List.find (fun tx -> tx.Tx.from = address 4) close in
    require "successor received earlier earnings" (balance 4 = Z.sub joined newcomer.ou)))

let test_equal_time_close () = Test_workspace.with_dir "equal-time-close" (fun dir ->
  let module Vote = Octra_core.Reward_close in
  let module Profile = Octra_core.Reward_profile in
  let module C = Octra_consensus.C_types in
  let clock = T.schedule ~chain_id:chain ~origin_ms:Z.zero ~window_ms:(z 60000)
    ~grace_ms:Z.zero ~skew_ms:Z.zero ~windows:4 |> ok in
  let policy = R.timed_policy ~clock ~scale:(z 10) ~year_seconds:(z 240)
    ~stake_rate:(Z.one, Z.one) ~capacity_rate:(Z.one, Z.one) |> ok in
  let opening = start_money policy in
  let initial = start_time ~clock opening in
  let store = run (S.open_store (Filename.concat dir "store")) in
  Fun.protect ~finally:(fun () -> run (S.close store)) (fun () ->
    let ledger = setup ~clock ~opening store in
    let meta k = run (S.get_meta store k) |> Option.get in
    let profile () = Profile.decode ~chain_id:chain (meta Profile.key) |> ok in
    let period () = W.load (profile ()).context (Some (meta W.meta_key)) |> ok |> T.period_id in
    let weights n = List.map (fun m -> m, z n) validators.validators |> C.make_weighted_validator_set |> ok in
    let step epoch stamp set txs =
      let backend, env = member_context store ledger epoch stamp (run (S.state_hash store)) set in
      run (member_step ({backend with validator_policy = Octra_core.Validator_policy.Inactive}, env) txs) in
    run (S.set_meta store Octra_core.Reward_epoch.epoch_key "10");
    run (S.set_meta store Octra_core.Reward_epoch.pool_key "0");
    let head = T.{height = 10L; root = X.normalize_ready_state_root (run (S.state_hash store))} in
    let mark i = W.prepare ~state:initial ~key:(key i) ~address:(address i) ~now_ms:(z 35000) ~head
      |> ok |> Option.get |> transaction i in
    step 11 35. validators (List.init 3 mark);
    let vote i =
      let proof = T.sign_clock initial ~key:(key i) ~now_ms:(z 240000) ~through:4 |> ok in
      let nonce = (L.find ledger (address i)).nonce + 1 in
      transaction ~nonce i (Vote.encode {period = 0L; through = 4; signature = proof.bytes}) in
    let balance () = (L.find ledger (address 0)).balance in
    let old = balance () and next = weights 90000 in
    step 12 240. (weights 70000) (List.map vote [1; 2; 3]);
    let votes = meta Vote.meta_key in
    require "close crossed an unsealed opening" (period () = 0L && balance () = old
      && List.length (Vote.load initial (Some votes) |> ok) = 3);
    step 13 240. next [];
    require "equal time consumed close votes" (meta Vote.meta_key = votes && period () = 0L && balance () = old);
    step 14 240.001 next [];
    let paid = balance () in
    require "sealed close chose the wrong assignment" (C.same_voting_set (profile ()).context.validators next
      && meta Vote.meta_key = "[]" && period () = 1L && Z.gt paid old);
    step 15 241. next [];
    require "sealed close paid again" (period () = 1L && balance () = paid)))

let origin_weights () = idle_members [0, 60000; 1, 90000; 2, 90000; 3, 60000]

let test_parent_terms () = Test_workspace.with_dir "parent-terms" (fun dir ->
  let module Profile = Octra_core.Reward_profile in
  let store = run (S.open_store (Filename.concat dir "store")) in
  Fun.protect ~finally:(fun () -> run (S.close store)) (fun () ->
    ignore (setup ~sealed:true store);
    let check reason = List.iteri (fun i value ->
      let name = if i = 0 then "pool" else "wallet" in
      let got = match value with Ok _ -> "accepted" | Error why -> why in
      require (name ^ " expected " ^ reason ^ ", got " ^ got) (value = Error reason))
      (Opening_chain.readers ~chain store 10) in
    let save context policy = run (S.set_meta store Profile.key (Profile.encode {context; policy})) in
    let rate = R.timed_policy ~clock ~scale:(z 10) ~year_seconds:(z 240)
      ~stake_rate:(Z.one, z 2) ~capacity_rate:(Z.one, Z.one) |> ok in
    save context rate;
    check "reward state fields or policy differ";
    let later = schedule chain (z 1000) in
    save {context with clock = later} (timed_policy later);
    check "reward state fields or policy differ";
    let changed = start_money (timed_policy later) in
    run (S.set_meta store P.money_key (R.encode changed));
    run (S.set_meta store W.meta_key (T.encode (start_time ~clock:later changed)));
    check "reward assignment clock differs";
    run (S.set_meta store P.money_key (R.encode money));
    List.iter (fun members ->
      save {context with validators = members} policy;
      run (S.set_meta store W.meta_key (T.encode (start_time ~validators:members money)));
      check "reward opening members differ") [idle_members [4, 100000; 1, 100000; 2, 100000; 3, 100000];
        idle_members [0, 110000; 1, 90000; 2, 100000; 3, 100000]];
    save context policy;
    let other = R.create policy ~supply ~remaining:reserve ~credit:Z.zero |> ok
      |> fun state -> R.start_period state ~id:0L ~stake:(z 399999) |> ok in
    run (S.set_meta store P.money_key (R.encode other));
    run (S.set_meta store W.meta_key (T.encode (start_time other)));
    check "reward opening members differ";
    run (S.set_meta store P.money_key (R.encode money));
    run (S.set_meta store W.meta_key (T.encode initial));
    List.iter (fun value -> require "funded roster refused" (Result.is_ok value)) (Opening_chain.readers ~chain store 10)))

let test_pulse_rosters store ledger parent =
  let module N = Octra_node_runtime in
  let module C = Octra_consensus.C_types in
  let module U = Octra_core.Validator_set_update in
  let module F = Octra_core.Set_fold in
  let module Owner = N.Ready_sender in
  let module Q = Octra_core.Tx_staging in
  let wallet = address 4 and pubkey = Base64.encode_exn (public 4) in
  let meta key = run (S.get_meta store key) in
  let rec advance prior (parent : C.parent_commit) =
    let cert = parent.certificate in
    let h = Int64.to_int cert.epoch_id in
    let height = h + 1 and before = run (S.state_hash store) in
    require "joining roster not scheduled" (height <= 110);
    let set = entry_set store height validators in
    let entering = C.is_validator set wallet in
    let check = h = 12 || entering in
    let proposal = N.Text.raw_to_hex cert.proposal_id in
    let account = L.find ledger wallet in
    let nonce = account.nonce and balance = account.balance in
    let txs = if not check && (height - 13) mod 4 <> 0 then [] else
      let edge = `String (string_of_int h) in
      let message = Yojson.Safe.to_string (`Assoc ["consensus_pubkey", `String pubkey; "head_epoch", edge;
        "catchup_head_epoch", edge; "chain_id", `String chain; "config_hash", `String rebond_config;
        "state_root", `String before; "head_proposal_id", `String proposal]) in
      let tx = transaction ~stamp:0. ~nonce:(nonce + 1) 4 message in
      if not check then [tx] else begin
        run (S.tag_epoch store h);
        let head = Octra_core.Head_manifest.{schema_version = 3; generation = h; epoch_id = h;
          state_root = before; ledger_state_root = Some before; irmin_commit = run (S.get_commit_hash store);
          txid_hi = cert.header.txid_hi; txlog_seg = None; txlog_off = None; epochlog_off = None;
          commit_id = proposal; ts = 0.; quorum_cert_hash = None; epoch_index_hash = None; epoch_index_root = None} in
        let snapshot = run (N.Status_read_rpc.load_validator_enrollment ~store ~head:(Some head)
          ~validator_address:wallet ~chain_id:chain ~config_hash:rebond_config ~automatic:true) |> ok in
        let automatic = N.Set_control.qualifying ~address:wallet ~pubkey ~epoch:height snapshot in
        require "pulse parent differs" (cert.header.proposed_state_root = N.Consensus_epoch_apply_guard.raw32_of_pre_root before
          && (Option.get snapshot.entry).bonded_epoch = 12L && not (C.is_validator parent.validator_set wallet));
        (if entering then
          let update = U.of_string (Option.get (snd snapshot.sets)) |> ok in
          let at n = let epoch = Int64.of_int (h - n) in epoch, List.assoc epoch prior in
          require "delivery history differs from signed proposals" (snapshot.recent = [at 1; at 2]);
          require "joining validator automatically selected" (automatic = Ok false && Option.is_some (fst snapshot.sets)
            && update.activate_epoch = Int64.of_int height && C.same_voting_set set (U.validator_set update |> ok))
        else require "missing roster authorized automatic selection"
          (snapshot.sets = (None, None) && automatic = Error "committed validator set is unavailable"));
        let state () = run (N.Reward_pool.read_state ~store ~head:(fun () -> Some head) ~chain_id:chain head) in
        let control = {Owner.reward_only with check = (fun _ _ -> Eligible)} in
        let status = Owner.classify control (state () |> ok |> Option.get) (Some nonce) (Owner.Enrollment (12L, tx)) in
        require "wallet released pulse without automatic eligibility" (status = if entering then Ok N.Ready_actor.Occupied
          else Error "committed validator set is unavailable");
        let runtime = {(pool_runtime state) with duty = (fun () -> Ok {cfg = Octra_core.Set_fold.participating; point = Some (cert.epoch_id, Octra_core.Rule_graph.Active); marks = false});
          queue_head = (fun () -> Some cert.epoch_id)} in
        let staged = N.Node_rest_facade.add_tx_to_staging ~relay:false ~bft_mode:true runtime ledger tx in
        match staged with
        | Error reason -> failwith ((if entering then "scheduled pulse refused: " else "rosterless pulse refused: ") ^ reason)
        | Ok id ->
          let received = Option.get (Q.find_by_hash id) in
          require "staged pulse changed" (id = Tx.hash tx && received = tx);
          Q.remove_processed [id];
          [received]
      end in
    run (member_step (entry_context ~chain ~parameters store ledger height 0. before set parent) txs);
    (if check then
      let saved = meta F.meta_key |> Option.get |> F.of_string |> ok in
      let receipt = F.receipt ~address:wallet saved in
      require "unopened executor did not include pulse" ((L.find ledger wallet).nonce = nonce + 1
        && (L.find ledger wallet).balance = Z.sub balance (List.hd txs).ou
        && (receipt.pulse = Some (Int64.of_int height)) = not entering
        && meta W.meta_key = Some W.unopened && meta P.shares_key = None));
    if entering then
      let active = U.of_string (Option.get (meta U.active_meta_key)) |> ok in
      require "scheduled set not installed" (active.activate_epoch = Int64.of_int height
        && C.same_voting_set set (U.validator_set active |> ok))
    else advance ((cert.epoch_id, proposal) :: prior)
      (pulse_final ~stamp:0. ~fixed:true (Some parent) height set before (run (S.state_hash store)) txs) in
  advance [] parent

let test_origin_pulse ?(rosters = false) dir origin =
  let module N = Octra_node_runtime in
  let module Owner = N.Ready_sender in
  let module Queue = Octra_core.Tx_staging in
  let module U = Octra_core.Validator_set_update in
  let module F = Octra_core.Set_fold in
  let path = Filename.concat dir (if rosters then "roster-pulses" else "qualification") in
  let commit = Option.get (run (S.get_commit_hash origin)) in
  run (S.create_compact_store origin ~expected_commit:commit ~target:path) |> ok |> ignore;
  let store = run (S.open_store path) in
  Fun.protect ~finally:(fun () -> Queue.clear (); run (S.close store)) (fun () ->
    Queue.clear ();
    let ledger = L.create store and wallet = address 4 and pubkey = Base64.encode_exn (public 4) in
    let set = U.make_weighted ~source_epoch:1L ~activate_epoch:2L
      (List.init 4 (fun i -> Octra_core.Validator_entry.{address = address i; pubkey = public i; weight = z 100000})) |> ok in
    (if rosters then
      let rows = List.fold_left (fun rows i -> Registry.mark_ready ~epoch:2L ~address:(address i)
        ~consensus_pubkey_b64:(Base64.encode_exn (public i)) rows |> ok) registry [0; 1; 2; 3] in
      run (S.set_meta store Registry.meta_key (Registry.to_string rows))
    else run (S.set_meta store U.active_meta_key (U.to_string set)));
    let root () = run (S.state_hash store) in
    let block previous h txs =
      let before = root () in
      run (member_step (entry_context ~chain ~parameters store ledger h 0. before validators previous) txs);
      pulse_final ~stamp:0. ~fixed:true (Some previous) h validators before (root ()) txs in
    let previous = pulse_final ~stamp:0. ~fixed:true None 10 validators (root ()) (root ()) [] in
    let previous = block previous 11 [transaction ~stamp:0. ~amount:(z 500000) ~target:4 ~op_type:Tx.Standard 0 ""] in
    let proof = Registry.bond_message ~chain_id:chain ~address:wallet ~amount:(z 100000) ~nonce:1 ~pubkey:(public 4)
      |> E.sign ~key:(key 4) |> Base64.encode_exn in
    let bond = transaction ~stamp:0. ~op_type:Tx.ValidatorBond ~amount:(z 100000) 4
      (Yojson.Safe.to_string (`Assoc ["consensus_pubkey", `String pubkey; "proof", `String proof])) in
    (if not rosters then
      let apply store (previous : Octra_consensus.C_types.parent_commit) txs =
        let height = 1 + Int64.to_int previous.certificate.epoch_id and before = run (S.state_hash store) in
        run (member_step (entry_context ~chain ~parameters store (L.create store) height 0. before validators previous) txs);
        pulse_final ~stamp:0. ~fixed:true (Some previous) height validators before (run (S.state_hash store)) txs in
      Pulse_parent_lab.check ~context ~key:(key 4) ~config:rebond_config ~signed:(transaction ~nonce:2 4)
        ~other:(transaction ~stamp:0. ~op_type:Tx.Standard ~amount:Z.one ~target:3 1 "")
        ~apply ~pool_runtime dir store previous bond);
    let parent = block previous 12 [bond] in
    if rosters then test_pulse_rosters store ledger parent else
    let () = run (S.tag_epoch store 12) in
    let proposal = N.Text.raw_to_hex parent.certificate.proposal_id in
    let head = Octra_core.Head_manifest.{schema_version = 3; generation = 12; epoch_id = 12;
      state_root = root (); ledger_state_root = Some (root ()); irmin_commit = run (S.get_commit_hash store);
      txid_hi = parent.certificate.header.txid_hi; txlog_seg = None; txlog_off = None; epochlog_off = None;
      commit_id = proposal; ts = 0.; quorum_cert_hash = None; epoch_index_hash = None; epoch_index_root = None} in
    let current () = Some head in
    let profile = Owner.fixed context in
    let reads = ref 0 in
    let moving () = incr reads; if !reads = 1 then Some head else None in
    let inspect ~profile ~head = run (Owner.read_duty ~profile ~store ~head ~address:wallet
      ~now_ms:(fun () -> failwith "unopened clock sampled")
      ~waiting:(fun _ _ _ _ -> failwith "unsigned parent released request")
      (fun ~pool:_ ~committed:_ ~confirmed:_ ~closing:_ ~at:_ -> failwith "unsigned parent drafted work")) in
    require "unopened wallet ignored final guard" (inspect ~profile ~head:moving = Error "reward sender head changed");
    require "disabled wallet released request" (inspect ~profile:(fun ~epoch:_ -> None) ~head:current = Ok None);
    let pool () = run (N.Reward_pool.read_state ~store ~head:current ~chain_id:chain head) in
    let runtime = {(pool_runtime pool) with duty = (fun () -> Ok {cfg = Octra_core.Set_fold.participating; point = Some (12L, Octra_core.Rule_graph.Active); marks = false});
      queue_head = (fun () -> Some 12L)} in
    let stage = N.Node_rest_facade.add_tx_to_staging ~relay:false ~bft_mode:true runtime ledger in
    let body i = Yojson.Safe.to_string (`Assoc ["consensus_pubkey", `String (Base64.encode_exn (public i));
      "head_epoch", `String "12"; "catchup_head_epoch", `String "12"; "chain_id", `String chain;
      "config_hash", `String rebond_config; "state_root", `String head.state_root; "head_proposal_id", `String proposal]) in
    let request = Owner.{height = 13L; bond = 12L; root = head.state_root; proposal = Some proposal; message = body 4} in
    let pulse = transaction ~nonce:2 4 request.message in
    let snapshot = run (N.Status_read_rpc.load_validator_enrollment ~store ~head:(current ())
      ~validator_address:wallet ~chain_id:chain ~config_hash:rebond_config ~automatic:true) |> ok in
    let snapshot = {snapshot with head_proposal_id = Some proposal} in
    let delivery snapshot = N.Set_control.eligible ~pulse:true ~marks:false ~mode:Octra_core.Rule_graph.Active
      ~head:12L ~bonded_epoch:12L ~snapshot:(Ok snapshot) pulse in
    require "confirmed parent cannot deliver its pulse" (delivery snapshot = N.Set_post.Eligible);
    require "replaced proposal retained delivery" (delivery {snapshot with head_proposal_id = Some (String.make 64 'a')}
      = N.Set_post.Replaced);
    require "unavailable certificate retired delivery" (delivery {snapshot with head_proposal_id = None} = N.Set_post.Paused);
    require "funded validator cannot qualify" (N.Set_control.qualifying ~address:wallet ~pubkey ~epoch:13 snapshot = Ok true
      && (Option.get snapshot.entry).bonded_epoch = 12L && (L.find ledger wallet).nonce = 1);
    let mark = transaction ~nonce:2 0 (message initial 0) in
    let vote = opening_vote 0 in
    let close = transaction ~nonce:2 0 (Octra_core.Reward_close.encode {period = 0L; through = 1; signature = vote.signature.bytes}) in
    let backend, env = entry_context ~chain ~parameters store ledger 13 0. (root ()) validators parent in
    List.iter (fun tx -> require "unopened paid duty accepted" (Result.is_error (stage tx)
      && run (X.process_standard_tx ~backend ~env tx) = Error ("validator_ready_rejected", "reward opening is not sealed")))
      [mark; close];
    let member = transaction ~nonce:2 0 (body 0) in
    let included = run (Octra_core.State_preview.with_state ~base_store:store ~base_ledger:ledger
      ~expected_prev_root:(root ()) ~epoch_id:13 ~proposal_id:"member-pulse" (fun view ledger ->
        let open Lwt.Syntax in
        let backend, env = entry_context ~chain ~parameters view ledger 13 0. head.state_root validators parent in
        let+ result = X.run ~backend ~env ~txs:[member] ~process_tx:X.process_standard_tx in
        Result.map (fun (block : X.exec_result) -> List.map fst block.artifacts.confirmed, block.artifacts.rejected) result)) |> ok in
    (match included with
     | [item], [] when item = member -> ()
     | _, reason :: _ -> failwith ("member pulse refused in block: " ^ reason.reason)
     | _ -> failwith "member pulse missing in block");
    require "pool refused a signed member pulse accepted by the block" (stage member = Ok (Tx.hash member));
    Queue.remove_processed [Tx.hash member];
    require "unopened pool accepted unsigned pulse" (Result.is_error (stage {pulse with signature = ""}));
    require "unopened pool refused bonded validator" (N.Reward_pool.check (pool ()) pulse = Ok ());
    let opened = N.Reward_pool.Open {context; authority = None; time = initial; epoch = 13L; work = (fun _ -> Ok validators); root = None} in
    let old = {runtime with reward_state = (fun () -> Ok (Some opened))} in
    List.iter (fun tx ->
      let id = Tx.hash tx in
      require "previously staged duty missing" (N.Node_rest_facade.add_tx_to_staging ~relay:false ~bft_mode:true old ledger tx = Ok id);
      N.Node_rest_facade.expire_duty runtime ();
      require "unopened sweep lost signed duty" (Result.is_error (stage tx) && Queue.find_by_hash id = Some tx);
      Queue.remove_processed [id]) [mark; close];
    let rival = transaction ~nonce:2 ~op_type:Tx.Standard ~amount:Z.one ~target:3 4 "" in
    require "nonce rival not staged" (stage rival = Ok (Tx.hash rival));
    let other = transaction ~nonce:2 ~op_type:Tx.Standard ~amount:Z.one ~target:2 0 "" in
    require "paid duty took a pending nonce" (stage other = Ok (Tx.hash other)
      && List.for_all (fun tx -> Result.is_error (stage tx)) [mark; close]
      && Queue.find_by_hash (Tx.hash other) = Some other);
    let signs = ref 0 and sent = ref None and blocked = ref 0 and reads = ref 0 in
    let available ~nonce ~hash =
      let free = nonce = 2 && (Queue.duty_nonce wallet 1 = Some nonce
        || Option.fold ~none:false ~some:(fun id -> Queue.find_by_hash id <> None) hash) in
      if not free then incr blocked;
      free in
    let control : Owner.control = {rewards = true; available;
      sign = (fun row ~nonce -> incr signs; Ok (Some (transaction ~nonce 4 row.message)));
      check = (fun bond tx -> N.Set_control.eligible ~pulse:true ~marks:false ~mode:Octra_core.Rule_graph.Active
        ~head:12L ~bonded_epoch:bond ~snapshot:(Ok snapshot) tx);
      post = (fun ~current bond tx -> if not (current ()) || bond <> 12L then Lwt.return_error "wallet lost nonce"
        else Lwt.return (Result.map (fun _ -> sent := Some tx) (stage tx)))} in
    let launch directory address key = Owner.launch ~control ~profile ~chain_id:chain ~store ~head:(fun () -> incr reads; current ())
      ~address ~key ~directory ~now_ms:(fun () -> failwith "unopened paid clock requested")
      ~send:(fun _ -> failwith "unopened paid duty sent") ~warn:failwith in
    let wait reason check =
      let rec tick () = if check () then Lwt.return_unit else Lwt.bind (Lwt_unix.sleep 0.001) tick in
      try run (Lwt_unix.with_timeout 2. tick) with Lwt_unix.Timeout -> failwith reason in
    let owner = launch dir wallet (key 4) in
    Fun.protect ~finally:(fun () -> run (Owner.shutdown owner)) (fun () ->
      require "wallet refused enrollment request" (Owner.offer owner request);
      wait "bonded wallet never checked its slot" (fun () -> !blocked > 0);
      require "occupied nonce replaced" (!signs = 0 && Queue.find_by_hash (Tx.hash rival) = Some rival);
      Queue.remove_processed [Tx.hash rival];
      require "wallet could not retry" (Owner.wake owner);
      wait "bonded wallet never posted its pulse" (fun () -> !sent <> None);
      let _, restore = Owner.journal ~directory:(Filename.concat dir "reward_sender") ~chain_id:chain ~address:wallet in
      require "wallet pulse bytes changed" (!sent = Some pulse && !signs = 1 && Queue.find_by_hash (Tx.hash pulse) = Some pulse
        && run (restore ()) = Ok (Some (Owner.Enrollment (12L, pulse)))));
    sent := None;
    let owner = launch dir wallet (key 4) in
    Fun.protect ~finally:(fun () -> run (Owner.shutdown owner)) (fun () ->
      wait "saved enrollment was not retried" (fun () -> !sent <> None);
      require "recovery signed a second pulse" (!sent = Some pulse && !signs = 1));
    let standby = idle_members [4, 100000; 1, 100000; 2, 100000; 3, 100000] in
    let pending = start_time ~validators:standby money in
    let signed = T.sign_clock pending ~key:(key 4) ~now_ms:(z 182000) ~through:1 |> ok in
    let pending_rows = [transaction ~nonce:2 4 (message pending 4); transaction ~nonce:2 4
      (Octra_core.Reward_close.encode {period = 0L; through = 1; signature = signed.bytes})] in
    Queue.remove_processed [Tx.hash pulse];
    List.iter (fun tx ->
      let directory = Filename.concat dir (Tx.hash tx) in
      Unix.mkdir directory 0o700;
      let box = Filename.concat directory "reward_sender" in
      Unix.mkdir box 0o700;
      let save, restore = Owner.journal ~directory:box ~chain_id:chain ~address:tx.Tx.from in
      run (save (Some (Owner.Reward tx)));
      let prior = !reads in
      let owner = launch directory wallet (key 4) in
      Fun.protect ~finally:(fun () -> run (Owner.shutdown owner)) (fun () ->
        wait "wallet did not inspect the saved duty" (fun () -> !reads >= prior + 2);
        require "saved reward not occupied" (run (Owner.status ~context ~store ~head:current tx) = N.Ready_actor.Occupied);
        let prior = !reads in
        require "wallet refused competing offer" (Owner.offer owner request);
        wait "wallet did not recheck the saved duty" (fun () -> !reads >= prior + 2);
        require "saved reward replaced" (run (restore ()) = Ok (Some (Owner.Reward tx)) && !signs = 1))) pending_rows;
    let commit = block parent 13 [Option.get !sent] in
    let saved = run (S.get_meta store F.meta_key) |> Option.get |> F.of_string |> ok in
    require "unopened pulse did not qualify" ((F.receipt ~address:wallet saved).pulse <> None
      && (L.find ledger wallet).nonce = 2 && run (S.get_meta store W.meta_key) = Some W.unopened
      && run (S.get_meta store P.shares_key) = None);
    run (S.set_meta store P.shares_key "[]");
    run (S.tag_epoch store 13);
    let damaged = {head with epoch_id = 13; generation = 13; ledger_state_root = Some (root ());
      state_root = root (); irmin_commit = run (S.get_commit_hash store); commit_id = N.Text.raw_to_hex commit.certificate.proposal_id} in
    let head () = Some damaged in
    let bad = run (N.Reward_pool.read_state ~store ~head ~chain_id:chain damaged) in
    require "damaged origin authorized pulse" (bad = Error ("reward origin differs: " ^ P.shares_key)
      && Result.is_error (N.Reward_pool.check bad pulse));
    require "damaged origin became a wallet wait" (Result.is_error (run (Owner.prepare_using
      ~profile ~store ~head ~address:wallet ~key:(key 4) ~now_ms:(fun () -> failwith "damaged clock"))));
    let backend, env = entry_context ~chain ~parameters store ledger 14 0. (root ()) validators commit in
    let result = run (X.run ~backend ~env ~txs:[pulse] ~process_tx:X.process_standard_tx) in
    require "damaged origin executed a pulse" (result = Error (Printexc.to_string (Failure ("reward origin differs: " ^ P.shares_key)))
      && (L.find ledger wallet).nonce = 2 && root () = damaged.state_root);
    require "disabled profile became timed" (run (N.Reward_pool.read ~store ~head ~chain_id:chain) = Ok None
      && List.for_all (fun tx -> Result.is_error (N.Reward_pool.check (Ok None) tx)) [mark; close]))

let origin_block store ledger parent =
  let h = 1 + int_of_string (Option.get (run (S.get_meta store Octra_core.Reward_epoch.epoch_key))) in
  let stamp = match h with 11 | 12 -> 0. | 13 -> 0.001 | 14 -> 30. | 15 -> 362.
    | _ -> failwith "unexpected opening block" in
  let set = match h with
    | 11 -> idle_members [0, 90000; 1, 60000; 2, 60000; 3, 90000]
    | 13 -> validators
    | _ -> origin_weights () in
  idle_context store ledger h stamp parent set

let certified_first_open dir store ~unopened_root =
  let module C = Octra_consensus.C_types in
  let module H = Octra_consensus.C_hash in
  let module B = Octra_consensus.C_engine in
  let module Parent = Octra_consensus.C_parent_commit in
  let module U = Octra_core.Validator_set_update in
  let raw = Octra_node_runtime.Consensus_epoch_apply_guard.raw32_of_pre_root in
  let hash_set = Octra_consensus.C_config.validator_set_hash in
  let committee = Opening_chain.committee ~chain ~initial:validators in
  let copy = Filename.concat dir "certified-replay" in
  let packets = ref [] in
  let restore files =
    let image = Unix.realpath Sys.executable_name in
    let args = Array.of_list (image :: "--restore-opening" :: copy :: unopened_root :: files) in
    run (Lwt_process.with_process_in ~timeout:120. (image, args) (fun child ->
      let open Lwt.Syntax in
      let* raw = Lwt_io.read child#stdout in
      let+ status = child#status in
      let reason = List.find_opt (String.starts_with ~prefix:"status = refused reason = ")
        (String.split_on_char '\n' raw) in
      status, Option.value ~default:"no refusal" reason)) in
  let ledger = L.create store in
  let head = Option.get (run (S.get_commit_hash store)) in
  require "certified opening source differs" (run (S.state_hash store) = unopened_root);
  let cipher = Option.get (L.find ledger (address 1)).encrypted_balance in
  run (S.create_compact_store store ~expected_commit:head ~target:copy) |> ok |> ignore;
  let next i = (L.find ledger (address i)).nonce + 1 in
  let parent = ref None and prior = ref None and expected_root = ref unopened_root and count = ref 0L in
  let weight i = z (if i = 1 then 120000 else 100000) in
  let bond = z 20000 and pubkey = public 1 in
  let proof = Registry.bond_message ~chain_id:chain ~address:(address 1) ~amount:bond ~nonce:1 ~pubkey
    |> E.sign ~key:(key 1) |> Base64.encode_exn in
  let message = Yojson.Safe.to_string (`Assoc ["consensus_pubkey", `String (Base64.encode_exn pubkey); "proof", `String proof]) in
  for height = 11 to 16 do
    let epoch = Int64.of_int height and before = !expected_root in
    let stamp = match height with 11 | 12 | 13 -> 0. | 14 -> 0.001 | 15 -> 30. | _ -> 362. in
    require "certified parent root differs" (run (S.state_hash store) = before);
    let set = committee store ~root:before height in
    if height = 13 then begin
      run (S.begin_epoch_batch store);
      Fun.protect ~finally:(fun () -> S.abort_epoch_batch store) (fun () ->
        run (S.remove_path store ["meta"; U.pending_meta_key]);
        require "uncommitted edit changed certificate authority"
          (run (S.get_meta store U.pending_meta_key) = None && C.same_voting_set set (committee store ~root:before height)))
    end;
    let leader = (C.leader_of set ~epoch_id:epoch ~round:0).address in
    let inputs = match height with
      | 11 -> [transaction ~nonce:1 ~stamp ~amount:bond ~op_type:Tx.ValidatorBond 1 message;
        transaction ~nonce:1 ~stamp ~units:1001 ~amount:Z.one ~target:3 ~op_type:Tx.Standard 0 ""]
      | 15 | 16 ->
        let profile = Octra_core.Reward_profile.decode ~chain_id:chain
          (Option.get (run (S.get_meta store Octra_core.Reward_profile.key))) |> ok in
        let state = run (W.load_at store ~epoch:(height - 1) profile.context (run (S.get_meta store W.meta_key))) |> ok in
        if height = 15 then List.init 4 (fun i ->
          let head = T.{height = 14L; root = X.normalize_ready_state_root before} in
          W.prepare ~state ~key:(key i) ~address:(address i) ~now_ms:(z 30000) ~head |> ok |> Option.get
          |> transaction ~stamp ~nonce:(next i) i)
        else List.map (fun i ->
          let vote = T.sign_clock state ~key:(key i) ~now_ms:(z 362000) ~through:4 |> ok in
          Octra_core.Reward_close.encode {period = 0L; through = 4; signature = vote.bytes}
          |> transaction ~stamp ~nonce:(next i) i) [0; 1; 2]
      | _ -> [] in
    let txs = Tx.consensus_order inputs in
    List.iter (fun tx -> Octra_core.Tx_signature.check (Octra_core.Tx_signature.Network chain) tx |> ok) txs;
    let context store ledger =
      let selected = committee store ~root:before height in
      let backend, env = member_context store ledger height stamp before selected in
      backend, {env with X.proposer_addr = (C.leader_of selected ~epoch_id:epoch ~round:0).address} in
    let preview () = run (Octra_core.State_preview.with_state ~base_store:store ~base_ledger:ledger
      ~expected_prev_root:before ~epoch_id:height ~proposal_id:"certified-opening" (fun view ledger ->
        let open Lwt.Syntax in
        let* () = member_step (context view ledger) txs in
        let+ root = S.state_hash view in Ok root)) |> ok in
    let after = preview () and hashes = List.map (fun tx -> raw (Tx.hash tx)) txs in
    let next_count = Int64.add !count (Int64.of_int (List.length txs)) in
    let balances = List.init 4 (fun i -> (L.find ledger (address i)).balance) in
    let header = C.{chain_id = chain; epoch_id = epoch; creator_addr = leader;
      proto_version = Octra_consensus.C_protocol.version_for_epoch epoch;
      prev_state_root = raw before; proposed_state_root = raw after;
      tx_list_hash = B.tx_list_hash_for_header hashes; parent_commit_hash = H.parent_commit_hash_opt !parent;
      receipt_root = H.receipt_root []; txid_hi = next_count; ts = stamp} in
    let expected = Parent.{chain_id = chain; epoch_id = epoch; proposal_id = H.proposal_id header;
      state_root = raw after; validator_set_hash = hash_set set} in
    let voters = ref 0 in
    let execute (p : C.propose) =
      let linked = match !prior, p.parent_commit with
        | None, None -> height = 11 && before = unopened_root
        | Some authorized, Some carried -> Parent.validate authorized carried = Parent.Valid
          && authorized.state_root = raw before && authorized.epoch_id = Int64.pred epoch
        | _ -> false in
      incr voters;
      linked && p.header = header && p.tx_hashes = hashes && p.header.proposed_state_root = raw (preview ()) in
    let certified = pulse_final ~stamp ~execute ~fixed:true !parent height set before after txs in
    require "opening proposal not executed by every other voter" (!voters = set.n - 1 && run (S.state_hash store) = before);
    (match Parent.validate expected certified with Parent.Valid -> ()
      | Parent.Invalid reason -> failwith (Printf.sprintf "opening certificate rejected at %d: %s" height reason));
    if height = 13 then begin
      require "last equal block did not rotate only weight" (List.for_all (fun i ->
        C.pubkey_of_addr set (address i) = Some (public i) && C.weight_of_addr set (address i) = Some (weight i))
        [0; 1; 2; 3] && set.n = 4 && expected.validator_set_hash <> hash_set validators);
      require "opening certificate accepted previous weights"
        (Parent.validate {expected with validator_set_hash = hash_set validators} certified = Parent.Invalid "validator_set")
    end;
    let packet = Filename.concat dir (Printf.sprintf "opening-%d.json" height) in
    Opening_chain.save packet certified txs;
    packets := packet :: !packets;
    if height = 11 then begin
      let bad = Filename.concat dir "opening-rejected.json" in
      let refused reason =
        let status, output = restore [bad] in
        require ("opening expected " ^ reason ^ ", got " ^ output)
          (status = Unix.WEXITED 1 && output = "status = refused reason = " ^ reason);
        let check = run (S.open_store copy) in
        Fun.protect ~finally:(fun () -> run (S.close check)) (fun () ->
          require "invalid opening changed funds" (run (S.state_hash check) = unopened_root)) in
      let certificate = {certified.certificate with precommits = []} in
      Opening_chain.save bad {certified with certificate} txs;
      refused "qc_quorum";
      Opening_chain.save bad certified [];
      refused "opening_body_differs"
    end;
    let backend, env = context store ledger in
    ignore (commit_close backend env txs);
    require "opening certified footer differs" (run (S.state_hash store) = after);
    let meta k = Option.get (run (S.get_meta store k)) in
    let money = R.decode policy (meta P.money_key) |> ok in
    let saved = Octra_core.Reward_profile.decode ~chain_id:chain (meta Octra_core.Reward_profile.key) |> ok in
    List.iter (fun read ->
      let context = ok read in
      require "funded reader changed the roster" (C.same_voting_set saved.context.validators context.W.validators))
      (Opening_chain.readers ~chain store height);
    if height <= 13 then require "certificate prematurely opened period" (money.period = None && meta W.meta_key = W.unopened);
    if height <= 14 then require "certified opening counted fees incorrectly" ((Option.get (Octra_core.Reward_cycle.total money)) = Z.sub supply (z 401)
      && meta Octra_core.Reward_epoch.pool_key = "1440" && (L.find ledger P.escrow).balance = z 1440);
    if height = 12 then begin
      let pending = U.of_string (meta U.pending_meta_key) |> ok in
      require "funded weight not scheduled" (pending.source_epoch = Some 12L && pending.activate_epoch = 13L
        && C.weight_of_addr (U.validator_set pending |> ok) (address 1) = Some (weight 1))
    end;
    if height = 14 then begin
      let _, sealed = run (Octra_core.Reward_assignment.at store ~clock ~epoch:height ~slot:Z.zero) in
      let p = Option.get money.period in
      require "first payment roster differs from last equal certificate" (Some (hash_set sealed) =
        Option.map (fun (v : Parent.expected) -> v.validator_set_hash) !prior && p.id = 0L
        && p.stake = z 420000 && p.quota = z 4200000)
    end;
    if height = 16 then require "certified first payment differs" ((Option.get money.period).id = 1L
      && (Option.get (Octra_core.Reward_cycle.total money)) = Z.add supply (z (105000 - 401 - 800 - 600)) && meta Octra_core.Reward_epoch.pool_key = "2160"
      && List.for_all Fun.id (List.mapi (fun i balance ->
        let gross = Z.add (Z.div (weight i) (z 4)) (Z.div (Z.mul (z 4320) (weight i)) (z 420000)) in
        let charge = if i < 3 then z 1000 else Z.zero in
        let proposer = if leader = address i then z 240 else Z.zero in
        (L.find ledger (address i)).balance = Z.(add balance (add proposer (sub gross charge)))) balances));
    prior := Some expected; parent := Some certified; expected_root := after; count := next_count
  done;
  let status, result = restore (List.rev !packets) in
  require ("saved opening replay failed: " ^ result) (status = Unix.WEXITED 0);
  let tips = List.map (fun file ->
    let cert, _ = Opening_chain.read file in
    let header = cert.certificate.header in
    let units = match header.epoch_id with 11L -> 160 | 15L -> 320 | 16L -> 240 | _ -> 0 in
    header.creator_addr, units) !packets in
  let balances store ledger =
    let meta key = run (S.get_meta store key) |> Option.get |> Z.of_string in
    let total = z (9000000 + 105000 - 401 - 800 - 600) in
    require "opening supply counters differ" (meta "total_supply" = total
      && meta "emission_remaining" = Z.sub Octra_core.Denomination.max_supply total
      && Z.sub total (L.get_total_supply ledger) = z 600000
      && (L.find ledger (address 1)).encrypted_balance = Some cipher);
    require "opening escrow funds differ" ((L.find ledger Registry.escrow_address).balance = z 420000
      && (L.find ledger P.escrow).balance = z 2162 && meta Octra_core.Reward_epoch.pool_key = z 2160);
    List.iteri (fun i (principal, fees, reward, nonce) ->
      let proposer = List.fold_left (fun sum (who, tip) -> if who = address i then sum + tip else sum) 0 tips in
      let item = L.find ledger (address i) in
      require "opening wallet balance differs"
        (item.balance = z (2000000 + principal - fees + reward + proposer) && item.nonce = nonce))
      [-1, 3001, 26028, 3; -20000, 3000, 31234, 3; 0, 2000, 26028, 2; 1, 1000, 26028, 1] in
  balances store ledger;
  let replay = run (S.open_store copy) in
  Fun.protect ~finally:(fun () -> run (S.close replay)) (fun () ->
    let cold = L.create replay in
    balances replay cold;
    require "saved opening payouts differ" (run (S.state_hash replay) = !expected_root
      && accounts cold = accounts ledger && run (S.get_meta replay P.money_key) = run (S.get_meta store P.money_key)));
  Printf.printf "status = pass case = opening_replay blocks = %d\n%!" (List.length !packets)

let opening_fee store =
  let ledger = L.create store in
  let parent = run (S.state_hash store) and before = accounts ledger in
  let backend, env = origin_block store ledger parent in
  let balance i = (L.find ledger (address i)).balance in
  run (S.begin_epoch_batch store);
  L.begin_journal ledger |> ok;
  Fun.protect ~finally:(fun () -> L.abort_journal ledger |> ok; S.abort_epoch_batch store) (fun () ->
    let refused = transaction ~stamp:0. ~units:1001 ~op_type:Tx.ComputeReturn 0 root in
    let refused = Octra_core.Tx_signature.sign (Network Opening_pair.chain) {refused with to_ = Octra_core.Compute_funding.escrow}
      (E.priv_to_octets (key 0) |> Base64.encode_exn) in
    Octra_core.Tx_signature.check (Network Opening_pair.chain) refused |> ok;
    let fold height = Result.map (fun (ctx : X.fold_ctx) ->
      {ctx with vm_bytes = Octra_core.Rule_graph.Active}) (backend.fold height) in
    let confirmed, rejected, paid, total = consensus_fees ~charge_rejected:true {backend with fold} env [refused] in
    require "charged refusal missing from receipts" (confirmed = []
      && rejected = [refused, "compute_request_refused", "compute deposit missing"]
      && paid = [z 1001] && total = z 1001);
    let result = run (X.settle_timed_epoch ~backend ~env ~paid) in
    let meta name = run (S.get_meta store name) in
    let money = R.decode policy (Option.get (meta P.money_key)) |> ok in
    require "unopened charged refusal differs" (result.issued = Z.zero
      && result.burned = z 201 && balance 0 = z 1998999 && (L.find ledger (address 0)).nonce = 1
      && balance 3 = z 2000080 && (L.find ledger P.escrow).balance = z 720
      && money.period = None && meta W.meta_key = Some W.unopened
      && meta P.shares_key = None && meta Octra_core.Reward_close.meta_key = None));
  require "opening fee check changed parent" (run (S.state_hash store) = parent && accounts ledger = before);
  Printf.printf "status = pass case = opening_fee charged = 1001 burned = 201\n%!"

let test_first_open ?(count = 4) ?(stake = 100000) ?(funding = 0) ?tool ?proof ?pair ?pending ?release ?output_tool ?entry ?spend_key ?(queued = false) ?(allowed = false) ?(ingress = false) ?prices ?price_import ?archive ?history_time ?(indexed = true) ?inputs ?(reuse = false) ?(transfers = false) ?(historical = false) ?(public_debit = false) route = Test_workspace.with_dir "first-open" (fun dir ->
  let validators = roster ~count (z stake) in
  let weights = List.init count (fun _ -> stake) in
  let batch = Option.is_some inputs || reuse && not transfers in
  let wallets = if batch then Opening_batch.wallets () else [] in
  let assigned = Option.is_some pair in
  let module O = Octra_core.Reward_origin in
  let module Head = Octra_core.Head_manifest in
  let module C = Octra_consensus.C_types in
  let module Profile = Octra_core.Reward_profile in
  let module Vote = Octra_core.Reward_close in
  let path = Filename.concat dir in
  let table = route = `Table in
  let extra = if Option.is_some proof then z 40_000_000 else Z.zero in
  let supply = Z.add supply extra and reserve = Z.sub reserve extra in
  let chain = if table then Opening_payment.chain else chain in
  let clock = if not table then clock else
    let origin = Option.fold ~none:Z.zero ~some:(fun (time, _) ->
      Octra_consensus.Epoch_time.of_seconds (time 10) |> ok |> Z.of_int64) history_time in
    let base = schedule chain origin in
    if historical then base else T.finalized_clock base in
  let policy = timed_policy clock and context = W.{clock; validators} in
  let registry = if table then funded ~chain weights else registry in
  let certified = route = `Certified || table in
  let profile = Profile.encode {context; policy} in
  let registry = if not certified then registry else
    List.fold_left (fun reg i -> Registry.mark_ready ~epoch:2L ~address:(address i)
      ~consensus_pubkey_b64:(Base64.encode_exn (public i)) reg |> ok) registry (List.init count Fun.id) in
  let authorized = run (S.open_store (path "source")) in
  let old, funded_root = Fun.protect ~finally:(fun () -> run (S.close authorized)) (fun () ->
    let ledger = L.create authorized in
    let escrow = List.fold_left (+) 0 weights in
    let shared = 8400000 - escrow - funding in
    require "opening cash cannot be divided" (shared >= 0 && shared mod 4 = 0);
    let cash i = shared / 4 + (if i = 0 then funding else 0) - (if i = 3 then 10000 * List.length wallets else 0) - (if Option.is_some entry && i = 2 then 100000 else 0) in
    List.iter (fun i -> L.add_account_with_pubkey ledger (address i) (z (cash i))
      (Base64.encode_exn (public i)) |> ok) [0; 1; 2; 3];
    if Option.is_some entry then L.add_account_with_pubkey ledger (address 4) (z 100000) (Base64.encode_exn (public 4)) |> ok;
    L.add_account ledger Registry.escrow_address (z escrow) |> ok;
    Opening_batch.fund authorized ledger wallets;
    if transfers then Opening_cipher.register authorized;
    let hidden = match output_tool with None -> 600000L
      | Some (_, pending) -> Opening_output.history ~keyed:transfers authorized ~pending; 599993L in
    L.update_enc_balance ledger (address 1) (Opening_chain.funded_cipher hidden) |> ok;
    Option.iter (fun _ -> L.update_enc_balance ledger (address 0) "0" |> ok) archive;
    Option.iter (fun path -> L.credit ledger (address 0) extra |> ok;
      Proof_request.install authorized (address 0) path) proof;
    run (L.flush_dirty_lwt ledger);
    run (S.set_meta authorized "last_epoch" "10");
    Option.iter (fun (seed, _) -> seed (Registry.to_string registry) authorized) price_import;
    let history = Option.map (fun (tx : Tx.t) ->
      L.credit ledger tx.from tx.ou |> ok;
      run (L.flush_dirty_lwt ledger);
      let before = run (S.state_hash authorized) in
      require "historical transfer refused" (Result.is_ok (L.transfer ledger ~from:tx.from ~to_:tx.to_
        ~amount:tx.amount ~fee:tx.ou tx.nonce));
      run (L.flush_dirty_lwt ledger);
      before, tx) archive in
    Unix.mkdir (path "old") 0o700;
    let old = Opening_chain.old_copy authorized (path "old/irmin_store") in
    let old = Option.fold ~none:old ~some:(fun (before, tx) ->
      Opening_archive.create ~indexed ?signing:history_time (path "old") old ~before tx) history in
    Head.atomic_write (path "old") old;
    List.iter (fun (k,v) -> run (S.set_meta authorized k v)) [
      "last_epoch", "10"; "current_epoch", "11"; Registry.meta_key, Registry.to_string registry;
      "total_supply", Z.to_string supply; "emission_remaining", Z.to_string reserve];
    let source = run (S.state_hash authorized) in
    let expected_commit = Option.get (run (S.get_commit_hash authorized)) in
    run (S.create_compact_store authorized ~expected_commit ~target:(path "approved")) |> ok |> ignore;
    run (S.create_compact_store authorized ~expected_commit ~target:(path "copy")) |> ok |> ignore;
    if batch then List.iter (fun name -> Opening_cipher.copy_keys wallets authorized (path name)) ["approved"; "copy"; "old/irmin_store"];
    if transfers then List.iter (fun name -> Opening_cipher.copy authorized (path name))
      ["old/irmin_store"; "approved"; "copy"];
    old, source) in
  let approved = run (S.open_store (path "approved")) in
  let unopened_root = Fun.protect ~finally:(fun () -> run (S.close approved)) (fun () ->
    run (S.begin_epoch_batch approved);
    let write = S.set_meta approved in
    Option.iter (fun _ -> run (write "reward_output_origin" (Opening_output.expected (Head.to_json old)))) output_tool;
    run (Octra_core.Reward_assignment.seed approved ~ledger:(L.create approved) ~write ~clock
      ~epoch:10 ~epoch_ts:old.ts validators);
    let money = R.create policy ~supply ~remaining:reserve ~credit:Z.zero |> ok in
    List.iter (fun (k, v) -> run (write k v)) [Profile.key, profile; W.meta_key, "[\"reward_unopened\"]";
      P.absent_key, "0"; P.burn_key, "0"; P.money_key, R.encode money;
      Octra_core.Reward_epoch.epoch_key, "10"; Octra_core.Reward_epoch.pool_key, "0"];
    run (S.commit_epoch_batch approved "approved opening inputs");
    run (S.state_hash approved)) in
  let head = Head.to_json old in
  Option.iter (fun target -> Opening_pair.release target old profile validators) release;
  let record_for = Opening_chain.opening_record ~terms:(Opening_chain.digest profile) in
  let record = record_for chain head funded_root unopened_root in
  let expected = if historical || batch || Option.is_some output_tool then Opening_chain.digest record
    else if transfers then "369bbcc34f851f4d1da462c56216450e9cf7fc77339e528c1b3d6d8f9cb71c85"
    else if Option.is_some proof then "633cf7b77bbf2a89cca42d792843e02742027a5f1eaef8074d63596a65a95220"
    else if table then "8a4062d980e2b7993565d890aa7336c91ff515bca4e451015a80459859eff746"
    else if certified then "9f1a19a9552fbbfa87bb586922fdc46479db1554a857c740532059dcd794f0ee"
    else "6c0a82c1f53aba854bf585a12b15295f7826a1261a53ebcfc66c9e0b12634c8b" in
  if table then begin
    if public_debit then Out_channel.with_open_bin (path "debit-rules") (fun ch ->
      output_string ch (Opening_pair.table ~public_debit:true ~extra:["private_payload"] old));
    Out_channel.with_open_bin (path "terms") (fun ch -> output_string ch profile);
    Out_channel.with_open_bin (path "rules") (fun ch -> output_string ch (Opening_pair.table old))
  end;
  Option.iter (fun exe -> Opening_pair.check exe dir old funded_root unopened_root profile record expected) pair;
  Option.iter (fun (exe, sample) -> Opening_chain.check_copy exe dir chain profile record expected unopened_root
    ~head:old ~funded:funded_root ~accounts:(address 0, address 1, address 4) ~sample) tool;
  require "opening inputs did not change" (Head.ledger_state_root old <> funded_root && funded_root <> unopened_root);
  match price_import with
  | Some (_, check) -> check dir old funded_root unopened_root profile record
  | None ->
  let source = run (S.open_store ~readonly:true (path "old/irmin_store")) in
  let store = run (S.open_store (path "copy")) in
  Fun.protect ~finally:(fun () -> run (S.close store); run (S.close source)) (fun () ->
    match output_tool with
    | Some (tool, pending) ->
      let tx = transaction ~signing:(Network chain) ~stamp:Output_block.stamp ~amount:(z 13) ~target:1 ~op_type:Tx.Standard 0 "" in
      let certify execute members before after txs = pulse_final ~chain ~stamp:Output_block.stamp ~execute
        ~fixed:true None 11 members before after txs in
      Opening_output.check tool dir store source ~head ~raw:record ~profile ~unopened:unopened_root ~pending
        ~block:(fun store -> if not transfers then Output_block.check dir store tx certify else
          (match reuse, entry, spend_key with
            | true, Some (key, _), None -> Apply_reuse.check key
            | false, Some keys, None -> First_wallet.check keys
            | false, None, Some key -> Output_spend.check key
            | _ -> invalid_arg "expected wallet test input") dir store (fun receipts execute stamp parent height before after txs ->
            pulse_final ~chain ~stamp ~receipts ~execute ~fixed:true parent height validators before after txs))
    | None ->
    let read k = run (S.get_meta store k) in
    let meta k = Option.get (read k) in
    let money () = R.decode policy (meta P.money_key) |> ok in
    let pool () = meta Octra_core.Reward_epoch.pool_key in
    let set = origin_weights () in
    let changed = Profile.encode {context = {clock; validators = set}; policy} in
    run (S.begin_epoch_batch store);
    let install ?(source = source) ?(head = head) ?(record = record) ?(expected = expected) raw =
      let amounts = Opening_chain.amounts ~public:(Z.to_string (Z.add (z 8400000) extra)) chain head in
      run (O.install store ~source ~chain_id:chain ~head ~record ~expected ~profile:raw
        ~amounts ~amounts_hash:(Opening_chain.digest amounts)) in
    let reject reason action =
      let before = run (S.get_batch_tree_hash store) in
      require ("wrong opening verdict: " ^ reason) (action () = Error reason);
      require "refused opening changed funds" (run (S.get_batch_tree_hash store) = before) in
    if historical then begin
      let clock = schedule "octra-devnet" Z.zero in
      let devnet = Profile.encode {context = {clock; validators}; policy = timed_policy clock} in
      Opening_payment.check_clock dir store ~funded_root ~devnet ~install:(fun () -> install profile)
    end else
    let changed_record head funded unopened raw =
      let record = record_for chain head funded unopened in
      install ~head ~record ~expected:(Opening_chain.digest record) raw in
    let bad_head bad reason = reject reason (fun () ->
      changed_record (Head.to_json bad) funded_root unopened_root profile) in
    reject "reward opening record differs" (fun () -> install ~record:(record ^ "\n") profile);
    reject "reward opening HEAD differs" (fun () -> install ~head:(head ^ "\n") profile);
    let other = Opening_chain.opening_record "another" head funded_root unopened_root in
    reject "reward opening fields differ" (fun () -> install ~record:other ~expected:(Opening_chain.digest other) profile);
    reject "reward opening commit differs" (fun () -> install ~source:store profile);
    bad_head {old with irmin_commit = Some funded_root} "reward opening commit differs";
    bad_head {old with epoch_id = 9} "reward opening epoch differs";
    bad_head {old with ledger_state_root = Some funded_root} "reward opening ledger differs";
    bad_head {old with epoch_index_root = Some (String.make 64 'c')} "store snapshot root differs";
    bad_head {old with ts = 1.} "reward origin time differs";
    let save = S.save_batch store |> ok in
    run (S.write store (S.account_data_path (address 1)) "broken");
    let damaged = Option.get (run (S.get_batch_tree_hash store)) in
    reject "reward origin source differs" (fun () -> install profile);
    reject "reward origin profile differs" (fun () -> changed_record head damaged unopened_root changed);
    reject "reward funding changes prior state" (fun () -> changed_record head damaged unopened_root profile);
    S.restore_batch store save |> ok;
    reject "reward origin profile differs" (fun () -> install changed);
    reject "reward origin source differs" (fun () -> changed_record head root unopened_root profile);
    reject "reward origin output differs" (fun () -> changed_record head funded_root funded_root profile);
    install profile |> ok;
    reject "reward origin source differs" (fun () -> install profile);
    run (S.commit_epoch_batch store "accepted funded inputs");
    if not table then List.iter (fun value -> match value with
      | Ok source -> require "unopened reader changed members" (C.same_voting_set source.W.validators validators)
      | Error reason -> failwith ("unopened reader refused: " ^ reason)) (Opening_chain.readers ~chain store old.epoch_id);
    match route with
    | `Table when Option.is_some pending ->
      let ordinary = transaction ~signing:(Network chain) ~amount:(z 7) ~target:3 ~stamp:0.001 ~op_type:Tx.Standard 2 "work" in
      let helper, keys = Option.get pending in
      Opening_pending.check ~helper ~keys ~ordinary dir store validators
        (fun receipts execute stamp parent height before after txs ->
          pulse_final ~chain ~stamp ~receipts ~execute ~fixed:true parent height validators before after txs)
    | `Table when batch ->
      (match inputs with Some inputs -> Opening_batch.check ~key ~address ~inputs | None -> Apply_batch.check) wallets dir old profile store validators
      (fun receipts execute stamp parent height before after txs ->
        pulse_final ~chain ~stamp ~receipts ~execute ~fixed:true parent height validators before after txs)
    | `Table when transfers ->
      let certify receipts execute stamp parent height before after txs =
        pulse_final ~chain ~stamp ~receipts ~execute ~fixed:true parent height validators before after txs in
      (match prices with
      | Some check -> check dir profile store validators certify
      | None -> Opening_cipher.check ~public_debit ~ingress dir source store profile validators certify);
      if public_debit then Debit_book.check dir store validators certify
    | `Certified -> certified_first_open dir store ~unopened_root
    | `Table when Option.is_some proof ->
      Proof_request.check ~queued ~allowed ~key ~address ~members:validators ~dir ~store ~origin:unopened_root
        ~certify:(fun execute receipts stamp parent height before after txs ->
          pulse_final ~chain ~stamp ~execute ~receipts ~fixed:true parent height validators before after txs)
    | `Table ->
      let check dense source = Opening_payment.check ~funded:assigned ~dense ~key ~address ~validators ~fees:consensus_fees
        ~sign:(fun nonce stamp i body -> transaction ~signing:(Network chain) ~stamp ~nonce i body)
        ~certify:(fun execute stamp parent height before after txs ->
          pulse_final ~chain ~stamp ~execute ~fixed:true parent height validators before after txs) dir source unopened_root in
      let target = path "payment-series" in
      let expected_commit = Option.get (run (S.get_commit_hash store)) in
      run (S.create_compact_store store ~expected_commit ~target) |> ok |> ignore;
      let copy = run (S.open_store target) in
      Fun.protect ~finally:(fun () -> run (S.close copy)) (fun () -> check true copy);
      if not assigned then begin
        check false store;
        List.iter (fun height ->
          let packet closing = In_channel.with_open_bin (Opening_payment.file dir closing height) In_channel.input_all in
          require "payment histories differ before cadence change" (packet 13 = packet 17)) [11; 12]
      end
    | `Fee -> opening_fee store
    | `Transfer ->
    let ledger = L.create store in
    let balance i = (L.find ledger (address i)).balance in
    let next i = (L.find ledger (address i)).nonce + 1 in
    test_origin_pulse dir store;
    test_origin_pulse ~rosters:true dir store;
    let step h txs = member_paths "origin-block" dir store ledger h origin_block txs in
    let unsealed () =
      require "opened before seal" ((money ()).period = None && meta W.meta_key = W.unopened
        && read P.shares_key = None && read Vote.meta_key = None) in
    unsealed ();
    let committed = Octra_core.Head_manifest.{schema_version = 3; generation = 10; epoch_id = 10;
      state_root = run (S.state_hash store); ledger_state_root = None; irmin_commit = None;
      txid_hi = 0L; txlog_seg = None; txlog_off = None; epochlog_off = None; commit_id = "funded-source";
      ts = 0.; quorum_cert_hash = None; epoch_index_hash = None; epoch_index_root = None} in
    let draft store head = run (Octra_node_runtime.Ready_sender.prepare
      ~context ~store ~head:(fun () -> Some head) ~address:(address 0) ~key:(key 0)
      ~now_ms:(fun () -> failwith "unopened sender requested signing time")) in
    require "unopened sender did not wait" (draft store committed = Ok None);
    run (S.tag_epoch store committed.epoch_id);
    let observed = run (Octra_node_runtime.Reward_pool.read_state ~store ~head:(fun () -> Some committed)
      ~chain_id:chain committed) in
    (match observed with Ok (Some _) -> () | Ok None -> failwith "unopened pool lost active profile"
      | Error reason -> failwith ("unopened pool refused committed history: " ^ reason));
    List.iter (fun (name, broken, reason) ->
      let target = path name and expected_commit = Option.get (run (S.get_commit_hash store)) in
      run (S.create_compact_store store ~expected_commit ~target) |> ok |> ignore;
      let copy = run (S.open_store target) in
      Fun.protect ~finally:(fun () -> run (S.close copy)) (fun () ->
        match broken with
        | None -> run (S.remove_path copy ["meta"; "reward_members:0"])
        | Some raw -> run (S.set_meta copy "reward_members:0" raw));
      let copy = run (S.open_store target) in
      Fun.protect ~finally:(fun () -> run (S.close copy)) (fun () ->
        let root = run (S.state_hash copy) and id = run (S.get_commit_hash copy) in
        require "unopened sender ignored unreadable membership"
          (draft copy {committed with state_root = root; irmin_commit = id} = Error reason
            && run (S.state_hash copy) = root && run (S.get_commit_hash copy) = id)))
      ["missing", None, "reward assignment record is missing";
       "different", Some (Base64.encode_exn "different"), "reward member hash differs"];
    let backend, env = origin_block store ledger (run (S.state_hash store)) in
    let vote = opening_vote 0 in
    let premature = [transaction 0 (message initial 0); transaction 0
      (Vote.encode {period = 0L; through = 1; signature = vote.signature.bytes})] in
    List.iter (fun tx ->
      let saved = balance 0, next 0, run (S.state_hash store) in
      require "unsealed signed input accepted" (run (X.process_standard_tx ~backend ~env tx)
        = Error ("validator_ready_rejected", "reward opening is not sealed")
        && saved = (balance 0, next 0, run (S.state_hash store)))) premature;
    List.iter (fun value ->
      run (S.begin_epoch_batch store);
      Fun.protect ~finally:(fun () -> S.abort_epoch_batch store) (fun () ->
        (match value with None -> run (S.remove_path store ["meta"; W.meta_key])
         | Some raw -> run (S.set_meta store W.meta_key raw));
        let result = run (Octra_core.Reward_epoch.apply ~voting_set:set ~context ~policy ~store ~ledger
          ~write:(S.set_meta store) ~epoch:11 ~epoch_ts:0. ~proposer:(address 3) ~paid:[]) in
        require "missing or corrupt time treated as unopened"
          (result = Error "reward origin differs: reward_time"))) [None; Some "{}"];
    let transfer i = transaction ~stamp:0. ~nonce:(next i) ~units:1001 ~amount:Z.one
      ~target:(1 - i) ~op_type:Tx.Standard i "" in
    step 11 [transfer 0; transfer 1];
    unsealed ();
    let cash = List.init 4 balance in
    require "unopened fee split differs" ((Option.get (Octra_core.Reward_cycle.total (money ()))) = Z.sub supply (z 402)
      && (money ()).remaining = Z.add reserve (z 402) && pool () = "1440"
      && cash = List.map z [1998999; 1998999; 2000000; 2000160]
      && (L.find ledger P.escrow).balance = z 1440);
    step 12 [];
    unsealed ();
    require "empty block charged fees again" (List.init 4 balance = cash && pool () = "1440");
    step 13 [];
    let p = Option.get (money ()).period in
    require ("wrong first weighted opening: stake " ^ Z.to_string p.stake ^ " quota " ^ Z.to_string p.quota)
      (p.id = 0L && p.stake = z 300000 && p.quota = z 3000000
      && (Option.get (Octra_core.Reward_cycle.total (money ()))) = Z.sub supply (z 402) && pool () = "1440" && List.init 4 balance = cash);
    let opening = (Profile.decode ~chain_id:chain (meta Profile.key) |> ok).context in
    let time = W.load opening (read W.meta_key) |> ok in
    let head = T.{height = 13L; root = X.normalize_ready_state_root (run (S.state_hash store))} in
    let mark i = W.prepare ~state:time ~key:(key i) ~address:(address i) ~now_ms:(z 30000) ~head
      |> ok |> Option.get |> transaction ~nonce:(next i) i in
    step 14 (List.init 4 mark);
    let before = List.init 4 balance in
    let close i = let signed = T.sign_clock time ~key:(key i) ~now_ms:(z 362000) ~through:4 |> ok in
      transaction ~nonce:(next i) i (Vote.encode {period = 0L; through = 4; signature = signed.bytes}) in
    step 15 (List.map close [0; 1; 2]);
    let deltas = List.mapi (fun i prior -> Z.sub (balance i) prior) before in
    require "first weighted payment differs" (deltas = List.map z [14864; 22796; 22796; 16104]
      && (Option.get (Octra_core.Reward_cycle.total (money ()))) = Z.add supply (z (75000 - 402 - 800 - 600))
      && pool () = "2160" && (L.find ledger P.escrow).balance = z 2160
      && (Option.get (money ()).period).id = 1L);
    require "first weighted roster differs" (C.same_voting_set opening.validators set)))

let range_accounts ?grace ?(total = supply) store ledger proposer =
  let held i = L.find ledger (address i) in
  let initial = [2000000; 2000000; 2000000; 1780000; 100000] in
  let work = [120000; 0; 100000; 80000; 0] and signed = [1; 1; 2; 1; 1] in
  let earned w = (400000 * 60 / 240) * w / 400000 in
  List.iteri (fun i balance ->
    let count = List.nth signed i in
    let due = balance + earned (List.nth work i) - count * 1000 + (if address i = proposer then 480 else 0) in
    require "recovered wallet differs" ((held i).balance = z due && (held i).nonce = count)) initial;
  let amount key = run (S.get_meta store key) |> Option.get |> Z.of_string in
  let total = Z.add total (z (List.fold_left (fun sum w -> sum + earned w) 0 work - 1200)) in
  require "recovered escrow differs" ((L.find ledger P.escrow).balance = z 4320
    && (L.find ledger Registry.escrow_address).balance = z 520000 && amount Octra_core.Reward_epoch.pool_key = z 4320);
  require "recovered supply differs" (amount "total_supply" = total
    && amount "emission_remaining" = Z.sub Octra_core.Denomination.max_supply total
    && Z.sub total (L.get_total_supply ledger) = z 600000);
  let policy = timed_policy (T.finalized_clock (schedule ?grace "octra-mainnet" Z.zero)) in
  let money = run (S.get_meta store P.money_key) |> Option.get |> R.decode policy |> ok in
  require "recovered period differs" ((Option.get money.period).id = 1L && (Option.get (Octra_core.Reward_cycle.total money)) = total)

let range_source ?(rows = [4, 120000; 1, 100000; 2, 100000; 3, 80000])
    (parent : Octra_consensus.C_types.parent_commit) =
  let module C = Octra_consensus.C_types in
  let author = parent.certificate.header.creator_addr in
  let i = List.init 9 Fun.id |> List.find (fun i -> address i = author) in
  let members = List.map (fun (i, weight) -> C.{reward_address = address i;
    reward_public_key = Some (public i); reward_weight = z weight}) rows in
  Octra_consensus.C_reward_source.validate C.{reward_proposer_addr = author;
    reward_proposer_public_key = Some (public i); reward_members = members} |> ok

let read_range_close ?grace ?total ?parent path sr index proposer =
  let module D = Octra_core.Store_chaindata in
  let module H = Octra_core.History_floor in
  let module I = Octra_core.Epoch_index_commitment in
  let store = run (S.open_store (Filename.concat path "irmin_store")) in
  Fun.protect ~finally:(fun () -> run (S.close store)) (fun () ->
    range_accounts ?grace ?total store (L.create store) proposer;
    require "reopened recovery root differs" (run (S.state_hash store) = sr));
  let data = D.open_chaindata ~readonly:true (Filename.concat path "chaindata") in
  Fun.protect ~finally:(fun () -> D.close data) (fun () ->
    let signed, cursor, previous = match parent, D.history_floor data |> ok with
      | None, Some floor -> H.parent_commit floor, H.txid_hi floor, H.epoch_index_root floor
      | Some wire, None ->
        let signed = Octra_consensus.C_parent_commit.decode (Base64.decode_exn wire) in
        let row = D.epoch_position data 11 |> ok in
        let header = signed.certificate.header in
        require "stored parent differs" (signed.certificate.epoch_id = 11L && header.txid_hi = row.txid_hi
          && header.proposed_state_root = Octra_node_runtime.Consensus_epoch_apply_guard.raw32_of_pre_root row.header.state_root);
        signed, row.txid_hi, row.index_root
      | _ -> failwith "reopened history kind differs" in
    let status = D.verify_epoch_index_commitment_raw data ~epoch_id:12 ~start_txid:(Int64.succ cursor)
      ~tx_count:6 ~prev_root:previous in
    require "reopened recovery index differs" (status.eic_ok && status.eic_actual_root = Some index
      && D.next_txid data = Int64.add cursor 7L);
    let pos = D.epoch_position data 12 |> ok in
    require "reopened epoch position differs" (pos.index_root = index && Int64.succ pos.txid_hi = D.next_txid data);
    let block = pos.header in
    require "reopened reward members differ" (block.reward_source = Some (range_source signed));
    (match parent with
     | None ->
       let module Tree = Octra_core.Tree in
       let module Apply = Octra_node_runtime.Consensus_epoch_apply_tree in
       let floor = D.history_floor data |> ok |> Option.get in
       let tree = Tree.create ~epoch_id:12 ~parent_commit:(I.raw_hex (Octra_consensus.C_parent_commit.hash signed)) in
       let txs = List.init block.tx_count (fun i ->
         let hash, raw = D.get_tx_by_txid data (Int64.add block.start_txid (Int64.of_int i)) |> Option.get in
         let tx = Tx.of_yojson (Yojson.Safe.from_string raw) |> ok in
         require "archived work hash differs" (Tx.hash tx = hash);
         tx) in
       let node = Apply.node ~epoch_id:12 ~proposer_addr:proposer ~parent:None ~state_hash:(H.ledger_state_root floor)
         ~timestamp:block.finalized_at (Apply.tx_material txs) in
       require "archived work missing" (Tree.add_node tree node);
       let work = Apply.performance ~proposer_addr:proposer ~confirmed_count:block.tx_count in
       let expected = Tree.finalize ~finalized_at:block.finalized_at tree proposer [work] |> Tree.hash in
       require "reopened block tree differs" (block.parent_commit = expected)
     | Some _ ->
       let module N = Octra_node_runtime in
       let release = Lazy.force N.Opening_release.assigned |> ok in
       let rules = Option.get release.rules in
       match N.Consensus_finality_journal.read_at_head ~rules ~chain_id:"octra-mainnet" ~epoch:12L
         ~state_root:block.state_root ~txid_hi:pos.txid_hi path with
       | Valid record ->
         require "reopened certificate parent differs" (Option.map Octra_consensus.C_parent_commit.encode record.finalize.parent_commit
           = Some (Octra_consensus.C_parent_commit.encode signed))
       | Invalid why -> failwith why
       | Missing -> failwith "reopened certificate missing");
    require "reopened block accounts differ" (block.fees_total = "6000" && block.fees_burned = "1200"
      && block.base_reward = "100000" && block.total_reward = "75480" && block.proposer_reward = "480");
    require "reopened block root differs" (block.state_root = I.folded_state_root ~ledger_state_root:sr ~epoch_index_root:index);
    Printf.printf "case = reward_reopen epoch = 12 ledger = %s index = %s state = %s\n%!" sr index block.state_root)

let test_range_close ?saved ?result_epoch ?package ?operator ?replay ?records ?nodes ?link ?payments ?proof ?later ?program_file ?circle_file ?(factory = false) ?(shared = false) ?(deployment = false) ?(references = false) ?(rotation = false) ?(retained = false)
    ?(window = false) ?(first_window = false) ?(qualified = false) ?(observer = false) ?(download = false) () = Test_workspace.with_dir "range-close" (fun dir ->
  let dir = if not (observer || retained || Option.is_some link) then dir else
    let private_dir = Filename.concat dir ".keys" in
    Unix.mkdir private_dir 0o700;
    private_dir in
  let dir = if not retained then dir else
    let path = Filename.concat dir "ledger" in Unix.mkdir path 0o700; path in
  let restart = ref None in
  let exception Stored of string in
  let stop at = match saved with
    | Some (height, target) when height = at -> raise (Stored target)
    | _ -> () in
  let module N = Octra_node_runtime in
  let module C = Octra_consensus.C_types in
  let module G = Octra_core.Rule_graph in
  let module H = Octra_core.Head_manifest in
  let module I = Octra_core.Epoch_index_commitment in
  let chain_id = "octra-mainnet" in
  let grace, last, vote, finish = if first_window then 5000, 246., 247000, 248. else 120000, 361., 362000, 363. in
  let clock = T.finalized_clock (schedule ~grace chain_id Z.zero) in
  let policy = timed_policy clock in
  let program = Program_page.sample program_file in
  let total = Z.add supply (if Option.is_some proof then Proof_request.funding else z program.credit) in
  let opening = start_money ~total policy in
  let weights = [120000; 100000; 100000; 80000] in
  let old = idle_members (List.mapi (fun i w -> i, w) weights) in
  let next = idle_members [4, 120000; 1, 100000; 2, 100000; 3, 80000] in
  let store = run (S.open_store (Filename.concat dir (if retained then "irmin_store" else "source"))) in
  (try Fun.protect ~finally:(fun () -> run (S.close store)) (fun () ->
    let ledger = setup ~clock ~opening ~backing:(old, funded ~chain:chain_id weights) store in
    L.debit_amount_only ledger (address 3) (z 220000) |> ok;
    L.credit ledger Registry.escrow_address (z 120000) |> ok;
    L.add_account_with_pubkey ledger (address 4) (z 100000) (Base64.encode_exn (public 4)) |> ok;
    if program.credit > 0 then
      L.add_account_with_pubkey ledger (address 12) (z program.credit) (Base64.encode_exn (public 12)) |> ok;
    Option.iter (fun path ->
      L.add_account_with_pubkey ledger (address 12) Proof_request.funding (Base64.encode_exn (public 12)) |> ok;
      Proof_request.install ?later store (address 12) path) proof;
    if deployment || Option.is_some circle_file || Option.is_some payments || Option.is_some proof then Cipher_page.seed store ledger;
    run (L.flush_dirty_lwt ledger);
    run (S.set_meta store Registry.meta_key (Registry.to_string (funded ~chain:chain_id (weights @ [120000]))));
    let index epoch prev start hashes = I.next_root_from_hashes ~prev ~epoch_id:epoch ~start_txid:start hashes in
    let fold sr i = I.folded_state_root ~ledger_state_root:sr ~epoch_index_root:i in
    let module A = Octra_bootstrap.Sync_anchor in
    let module U = Octra_core.Validator_set_update in
    let module K = Octra_bootstrap.State_sync_checkpoint in
    let module Roots = Octra_bootstrap.Root_win in
    let initial = C.make_validator_set (List.init 4 (fun i -> C.{address = address (5 + i); pubkey = public (5 + i)})) in
    let initial_txs = if not retained then [] else begin
      let tx = transaction ~signing:(Network chain_id) ~target:4 ~amount:Z.one ~stamp:0. ~op_type:Tx.Standard 8 "opening transfer" in
      require "old transfer signature differs" (Octra_core.Tx_signature.verify (Network chain_id) tx (Option.get tx.public_key));
      L.debit_amount_only ledger tx.to_ tx.amount |> ok;
      L.add_account_with_pubkey ledger tx.from (Z.add tx.ou tx.amount) (Base64.encode_exn (public 8)) |> ok;
      (match Octra_core.Ledger_apply.apply_epoch_public ledger tx with
       | Accepted _ -> () | Rejected r -> failwith r.reason);
      require "old transfer balance differs" ((L.find ledger tx.from).balance = Z.zero && (L.find ledger tx.from).nonce = 1);
      run (L.flush_dirty_lwt ledger);
      [tx]
    end in
    let emit set epoch prior before after txs =
      let first_key = if epoch < 10 then 5 else 0 in
      let first_txid = if retained then -1L else 0L in
      let cert = pulse_final ~chain:chain_id ~fixed:true ~first_key ~first_txid ~stamp:(float_of_int epoch) prior epoch set before after txs in
      let c = cert.certificate in
      cert, C.{chain_id; epoch_id = c.epoch_id; commit_round = c.commit_round; header = c.header;
        proposal_id = c.proposal_id; precommits = c.precommits; parent_commit = prior} in
    let step epoch set after (prior, roots, before, prev) =
      if retained then begin
        run (S.set_meta store "last_epoch" (string_of_int epoch));
        run (S.set_meta store "current_epoch" (string_of_int (epoch + 1)))
      end;
      let members = C.weights_of_set after |> List.map (fun ((v : C.validator_info), weight) ->
        Octra_core.Validator_entry.{address = v.address; pubkey = v.pubkey; weight}) in
      let update = U.make_weighted ~source_epoch:(Int64.of_int epoch) ~activate_epoch:(Int64.of_int (epoch + 1)) members
        |> ok |> U.to_string in
      run (S.set_meta store U.pending_meta_key update);
      run (S.tag_epoch store epoch);
      let proof = run (S.merkle_proof_at_epoch store epoch ["meta"; U.pending_meta_key]) |> ok in
      let _, id = index epoch prev 1L [] in
      let root = fold proof.ledger_state_root id in
      let cert, final = emit set epoch prior before root [] in
      if retained then Epoch_archive_case.append dir store final [];
      let step = A.{source = Pending; finalize = final; ledger_state_root = proof.ledger_state_root;
        epoch_index_root = id; update; proof = proof.proof} in
      step, (Some cert, final :: roots, root, id) in
    let sr = run (S.state_hash store) in
    let prefix = List.init 9 Fun.id |> List.fold_left (fun (prior, roots, before, prev) epoch ->
      let sr = if not retained then sr else begin
        run (S.set_meta store "last_epoch" (string_of_int epoch));
        run (S.set_meta store "current_epoch" (string_of_int (epoch + 1)));
        run (S.state_hash store)
      end in
      let txs = if epoch = 0 then initial_txs else [] in
      let _, id = index epoch prev (if epoch = 0 && retained then 0L else 1L) (List.map Tx.hash txs) in
      let root = fold sr id in
      let cert, final = emit initial epoch prior before root txs in
      if retained then Epoch_archive_case.append dir store final txs;
      Some cert, final :: roots, root, id) (None, [], I.genesis_root, I.genesis_root) in
    let first, opening_history = step 9 initial old prefix in
    run (S.set_meta store U.active_meta_key first.update);
    let second, (opening_cert, roots, anchor, base_index) = step 10 old next opening_history in
    let prior_image = run (S.get_commit_hash store) |> Option.get in
    let header = (Option.get opening_cert).certificate.header in
    let index_hash, _ = index 10 first.epoch_index_root 1L [] in
    let old_head = H.{schema_version; generation = 10; epoch_id = 10; state_root = anchor;
      ledger_state_root = Some second.ledger_state_root; irmin_commit = None; txid_hi = header.txid_hi;
      txlog_seg = None; txlog_off = None; epochlog_off = None; commit_id = A.finalize_hash second.finalize;
      ts = header.ts; quorum_cert_hash = None; epoch_index_hash = Some index_hash; epoch_index_root = Some base_index} in
    let old_head = if retained then Option.get (H.load dir) else old_head in
    let historical name =
      if name = Octra_core.Private_result_policy.env_name && Option.is_some result_epoch then Option.map string_of_int result_epoch
      else Sys.getenv_opt name in
    let _, ready_config_hash = N.Consensus_profile.ready_inputs ~chain_id historical |> ok in
    let exporters = C.make_validator_set (List.init 2 (fun i -> C.{address = address (9 + i); pubkey = public (9 + i)})) in
    let profile = run (S.get_meta store Octra_core.Reward_profile.key) |> Option.get in
    let wire = if deployment then Some (Program_page.wire (Program_page.capacity program))
      else if Option.is_some circle_file then Some (Circle_page.wire ~calls:factory ~shared)
      else if Option.is_some result_epoch then Some (fun head -> Opening_pair.table ?result_epoch head)
      else Option.map (fun _ head -> Proof_request.wire ~batch:first_window ~allowed:true head) proof in
    let release = Opening_pair.snapshot ?payments ?wire old_head ~ready:ready_config_hash ~profile ~config:(String.make 64 'c')
      ~validators:initial ~exporters in
    let trust = N.Opening_release.read release |> ok in
    if first_window && Option.is_some proof then
      require "wallet opening requires batch Circle calls"
        (G.circle_batch (Option.get trust.rules) ~epoch:13 = Ok G.Active);
    if Option.is_some circle_file && Option.is_none package then
      require "Circle pages opening differs" (Base64.decode_exn N.Opening_blob.data = release);
    Option.iter (fun at ->
      Opening_pair.result_check at old_head ~ready:ready_config_hash ~profile ~config:trust.config ~validators:initial ~exporters;
      if Option.is_none package then require "scheduled opening differs" (Base64.decode_exn N.Opening_blob.data = release)) result_epoch;
    if (Option.is_some proof || first_window) && Option.is_some link then
      require "observer opening differs" (Base64.decode_exn N.Opening_blob.data = release);
    let weighted = Opening_pair.snapshot ?payments ?wire old_head ~ready:ready_config_hash ~profile ~config:trust.config
      ~validators:old ~exporters |> N.Opening_release.read |> ok in
    let entries = List.rev_map (fun (v : C.validator_info) -> v.address ^ ":" ^ v.pubkey) weighted.validators.validators in
    let inputs = N.Snapshot_inputs.select (lazy (Ok weighted)) Sys.getenv_opt ~chain:chain_id ~config:trust.config
      ~validators:entries ~exporters:[] |> ok in
    require "snapshot reader lost voter weights" (inputs.validators.weighted && inputs.validators = weighted.validators
      && inputs.exporters = trust.exporters);
    Option.iter (fun path -> Out_channel.with_open_bin path (fun stream ->
      if retained || first_window || Option.is_some payments || Option.is_some proof then output_string stream release
      else Printf.fprintf stream "let data = %S" release)) package;
    if Option.is_some saved || not (deployment || Option.is_some circle_file || first_window || Option.is_some proof) || Option.is_none package then
    let rules = Option.get trust.rules in
    let digest = Option.get (G.table_hash rules) in
    let quorum = G.table_quorum rules in
    let base_hash, base = index 11 base_index 1L [] in
    run (S.set_meta store U.active_meta_key second.update);
    if rotation then Roster_page.schedule store old else run (S.remove_path store ["meta"; U.pending_meta_key]);
    run (Octra_core.Reward_assignment.note store ~ledger ~write:(S.set_meta store) ~clock ~epoch:11 ~epoch_ts:last next);
    let execution_profile = N.Consensus_profile.execution_reader (Some rules) Sys.getenv_opt |> ok in
    let backend = X.make_live_backend ~rules ~execution_profile store ledger in
    run (X.finish_epoch ~backend ~env:{env with X.chain_id; epoch_id = 11});
    run (S.set_meta store Octra_core.Reward_epoch.epoch_key "11");
    run (S.set_meta store Octra_core.Reward_epoch.pool_key "0");
    run (S.tag_epoch store 11);
    let ledger_root = run (S.state_hash store) in
    let root = fold ledger_root base in
    let parent = pulse_final ~chain:chain_id ~fixed:true ~stamp:last opening_cert 11 next anchor root [] in
    let c = parent.certificate in
    let signed = C.{chain_id; epoch_id = c.epoch_id; commit_round = c.commit_round; header = c.header;
      proposal_id = c.proposal_id; precommits = c.precommits; parent_commit = opening_cert} in
    let rotated (final : C.finalize) voting rows =
      let module R = N.Consensus_reward_attribution in
      let epoch = Int64.to_int final.epoch_id in
      let origin = Option.get final.parent_commit in
      let source = range_source ~rows origin in
      let keys = List.map (fun v -> v.C.address, Base64.encode_exn v.pubkey) voting.C.validators in
      let author = final.header.creator_addr in
      let state = N.Consensus_finality_state.create () in
      N.Consensus_finality_state.store_finalized_with_set state epoch voting final;
      let live = N.Consensus_epoch_apply_finish_shell.finalized_reward ~rules state ~chain_id ~consensus_mode:true
        ~epoch_id:epoch ~proposer_addr:author ~validator_pubkeys:keys |> ok in
      require "rotation changed parent reward" (R.to_source live = Ok source);
      let runtime : _ N.Consensus_driver_wiring.proposal_preview_runtime = {chain_id; rules; ready_max_lag = 0;
        ready_state_root_at = (fun _ -> Lwt.return_none); warn = failwith;
        run_preview = (fun _ ~reward ~env:_ -> Lwt.return (R.to_source reward))} in
      let got = run (N.Consensus_driver_wiring.node_proposal_preview runtime N.Consensus_proposal.{
        epoch_id = final.epoch_id; epoch_ts = final.header.ts; proposer = author; validator_pubkeys = keys;
        expected_prev_root = anchor; prev_state_root = anchor; proposal_id = final.proposal_id;
        parent_commit = Some origin; preverify = Octra_core.Preverify_commit.create []; txs = []}) in
      require "rotation preview differs" (got = Ok source);
      let checked = N.Consensus_finality_journal.quorum ~rules ~chain_id final.epoch_id |> ok in
      require "rotation proof differs" (R.prove_finality ?policy:checked ~validator_set:voting final live = Ok live) in
    let early = Option.get second.finalize.parent_commit in
    let prior = List.init 4 (fun i -> i + 5, 1) |> List.filter (fun (i, _) ->
      List.exists (fun (v : C.vote) -> v.validator = address i) early.certificate.precommits) in
    rotated second.finalize old prior;
    rotated signed next (List.mapi (fun i weight -> i, weight) weights);
    let history = Roots.verify ~anchor:signed roots |> ok in
    require "recovery root history differs" (List.map fst history = List.init 12 (fun i -> 11 - i));
    let point = H.{schema_version = 3; generation = 11; epoch_id = 11; state_root = root;
      ledger_state_root = Some ledger_root; irmin_commit = None; txid_hi = parent.certificate.header.txid_hi;
      txlog_seg = None; txlog_off = None; epochlog_off = None; commit_id = "parent"; ts = last;
      quorum_cert_hash = None; epoch_index_hash = Some base_hash; epoch_index_root = Some base} in
    let set_hash = Octra_consensus.C_config.validator_set_hash next |> I.raw_hex in
    let now = Int64.of_float (Unix.gettimeofday ()) in
    let cp = K.of_head ~chain_id ~config_hash:(String.make 64 'c') ~validator_set_hash:set_hash
      ~created_at:(Int64.pred now) ~valid_until:(Int64.add now 3600L) point in
    let trusted = A.encoded_validator_set initial |> ok in
    let signed_path steps = A.make ~steps ~finalize:signed ~validator_set:next |> A.encode in
    let verify steps = A.verify ~validator_set:trusted cp (signed_path steps) in
    ignore (verify [first; second] |> ok);
    require "recovery accepted incomplete roster history" (Result.is_error (verify [first]));
    require "recovery skipped prior roster" (Result.is_error (verify [second]));
    let checkpoint = Octra_core.History_floor.create ~rules:None ~chain_id ~epoch:11 ~state_root:root ~ledger_state_root:ledger_root
      ~txid_hi:point.txid_hi ~config_hash:(String.make 64 'c') ~validator_set_hash:set_hash
      ~epoch_index_hash:(Option.get point.epoch_index_hash) ~epoch_index_root:base ~parent_commit:parent |> ok in
    let seed path = duty_data path (fun data -> Octra_core.Store_chaindata.seed_history_floor data checkpoint |> ok) in
    let point = if not retained then (seed dir; point) else begin
      Epoch_archive_case.stage ~rules dir initial first.finalize [];
      N.Consensus_finality_journal.promote_applied ~rules dir ~epoch:first.finalize.epoch_id ~state_root:first.finalize.header.proposed_state_root;
      Epoch_archive_case.stage ~rules dir old second.finalize [];
      N.Consensus_finality_journal.promote_applied ~rules dir ~epoch:10L ~state_root:second.finalize.header.proposed_state_root;
      let source = range_source ~rows:(List.mapi (fun i weight -> i, weight) weights) (Option.get signed.parent_commit) in
      Epoch_archive_case.append ~source dir store signed [];
      Epoch_archive_case.stage ~rules dir next signed [];
      N.Consensus_finality_journal.promote_applied ~rules dir ~epoch:11L ~state_root:signed.header.proposed_state_root;
      Option.get (H.load dir)
    end in
    stop 11;
    let prior_rows = if not retained then [] else
      List.rev history |> List.map snd in
    let read ?(rules = rules) store path = N.Reward_pool.closing_reader ~rules:(Some rules)
      ~policy:(fun () -> G.table_quorum rules) ~store ~chain_id ~data_dir:path ~read_floor:(duty_floor path) in
    let authority = run (N.Reward_pool.wallet_parent (read store dir) point clock) |> ok in
    let state = start_time ~clock ~validators:old opening in
    let signing = Octra_core.Tx_signature.of_graph rules in
    let signed_mark i height root = W.prepare_with ~validators:old ~state ~key:(key i) ~address:(address i) ~now_ms:(z 150000)
      ~head:{height; root = X.normalize_ready_state_root root} |> ok |> Option.get |> transaction ~signing i in
    let mark i = if references && i <> 0 then signed_mark i 10L (List.assoc 10 history) else signed_mark i 11L root in
    let close i = Octra_core.Reward_close.prepare_with (Some authority) ~state ~votes:[] ~key:(key i) ~address:(address i)
      ~now_ms:(z vote) |> ok |> Option.get |> transaction ~signing ~nonce:(if i = 2 then 2 else 1) i in
    let first_ns = if first_window then Mtime_clock.now_ns () else 0L in
    let txs = Tx.consensus_order (List.map mark [0; 2; 3] @ List.map close [4; 1; 2]) in
    let hashes = List.map Tx.hash txs in
    let proposer = (C.leader_of next ~epoch_id:12L ~round:0).address in
    let reward = N.Consensus_reward_attribution.resolve_for_epoch ?policy:quorum ~chain_id ~epoch_id:12L
      ~proposer_addr:proposer ~validator_pubkeys:[] (Some parent) |> ok in
    let environment (head : H.t) proposer stamp (set : C.validator_set) =
      {env with X.chain_id; epoch_id = head.epoch_id + 1; proposer_addr = proposer; epoch_ts = stamp; prev_state_root = head.state_root;
        ready_state_root_at = Some (fun height -> Lwt.return (if height = head.epoch_id then Some head.state_root
          else if references then List.assoc_opt height history else None));
        validator_addrs = List.map (fun v -> v.C.address) set.validators;
        validator_pubkeys = List.map (fun v -> v.C.address, Base64.encode_exn v.pubkey) set.validators} in
    let before = run (S.get_commit_hash store) |> Option.get in
    let source = read store dir in
    let off = if retained || first_window || Option.is_some payments || Option.is_some proof then
      let bytes = Opening_pair.table ~timed:false old_head in
      let digest = Octra_net.Hash_domain.hash_hex "octra:continuation_rules" bytes in
      Reward_journal.journal_rules ~height:10 ~anchor ~timed:false ~digest false
    else Reward_journal.journal_rules ~height:10 ~anchor ~timed:false
      ~digest:"0db1b755c54e75e83c1ef06b28b554a8ad0b0fef5fd57a6f8da4fdd16b4161b1" true in
    let block = environment point proposer finish next in
    let backend = X.make_live_backend ~rules store ledger in
    let funded = run (X.reward_backend ~backend ~env:block) in
    require "assigned reward profile not loaded" (Option.is_some funded.reward_ready);
    let idle = run (X.reward_backend ~backend:{funded with rules = Some off} ~env:block) in
    require "disabled reward context survived" (idle.reward_ready = None && idle.reward_policy = None && idle.closing = None);
    let head () = Some point in
    let load rules head history = run (N.Reward_pool.read_with ~rules ~history (N.Reward_pool.wallet_parent source) ~store ~head ~chain_id) in
    let pool rules = load rules head (fun h -> Ok (List.assoc_opt h history)) in
    let live_pool = pool rules in
    if references then begin
      Mark_root_case.heights ();
      Mark_root_case.coverage point (signed_mark 2);
      let other = signed_mark 2 10L (String.make 64 'e') in
      Mark_root_case.intake ~rules ~ledger ~point ~load:(load rules) ~current:(mark 2) ~prior:history ~other;
      let closing_source = N.Reward_pool.block_parent ~policy:(fun () -> G.table_quorum rules) source ~head
        ~epoch:12 ~root (Some parent) in
      Mark_root_case.live ~store ~point ~rules ~reward ~parent ~closing_source ~env:block ~set:next ~good:(mark 2) ~other
    end;
    require "assigned reward pool did not open" (match live_pool with Ok (Some (Open _)) -> true | _ -> false);
    require "disabled reward pool opened" (pool off = Ok None);
    Reward_journal.wallet_close ~at:vote ~dir ~rules ~off ~store ~head:point ~chain_id ~address:(address 4) ~key:(key 4)
      ~parent:(N.Reward_pool.wallet_parent source) ~pool:live_pool;
    let sampled graph network input =
      let reads = ref 0 in
      let read key =
        require "wrong reward key" (key = Octra_core.Reward_profile.key);
        incr reads; Lwt.return input in
      let result = run (Octra_core.Reward_profile.load ~rules:(Some graph) ~read ~chain_id:network ~epoch:12) in
      result, !reads in
    require "absent reward terms accepted" (sampled rules chain_id None = (Error "reward profile is missing", 1));
    require "corrupt reward terms accepted"
      (sampled rules chain_id (Some "[]") = (Error "invalid reward profile", 1));
    require "inactive table read money state" (sampled off chain_id (Some "[]") = (Ok None, 0));
    require "wrong reward network read state"
      (sampled rules "octra-devnet" None = (Error "transaction rule network differs", 0));
    let envelope rules = Octra_core.Tx_envelope.check_epoch ~rules ~chain_id ~epoch:12L txs in
    require "assigned marks refused" (envelope rules = Ok () && N.Reward_pool.check live_pool (List.hd txs) = Ok ());
    require "disabled marks admitted" (envelope off = Error "timed rewards not active"
      && Octra_core.Tx_envelope.check_epoch ~rules:off ~timed:true ~chain_id ~epoch:12L txs = envelope off
      && Octra_core.Tx_envelope.check_epoch ~rules ~timed:false ~chain_id ~epoch:12L txs = Ok ());
    let refused = run (Octra_core.State_preview.with_state ~base_store:store ~base_ledger:ledger ~epoch_id:12
      ~proposal_id:"closed-terms" (fun view ledger ->
        let backend = X.make_live_backend ~rules:off view ledger in
        X.run_core ~backend ~env:block ~reward:(Some reward) ~preverify:None ~txs
          ~process_tx:(fun ~backend:_ ~env:_ _ -> failwith "disabled marks reached execution"))) in
    require "disabled block did not refuse before execution"
      (refused = Error "transaction envelope: timed rewards not active" && run (S.get_commit_hash store) = Some before);
    let preview ?(inputs = txs) ?(history = Option.get block.ready_state_root_at) rules =
      let engine = N.Consensus_proposal_preview_shell.node_backend ~rules
        ~closing_parent:(N.Reward_pool.block_parent ~policy:(fun () -> G.table_quorum rules) source ~head)
        ~voting_set:(fun ~epoch -> require "wrong voting height" (epoch = 12); Ok (Some next))
        ~program_trust:Octra_vm.Program_trust.empty ~legacy_replay:(fun ~epoch:_ ~address:_ ~cipher:_ -> failwith "unexpected cipher")
        ~private_result_policy:(fun _ -> Octra_core.Private_result_policy.Recoverable)
        ~max_fhe:1 ~max_stealth:1 store ledger in
      let prepare ~epoch_id ~proposal_id ~expected_prev_root ~preverify ~parent_commit ~reward ~env ~txs =
        require "preview reward members differ" (N.Consensus_reward_attribution.to_source reward = Ok (range_source parent));
        engine.prepare ~epoch_id ~proposal_id ~expected_prev_root ~preverify ~parent_commit ~reward ~env ~txs in
      let shell : N.Consensus_proposal_preview_shell.deps = {chain_id; rules; backend = {engine with prepare};
        ready_state_root_at = history; ready_max_lag = block.ready_max_lag; warn = failwith} in
      run (N.Consensus_proposal_preview_shell.prepare shell N.Consensus_proposal.{epoch_id = 12L;
        epoch_ts = block.epoch_ts; proposal_id = "money-choice"; expected_prev_root = ledger_root;
        prev_state_root = block.prev_state_root; parent_commit = Some parent; proposer; validator_pubkeys = block.validator_pubkeys;
        preverify = Octra_core.Preverify_commit.create []; txs = inputs}) in
    let why = function Ok _ -> "accepted" | Error reason -> reason in
    let rejected = preview off in
    require ("proposal accepted another parent profile: " ^ why rejected)
      (rejected = Error "execution profile hash differs");
    if references then begin
      let other = signed_mark 2 10L (String.make 64 'e') in
      let checked = preview ~inputs:[other] rules |> ok in
      require "other root counted in preview" (checked.execution.artifacts.confirmed = []
        && List.exists (fun (r : X.tx_reject) -> r.reason = "reward ready finalized root differs") checked.execution.artifacts.rejected);
      let prefix = X.normalize_ready_state_root (List.assoc 10 history) in
      require "long root paid a signed mark"
        (preview ~history:(fun _ -> Lwt.return_some (prefix ^ prefix)) rules = Error Octra_core.Reward_roots.missing);
      require "missing root produced a block" (preview ~history:(fun _ -> Lwt.return_none) rules = Error Octra_core.Reward_roots.missing);
      require "missing root modified parent" (run (S.get_commit_hash store) = Some before && run (S.state_hash store) = ledger_root)
    end;
    let reads = ref 0 in
    let proposed = preview ~history:(fun h -> incr reads; Option.get block.ready_state_root_at h) rules |> ok in
    if references then require "ancestor reread during execution" (!reads = 1);
    List.iter (fun (row : X.tx_reject) -> failwith row.reason) proposed.execution.artifacts.rejected;
    require "proposal omitted signed marks" (List.map fst proposed.execution.artifacts.confirmed = txs);
    let sr = proposed.execution.post_state_root in
    require "recovery preview changed parent" (run (S.get_commit_hash store) = Some before && run (S.state_hash store) = ledger_root);
    let _, after_index = index 12 base (Int64.succ point.txid_hi) hashes in
    let after = fold sr after_index in
    let child = pulse_final ~chain:chain_id ~fixed:true ~stamp:finish (Some parent) 12 next root after txs in
    let c = child.certificate in
    require "recovery creator differs" (c.header.creator_addr = proposer);
    let final = C.{chain_id; epoch_id = c.epoch_id; commit_round = c.commit_round; header = c.header;
      proposal_id = c.proposal_id; precommits = c.precommits; parent_commit = Some parent} in
    let publisher = Filename.concat dir "publisher" in
    let pack ?image ?(signer = 9) publisher =
      let module M = Octra_bootstrap.State_sync_manifest in
      let module Sync = Octra_bootstrap.State_sync in
      let module Capture = Octra_bootstrap.Sync_capture in
      let target = Sync.snapshot_dir publisher (K.hash cp |> ok) in
      let head = {point with H.irmin_commit = Some before} in
      let report = run (Capture.build Capture.{data_dir = dir; head; store; roots} ~target) |> ok in
      require "captured ledger differs" (report.ledger_root = ledger_root && report.state_root = root);
      Option.iter (fun commit ->
        let path = Filename.concat target "ledger.dat" in
        let altered = path ^ ".prior" in
        let image = run (Octra_core.Ledger_image.write store ~commit ~path:altered) |> ok in
        require "other ledger image has same root" (image.root <> ledger_root);
        Unix.rename altered path) image;
      let draft = M.build ~checkpoint:cp ~source_dir:target ~chunk_size:M.chunk_size_min |> ok in
      let wallet = Octra_core.Crypto.Wallet.{priv = Base64.encode_exn (E.priv_to_octets (key signer));
        pub = Base64.encode_exn (public signer); address = address signer} in
      let exporters = M.validator_set_of_entries [wallet.address ^ ":" ^ wallet.pub;
        address 10 ^ ":" ^ Base64.encode_exn (public 10)] |> ok in
      let certificate = M.{checkpoint = cp; checkpoint_hash = draft.checkpoint_hash; manifest = draft.manifest;
        manifest_hash = draft.manifest_hash; authority = Finalized (signed_path [first; second]);
        exporter_signatures = [M.make_exporter_signature ~wallet draft.manifest |> ok]} in
      M.write_json (Sync.snapshot_certificate_path target) (M.certificate_json certificate);
      certificate, exporters, wallet in
    let archive = if not download then None else
      let valid, exporters, wallet = pack publisher in
      Snapshot_transfer.check_source ~trust ~voters:trusted ~issuers:exporters ~wallet ~accepted:true publisher valid;
      let outside = Filename.concat dir "other-exporter" in
      let separate, issuers, wallet = pack ~signer:11 outside in
      Option.iter (fun (script, binary, worker, release, sample) ->
        let path dir (cert : Octra_bootstrap.State_sync_manifest.certificate) =
          Octra_bootstrap.State_sync.snapshot_certificate_path (Octra_bootstrap.State_sync.snapshot_dir dir cert.manifest.snapshot_id) in
        let cmd = [|"python3"; "-B"; script; binary; worker; release; path publisher valid; path outside separate;
          Snapshot_transfer.entries trusted; Snapshot_transfer.entries issuers; sample|] in
        require "replay certificate check differs" (run (Lwt_process.exec ("python3", cmd)) = Unix.WEXITED 0)) replay;
      Snapshot_transfer.check_source ~trust ~voters:trusted ~issuers ~wallet ~accepted:false outside separate;
      require "snapshot signature verified under another exporter"
        (Octra_bootstrap.State_sync_manifest.verify_reference_certificate ~rules ~validator_set:trusted
          ~exporter_set:trusted valid = Error "signature belongs to an unknown signer");
      let reject name reason transfer =
        let target = Filename.concat dir name in
        (match run (transfer target) with
         | () -> failwith "unsuitable snapshot installed"
         | exception Failure got when got = reason -> ()
         | exception Failure got when Option.is_some operator ->
           require ("unexpected installer refusal: " ^ got) (try
             ignore (Str.search_forward (Str.regexp_string reason) got 0); true
             with Not_found -> false));
        let data = Filename.concat target "data" in
        require "refused snapshot marked verified" (not (Sys.file_exists (Filename.concat target "snapshot_verified.json"))
          && not (Sys.file_exists (Octra_bootstrap.State_sync.anchor_path data))
          && not (Sys.file_exists (Filename.concat data "irmin_store")));
        if Option.is_some operator then require "refused snapshot published" (not (Sys.file_exists data)) in
      reject "wrong-signer" "snapshot signer list differs from release" (fun target ->
        Snapshot_transfer.download (Release trust) ?operator ~trusted_exporters:trusted publisher target valid trusted exporters);
      let other = Filename.concat dir "other-source" in
      let mixed, exporters, _ = pack ~image:prior_image other in
      reject "wrong-image" "ledger image root differs from checkpoint" (fun target ->
        Snapshot_transfer.download (Release trust) ?operator other target mixed trusted exporters);
      Some (valid, exporters) in
    let copies = List.map (fun (rpc, name) ->
      let target = Filename.concat dir name in
      let path, rules, checkpoint_head = match archive with
        | None ->
          Unix.mkdir target 0o700;
          seed target;
          let db = Filename.concat target "irmin_store" in
          run (S.create_compact_store store ~expected_commit:before ~target:db) |> ok |> ignore;
          target, rules, point
        | Some (certificate, exporters) ->
          require "snapshot destination already exists" (not (Sys.file_exists target));
          run (Snapshot_transfer.download (Release trust) ?operator publisher target certificate trusted exporters);
          let data = Filename.concat target "data" in
          let module D = Octra_core.Store_chaindata in
          let opened = D.open_chaindata ~rules ~readonly:true (Filename.concat data "chaindata") in
          let rules, installed = Fun.protect ~finally:(fun () -> D.close opened) (fun () ->
            let floor = D.history_floor opened |> ok in
            N.Startup_store_shell.startup_rules ~chain_id ~ready_config_hash ~data_dir:data ~floor opened |> ok) in
          require "installed snapshot history differs" (installed = history && G.table_hash rules = Some digest);
          let head = H.load data |> Option.get in
          require "installed snapshot head differs" (K.matches_head cp head && Option.is_some head.irmin_commit);
          data, rules, head in
      rpc, path, Filename.concat path "irmin_store", rules, checkpoint_head) (if saved = None then [false, "peer"; true, "join"] else []) in
    if deployment then begin
      let _, path, _, _, _ = List.hd copies in
      Program_page.checkpoint program ~release ~old_head ~ready:ready_config_hash ~profile ~config:trust.config
        ~validators:initial ~exporters cp path
    end;
    let state = N.Consensus_finality_state.create () in
    let live () = N.Consensus_epoch_apply_finish_shell.finalized_reward ~rules state ~chain_id ~consensus_mode:true
      ~epoch_id:12 ~proposer_addr:proposer ~validator_pubkeys:block.validator_pubkeys in
    require "missing finality produced rewards" (Result.is_error (live ()));
    N.Consensus_finality_state.store_finalized_with_set state 12 next final;
    let reward = live () |> ok in
    require "live reward members differ" (N.Consensus_reward_attribution.to_source reward = Ok (range_source parent));
    require "parent signed by whole set" (List.length parent.certificate.precommits < List.length next.validators);
    let producer = Octra_core.Epochlog.{creator_addr = proposer; commit_round = c.commit_round} in
    let certified = if retained then Some c.header.proposed_state_root else None in
    if retained then Epoch_archive_case.stage ~rules dir next final txs;
    let head, plan = run (Reward_journal.apply_close ?certified ~dir ~head:point ~rules ~store ~ledger ~reward
      ~parent:(Some parent) ~env:block ~set:next ~proposer:producer txs) in
    let close_ns = if first_window then Mtime_clock.now_ns () else 0L in
    require "recovered issue and burn differ" (plan.base_reward = z 100000
      && plan.reward_burned = z 26200 && plan.total_reward = z 75480);
    range_accounts ~grace ~total store ledger proposer;
    let live_root = run (S.state_hash store) in
    require ("live reward root differs: " ^ live_root ^ " / " ^ sr) (live_root = sr);
    require "recovery source commitment differs" (head.state_root = after && head.epoch_index_root = Some after_index);
    let module F = N.Consensus_finality_journal in
    if not retained then ignore (F.stage ~rules dir ~chain_id ~validator_set:next ~bundle:{txs = List.map (fun tx -> Octra_core.Transaction.Exact tx) txs; tx_hashes = hashes; receipts_json = []} final);
    F.promote_applied ~rules dir ~epoch:12L ~state_root:c.header.proposed_state_root;
    let record = Reward_journal.read_close ~dir ~rules ~chain_id head in
    require "served recovery block differs" (record.finality.finalize = final && record.tx_hashes = hashes
      && record.reward_source = range_source parent);
    stop 12;
    let sign ~receipts ~stamp parent = pulse_final ~chain:chain_id ~fixed:true ~receipts ~stamp parent in
    let copies = match link, copies with
      | Some (script, node, lib), [(_, origin, _, _, _); (_, target, _, _, _)] ->
        let serve at = Roster_link.serve ~at ~rules ~chain_id ~environment ~initial ~expected:entry_set origin in
        serve 11 [record];
        let inputs = Option.map (fun _ set stamp ->
          let store = run (S.open_store (Filename.concat origin "irmin_store")) in
          Fun.protect ~finally:(fun () -> run (S.close store)) (fun () ->
            let head = H.load origin |> Option.get in
            Proof_request.page ~key ~address ~dir:origin ~rules ~store ~ledger:(L.create_from_store store)
              ~head ~parent:child set stamp)) proof in
        let last, signed = Epoch_archive_case.next_page ?inputs ~payments ~sign ~dir ~rules ~chain_id ~store ~ledger
          ~environment ~set:(entry_set store 13 next) ~head ~parent:child () in
        serve 12 [signed];
        let args = [|"python3"; "-B"; script; node; lib; origin; target; chain_id; trust.config;
          Snapshot_transfer.entries trust.validators; last.state_root; Int64.to_string last.txid_hi;
          Option.get last.epoch_index_root; H.ledger_state_root last; proposer; Unix.realpath Sys.executable_name;
          Roster_link.records [record; signed]; Option.get head.epoch_index_root; H.ledger_state_root head;
          (if Option.is_some result_epoch then "scheduled" else if Option.is_some proof then "circle" else if payments = Some true then "paid"
            else if first_window then "window" else "empty"); signed.creator_addr|] in
        let args = match later, proof with
          | None, _ -> args
          | Some raw, Some file -> Array.append args
            [|Proof_request.(request_id (range_request file)); Proof_request.request_id raw|]
          | Some _, None -> failwith "first range request missing" in
        require "observer link failed" (run (Lwt_process.exec ("python3", args)) = Unix.WEXITED 0);
        []
      | None, copies -> copies
      | Some _, _ -> failwith "observer installations differ" in
    Option.iter (fun (script, binary, worker) ->
      let _, path, _, _, _ = List.hd copies in
      let others = if rotation then List.tl copies |> List.map (fun (_, path, _, _, _) -> path) else [] in
      let set = entry_set store 13 next in
      if first_window then
        First_window.check ~first_ns ~close_ns ~qualified ~key ~address ~sign ~dir ~path ~rules ~store ~ledger ~environment ~set ~head ~parent:child
          ~record ~script ~binary ~worker ~voters:(Snapshot_transfer.entries trust.validators)
      else if factory then
        let sign ~precommit ~execute ~receipts ~stamp parent = pulse_final ~chain:chain_id ~fixed:true ~precommit ~execute ~receipts ~stamp parent in
        let nodes = Option.map (fun (script, node, plain, pin, stopped) ->
          let serve at dir rows = Roster_link.serve ~at ~rules ~chain_id ~environment ~initial ~expected:entry_set dir rows in
          script, node, plain, pin, stopped, serve, trust.config) nodes in
        Factory_page.history ?nodes (Option.get circle_file) ~shared ~key ~address ~sign ~dir ~path ~rules ~store ~ledger ~environment
          ~members:(fun height -> entry_set store height next) ~head ~parent:child ~record ~script ~binary ~worker
          ~voters:(Snapshot_transfer.entries trust.validators)
      else
      let checked = if window then begin
        run (S.tag_epoch store head.epoch_id);
        let current () = H.load dir in
        let parent = N.Reward_pool.wallet_parent source in
        let profile ~epoch = Some (N.Reward_pool.view_profile ~rules ~chain_id ~epoch:(epoch - 1)) in
        let wallet = address 2 in
        let draft ms = run (N.Ready_sender.read_duty ~parent ~profile ~store ~head:current ~address:wallet
          ~now_ms:(fun () -> z ms) (N.Ready_sender.draft ~address:wallet ~key:(key 2))) |> ok in
        let pool = run (N.Reward_pool.read_with ~rules parent ~store ~head:current ~chain_id) in
        let prior = List.find (fun tx -> Octra_core.Reward_close.is_close tx.Tx.message) txs in
        require "previous closing vote accepted" (Result.is_error (N.Reward_pool.check pool prior));
        let tx = match draft 364000 with Some tx -> tx | None -> failwith "next work not signed" in
        let mark = W.decode tx.message |> ok in
        let account = L.find ledger wallet in
        require "next work has another scope" (mark.period = 1L && mark.window = 2 && mark.head.height = 12L
          && mark.head.root = X.normalize_ready_state_root head.state_root && tx.from = wallet
          && tx.nonce = account.nonce + 1 && N.Reward_pool.check pool tx = Ok ());
        let shell, request = Proof_request.request ~dir rules store ledger set (Some child) head 364. [tx] in
        let prepared = run (N.Consensus_proposal_preview_shell.prepare shell ~catch_exn:true request) |> ok in
        require "preview omitted window work" (List.map fst prepared.execution.artifacts.confirmed = [tx]
          && prepared.execution.artifacts.rejected = []);
        Some ("window", ([tx], Proof_request.receipt prepared), fun written _ _ ->
          require "window preview differs from live" (prepared.execution.post_state_root = H.ledger_state_root written);
          require "window work nonce differs" ((L.find ledger wallet).nonce = tx.nonce);
          Printf.printf "case = period_work period = %Ld window = %d fee = %s\n%!" mark.period mark.window (Z.to_string tx.ou))
      end else if Option.is_some circle_file then
        Circle_page.prepare (Option.get circle_file) ~key ~address ~dir ~rules ~store ~ledger ~head ~parent:child set
      else if not deployment then None else
        let p = Program_page.prepare program ~key ~address ~dir ~rules ~store ~ledger ~head ~parent:child set in
        Some ("program", ([p.tx], p.receipts), fun written prior author ->
          require "deployment preview and live roots differ" (p.root = H.ledger_state_root written);
          Program_page.accounts program store ~owner:p.tx.from ~code:p.code ~prior ~author) in
      let input = match circle_file with None -> program_file | Some _ -> circle_file in
      Epoch_archive_case.replay_pages ?checked ?input ~rotation ~payments ~sign ~dir ~paths:(path :: others) ~binary ~script ~worker
        ~voters:(Snapshot_transfer.entries trust.validators)
        ~rules ~chain_id ~store ~ledger ~environment ~set ~head ~parent:child record) records;
    List.iter (fun (rpc, path, db, rules, head) ->
      let use action =
        let copy = run (S.open_store db) in
        Fun.protect ~finally:(fun () -> run (S.close copy)) (fun () -> action copy (L.create copy)) in
      use (fun copy ledger ->
        require "recovery copied wrong parent" (run (S.state_hash copy) = ledger_root);
        if download then duty_data path (fun chaindata ->
          let report = run (Octra_core.Startup_recovery.recover ~data_dir:path ~chaindata ~store:copy) in
          require "restored checkpoint did not recover" (report.irmin_last_epoch_before = head.H.epoch_id && report.eic_checked))
        else run (S.tag_epoch copy 11);
        let set = entry_set copy (head.H.epoch_id + 1) initial in
        let apply ~txs ~receipts_json ~proposer_info ~reward ~epoch_ts ~validator_set ~parent_commit =
          require "unexpected recovery receipts" (receipts_json = []);
          let leader = (Option.get proposer_info).Octra_core.Epochlog.creator_addr in
          let env = environment head leader epoch_ts validator_set in
          let certified = if observer then Some c.header.proposed_state_root else None in
          Reward_journal.apply_close ?certified ~dir:path ~head ~rules ~store:copy ~ledger ~reward ~parent:parent_commit
            ~env ~set:validator_set ~proposer:(Option.get proposer_info) txs in
        let observed = Reward_journal.recover ~rpc ~dir:path ~rules ~chain_id ~set ~parent:head ~record apply in
        require "recovered commitment differs" (observed = (after, after_index, Int64.succ c.header.txid_hi)));
      let image = Unix.realpath Sys.executable_name in
      let mode = if first_window then "--read-first" else "--read-close" in
      let args = Array.of_list ([image; mode; path; sr; after_index; proposer] @ Option.to_list program_file) in
      require "reopened recovery failed" (run (Lwt_process.exec (image, args)) = Unix.WEXITED 0);
      if observer then begin
        let script, _, node, lib = Option.get operator in
        let args = [|"python3"; "-B"; script; "reopen"; lib; node; path; chain_id; trust.config;
          Snapshot_transfer.entries trust.validators; Int64.to_string c.epoch_id; after; Int64.to_string c.header.txid_hi|] in
        let args = if retained then Array.append args [|"compact"|] else args in
        require "observer restart failed" (run (Lwt_process.exec ("python3", args)) = Unix.WEXITED 0)
      end) copies;
    if retained && observer then begin
      Supply_case.check ~rules ~off ~validator_set:next dir store;
      let script, _, node, lib = Option.get operator in
      let marked = run (S.get_meta store X.execution_meta_key) |> Option.get |> X.execution_marker_of_string |> ok in
      require "stored profile height differs" (marked.epoch = 12);
      let prior_profile = N.Consensus_profile.compat_hash Sys.getenv_opt in
      let expected rows (item : C.finalize) set =
        let source = range_source ~rows (Option.get item.parent_commit) in
        let wire value = `String (Base64.encode_exn value) in
        `Assoc ["source", Octra_consensus.C_reward_source.to_yojson source;
          "finalize", wire (Octra_consensus.C_codec.encode_finalize item);
          "voters", wire (Octra_consensus.C_codec.encode_validator_set set)] in
      Epoch_archive_case.check_range ~rules ~chain_id dir [
        second.finalize, old, range_source ~rows:prior early;
        signed, next, range_source ~rows:(List.mapi (fun i weight -> i, weight) weights) (Option.get signed.parent_commit);
        final, next, range_source parent];
      let records = `List [expected prior second.finalize old;
        expected (List.mapi (fun i weight -> i, weight) weights) signed next;
        expected [4, 120000; 1, 100000; 2, 100000; 3, 80000] final next] in
      let args = [|"python3"; "-B"; script; "history"; lib; node; dir; chain_id; trust.config;
        Snapshot_transfer.entries trust.validators; Int64.to_string c.epoch_id; after; Int64.to_string c.header.txid_hi;
        String.concat "," (prior_rows @ [after]); Tx.hash (List.hd initial_txs); address 8; address 4;
        I.raw_hex prior_profile; I.raw_hex marked.profile; digest; Yojson.Safe.to_string records|] in
      let image = Unix.realpath Sys.executable_name in
      let wire = Base64.encode_exn (Octra_consensus.C_parent_commit.encode parent) in
      restart := Some (List.hd initial_txs, args, [|image; "--read-history"; dir; sr; after_index; proposer; wire|])
    end)
  with Stored target ->
    require "paid copy destination exists" (not (Sys.file_exists target));
    Unix.rename dir target);
  Option.iter (fun (tx, args, read) ->
    Epoch_archive_case.check_transfer dir tx;
    require "full observer restart failed" (run (Lwt_process.exec ("python3", args)) = Unix.WEXITED 0);
    Epoch_archive_case.check_transfer dir tx;
    require "full stored payout differs" (run (Lwt_process.exec (read.(0), read)) = Unix.WEXITED 0)) !restart)

let test_mark_journal () = Test_workspace.with_dir "mark-journal" (fun dir ->
  let module C = Octra_consensus.C_types in
  let chain_id = "octra-mainnet" in
  let clock = T.finalized_clock (schedule chain_id Z.zero) in
  let state = start_time ~clock (start_money (timed_policy clock)) in
  let msg = W.prepare_with ~validators ~state ~key:(key 0) ~address:(address 0) ~now_ms:(z 30000)
    ~head:{height = 42L; root} |> ok |> Option.get in
  let foreign = transaction ~signing:(Octra_core.Tx_signature.Network chain) 0 msg in
  let transaction = transaction ~signing:(Octra_core.Tx_signature.Network chain_id) in
  let tx = transaction 0 msg in
  require "mark signed for another network was not refused"
    (Octra_core.Tx_envelope.check_outcome ~rules:(Reward_journal.journal_rules true)
      ~chain_id ~epoch:43L ~receipts:[] [foreign] = Error "transaction network signature is invalid");
  let cert epoch =
    let parent = pulse_final ~chain:chain_id ~fixed:true None epoch validators root (String.make 64 'b') [tx] in
    let c = parent.certificate in
    C.{chain_id; epoch_id = c.epoch_id; commit_round = c.commit_round; header = c.header;
      proposal_id = c.proposal_id; precommits = c.precommits; parent_commit = None} in
  Reward_journal.check ~dir ~chain_id ~validators ~cert ~other:(transaction ~nonce:2 0 msg) tx;
  let entries = List.mapi (fun i w -> C.{address = address i; pubkey = public i}, z w) [30; 25; 20; 15; 10] in
  let set = C.make_weighted_validator_set entries |> ok in
  let parent = pulse_final ~chain:chain_id ~fixed:true None 42 set root root [] in
  let block = pulse_final ~chain:chain_id ~fixed:true (Some parent) 43 set root (String.make 64 'b') [tx] in
  let c = block.certificate in
  let votes = List.map (fun i ->
    let v = {(List.hd c.precommits) with C.validator = address i} in
    {v with signature = E.sign ~key:(key i) (Octra_consensus.C_hash.vote_sign_bytes v)}) [0; 1; 2] in
  let final = C.{chain_id; epoch_id = 43L; header = c.header; proposal_id = c.proposal_id;
    commit_round = c.commit_round; precommits = votes; parent_commit = Some parent} in
  let prior = transaction ~op_type:Tx.Standard 1 "deposit" in
  Reward_journal.range_mark ~chain_id ~validators:set ~entries ~prior tx parent final)

let run_cases args = match args with
  | [_; "--switch-inputs"; source; pins; packet; output] -> Price_bridge.switch_inputs source pins packet output
  | [_; "--proof-store"; dir; path; height; proof] ->
    let epoch = int_of_string height in
    require "expected proof copy height" (epoch = 11 || epoch = 12);
    test_range_close ~saved:(epoch, dir) ~package:path ~retained:true ~first_window:true ~proof ()
  | [_; ("--paid-store" | "--first-store" as mode); dir; path; height] ->
    let epoch = int_of_string height in
    require "expected paid copy height" (epoch = 11 || epoch = 12);
    test_range_close ~saved:(epoch, dir) ~package:path ~retained:true ~first_window:(mode = "--first-store") ()
  | [_; "--paid-apply"; dir; original; path; votes] ->
    Paid_copy.apply ~votes:(bool_of_string votes) ~members:entry_members dir original path
  | [_; "--paid-accounts"; dir; path] -> Paid_copy.amounts ~accounts:(fun s l p -> range_accounts s l p) dir path
  | [_; "--funded-payment"; tool; release] -> test_first_open ~pair:tool ~release `Table
  | [_; "--result-payment"] -> Result_payment.check ~validators ~address ~key
    ~certify:(fun receipts stamp execute parent -> pulse_final ~chain:"octra-mainnet" ~fixed:true ~receipts ~stamp ~execute parent)
  | [_; "--read-result"; dir; mode; mixed] -> Result_payment.cold validators dir (bool_of_string mode) (bool_of_string mixed)
  | [_; "--wallet-block"; packed; other] -> Wallet_block.check ~validators ~address ~key
    ~registry:(funded ~chain:"octra-mainnet" [100000; 100000; 100000; 100000])
    ~certify:(fun receipts stamp execute parent -> pulse_final ~chain:"octra-mainnet" ~fixed:true ~receipts ~stamp ~execute parent) packed other
  | [_; "--read-wallet-block"; dir] -> Wallet_block.cold validators address dir
  | [_; "--order-routes"] -> Result_payment.local_profile ~validators ~key ~address
  | [_; "--ordered-deploy"] -> test_first_open ~prices:Program_birth.ordered ~transfers:true `Table
  | [_; "--program-birth"] -> Program_birth.check ~validators ~address ~key
    ~certify:(fun receipts stamp execute parent -> pulse_final ~chain:"octra-mainnet" ~fixed:true ~receipts ~stamp ~execute parent)
  | [_; "--read-birth"; dir] -> Program_birth.apply validators dir "cold"
  | [_; "--read-pending"; dir; origin] -> Opening_pending.cold dir origin
  | [_; "--opening-pending"; helper; pub; secret] ->
    test_first_open ~transfers:true ~pending:(helper, (pub, secret)) `Table
  | [_; "--read-cipher"; dir; origin] -> Opening_cipher.cold dir origin
  | [_; "--cipher-witness"; archive; origin; old; next] -> Opening_witness.check archive origin old next
  | [_; "--read-debit-parent"; dir; origin] -> Opening_cipher.cold ~public_debit:true dir origin
  | [_; "--output-origin"; tool] ->
    List.iter (fun id -> test_first_open ~output_tool:(tool, id) `Table) [7; 2]
  | [_; "--read-output-block"; dir] -> Output_block.replay dir
  | [_; "--output-spend"; tool; key] -> test_first_open ~spend_key:key ~transfers:true ~output_tool:(tool, 7) `Table
  | [_; "--read-output-spend"; dir] -> Output_spend.cold dir
  | [_; "--read-output-work"; dir] -> Output_spend.read_work dir
  | [_; "--read-bridge"; dir; pin; full; signers; count] -> Price_bridge.cold dir pin full signers (int_of_string count)
  | [_; "--opening-deposit"; package; pins; file] ->
    let mode = Archive_signers.offer_domain package pins in
    let owner = Cipher_payment.wallet 'A' 'a' in
    let tx = Cipher_payment.deposit ~fee:1300 ~timestamp:1. owner (Cipher_payment.seed 'e') (Cipher_payment.seed 'i') in
    Yojson.Safe.to_file file (Tx.to_yojson (Octra_core.Tx_signature.sign mode tx owner.signing))
  | [_; "--opening-offers"; package; pins; file] ->
    let mode = Archive_signers.offer_domain package pins in
    let prior = Tx.of_network_yojson (Yojson.Safe.from_file file) |> ok in
    let wallet = Base64.encode_exn (E.priv_to_octets (key 0)) in
    require "opening deposit identity differs" (prior.from = address 0 && prior.op_type = Tx.EncryptOp
      && Octra_core.Tx_signature.check mode prior = Ok ());
    let sign = Octra_core.Tx_signature.sign mode in
    let tx = sign {prior with timestamp = Unix.gettimeofday (); ou = z 1300} wallet in
    let low = sign {tx with ou = z 1299} wallet in
    print_endline (Yojson.Safe.to_string (`List [Tx.to_yojson low; Tx.to_yojson tx; `String (Tx.hash tx)]))
  | [_; "--signer-history"; dir; package; pin; index; through] ->
    let seats = Archive_signers.seats ~address validators in
    let prior = idle_members (List.map (fun i -> i, 100000) (4 :: seats)) in
    Archive_signers.inspect ~prior ~active:validators ~owner:(address (int_of_string index))
      ~required:(List.map address seats) ~sha256:pin dir (Price_bridge.read package) (int_of_string through)
  | [_; "--joined-history"; dir; package; pin; a; b; c] ->
    Archive_signers.joined ~evidence:(`Owners (List.map (fun i -> address (int_of_string i)) [a; b; c])) ~sha256:pin dir (Price_bridge.read package)
  | [_; "--ordinary-history"; dir; package; pin; root] ->
    Archive_signers.joined ~evidence:(`Root root) ~sha256:pin dir (Price_bridge.read package)
  | [_; ("--fund-wallet" | "--fund-member" as action); package; pins] ->
    let signing = Archive_signers.offer_domain package pins in
    let amount = if action = "--fund-member" then 1064000 else 1004000 in
    let tx = transaction ~signing ~amount:(z amount) ~stamp:(Unix.gettimeofday ()) ~target:7 ~op_type:Tx.Standard 0 "" in
    print_endline (Yojson.Safe.to_string (`List [Tx.to_yojson tx; `String (Tx.hash tx)]))
  | [_; "--bond-wallet"; package; pins] ->
    let signing = Archive_signers.offer_domain package pins in
    let amount = z 1000000 and pubkey = public 7 in
    let proof = Registry.bond_message ~chain_id:Opening_pair.chain ~address:(address 7) ~amount ~nonce:1 ~pubkey
      |> E.sign ~key:(key 7) |> Base64.encode_exn in
    let body = Yojson.Safe.to_string (`Assoc ["consensus_pubkey", `String (Base64.encode_exn pubkey); "proof", `String proof]) in
    let tx = transaction ~signing ~amount ~stamp:(Unix.gettimeofday ()) ~op_type:Tx.ValidatorBond 7 body in
    print_endline (Yojson.Safe.to_string (`List [Tx.to_yojson tx; `String (Tx.hash tx)]))
  | [_; "--funded-wallet"; dir; package; pin; height; digest; amount] ->
    Archive_signers.payment ~sha256:pin ~address dir (Price_bridge.read package) (int_of_string height) digest (Z.of_string amount)
  | [_; "--bonded-wallet"; dir; package; pin; height; digest; amount] ->
    Archive_signers.payment ~bond:(public 7) ~sha256:pin ~address dir (Price_bridge.read package) (int_of_string height) digest (Z.of_string amount)
  | [_; "--mark-leaders"; path; pin; height] ->
    let packet = Price_bridge.read path in
    let head = Yojson.Safe.Util.(member "head" (Yojson.Safe.from_string packet) |> to_string) in
    let graph = Octra_node_runtime.Opening_release.stopped ~sha256:pin ~head packet |> ok in
    let set = (Option.get (Octra_core.Rule_graph.stopped_parent graph)).voters in
    let leader round = let who = (Octra_consensus.C_types.leader_of set ~epoch_id:(Int64.of_string height) ~round).address in
      List.find (fun i -> address i = who) (List.init set.n Fun.id) in
    print_endline (Yojson.Safe.to_string (`List (List.init set.n (fun r -> `Int (leader r)))))
  | [_; "--mark-offer"; dir; package; pin; index; proof; height] ->
    let i = int_of_string index in
    Mark_wallet.offer ~sha256:pin ~address:(address i) ~key:(key i) ~proof dir (Price_bridge.read package) (int_of_string height)
  | [_; "--mark-receipt"; dir; package; pin; index; height; vote] ->
    Mark_wallet.receipt ~sha256:pin ~address:(address (int_of_string index)) dir (Price_bridge.read package)
      (int_of_string height) (Int64.of_string vote)
  | [_; ("--pulse-wallet" | "--ready-wallet" as action); dir; package; pin; height; bonded] ->
    Archive_signers.ready ~first:(action = "--pulse-wallet") ~sha256:pin ~address:(address 7) ~pubkey:(public 7) dir (Price_bridge.read package)
      (int_of_string height) (Int64.of_string bonded)
  | [_; "--cut-bridge"; dir; pin; full; signers; point] -> Price_bridge.cold ~cut:point dir pin full signers 1
  | [_; "--early-bridge"; dir; point; pin; ("cut" | "repeat" | "apply" as pass)] -> Price_bridge.early dir point pin pass
  | [_; "--recover-bridge"; dir; point; pin; ("first" | "repeat" | "written" as pass)] ->
    Price_bridge.recover ~written:(pass = "written") dir point pin (pass <> "repeat")
  | _ :: "--roster-vote" :: wire :: member :: height :: proof ->
    let vote = Octra_consensus.C_codec.decode_vote (Price_bridge.read wire) in
    let i = int_of_string member in
    require "opening member vote differs" (vote.chain_id = Opening_pair.chain && vote.epoch_id = Int64.of_string height
      && vote.validator = address i && Octra_consensus.C_hash.verify_vote ~pubkey_raw:(public i) vote);
    (match proof with
     | [] -> ()
     | ["prevote"] -> require "expected the member's saved prevote"
       (vote.vote_type = Octra_consensus.C_types.Prevote && vote.round = 0)
     | ["undecided"] -> require "member already precommitted a block" (vote.vote_type = Octra_consensus.C_types.Prevote
       || Octra_net.Hash_domain.is_nil vote.proposal_id)
     | _ -> failwith "unexpected journal check")
  | [_; "--member-precommit"; dir; package; pin; member; block] ->
    let i = int_of_string member in
    (match Archive_signers.member ~sha256:pin ~owner:(address i) ~pubkey:(public i) dir (Price_bridge.read package) (Int64.of_string block) with
     | None -> exit 3
     | Some (round, proposal, root) -> Printf.printf "%s %d %s %s\n" block round proposal root)
  | _ :: "--roster-certificate" :: package :: data :: root :: cursor :: witness ->
    let module J = Octra_node_runtime.Consensus_finality_journal in
    let raw = Price_bridge.read package in
    let head = Yojson.Safe.Util.(to_string (member "head" (Yojson.Safe.from_string raw))) in
    let rules = ok (Octra_node_runtime.Opening_release.stopped ~sha256:(Opening_chain.digest raw) ~head raw) in
    let epoch = Int64.succ (Int64.of_int Yojson.Safe.Util.(to_int (member "epoch_id" (Yojson.Safe.from_string head)))) in
    (match J.read_committed_epoch_validated ~rules ~chain_id:Opening_pair.chain ~validator_set:(roster ~count:7 (z 1000000)) ~epoch data with
     | J.Missing -> failwith "first certificate missing"
     | J.Invalid why -> failwith why
     | J.Valid row ->
       let names = List.map (fun (v : Octra_consensus.C_types.vote) -> v.validator) row.finalize.precommits in
       require "first certificate signers differ" (List.sort String.compare names = List.sort String.compare (List.init 5 address));
       (match witness with
        | [] -> ()
        | [digest] -> require "withheld signature differs" (List.exists (fun (vote : Octra_consensus.C_types.vote) ->
            vote.validator = address 4 && Opening_chain.digest vote.signature = digest) row.finalize.precommits)
        | _ -> failwith "expected one withheld signature digest");
       require "certified root or transaction cursor differs" ((String.length root = 64 || String.length root = 128)
         && String.for_all (function '0'..'9' | 'a'..'f' -> true | _ -> false) root
         && Octra_consensus.Finality_log.hex row.finalize.header.proposed_state_root = String.sub root 0 64
         && row.finalize.header.txid_hi = Int64.of_string cursor);
       Printf.printf "%d %s\n" row.finalize.commit_round (Octra_consensus.Finality_log.hex row.finalize.proposal_id))
  | _ :: ("--price-bridge" | "--price-bridge-change" | "--price-bridge-fee" | "--price-bridge-archive" | "--archive-parent" | "--archive-signers" | "--stopped-archive" | "--roster-archive" | "--exit-archive" as mode) :: tool :: args ->
    let parent_only = mode = "--archive-parent" in
    let exit_copy = mode = "--exit-archive" in
    let only_parent = mode = "--roster-archive" || exit_copy in
    let count = if only_parent then 7 else 4 in
    let stake, funding = if only_parent then 1000000, 1004000 else 100000, 0 in
    let validators = roster ~count (z stake) in
    let stopped = mode = "--stopped-archive" || only_parent in
    let signers = mode = "--archive-signers" in
    let node, outputs = match mode, args with
      | ("--archive-parent" | "--archive-signers" | "--stopped-archive" | "--roster-archive" | "--exit-archive"), [file; pins; stores] -> None, Some (file, pins, stores)
      | "--price-bridge-archive", [node; file; pins; stores] -> Some (Unix.realpath node), Some (file, pins, stores)
      | "--price-bridge-archive", [node] -> Some (Unix.realpath node), None
      | ("--price-bridge-archive" | "--archive-parent" | "--archive-signers"), _ -> failwith "unexpected archive arguments"
      | _, [] -> None, None | _ -> failwith "unexpected bridge argument" in
    let archive = if stopped || signers || parent_only || Option.is_some node then
      let tx = transaction ~stamp:(if signers then Archive_signers.stamp 1 else 0.) ~amount:(z 7) ~target:3 ~op_type:Tx.Standard 2 "" in
      let secret = Base64.encode_exn (E.priv_to_octets (key 2)) in
      Some (if signers then Octra_core.Tx_signature.sign (Network Opening_pair.chain) tx secret
        else Tx.sign_with_privkey tx secret) else None in
    let seats = if signers then Archive_signers.seats ~address validators else [0; 1; 2] in
    let owners = seats @ [4] in
    let prior = if mode = "--price-bridge" then validators else idle_members (List.map (fun i -> i, 100000) owners) in
    let txs = if mode = "--price-bridge-fee" || Option.is_some node then
      [transaction ~signing:(Network Opening_pair.chain) ~stamp:Price_bridge.stamp ~units:1001 ~amount:(z 13)
        ~target:1 ~op_type:Tx.Standard 0 ""] else [] in
    let certify ~stamp execute parent height before after txs =
      require "parent archive requested a successor signature" (not parent_only || height = 10 && parent = None && txs = []);
      let set = if Option.is_none parent then prior else validators in
      pulse_final ~chain:Opening_pair.chain ~stamp ~execute ~fixed:true parent height set before after txs in
    let check dir old funds opened profile record =
      let terms = if exit_copy then Some {Octra_core.Validator_policy.terms with exit_wait = 64L; exit_window = 32L} else None in
      let domain = if exit_copy then Some Opening_pair.chain else None in
      if stopped then ignore (Price_bridge.parent_package ?domain ?terms ~bonded:only_parent ~owner:(address 1) ~prior ~active:validators dir old opened profile record)
      else if signers then begin
        Archive_signers.history dir ~owners ~set:prior ~address ~key ~public old;
        ignore (Price_bridge.parent_package ~payments:true ~owner:(address 1) ~prior ~active:validators dir old opened profile record)
      end else if parent_only then begin
        let historical ~stamp execute before after = certify ~stamp execute None old.Octra_core.Head_record.epoch_id before after [] in
        ignore (Price_bridge.prepare_parent ~owner:(address 1) ~tool ~prior ~active:validators historical dir old opened profile record)
      end else Price_bridge.check ~node ~owner:(address 1) ~tool ~prior ~active:validators ~txs certify dir old funds opened profile record;
      match outputs with
      | Some (package, pins, stores) ->
        let file = Filename.concat dir in
        let field, set = if stopped then "opening_set_hash", validators else "historical_set_hash", prior in
        let set_hash = Octra_consensus.Finality_log.hex (Octra_consensus.C_config.validator_set_hash set) in
        let packet = Price_bridge.read (file "bridge-package") in
        let packet = if not stopped then packet else Yojson.Safe.to_string (`Assoc (("predecessor", `String "stopped_ledger")
          :: Yojson.Safe.Util.to_assoc (Yojson.Safe.from_string packet))) in
        let packet = if not only_parent then packet else
          let pins = List.init count (fun i -> address i, `String (Base64.encode_exn (public (16 + i)))) in
          Yojson.Safe.to_string (`Assoc (("devices", `Assoc pins) :: Yojson.Safe.Util.to_assoc (Yojson.Safe.from_string packet))) in
        if stopped && (not only_parent || exit_copy) then begin
          let sign rules stamp execute prior after =
            let root = file "first-pending" in
            Unix.mkdir root 0o700;
            let prevote (v : Octra_consensus.C_types.vote) =
              if v.validator = address 0 then
                let module V = Octra_consensus.C_vote_log in
                let save name vote =
                  let data_dir = Filename.concat root name in
                  Unix.mkdir data_dir 0o700;
                  ignore (Opening_chain.get (V.keep (V.disk ~data_dir) vote)) in
                let signed name vote =
                  save name {vote with signature = E.sign ~key:(key 0) (Octra_consensus.C_hash.vote_sign_bytes vote)} in
                save "prevote" v;
                signed "empty-choice" {v with proposal_id = Octra_net.Hash_domain.nil_hash};
                signed "later-choice" {v with round = v.round + 1};
                signed "empty-final" {v with vote_type = Precommit; proposal_id = Octra_net.Hash_domain.nil_hash} in
            let precommit (p : Octra_consensus.C_types.propose) (v : Octra_consensus.C_types.vote) =
              if v.validator = address 0 then begin
                let module N = Octra_node_runtime in
                let module Wire = Octra_consensus.C_codec in
                let module V = Octra_consensus.C_vote_log in
                ignore (Opening_chain.get (V.keep (V.disk ~data_dir:root) v));
                let deps = N.Consensus_proposal.{chain_id = Opening_pair.chain; validator_set = (fun () -> validators);
                  current_tx_hashes = (fun () -> []); cached_bundle = (fun _ -> Some ([], [], []));
                  sync_bundle = (fun ~tx_hashes:_ ~txs:_ ~receipts_json:_ -> ()); mark_unsynced = (fun () -> ());
                  write_pending = Octra_core.Wal.write_pending_commit root; now = (fun () -> stamp)} in
                require "first precommit not saved" (N.Consensus_proposal.handle_before_precommit ~rules deps ~epoch_id:v.epoch_id
                  ~round:v.round ~proposal_id:v.proposal_id ~proposed_state_root:p.header.proposed_state_root ~txid_hi:p.header.txid_hi
                  ~validator_addr:v.validator ~proposal_wire:(Wire.encode_propose p) ~vote_wire:(Wire.encode_vote v))
              end in
            let proof = pulse_final ?key_count:(if exit_copy then Some count else None)
              ~policy:(Option.get (Octra_core.Rule_graph.table_quorum rules)) ~prevote ~precommit
              ~chain:Opening_pair.chain ~first_txid:old.txid_hi ~stamp ~execute ~fixed:true None (old.epoch_id + 1) validators prior after [] in
            if exit_copy then Price_bridge.write (file "exit-parent") (Octra_consensus.C_codec.encode_parent_commit proof);
            proof in
          List.iter (fun (copy, stamp, certify) ->
            Price_bridge.stopped_reward ?certify ~owner:(address 1) ~copy ~stamp dir old packet set_hash validators)
            ["first-reward", old.ts, None; "later-reward", old.ts +. 0.001, Some sign]
        end;
        Price_bridge.write package packet;
        Price_bridge.write pins (Yojson.Safe.to_string (`Assoc [field, `String set_hash; "package_sha256", `String (Opening_chain.digest packet)]));
        Price_bridge.write (file "funded-root") opened;
        let members = List.map (fun (v : Octra_consensus.C_types.validator_info) ->
          v.address ^ ":" ^ Base64.encode_exn v.pubkey) validators.validators in
        require "archive test needs a changed roster" (Octra_consensus.C_config.validator_set_hash prior
          <> Octra_consensus.C_config.validator_set_hash validators);
        let digest = Octra_consensus.Finality_log.hex (Octra_consensus.C_config.validator_set_hash validators) in
        let fields = ["entries", `String (String.concat "," members); "digest", `String digest] in
        let fields = if signers then ("seats", `List (List.map (fun i -> `Int i) seats)) :: fields else fields in
        Price_bridge.write (file "voters") (Yojson.Safe.to_string (`Assoc fields));
        let target = if Filename.is_relative stores then Filename.concat (Sys.getcwd ()) stores else stores in
        let paths = ["old"; "funded-root"; "voters"] in
        let paths = if exit_copy then ["later-reward/irmin_store"; "exit-parent"; "old/HEAD.json"]
          else if signers then List.map string_of_int owners @ paths else if only_parent || parent_only then paths
          else if stopped then "first-signed" :: "first-pending" :: paths else "opening-start-first" :: paths in
        let cmd = Array.of_list (["python3"; "-B"; "-m"; "tarfile"; "-c"; target] @ paths) in
        require "archive package copy failed" (run (Lwt_process.exec ~cwd:dir ("python3", cmd)) = Unix.WEXITED 0)
      | None -> () in
    test_first_open ~count ~stake ~funding ~indexed:(not stopped) ~transfers:signers ?archive ?history_time:(if signers then Some (Archive_signers.stamp, prior) else None)
      ~price_import:((fun _ _ -> ()), check) `Table
  | [_; "--price-import"; tool] ->
    List.iter (fun row -> test_first_open ~price_import:(Price_import.inspection tool row) `Table) Price_import.cases;
    List.iter (fun value -> test_first_open ~price_import:(Price_import.retained tool value) `Table) ["9000000"; "8999999"]
  | [_; "--price-delay"] -> test_first_open ~prices:Price_delay.check ~transfers:true `Table
  | [_; "--wallet-room"] -> Wallet_room.check ()
  | [_; "--price-cadence"] -> test_first_open ~prices:Price_cadence.check ~transfers:true `Table
  | [_; "--read-price-cadence"; dir; first; heads] -> Price_cadence.cold dir first heads
  | [_; "--read-price-delay"; dir; first; root; next] -> Price_delay.replay dir first root next
  | [_; "--price-samples"; inputs] -> test_first_open ~prices:(Price_samples.check inputs) ~transfers:true `Table
  | [_; "--read-method-lock"; dir; file; pin; voters; expected] ->
    Price_lock.read dir file pin voters expected;
    let rules = Price_lock.rules (In_channel.with_open_bin file In_channel.input_all) in
    Opening_archive.order_lock dir ~rules ~members:(Octra_consensus.C_codec.decode_validator_set (Base64.decode_exn voters))
  | [_; ("--price-payment" | "--price-debit" as mode)] ->
    let certify precommit receipts check_by stamp parent height members before after txs =
      pulse_by Tx.request_id ~chain:Opening_payment.chain ~stamp ~receipts ~check_by ~precommit ~fixed:true parent height members before after txs in
    let owners = List.init 5 (fun i -> address i, key i) in
    test_first_open ~prices:(Price_payment.check ~owners ~certify_members:certify ~public_debit:(mode = "--price-debit")) ~transfers:true `Table
  | [_; ("--read-price-payment" | "--read-priced-debit" as mode); dir; first] ->
    Price_payment.cold ~public_debit:(mode = "--read-priced-debit") dir first
  | [_; "--opening-prices"; package] -> Price_opening.run package
  | [_; "--table-cover"; package] -> Table_cover.check package
  | [_; "--table-block"] -> test_first_open ~prices:(Table_block.check ~key) ~transfers:true `Table
  | [_; "--read-table-block"; dir; first; heads] -> Table_block.cold dir first heads
  | [_; "--circle-check-blocks"] -> test_first_open ~prices:Table_checks.circle_blocks ~transfers:true `Table
  | [_; "--circle-paid-refusal"] -> test_first_open ~prices:Circle_paid_refusal.check ~transfers:true `Table
  | [_; "--table-program"] -> test_first_open ~prices:(fun dir profile original members certify ->
      Table_program.check dir profile original members certify;
      Table_checks.check dir profile original members certify) ~transfers:true `Table
  | [_; "--read-table-program"; dir; first] -> Table_program.cold dir first
  | [_; "--owner-blocks"] -> test_first_open ~prices:Table_program.owner_blocks ~transfers:true `Table
  | [_; "--table-link"] -> test_first_open ~prices:Table_link.check ~transfers:true `Table
  | [_; "--rule-reads"] -> test_first_open ~prices:Rule_reads.check ~transfers:true `Table
  | [_; "--fault-hold"] -> test_first_open ~prices:Fault_hold.check ~transfers:true `Table
  | [_; "--table-batch"] -> test_first_open ~prices:Table_batch.check ~transfers:true `Table
  | [_; "--circle-room"; tool; sample] -> Price_opening.circle_room tool sample
  | [_; "--store-prices"; sample; path] -> Price_opening.store_packet sample path
  | [_; "--read-parent-price"; package; dir; first; hot] -> Price_opening.run ~cold:(dir, first, hot) package
  | [_; "--read-output-budget"; dir] -> Output_spend.read_budget dir
  | [_; "--first-wallet"; tool; key; secret] -> test_first_open ~entry:(key, secret) ~transfers:true ~output_tool:(tool, 7) `Table
  | [_; "--read-first-wallet"; dir] -> First_wallet.cold dir
  | [_; "--read-output-origin"; dir; root; pending] ->
    let head = In_channel.with_open_bin (Filename.concat dir "old/HEAD.json") In_channel.input_all in
    Opening_output.reopen dir root head ~pending:(int_of_string pending)
  | [_; "--wallet-debits"] -> test_first_open ~transfers:true ~public_debit:true `Table
  | [_; "--read-withdrawal"; dir] -> Debit_book.cold dir
  | [_; "--public-debit"] -> Debit_book.public_amount ()
  | [_; "--read-batch"; dir; origin] -> Opening_batch.cold ~next:false dir origin
  | [_; "--read-batch-next"; dir; origin] -> Opening_batch.cold ~next:true dir origin
  | [_; "--opening-batch"; inputs] -> Fun.protect ~finally:Octra_core.Tx_staging.clear (fun () ->
    test_first_open ~inputs `Table)
  | [_; "--apply-batch"] -> Fun.protect ~finally:Octra_core.Tx_staging.clear (fun () ->
    test_first_open ~reuse:true `Table)
  | [_; "--read-apply-batch"; dir; origin] -> Apply_batch.cold dir origin
  | [_; "--apply-reuse"; tool; key; secret] ->
    test_first_open ~reuse:true ~entry:(key, secret) ~transfers:true ~output_tool:(tool, 7) `Table
  | [_; "--read-apply-reuse"; dir] -> Apply_reuse.cold dir
  | [_; "--key-memo"] -> Apply_reuse.memo ()
  | [_; "--work-case"] -> Work_case.check ()
  | [_; "--opening-cipher"] -> test_first_open ~transfers:true `Table
  | [_; "--opening-ingress"] -> test_first_open ~transfers:true ~ingress:true `Table
  | [_; "--read-close"; path; sr; index; proposer] -> read_range_close path sr index proposer
  | [_; "--read-close"; path; sr; index; proposer; file] ->
    let sample = Program_page.sample (Some file) in
    read_range_close ~total:(Z.add supply (z sample.credit)) path sr index proposer
  | [_; "--read-first"; path; sr; index; proposer] -> read_range_close ~grace:5000 path sr index proposer
  | [_; "--read-history"; path; sr; index; proposer; parent] -> read_range_close ~parent path sr index proposer
  | [_; "--range-close"] -> test_range_close ()
  | [_; "--first-package"; path] -> test_range_close ~package:path ~first_window:true ~retained:true ()
  | [_; ("--first-pages" | "--paid-window" as action); script; binary; worker; release] ->
    let bytes = In_channel.with_open_bin release In_channel.input_all in
    require "first window release differs" (Yojson.Safe.from_string bytes <> `Null
      && Base64.decode_exn Octra_node_runtime.Opening_blob.data = bytes);
    List.iter (fun qualified ->
      test_range_close ~qualified ~first_window:true ~retained:true ~download:true ~records:(script, binary, worker) ())
      (if action = "--paid-window" then [true] else [false; true])
  | [_; "--first-balances"; dir; root; mode; a; b; c; d] ->
    First_window.balances ~address ~qualified:(bool_of_string mode) dir root [a; b; c; d]
  | [_; "--window-inputs"; tool; input] ->
    let circle, pvac, fhe, raw = Price_opening.terms "2" in
    let prices = Price_opening.wire (raw [circle; pvac "17"; fhe]) in
    Test_workspace.with_dir "window-inputs" (Opening_pair.windows ~prices tool input)
  | [_; "--window-pages"; script; binary; worker; release] ->
    require "window pages require assigned release" (Yojson.Safe.from_file release <> `Null);
    test_range_close ~window:true ~retained:true ~download:true ~records:(script, binary, worker) ()
  | [_; "--window-account"; dir; prior; author; root] ->
    let module N = Octra_node_runtime in
    let open Octra_core in
    let trust = Lazy.force N.Opening_release.assigned |> ok in
    let rules = Option.get trust.rules and chain_id = "octra-mainnet" in
    let store = run (S.open_store ~readonly:true (Filename.concat dir "irmin_store")) in
    Fun.protect ~finally:(fun () -> run (S.close store)) (fun () ->
      require "restored work state differs" (run (S.get_meta store "last_epoch") = Some "13"
        && run (S.state_hash store) = root);
      let context = run (N.Reward_pool.view_profile ~rules ~chain_id ~epoch:13 store) |> ok in
      let state = run (W.load_at store ~epoch:13 context (run (S.get_meta store W.meta_key))) |> ok in
      let slot = T.work_slot state 2 |> ok in
      let _, validators = run (Reward_assignment.in_epoch store ~clock:context.clock ~epoch:13 ~slot) in
      let due i = T.due ~validators state ~signer:(address i) ~now_ms:(z 364001) |> ok in
      require "restored work period differs" (T.period_id state = 1L);
      let wallet = address 2 in
      let tip member fee = if member = wallet then fee else 0 in
      let row = run (S.get_account store wallet) |> Option.get in
      require "restored work debit differs" (row.nonce = 3 && row.balance = z (2022000 + tip prior 480 + tip author 80));
      let amount name = run (S.get_meta store name) |> Option.get |> Z.of_string in
      let supply = z (9073800 - 200) in
      require "work changed reserve or private balance" (amount "total_supply" = supply
        && amount "emission_remaining" = Z.sub Denomination.max_supply supply
        && Z.add (run (S.sum_balances store)) (z 600000) = supply);
      require "confirmed work requested again" (due 2 = None);
      require "unpaid wallet lost work" (due 1 = Some 2))
  | [_; "--mark-roots"] -> test_range_close ~references:true ()
  | [_; "--mark-pages"; script; binary; worker; release] ->
    require "mark pages require assigned release" (Yojson.Safe.from_file release <> `Null);
    test_range_close ~references:true ~download:true ~records:(script, binary, worker) ()
  | [_; "--snapshot-package"; path] -> test_range_close ~package:path ()
  | _ :: "--program-package" :: path :: args ->
    test_range_close ~package:path ?program_file:(Program_page.file_arg args) ~deployment:true ~retained:true ()
  | [_; "--circle-code-package"; path; file] ->
    test_range_close ~package:path ~circle_file:file ~retained:true ()
  | [_; ("--factory-package" | "--shared-package" as mode); path; file] ->
    test_range_close ~package:path ~factory:true ~shared:(mode = "--shared-package") ~circle_file:file ~retained:true ()
  | [_; ("--factory-pages" | "--shared-pages" as mode); script; binary; worker; release; file] ->
    require "factory pages require assigned release" (Yojson.Safe.from_file release <> `Null);
    test_range_close ~factory:true ~shared:(mode = "--shared-pages") ~circle_file:(Unix.realpath file)
      ~records:(script, binary, worker) ~retained:true ~download:true ()
  | [_; "--read-factory-vote"; dir; signer; pid; hashes; members] -> Factory_vote.read dir signer pid hashes members
  | [_; ("--factory-accounts" | "--shared-accounts" as mode); path; prior; author; root; file; a; b] ->
    Factory_page.inspect ~shared:(mode = "--shared-accounts") file path (address 2) prior author root (a, b)
  | [_; "--circle-code-pages"; script; binary; worker; release; file] ->
    require "Circle pages require assigned release" (Yojson.Safe.from_file release <> `Null);
    test_range_close ~circle_file:(Unix.realpath file) ~records:(script, binary, worker) ~retained:true ~download:true ()
  | [_; "--circle-code-accounts"; path; prior; author; root; file] ->
    Circle_page.inspect file path (address 2) prior author root
  | _ :: "--program-pages" :: script :: binary :: worker :: release :: args ->
    require "program pages require assigned release" (Yojson.Safe.from_file release <> `Null);
    test_range_close ?program_file:(Program_page.file_arg args) ~deployment:true ~retained:true ~download:true
      ~records:(script, binary, worker) ()
  | _ :: "--program-accounts" :: path :: prior :: author :: root :: args ->
    Program_page.inspect (Program_page.sample (Program_page.file_arg args)) ~address path prior author root
  | [_; "--payment-package"; path; mode] ->
    test_range_close ~package:path ~payments:(bool_of_string mode) ~download:true ()
  | [_; "--result-package"; path] -> test_range_close ~result_epoch:7 ~package:path ~payments:true ~download:true ()
  | [_; "--result-pages"; script; binary; worker] ->
    test_range_close ~result_epoch:7 ~payments:true ~download:true ~records:(script, binary, worker) ()
  | [_; "--result-link"; script; node; lib] ->
    test_range_close ~result_epoch:7 ~payments:true ~download:true ~rotation:true
      ~link:(Unix.realpath script, Unix.realpath node, Unix.realpath lib) ()
  | [_; "--payment-pages"; script; binary; worker; release; mode] ->
    let input = Yojson.Safe.from_file release in
    let payments = bool_of_string mode in
    require "payment page rights differ" (List.for_all (fun field ->
      Yojson.Safe.Util.member field input = `Bool payments) ["encrypt"; "decrypt"]);
    test_range_close ~payments ~download:true ~records:(script, binary, worker) ()
  | [_; "--roster-pages"; script; binary; worker; release] ->
    require "roster pages require assigned release" (Yojson.Safe.from_file release <> `Null);
    test_range_close ~rotation:true ~download:true ~records:(script, binary, worker) ()
  | [_; "--page-roster"; path; height; index; root] -> Roster_page.inspect ~address path (int_of_string height) index root
  | [_; "--pair-votes"; path; key; root; height] -> Roster_page.pair ~address ~public path (int_of_string key) root (Int64.of_string height)
  | [_; "--roster-pace"; path; root] -> Roster_page.pace ~address ~public path root
  | [_; "--reopen-head"; path; root] -> Roster_page.pace ~single:true ~address ~public path root
  | [_; "--funded-rows"; path; last; root; hash] ->
    Roster_page.blocks ~payment:hash ~cash:false ~quorum:true ~payout:true ~address ~public path (int_of_string last) root
  | [_; "--funded-rows"; path; last; root; hash; first; second] ->
    Roster_page.blocks ~requests:(first, second) ~payment:hash ~cash:false ~quorum:true ~payout:true ~address ~public
      path (int_of_string last) root
  | [_; ("--first-call" | "--funded-call" as mode)] ->
    let nonce = if mode = "--first-call" then 1 else 2 in
    let tx = Proof_request.payment ~nonce ~stamp:(floor (Unix.gettimeofday ())) key address 12 Tx.CircleCall 11 19_000_000 Proof_request.circle in
    print_endline (Yojson.Safe.to_string (`List [`String (Tx.hash tx); Tx.to_yojson tx]))
  | [_; ("--roster-blocks" | "--roster-fees" | "--wallet-marks" | "--payout-rows" as mode); path; last; root] ->
    Roster_page.blocks ~cash:(mode = "--roster-fees") ~quorum:(mode = "--wallet-marks" || mode = "--payout-rows")
      ~payout:(mode = "--payout-rows") ~address ~public path (int_of_string last) root
  | [_; ("--observer-link" | "--observer-payment" as mode); script; node; lib; release] ->
    let paid = mode = "--observer-payment" in
    let opening = Yojson.Safe.from_file release in
    require "observer payment rights differ" (opening <> `Null && List.for_all (fun field ->
      Yojson.Safe.Util.member field opening = `Bool paid) ["encrypt"; "decrypt"]);
    test_range_close ?payments:(if paid then Some true else None) ~link:(Unix.realpath script, Unix.realpath node, Unix.realpath lib)
      ~rotation:true ~download:true ()
  | [_; "--wallet-package"; path] -> test_range_close ~package:path ~first_window:true ()
  | [_; "--payout-package"; path; proof] -> test_range_close ~package:path ~first_window:true ~proof ()
  | [_; "--payout-package"; path; proof; file] ->
    test_range_close ~package:path ~first_window:true ~proof ~later:(Proof_request.read_request file) ()
  | [_; "--payout-link"; script; node; lib; proof; file] ->
    test_range_close ~first_window:true ~proof ~later:(Proof_request.read_request file)
      ~link:(Unix.realpath script, Unix.realpath node, Unix.realpath lib) ~rotation:true ~download:true ()
  | [_; "--payout-link"; script; node; lib; proof] ->
    test_range_close ~first_window:true ~proof ~link:(Unix.realpath script, Unix.realpath node, Unix.realpath lib)
      ~rotation:true ~download:true ()
  | [_; "--wallet-link"; script; node; lib] ->
    test_range_close ~first_window:true ~link:(Unix.realpath script, Unix.realpath node, Unix.realpath lib)
      ~rotation:true ~download:true ()
  | [_; ("--link-money" | "--window-money" as mode); path; index; root; proposer] ->
    Roster_page.inspect ~address path 13 index root;
    let store = run (S.open_store ~readonly:true (Filename.concat path "irmin_store")) in
    Fun.protect ~finally:(fun () -> run (S.close store)) (fun () ->
      range_accounts ?grace:(if mode = "--window-money" then Some 5000 else None) store (L.create_from_store store) proposer)
  | [_; "--payment-accounts"; path; prior; author; mode; root] ->
    let store = run (S.open_store ~readonly:true (Filename.concat path "irmin_store")) in
    Fun.protect ~finally:(fun () -> run (S.close store)) (fun () ->
      require "payment inspection root differs" (run (S.state_hash store) = root);
      Cipher_page.amounts ~paid:(bool_of_string mode) store prior author)
  | [_; "--circle-package"; path; proof] -> test_range_close ~package:path ~proof ()
  | [_; "--circle-link"; script; node; lib; proof] ->
    test_range_close ~proof ~link:(Unix.realpath script, Unix.realpath node, Unix.realpath lib) ~rotation:true ~download:true ()
  | [_; "--circle-money"; dir; epoch; root; leader] -> Proof_request.inspect ~key ~address dir (int_of_string epoch) root leader
  | [_; "--history-package"; path] -> test_range_close ~package:path ~retained:true ()
  | [_; "--replay-inputs"; script; binary; worker; release; sample] ->
    test_range_close ~download:true ~replay:(script, binary, worker, release, sample) ()
  | [_; "--replay-records"; script; binary; worker; release] ->
    require "replay records require assigned release" (Yojson.Safe.from_file release <> `Null);
    test_range_close ~download:true ~records:(script, binary, worker) ()
  | [_; "--snapshot-votes"] -> Snapshot_votes.test ()
  | [_; "--snapshot-prices"] -> Snapshot_votes.test ~prices:true ()
  | [_; "--snapshot-reopen"; data; root] -> Snapshot_votes.reopen data root
  | [_; "--snapshot-close"] -> test_range_close ~download:true ()
  | [_; "--snapshot-close"; script; binary; node; lib] ->
    test_range_close ~operator:(Unix.realpath script, Unix.realpath binary, Unix.realpath node, Unix.realpath lib) ~download:true ()
  | [_; "--observer-close"; script; binary; node; lib] ->
    test_range_close ~operator:(Unix.realpath script, Unix.realpath binary, Unix.realpath node, Unix.realpath lib)
      ~observer:true ~download:true ()
  | [_; "--history-close"; script; binary; node; lib] ->
    test_range_close ~operator:(Unix.realpath script, Unix.realpath binary, Unix.realpath node, Unix.realpath lib)
      ~retained:true ~observer:true ~download:true ()
  | [_; "--mark-journal"] -> test_mark_journal ()
  | [_; "--read-mark"; dir; hash] -> Reward_journal.read_mark dir hash 43L
  | _ :: "--restore-opening" :: path :: origin :: packets ->
    let apply store ledger height stamp before set proposer txs =
      let backend, env = member_context store ledger height stamp before set in
      run (member_step (backend, {env with X.proposer_addr = proposer}) txs) in
    (try Opening_chain.restore ~chain ~initial:validators ~apply path origin packets
     with Opening_chain.Refused reason ->
       Printf.printf "status = refused reason = %s\n%!" (String.map (fun c -> if c = ' ' then '_' else c) reason);
       exit 1)
  | [_; "--first-open"; exe; sample] ->
    require "opening inherited a release profile" (Sys.getenv_opt "OCTRA_BFT_RELEASE_PROFILE" = None);
    let tool = exe, sample in
    test_parent_terms (); test_first_open ~tool `Certified; test_first_open ~tool `Transfer;
    test_range_close ()
  | [_; "--table-payment"] -> test_first_open ~historical:true `Table; test_first_open `Table
  | [_; "--funded-payment"; tool] -> test_first_open ~pair:tool `Table
  | [_; "--read-funded"; dir; root; target; height] ->
    Opening_payment.restore ~funded:true ~closing:(int_of_string height) ~key ~address ~validators dir root target
  | [_; ("--circle-right" | "--circle-old-issue" as mode)] ->
    Circle_right.check ~key ~address ~old_issue:(mode = "--circle-old-issue")
  | [_; "--proof-request"; path] -> test_first_open ~proof:path `Table
  | [_; "--proof-payment"; path] -> test_first_open ~allowed:true ~proof:path `Table
  | [_; "--proof-queue"; path] -> test_first_open ~queued:true ~allowed:true ~proof:path `Table
  | [_; "--proof-record"; dir] -> Proof_record.recover ~dir ~rules:(Proof_request.rules ~allowed:true dir)
    ~members:validators ~chain:Proof_request.chain ~circle:Proof_request.circle ~caller:(address 0)
  | [_; "--read-table"; dir; root] -> Opening_payment.restore ~key ~address ~validators dir root (Filename.concat dir "payment-copy")
  | [_; "--read-table"; dir; root; target] -> Opening_payment.restore ~key ~address ~validators dir root target
  | [_; "--read-table"; dir; root; target; height] ->
    Opening_payment.restore ~closing:(int_of_string height) ~key ~address ~validators dir root target
  | [_; "--opening-fee"] -> test_first_open `Fee
  | [_; "--certified-opening"] -> test_first_open `Certified
  | [_; "--origin-block"; dir; parent; wire] ->
    let txs = Yojson.Safe.Util.to_list (Yojson.Safe.from_string wire)
      |> List.map (fun raw -> Tx.of_network_yojson raw |> ok) in
    let store = run (S.open_store dir) in
    Fun.protect ~finally:(fun () -> run (S.close store)) (fun () ->
      require "opening replay parent differs" (run (S.state_hash store) = parent);
      run (member_step (origin_block store (L.create store) parent) txs))
  | [_; ("--member-close" | "--idle-close" | "--owner-work" | "--owner-partial"
    | "--owner-final" | "--wallet-rebond-close" | "--return-close" as mode); dir; parent; wire] ->
    let txs = Yojson.Safe.Util.to_list (Yojson.Safe.from_string wire) |> List.map (fun raw -> Tx.of_network_yojson raw |> ok) in
    let store = run (S.open_store dir) in
    Fun.protect ~finally:(fun () -> run (S.close store)) (fun () ->
      require "member replay parent differs" (run (S.state_hash store) = parent);
      let close = match mode with
        | "--owner-partial" -> owner_partial | "--owner-final" -> owner_final | "--wallet-rebond-close" -> rebond_close
        | "--return-close" -> return_close | "--idle-close" -> idle_close | "--owner-work" -> owner_work | _ -> member_close in
      run (member_step (close store (L.create store) parent) txs))
  | [_; "--wallet-rebond"] -> test_wallet_rebond ()
  | [_; "--entry-cash"] -> test_entry_cash ()
  | [_; "--operator-mailbox"; dir] -> test_join_pulses ~mailbox:dir true All_marks
  | [_; "--replay-entry"; path; previous; current; wire] ->
    let chain = "octra-mainnet" and parameters = {parameters with min_bond = Octra_core.Validator_policy.min_bond} in
    replay_entry ~chain ~prepare:(entry_context ~chain ~parameters) path previous current wire
  | [_; "--saved-block"; path; previous; current; wire] ->
    let prepare store ledger height stamp before set _ = saved_context store ledger height stamp before set in
    replay_entry ~chain ~prepare path previous current wire
  | [_; "--operator-payment"; binary] -> operator_command binary
  | [_; "--operator-receipt"; path] -> operator_payment (Yojson.Safe.from_file path)
  | [_; "--wallet-nonce"] -> test_wallet_nonce ()
  | [_; "--wallet-clock"] -> wallet_nonce_trial Clock_first
  | [_; "--wallet-spend"] -> wallet_nonce_trial Spend
  | [_; "--wallet-owner"; mode; dir; certificate; id] ->
    let race = match mode with "release" -> Release | "spend" -> Spend | "clock" -> Clock_first
      | _ -> failwith "unknown wallet race" in
    let parent = Base64.decode_exn certificate |> Octra_consensus.C_codec.decode_parent_commit in
    let store = run (S.open_store (Filename.concat dir "store")) in
    Fun.protect ~finally:(fun () -> run (S.close store)) (fun () -> ignore (wallet_owner race dir store parent (Some id)))
  | [_; "--issue-close"; dir; parent; wire] -> replay_claims dir parent wire
  | [_; "--fee-close"; dir; parent; wire] ->
    let txs = Yojson.Safe.Util.to_list (Yojson.Safe.from_string wire) |> List.map (fun raw -> Tx.of_network_yojson raw |> ok) in
    let store = run (S.open_store dir) in
    Fun.protect ~finally:(fun () -> run (S.close store)) (fun () ->
      require "fee close parent differs" (run (S.state_hash store) = parent);
      let result = reward_step ~stamp:602. store (L.create store) 14 parent txs |> ok in
      require "reopened fee votes refused" (List.map fst result.artifacts.confirmed = txs))
  | [_; "--settle"; dir; parent; wire] -> settle_stored dir parent wire
  | [_; "--evidence"; dir; parent; through; wire] -> settle_evidence dir parent (int_of_string through) wire
  | [_; "--closing-parent"; path; epoch; root; proposal; set_hash; wire; proof] ->
    begin match restored_clock path (int_of_string epoch) root proposal set_hash wire proof with
    | Ok () -> ()
    | Error "invalid reward time signature" -> exit 3
    | Error reason -> failwith reason
    end
  | [_; "--closing-duty"] -> test_closing_duty ()
  | [_; "--duty-replay"; path; journal; raw; stamp; wire] -> duty_replay path journal raw (float_of_string stamp) wire
  | [_; "--first-roster"] -> test_first_roster (); test_opening_bonds ()
  | [_; "--reserve"] -> test_reserve true
  | [_; "--measure"] ->
    List.iter (fun rows -> ignore (test_auto_sender ~rows ~report:true ())) [16; 144; 1024]
  | [_] ->
    test_saved_close ();
    test_entry_cash ();
    test_window_owner ();
    test_idle_change ();
    test_equal_time_close ();
    test_transient_members ();
    test_clock_parent ();
    test_closing_duty ();
    test_mark_journal ();
    test_range_close ();
    test_first_roster ();
    test_opening_bonds ();
    test_assignment_edges ();
    List.iter test_withdrawn_work [false; true];
    test_wallet_rebond ();
    test_wallet_nonce ();
    test_work_epoch ();
    test_reserve false;
    test_profile (); test_preview_parent (); test_pool (); test_pool_memo (); test_ready_gossip (); test_live_footer (); test_paid_receipts ();
    test_paths (); test_refusals (); test_committed (); test_clock_payout 4; test_clock_payout 40000; test_cut_order ();
    test_escrow_deposits ();
    List.iter test_issue_dust [Z.one; z 10]; test_issue_dust ~extra:7 (z 10);
    test_issue_room (); test_payout false; test_payout true;
    test_clock_epoch (); test_clock_batch false; test_clock_batch true; test_outage (); test_zero_rates ();
    test_clock_votes (); test_dispatch (); test_dispatch_faults ();
    let reads = test_auto_sender () in
    ignore (test_auto_sender ~resume:true ());
    require "unrelated accounts increased sender content reads" (test_auto_sender ~rows:64 () <= reads);
    print_endline "event = test name = time_ready status = passed"
  | _ -> failwith "unexpected ready test arguments"

let () = match Array.to_list Sys.argv with
  | [_; "--shared-roots"; dir; prior; first; next] -> Factory_page.check_roots dir prior first next
  | [_; "--shared-head"; path; height; root; nonce] ->
    Factory_page.check_head path (int_of_string height) root (address 2) (int_of_string nonce)
  | [_; "--shared-node"; script; binary; worker; release; file; check; node; plain; stopped] ->
    let real = Unix.realpath in
    test_range_close ~factory:true ~shared:true ~circle_file:(real file) ~records:(real script, real binary, real worker)
      ~nodes:(real check, real node, real plain, real release, real stopped) ~retained:true ~download:true ()
  | args -> run_cases args