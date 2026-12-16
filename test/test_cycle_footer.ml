(* SPDX-License-Identifier: BSD-3-Clause *)
(* Copyright (c) 2023-2026 Octra Labs <dev@octra.org> *)

module X = Octra_core.Epoch_exec
module L = Octra_core.Ledger
module S = Octra_core.Store_irmin
module R = Octra_core.Reward_cycle
module D = Octra_core.Denomination

let run = Lwt_main.run
let ok = function Ok value -> value | Error error -> failwith error
let require label condition = if not condition then failwith label
let z = Z.of_int
let address = "octCyclePayer"
let profile = String.make 32 'p'

let env = X.{chain_id = "reward-atomic-test"; epoch_id = 4; proposer_addr = address;
  validator_addrs = [address]; validator_pubkeys = []; prev_state_root = "";
  epoch_ts = 100.001; ready_state_root_at = None; ready_max_lag = 0}

let test_footer ~charged ~fail_at =
  Test_workspace.with_dir "cycle-footer" (fun directory ->
    let path = Filename.concat directory "store" in
    let initial = R.create
      (R.policy ~scale:(z 10) ~period_seconds:(z 10) ~year_seconds:(z 10)
        ~windows:10 ~stake_rate:(Z.one, Z.one) ~capacity_rate:(Z.one, Z.one) |> ok)
      ~supply:(z 100) ~remaining:(Z.sub D.max_supply (z 100)) ~credit:(z 6) |> ok in
    let fees = R.fees charged |> ok in
    require "test requires burn only" (Z.equal fees.burned charged);
    let next = R.burn initial fees.burned |> ok in
    let base = X.build_reward_plan_with_base ~fee_burn_active:false ~supply_retired:Z.zero
      ~base_reward:Z.zero ~validator_count:1 ~emission_remaining:initial.remaining
      ~confirmed_fees:Z.zero ~prev_supply:(Option.get (Octra_core.Reward_cycle.total initial)) |> ok in
    let plan = {base with X.fees_burned = fees.burned; new_total_supply = Octra_core.Reward_cycle.total next;
      new_emission_remaining = next.remaining; supply_tracking_active = true} in
    let store = run (S.open_store path) in
    Fun.protect ~finally:(fun () -> run (S.close store)) (fun () ->
      let ledger = L.create store in
      L.add_account ledger address (z 60) |> ok;
      run (L.flush_dirty_lwt ledger);
      List.iter (fun (key, value) -> run (S.set_meta store key value)) [
        "total_supply", Z.to_string (Option.get (Octra_core.Reward_cycle.total initial));
        "emission_remaining", Z.to_string initial.remaining;
        "supply_retired", "0";
        "last_epoch", "3";
        "current_epoch", "4";
        X.execution_meta_key, (X.execution_marker_to_string X.{epoch = 3; profile} |> ok);
      ];
      let meta key = run (S.get_meta store key) in
      let initial_root = run (S.state_hash store) in
      let backend = X.make_live_backend ~emission_policy:Octra_core.Emission_policy.Allow
        ~execution_profile:(fun ~chain_id:_ ~epoch:_ -> Some profile) store ledger in
      let writes = ref 0 in
      let backend = {backend with X.set_meta = (fun key value ->
        incr writes;
        if !writes = fail_at then Lwt.fail_with "injected cycle write"
        else S.set_meta store key value)} in
      run (S.begin_epoch_batch store);
      L.begin_journal ledger |> ok;
      let saved = run (S.get_batch_tree_hash store) in
      let result = run (Lwt.catch (fun () ->
        Octra_core.Tx_savepoint.run ~ledger ~store (fun () ->
          let open Lwt.Syntax in
          L.debit ledger address charged 1 |> ok;
          let* () = X.apply_epoch_footer ~backend ~env ~plan in
          let* () = L.flush_dirty_lwt ledger in
          if fail_at = 7 then Lwt.fail_with "injected cycle flush"
          else Lwt.return_ok ()))
        (function
          | Failure message when message = "injected cycle write" || message = "injected cycle flush" ->
            Lwt.return_error "cycle interrupted"
          | error -> Lwt.fail error)) in
      if fail_at > 0 then begin
        require "injected write accepted" (Result.is_error result);
        require "failed cycle changed public balance" (Z.equal (L.get_total_supply ledger) (z 60));
        require "failed cycle changed nonce" ((L.find ledger address).nonce = 0);
        require "failed cycle changed total" (meta "total_supply" = Some "100");
        require "failed cycle changed reserve" (meta "emission_remaining" = Some (Z.to_string initial.remaining));
        require "failed cycle changed batch" (run (S.get_batch_tree_hash store) = saved);
        S.abort_epoch_batch store;
        L.abort_journal ledger |> ok;
        require "failed cycle changed durable root" (run (S.state_hash store) = initial_root)
      end else begin
        result |> ok;
        require "burn only total was not stored" (meta "total_supply" = Some (Z.to_string (Option.get (Octra_core.Reward_cycle.total next))));
        require "burn only reserve was not stored" (meta "emission_remaining" = Some (Z.to_string next.remaining));
        let public = L.get_total_supply ledger in
        require "hidden principal changed" (Z.equal (Z.sub (Option.get (Octra_core.Reward_cycle.total next)) public) (z 40));
        require "burn created fee reward" (Z.equal public (Z.sub (z 60) charged));
        require "cycle retired reused" (meta "supply_retired" = Some "0");
        let saved = run (S.get_batch_tree_hash store) in
        let repeated = run (Lwt.catch (fun () ->
          Octra_core.Tx_savepoint.run ~ledger ~store (fun () ->
            let open Lwt.Syntax in
            let* () = X.apply_epoch_footer ~backend ~env ~plan in
            Lwt.return_ok ()))
          (function
            | Failure message when message = "execution profile last epoch differs" ->
              Lwt.return_error "cycle repeated"
            | error -> Lwt.fail error)) in
        require "cycle applied twice" (Result.is_error repeated);
        require "repeat changed batch" (run (S.get_batch_tree_hash store) = saved);
        run (S.commit_epoch_batch store "cycle");
        L.commit_journal ledger |> ok
      end);
    let store = run (S.open_store ~readonly:true path) in
    Fun.protect ~finally:(fun () -> run (S.close store)) (fun () ->
      let total = if fail_at > 0 then (Option.get (Octra_core.Reward_cycle.total initial)) else (Option.get (Octra_core.Reward_cycle.total next)) in
      let remaining = if fail_at > 0 then initial.remaining else next.remaining in
      require "reopen changed supply" (run (S.get_meta store "total_supply") = Some (Z.to_string total));
      require "reopen changed reserve" (run (S.get_meta store "emission_remaining") = Some (Z.to_string remaining));
      require "reopen changed supply sum" (Z.equal (Z.add total remaining) D.max_supply)))

let test_burn_hold ~(backend : X.backend) ~policy ~saved (tx : Octra_core.Transaction.t) =
  let module T = Octra_core.Transaction in
  let module E = Octra_core.Exec_resource in
  let module V = Octra_node_runtime.Consensus_proposal_preview_shell in
  let store = backend.store in
  let clean = S.save_batch store |> ok in
  Fun.protect ~finally:(fun () -> S.restore_batch store clean |> ok) (fun () ->
    run (S.set_meta store Octra_core.Emission_schedule.retired_key "1");
    let before = saved () in
    let held = ref [] and attempted = ref [] in
    let process_tx ~backend ~(env : X.env) body =
      attempted := T.hash body :: !attempted;
      V.tx_work ~epoch:env.epoch_id ~tx:body ~capture:true
        ~circle:(fun () -> failwith "unexpected Circle preview") (fun () ->
          Lwt.map (Result.map (fun fee -> X.Confirmed fee)) (X.burn_public ~backend ~policy body)) in
    let preview () =
      X.apply_ordered ~member:(fun body -> T.Exact body) ~compute:Octra_core.Rule_graph.Active
        ~program:Octra_core.Rule_graph.Active ~priced:true ~checkpoint:None ~backend ~env ~process_tx
        [tx; {tx with nonce = tx.nonce + 1}] in
    let (rows, verified, paid), partial = run (E.preview ~accept:(fun () -> true)
      ~defer:(fun hash cause -> held := (hash, cause) :: !held) preview) in
    require "burn mismatch not held" (partial && !held = [T.hash tx, E.Host]);
    require "dependent burn executed" (!attempted = [T.hash tx]);
    require "held burn entered proposal" (rows.tx_count = 0 && rows.confirmed = [] && rows.rejected = []
      && rows.confirmed_fees = Z.zero && verified = [] && paid = []);
    require "held burn changed state" (saved () = before))

let test_burn_fee ~debit ~saved (tx : Octra_core.Transaction.t) =
  let before = saved () in
  let _, balance, nonce = before in
  let excess = Z.succ (Z.sub balance tx.ou) in
  require "burn did not reserve fee"
    (debit {tx with amount = excess} = Error ("burn_refused", "Insufficient balance"));
  require "refused burn changed state" (saved () = before);
  require "burn fee differs" (debit tx = Ok tx.ou);
  let _, left, next = saved () in
  require "burn debit or nonce differs"
    (left = Z.sub balance (Z.add tx.amount tx.ou) && next = nonce + 1 && next = tx.nonce)

let public_burn () =
  Test_workspace.with_dir "burn-public" (fun directory ->
    let path = Filename.concat directory "store" in
    let policy = R.policy ~scale:(z 10) ~period_seconds:(z 10) ~year_seconds:(z 10)
      ~windows:10 ~stake_rate:(Z.one, Z.one) ~capacity_rate:(Z.one, Z.one) |> ok in
    let initial = R.create policy ~supply:(z 9000) ~remaining:(Z.sub D.max_supply (z 9000)) ~credit:Z.zero |> ok in
    let from = L.op01_burn_authority in
    let tx = Octra_core.Transaction.{from; to_ = from; amount = z 3000; nonce = 1;
      ou = z 1000; timestamp = 1.; op_type = Burn; public_key = None; signature = ""; message = None; encrypted_data = None} in
    require "burn sender not recognized" (L.check_burn tx = Ok ());
    List.iter (fun bad -> require "invalid burn accepted" (Result.is_error (L.check_burn bad)))
      [{tx with from = address; to_ = address}; {tx with to_ = address}; {tx with amount = Z.zero};
       {tx with amount = Z.succ D.max_supply};
       {tx with amount = Z.minus_one}; {tx with message = Some "extra"}; {tx with encrypted_data = Some "extra"}];
    let store = run (S.open_store path) in
    Fun.protect ~finally:(fun () -> run (S.close store)) (fun () ->
      let ledger = L.create store in
      L.add_account ledger from (z 8000) |> ok;
      run (L.flush_dirty_lwt ledger);
      List.iter (fun (key, value) -> run (S.set_meta store key value))
        ((Octra_core.Reward_payout.money_key, R.encode initial) :: R.counters initial);
      run (S.begin_epoch_batch store);
      L.begin_journal ledger |> ok;
      let backend = X.make_live_backend ~reward_policy:policy ~emission_policy:Octra_core.Emission_policy.Allow store ledger in
      let saved () = run (S.get_batch_tree_hash store), (L.find ledger from).balance, (L.find ledger from).nonce in
      let debit tx = run (X.burn_public ~backend ~policy tx) in
      let before = saved () in
      require "unsigned burn accepted" (Result.is_error (run (X.process_standard_tx ~backend ~env tx)) && saved () = before);
      require "burn without a table"
        (Octra_core.Tx_envelope.check_balance ~chain_id:env.chain_id ~epoch:env.epoch_id [tx] = Error "burn is not active");
      require "burn above the outstanding supply"
        (debit {tx with amount = z 9001} = Error ("burn_refused", "amount exceeds supply") && saved () = before);
      test_burn_hold ~backend ~policy ~saved tx;
      require "burn preview not restored" (saved () = before);
      test_burn_fee ~debit ~saved tx;
      let after = saved () in
      require "burn nonce reused" (Result.is_error (debit tx) && saved () = after);
      test_burn_fee ~debit ~saved {tx with nonce = 2};
      require "wrong sender debit" ((L.find ledger from).balance = Z.zero && (L.find ledger from).nonce = 2);
      run (L.flush_dirty_lwt ledger);
      run (S.commit_epoch_batch store "burn");
      L.commit_journal ledger |> ok);
    let store = run (S.open_store ~readonly:true path) in
    Fun.protect ~finally:(fun () -> run (S.close store)) (fun () ->
      let meta key = run (S.get_meta store key) in
      let money = R.decode policy (Option.get (meta Octra_core.Reward_payout.money_key)) |> ok in
      let room = Z.add initial.remaining (z 6000) in
      require "burn not returned to emission after restart"
        (meta "total_supply" = Some "3000" && meta "supply_retired" = None
         && meta "emission_remaining" = Some (Z.to_string room) && R.total money = Some (z 3000)
         && money.remaining = room && money.retired = Z.zero);
      run (S.state_hash store)))

let () =
  let root = public_burn () in
  require "burn replay changed root" (public_burn () = root);
  test_footer ~charged:Z.zero ~fail_at:0;
  test_footer ~charged:Z.one ~fail_at:0;
  for fail_at = 1 to 7 do test_footer ~charged:Z.one ~fail_at done;
  print_endline "event = test name = cycle_footer status = passed"