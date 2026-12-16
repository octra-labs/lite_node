(* SPDX-License-Identifier: BSD-3-Clause *)
(* Copyright (c) 2023-2026 Octra Labs <dev@octra.org> *)

module K = Octra_core
module X = K.Epoch_exec
module L = K.Ledger
module S = K.Store_irmin
module T = K.Transaction
module R = K.Reward_cycle
module Sign = K.Tx_signature

let ok = function Ok x -> x | Error why -> failwith why
let require reason test = if not test then failwith reason
let run = Lwt_main.run
let z = Z.of_int

let table path =
  let fields = Yojson.Safe.Util.to_assoc (Yojson.Safe.from_file path) in
  let field name = List.assoc name fields |> Yojson.Safe.Util.to_string in
  let raw = field "head" in
  let source = Table_cover.{raw; head = K.Head_manifest.of_json raw; profile = field "profile"; ready = field "ready"} in
  ok (Table_cover.opening source (Table_cover.rows Table_cover.full))

let check graph store =
  let from, public, secret = Lazy.force Burn_site.signer in
  let chain_id = K.Rule_graph.chain_id graph and height = Int64.to_int (Table_cover.first graph) in
  let signed epoch amount fee =
    let mode = ok (Sign.assigned (Some graph) ~chain_id ~epoch:(Int64.of_int epoch)) in
    let tx = Sign.sign mode T.{from; to_ = from; amount = z amount; nonce = 1; ou = z fee; timestamp = 1.;
      op_type = Burn; signature = ""; public_key = Some public; message = None; encrypted_data = None} secret in
    ok (Sign.check mode tx);
    tx in
  let tx = signed height 3000 1000 in
  let prior = signed (height - 1) 3000 1000 in
  require "test sender overlaps assigned sender" (from <> L.op01_burn_authority);
  require "test sender also allowed a different target"
    (Burn_site.Ledger.check_burn {tx with to_ = L.op01_burn_authority} = Error "burn must target sender");
  require "burn before opening" (K.Tx_envelope.check_balance ~rules:graph ~chain_id ~epoch:(height - 1) [prior]
    = Error "burn is not active");
  require "burn signer on the active table" (K.Tx_envelope.check_balance ~rules:graph ~chain_id ~epoch:height [tx]
    = Error "burn sender differs");
  let ledger = L.create store in
  L.add_account ledger from (z 8000) |> ok;
  run (L.flush_dirty_lwt ledger);
  let policy = R.policy ~scale:(z 10) ~period_seconds:(z 10) ~year_seconds:(z 10)
    ~windows:10 ~stake_rate:(Z.one, Z.one) ~capacity_rate:(Z.one, Z.one) |> ok in
  let issued = R.create policy ~supply:(z 9100) ~remaining:(Z.sub K.Denomination.max_supply (z 9100)) ~credit:Z.zero |> ok in
  let funds = R.retire issued (z 100) |> ok in
  List.iter (fun (key, value) -> run (S.set_meta store key value))
    ((K.Reward_payout.money_key, R.encode funds) :: R.counters funds);
  run (S.begin_epoch_batch store);
  L.begin_journal ledger |> ok;
  let saved () = run (S.get_batch_tree_hash store), (L.find ledger from).balance, (L.find ledger from).nonce in
  let before = saved () in
  let verify reason result =
    require reason (result = Error ("burn_refused", reason));
    require "refused burn changed state" (saved () = before) in
  let env = X.{chain_id; epoch_id = height; proposer_addr = from; validator_addrs = [from]; validator_pubkeys = [];
    prev_state_root = ""; epoch_ts = 1.; ready_state_root_at = None; ready_max_lag = 0} in
  let backend = X.make_live_backend ~rules:graph ~reward_policy:policy store ledger in
  verify "burn sender differs" (run (X.process_standard_tx ~backend ~env tx));
  let backend = Burn_entry.make_live_backend ~rules:graph ~reward_policy:policy store ledger in
  let apply epoch_id item =
    let env = Burn_entry.{chain_id; epoch_id; proposer_addr = from; validator_addrs = [from]; validator_pubkeys = [];
      prev_state_root = ""; epoch_ts = 1.; ready_state_root_at = None; ready_max_lag = 0} in
    run (Burn_entry.process_standard_tx ~backend ~env item) in
  verify "transaction network signature is invalid" (apply height {tx with signature = ""});
  verify "burn fee is insufficient" (apply height (signed height 3000 999));
  verify "burn is not active" (apply (height - 1) prior);
  verify "amount exceeds supply" (apply height (signed height 9001 1000));
  require "signed burn under the limit" (apply height tx = Ok (z 1000));
  let _, after, nonce = saved () in
  require "signed burn debit" (after = z 4000 && nonce = 1);
  let meta key = run (S.get_meta store key) in
  let money = R.decode policy (Option.get (meta K.Reward_payout.money_key)) |> ok in
  let room = Z.add funds.remaining tx.amount in
  require "signed burn changed prior retirement or lost emission"
    (money.retired = funds.retired && meta "supply_retired" = Some "100"
     && money.remaining = room && meta "emission_remaining" = Some (Z.to_string room)
     && R.total money = Some (z 6000) && meta "total_supply" = Some "6000");
  run (S.commit_epoch_batch store "burn");
  L.commit_journal ledger |> ok

let () =
  Mirage_crypto_rng_unix.use_default ();
  let graph = table Sys.argv.(1) in
  Test_workspace.with_dir "burn-order" (fun dir ->
    let store = run (S.open_store (Filename.concat dir "store")) in
    Fun.protect ~finally:(fun () -> run (S.close store)) (fun () -> check graph store));
  print_endline "event = test name = burn_order status = passed"