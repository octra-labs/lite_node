(* SPDX-License-Identifier: BSD-3-Clause *)
(* Copyright (c) 2023-2026 Octra Labs <dev@octra.org> *)

module C = Octra_consensus.C_types
module T = Octra_core.Reward_time
module R = Octra_core.Reward_cycle
module P = Octra_core.Reward_payout
module W = Octra_core.Reward_ready
module V = Octra_core.Validator_registry
module E = Octra_core.Reward_epoch
module Clock = Octra_core.Reward_close
module L = Octra_core.Ledger
module S = Octra_core.Store_irmin

let run = Lwt_main.run
let ok = function Ok value -> value | Error reason -> failwith reason
let z = Z.of_int

let history ?(skip = 0) ~clock ~signer ~funded weights = Test_workspace.with_dir "reserve-payout" (fun directory ->
  let path = Filename.concat directory "store" in
  let use f =
    let store = run (S.open_store path) in
    Fun.protect ~finally:(fun () -> run (S.close store)) (fun () -> f store (L.create store)) in
  let members = List.mapi (fun i _ -> signer i) weights in
  let validators = C.make_weighted_validator_set
    (List.map2 (fun (_, info) w -> info, z w) members weights) |> ok in
  let context = W.{clock; validators} in
  let policy = R.timed_policy ~clock ~scale:(z 3) ~year_seconds:(z 240)
    ~stake_rate:(Z.one, Z.one) ~capacity_rate:(z 3, z 5) |> ok in
  let cap = Octra_core.Denomination.max_supply in
  let supply = Z.sub cap (z 18) in
  let hidden = z 7 in
  let before store = run (S.get_meta store P.money_key) |> Option.get |> R.decode policy |> ok in
  use (fun store ledger ->
    let stake = validators.total_weight in
    let money = R.create policy ~supply ~remaining:(z 18) ~credit:Z.zero |> ok
      |> fun money -> R.start_period money ~id:0L ~stake |> ok in
    let credits = List.map (fun (info, _) -> info, Z.zero) validators.weights in
    let shares = Octra_core.Reward_share.start ~carry:Z.zero money ~validators ~credits |> ok in
    let time = T.create clock ~period:0L ~first:0 ~opening:(Option.get money.period).opening ~validators |> ok in
    L.add_account ledger V.escrow_address stake |> ok;
    L.add_account ledger (snd (signer 5)).C.address Z.(sub (sub supply stake) hidden) |> ok;
    run (L.flush_dirty_lwt ledger);
    List.iter (fun (k, v) -> run (S.set_meta store k v)) ([
      V.meta_key, V.to_string (funded weights); P.money_key, R.encode money;
      W.meta_key, T.encode time; P.shares_key, Octra_core.Reward_share.encode shares;
      P.burn_key, "0"; P.absent_key, "0"; E.epoch_key, "0"; E.pool_key, "0";
      "total_supply", Z.to_string supply; "emission_remaining", "18";
    ] @ List.map (fun (addr, _) -> P.credit_key addr, "0") credits);
    run (Octra_core.Reward_assignment.seed store ~ledger ~write:(S.set_meta store) ~clock ~epoch:0 ~epoch_ts:0. validators));
  List.mapi (fun id (active, seen) -> use (fun store ledger ->
    let money = before store in
    let period = Option.get money.period in
    let at = if id > 2 then id + skip else id in
    if period.id <> Int64.of_int at then failwith "reserve opening differs";
    let time = run (S.get_meta store W.meta_key) |> W.load context |> ok in
    let head = T.{height = Int64.of_int id; root = String.make 64 'a'} in
    let time = List.mapi (fun i (key, _) -> key, (if i < 3 then active else seen)) members
      |> List.fold_left (fun state (key, marks) ->
        List.fold_left (fun state window ->
          let now_ms = z (at * 240000 + window * 60000 + 30000) in
          let signature = T.sign_work state ~key ~window ~head ~now_ms |> ok in
          T.note state ~head ~window signature |> ok) state (List.init marks Fun.id)) time in
    let through = if id = 2 then 4 * (1 + skip) else 4 in
    let ms = at * 240000 + through * 60000 + 122000 in
    let votes = List.fold_left (fun votes (key, _) ->
      let signature = T.sign_clock time ~key ~now_ms:(z ms) ~through |> ok in
      Clock.note time votes ~through signature |> ok) [] members in
    run (S.begin_epoch_batch store);
    L.begin_journal ledger |> ok;
    run (S.set_meta store W.meta_key (T.encode time));
    run (S.set_meta store Clock.meta_key (Clock.save votes));
    let payout = run (E.apply ~voting_set:validators ~context ~policy ~store ~ledger ~write:(S.set_meta store)
      ~epoch:(id + 1) ~epoch_ts:(float_of_int ms /. 1000.) ~proposer:(snd (List.hd members)).address
      ~paid:[]) |> ok in
    run (L.flush_dirty_lwt ledger);
    run (S.commit_epoch_batch store "reserve-close");
    L.commit_journal ledger |> ok;
    let next = before store in
    if Z.sub (Option.get (Octra_core.Reward_cycle.total next)) (L.get_total_supply ledger) <> hidden || Z.add (Option.get (Octra_core.Reward_cycle.total next)) next.remaining <> cap then
      failwith "reserve supply differs";
    let paid = List.mapi (fun i (_, info) ->
      if i < 3 then Z.zero else Option.fold ~none:Z.zero
        ~some:(fun a -> a.Octra_core.Ledger_types.balance) (L.find_opt ledger info.C.address)) members
      |> List.fold_left Z.add Z.zero in
    let burn_credit = run (S.get_meta store P.burn_key) |> Option.get |> Z.of_string in
    let accrued = Z.(sub (add (mul (z 3) payout.issued) next.credit) money.credit) in
    let shares = run (S.get_meta store P.shares_key) |> Option.get |> Octra_core.Reward_share.decode next ~validators |> ok in
    let carry = Octra_core.Reward_share.opening_carry shares in
    let claims = Octra_core.Reward_share.credits shares |> List.fold_left (fun sum (_, value) -> Z.add sum value) Z.zero in
    let held = Option.fold ~none:Z.zero ~some:(fun account -> account.Octra_core.Ledger_types.balance)
      (L.find_opt ledger P.escrow) in
    let scale = Octra_core.Reward_share.factor (T.windows clock) in
    if Z.mul scale (Z.add (Z.mul (z 3) held) next.credit) <> Z.add claims (Z.add burn_credit carry) then
      failwith "reserve escrow does not cover exact claims";
    List.map Z.to_int [period.quota; accrued; payout.issued; payout.burned;
      next.remaining; next.credit; burn_credit; paid; carry]))
    [4, 4; 4, 4; 0, 0; 2, 1; 4, 4; 3, 2; 4, 4; 4, 4])

let check ~clock ~signer ~funded report =
  let rows = history ~clock ~signer ~funded in
  let joined = rows [10; 10; 10; 9] in
  let split = rows [10; 10; 10; 4; 5] in
  let actual = List.map2 (@) joined split in
  if history ~skip:10000 ~clock ~signer ~funded [10; 10; 10; 9] <> joined then
    failwith "empty periods changed issuance carry";
  if report then List.iter (fun row -> Printf.printf "row = %s\n" (String.concat "," (List.map string_of_int row))) actual;
  if actual <> [
    [32; 32; 10; 0; 8; 2; 0; 2; 80; 32; 32; 10; 0; 8; 2; 0; 2; 80];
    [13; 13; 5; 0; 3; 0; 0; 3; 54; 13; 13; 5; 0; 3; 0; 0; 2; 54];
    [5; 0; 0; 0; 3; 0; 0; 3; 54; 5; 0; 0; 0; 3; 0; 0; 2; 54];
    [5; 2; 0; 0; 3; 2; 923076923076918; 3; 98; 5; 2; 0; 0; 3; 2; 923076923076918; 2; 98];
    [4; 4; 2; 0; 1; 0; 923076923076918; 3; 30; 4; 4; 2; 0; 1; 0; 923076923076918; 3; 30];
    [1; 0; 0; 0; 1; 0; 923076923076918; 3; 30; 1; 0; 0; 0; 1; 0; 923076923076918; 3; 30];
    [1; 1; 0; 0; 1; 1; 923076923076918; 3; 52; 1; 1; 0; 0; 1; 1; 923076923076918; 3; 52];
    [1; 1; 0; 0; 1; 2; 923076923076918; 3; 74; 1; 1; 0; 0; 1; 2; 923076923076918; 3; 74];
  ] then failwith "recycled reward path differs"