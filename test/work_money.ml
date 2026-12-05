(* SPDX-License-Identifier: BSD-3-Clause *)
(* Copyright (c) 2023-2026 Octra Labs <dev@octra.org> *)

module Core = Octra_core
module C = Octra_consensus.C_types
module T = Core.Reward_time
module R = Core.Reward_cycle
module P = Core.Reward_payout
module V = Core.Validator_registry
module S = Core.Store_irmin
module L = Core.Ledger
module B = Compute_paid_block

let z = Z.of_int
let run = Lwt_main.run

let bond ~store ~ledger ~initial ~validators members =
  let chain_id = B.chain_id in
  let registry = List.fold_left (fun r ((m : C.validator_info), key) ->
    Compute_window_case.bond ~chain_id ~address:m.address ~key ~pubkey:m.pubkey ~stake:Z.one r) V.empty members in
  let bonded = validators.C.total_weight in
  L.add_account ledger V.escrow_address bonded |> B.ok;
  run (L.flush_dirty_lwt ledger);
  let supply = Z.add initial bonded in
  let remaining = Z.sub Core.Denomination.max_supply supply in
  List.iter (fun (k, v) -> run (S.set_meta store k v)) [
    "total_supply", Z.to_string supply; "emission_remaining", Z.to_string remaining; V.meta_key, V.to_string registry]

let reference ~store ~ledger ~supply ~validators =
  let clock = T.schedule ~chain_id:B.chain_id ~origin_ms:(z 7000) ~window_ms:(z 60000)
    ~grace_ms:(z 120000) ~skew_ms:(z 2000) ~windows:4 |> B.ok |> T.finalized_clock in
  let policy = R.timed_policy ~clock ~scale:Z.one ~year_seconds:(z 240)
    ~stake_rate:(Z.one, Z.one) ~capacity_rate:(Z.one, Z.one) |> B.ok in
  let money = R.create policy ~supply ~remaining:(Z.sub Core.Denomination.max_supply supply) ~credit:Z.zero |> B.ok in
  let context = Core.Reward_ready.{clock; validators} in
  let profile = Core.Reward_profile.encode {context; policy} in
  let write = S.set_meta store in
  run (S.begin_epoch_batch store);
  Fun.protect ~finally:(fun () -> S.abort_epoch_batch store) (fun () ->
    List.iter (fun (k, v) -> run (write k v)) [
      Core.Reward_epoch.epoch_key, "7"; Core.Reward_epoch.pool_key, "0";
      Core.Reward_profile.key, profile; P.money_key, R.encode money;
      P.absent_key, "0"; P.burn_key, "0"; Core.Reward_ready.meta_key, Core.Reward_ready.unopened];
    run (Core.Reward_assignment.seed store ~ledger ~write ~clock ~epoch:7 ~epoch_ts:7. validators);
    profile, Option.get (run (S.get_batch_tree_hash store)))

let fees amount =
  let burned = Z.cdiv amount (z 5) in
  let net = Z.sub amount burned in
  let leader = Z.div net (z 10) in
  burned, leader, Z.sub net leader

let check ~initial ~bonded ~charges store ledger =
  let read k = run (S.get_meta store k) |> Option.get in
  let account who = Option.fold ~none:Z.zero ~some:(fun (a : L.account) -> a.balance) (L.find_opt ledger who) in
  let burned, pool = List.fold_left (fun (sum, pot) amount ->
    let burn, _, rest = fees amount in Z.add sum burn, Z.add pot rest) (Z.zero, Z.zero) charges in
  let supply = Z.sub (Z.add initial bonded) burned in
  let reserve = Z.sub Core.Denomination.max_supply supply in
  let profile = Core.Reward_profile.decode ~chain_id:B.chain_id (read Core.Reward_profile.key) |> B.ok in
  let money = R.decode profile.policy (read P.money_key) |> B.ok in
  B.need "work supply differs" (read "total_supply" = Z.to_string supply && (Option.get (Octra_core.Reward_cycle.total money)) = supply
    && L.get_total_supply ledger = supply && account V.escrow_address = bonded);
  B.need "work remaining differs" (read "emission_remaining" = Z.to_string reserve && money.remaining = reserve);
  B.need "work fee custody differs" (read Core.Reward_epoch.pool_key = Z.to_string pool && account P.escrow = pool)