(* SPDX-License-Identifier: BSD-3-Clause *)
(* Copyright (c) 2023-2026 Octra Labs <dev@octra.org> *)

module S = Octra_core.Emission_schedule
module X = Octra_core.Epoch_exec

let value = function Ok x -> x | Error why -> failwith why

let check epoch_id supply reserve =
  let schedule = S.of_env ~chain_id:"octra-mainnet" (fun _ -> None) |> value in
  let headroom = Z.sub Octra_core.Denomination.max_supply supply in
  let state = S.bind ~schedule ~epoch_id ~remaining:reserve ~headroom
    ~stored_standard:None ~stored_activation:None ~stored_initial:None ~stored_retired:None |> value in
  let base_reward = S.reward ~schedule ~epoch_id state |> value in
  let plan = X.build_reward_plan_with_base ~fee_burn_active:state.active ~supply_retired:state.retired
    ~base_reward ~validator_count:3 ~emission_remaining:state.remaining ~confirmed_fees:(Z.of_int 13)
    ~prev_supply:supply |> value in
  if not (Z.equal (Option.get plan.new_total_supply) supply && Z.equal plan.new_emission_remaining reserve)
    || not (Z.equal plan.total_reward (Z.of_int 13)) || state.writes <> []
  then failwith "height changed unopened money"

let () =
  let cap = Octra_core.Denomination.max_supply in
  List.iter (fun epoch ->
    List.iter (fun reserve -> check epoch (Z.sub cap reserve) reserve)
      [Z.zero; Z.one; Z.of_int 1_000_000; Z.div cap (Z.of_int 3)])
    [0; 1; 2_450_468; 47_304_000; Int32.to_int Int32.max_int];
  print_endline "status = pass check = issue_opening"