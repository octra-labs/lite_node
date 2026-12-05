(* SPDX-License-Identifier: BSD-3-Clause *)
(* Copyright (c) 2023-2026 Octra Labs <dev@octra.org> *)

let duration = 47_304_000

let schedule at = Octra_core.Emission_schedule.of_env_exn (function
  | "OCTRA_EMISSION_ACTIVATION_EPOCH" -> Some (string_of_int at)
  | _ -> None)

let divisor = Z.of_int 18_198_732
let floor = Z.of_int 10_000

let plan ~fee_burn_active ~supply_retired ~validator_count ~emission_remaining ~confirmed_fees ~prev_supply =
  let base_reward = Z.min emission_remaining (Z.max floor (Z.div emission_remaining divisor)) in
  Octra_core.Epoch_exec.build_reward_plan_with_base ~base_reward ~fee_burn_active ~supply_retired
    ~validator_count ~emission_remaining ~confirmed_fees ~prev_supply