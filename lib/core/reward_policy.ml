(* SPDX-License-Identifier: BSD-3-Clause *)
(* Copyright (c) 2023-2026 Octra Labs <dev@octra.org> *)

let proposer_numerator = Z.of_int 7
let proposer_denominator = Z.of_int 10

let split total_reward =
  if Z.sign total_reward < 0 then Error "reward total is negative"
  else
    let proposer =
      Z.div
        (Z.mul total_reward proposer_numerator)
        proposer_denominator
    in
    Ok (proposer, Z.sub total_reward proposer)

let consensus_id = "reward:18198732:10000:7:10"