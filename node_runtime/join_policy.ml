(* SPDX-License-Identifier: BSD-3-Clause *)
(* Copyright (c) 2023-2026 Octra Labs <dev@octra.org> *)

module G = Octra_core.Rule_graph
module V = Octra_core.Validator_policy
module M = Octra_bootstrap.State_sync_manifest
module R = Join_rules

let describe (trust : Sync_cert.trust) epoch =
  let rules = R.get (Option.to_result ~none:"missing rules" trust.rules) in
  let plan = R.get (Option.to_result ~none:"missing membership plan" (G.bonded_plan rules)) in
  R.demand (epoch >= plan.activation_epoch) "membership not active";
  let policy = R.get (V.opening_at rules ~epoch) in
  R.demand (V.lifecycle_enabled policy) "membership disabled";
  let height = Int64.of_int epoch in
  let profile = R.get (Consensus_profile.execution_reader trust.rules (fun _ -> None)) in
  let runtime = R.get (Option.to_result ~none:"missing profile" (profile ~chain_id:trust.chain ~epoch)) in
  let terms = R.get (Option.to_result ~none:"membership terms missing" (G.set_terms_at rules ~epoch)) in
  let check = R.get (Octra_core.Fee_opening.full_held rules (Some epoch)) in
  let signing = R.get (Option.to_result ~none:"no signing plan" (G.signing_plan rules)) in
  R.demand (epoch >= (fst signing).activation_epoch) "signing not active";
  `Assoc ["chain_id", `String trust.chain; "epoch", `Int epoch;
    "config_hash", `String trust.config; "runtime_profile_hash", `String (M.raw_to_hex runtime);
    "set_terms", Yojson.Safe.from_string terms; "min_bond", `String (Z.to_string (V.min_bond_at rules height));
    "priced", `Bool check; "public", `Bool (not (G.roster_bonds rules ~epoch:height))]