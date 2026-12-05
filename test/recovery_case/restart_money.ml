(* SPDX-License-Identifier: BSD-3-Clause *)
(* Copyright (c) 2023-2026 Octra Labs <dev@octra.org> *)

module Core = Octra_core
module C = Octra_consensus.C_types
module V = Core.Validator_registry
module E = Mirage_crypto_ec.Ed25519
module A = Core.Reward_assignment
module R = Core.Reward_cycle
module S = Core.Store_irmin
let get = function Ok x -> x | Error reason -> failwith reason

let prepare store terms ~keys ~height ~stamp =
  let open Core.Reward_profile in
  let clock = terms.context.clock and set = terms.context.validators in
  let chain_id = Core.Reward_time.chain_id clock in
  let config = Core.Validator_entry.{min_bond = Z.one; activation_delay = 1L; unbonding_epochs = 2L; max_validators = 1000} in
  let bond registry ((member : C.validator_info), amount) =
    let key = List.find (fun key -> E.pub_to_octets (E.pub_of_priv key) = member.pubkey) keys in
    let address = member.address and pubkey = member.pubkey in
    let bytes = V.bond_message ~chain_id ~address ~amount ~nonce:1 ~pubkey in
    let pub = Base64.encode_exn pubkey in
    V.apply_bond config ~chain_id ~epoch:(Int64.of_int height) ~address ~sender_pubkey_b64:pub ~amount ~nonce:1
      {consensus_pubkey_b64 = pub; proof_b64 = Base64.encode_exn (E.sign ~key bytes)} registry |> get in
  let registry = List.fold_left bond V.empty (C.weights_of_set set) in
  let ledger = Core.Ledger.create store in
  let write = S.set_meta store and run = Lwt_main.run in
  Core.Ledger.add_account ledger V.escrow_address set.total_weight |> get;
  run (Core.Ledger.flush_dirty_lwt ledger);
  run (write V.meta_key (V.to_string registry));
  run (A.seed store ~ledger ~write ~clock ~epoch:height ~epoch_ts:stamp set);
  let supply = set.total_weight in
  let money = R.create terms.policy ~supply ~remaining:(Z.sub Core.Denomination.max_supply supply) ~credit:Z.zero |> get in
  let next epoch epoch_ts = run (A.note store ~ledger ~write ~clock ~epoch ~epoch_ts set) in
  money, next