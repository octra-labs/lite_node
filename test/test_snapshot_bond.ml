(* SPDX-License-Identifier: BSD-3-Clause *)
(* Copyright (c) 2023-2026 Octra Labs <dev@octra.org> *)

module V = Octra_core.Validator_entry
module U = Octra_core.Validator_set_update
module P = Octra_core.Validator_policy
module C = Octra_consensus.C_types
module Q = Octra_consensus.C_quorum_policy
module Codec = Octra_consensus.C_codec

let ok = function Ok x -> x | Error reason -> failwith reason
let check label b = if not b then failwith label
let z = Z.of_int

let identity i =
  let raw = String.make 32 (Char.chr (i + 1)) in
  let sk = Mirage_crypto_ec.Ed25519.priv_of_octets raw |> Result.get_ok in
  let pubkey = Mirage_crypto_ec.Ed25519.(pub_to_octets (pub_of_priv sk)) in
  let address = Octra_core.Crypto.Address.address_from_pubkey (Base64.encode_exn pubkey) in
  sk, address, pubkey

let row i bond ready exiting =
  let _, address, pubkey = identity i in
  V.{address; pubkey; bond = z bond; bonded_epoch = 0L; ready_epoch = ready; exit_epoch = exiting}

let trial bonds prefer expected =
  let rows = List.mapi (fun i b -> row i b (Some 8L) None) bonds in
  let chosen = List.map (List.nth rows) expected in
  let extra = [row 20 90 None None; row 21 91 (Some 9L) None; row 22 92 (Some 1L) (Some 7L); row 23 1 (Some 1L) None] in
  let incumbents = List.map (fun i -> (List.nth rows i).V.address) prefer in
  let params = V.{min_bond = z 2; max_validators = 4; activation_delay = 2L; unbonding_epochs = 16L} in
  let expected f = chosen |> List.map (fun (r : V.entry) -> r.address, r.pubkey, f r.bond)
    |> List.sort compare in
  let weights set = C.weights_of_set set |> List.map (fun (r, w) -> r.C.address, r.pubkey, w)
    |> List.sort compare in
  let encode (s : V.snapshot) = U.make_weighted ~source_epoch:s.source_epoch ~activate_epoch:s.activate_epoch s.validators
    |> ok |> U.to_string in
  let all = extra @ rows in
  let snap entries = V.snapshot ~incumbents params ~activate_epoch:10L entries |> ok in
  let s = snap all in
  let original = expected Fun.id in
  let selected = List.map (fun (v : V.member) -> v.address, v.pubkey, v.weight) s.validators |> List.sort compare in
  check "snapshot weight or owner differs" (selected = original);
  let wire = encode s in
  check "snapshot depends on input order" (wire = encode (snap (List.rev all)));
  let set = U.of_string wire |> ok |> U.validator_set |> ok |> Codec.encode_validator_set |> Codec.decode_validator_set in
  check "stored weight or owner differs" (weights set = original);
  let maximum = List.fold_left (fun a (r : V.entry) -> max a (Z.to_int r.bond)) 0 chosen in
  let rec find_cap k =
    let ws = List.map (fun (r : V.entry) -> min k (Z.to_int r.bond)) chosen in
    if List.fold_left ( + ) 0 ws > 3 * List.fold_left max 0 ws then k else
    if k <= 1 then failwith "no admissible weight cap" else find_cap (k - 1) in
  let cap = find_cap maximum in
  let policy = Q.make ~count_epoch:11L ~stake_epoch:(Some 12L) ~round_epoch:None in
  List.iter (fun (height, limit) ->
    let current = C.validator_set_for_epoch ~policy ~chain_id:"octra-mainnet" ~epoch_id:height set in
    let want = expected limit in
    check "effective weight or owner differs" (weights current = want);
    check "effective total differs" (Z.equal current.total_weight
      (List.fold_left (fun sum (_, _, w) -> Z.add sum w) Z.zero want)))
    [10L, Fun.id; 11L, Z.min (z cap); 12L, Fun.id];
  cap

let pending () =
  let module R = Octra_core.Validator_registry in
  let module E = Octra_core.Validator_entry in
  let module F = Octra_core.Set_fold in
  let module G = Octra_core.Rule_graph in
  let chain_id = "octra-mainnet" in
  let register state i =
    let key, address, pubkey = identity i in
    let amount = Z.mul P.parameters.min_bond (z (i + 1)) and nonce = 1 in
    let consensus_pubkey_b64 = Base64.encode_exn pubkey in
    let proof_b64 = R.bond_message ~chain_id ~address ~amount ~nonce ~pubkey
      |> Mirage_crypto_ec.Ed25519.sign ~key |> Base64.encode_exn in
    R.apply_bond P.parameters ~chain_id ~epoch:0L ~address ~sender_pubkey_b64:consensus_pubkey_b64
      ~amount ~nonce {consensus_pubkey_b64; proof_b64} state |> ok
    |> R.mark_ready ~epoch:1L ~address ~consensus_pubkey_b64 |> ok in
  let registry = List.fold_left register R.empty [0; 1; 2; 3] in
  let source = 256L and _, address, _ = identity 2 in
  let amount = Z.mul P.parameters.min_bond (z 3) in
  let exit = Int64.succ source in
  List.iter (fun delay ->
    let activation = Int64.add source delay in
    let snapshot = R.snapshot {P.parameters with activation_delay = delay} ~activate_epoch:activation registry |> ok in
    check "pending member or bond differs" (snapshot.source_epoch = source &&
      List.exists (fun (m : E.member) -> m.address = address && Z.equal m.weight amount) snapshot.validators);
    let leaving = R.request_exit ~epoch:exit ~address registry |> ok in
    List.iter (fun mode ->
      let params = P.exit_parameters mode P.parameters in
      let maturity = Int64.add exit params.unbonding_epochs in
      let withdraw entries at active_addresses = R.withdraw params ~current_epoch:at ~active_addresses ~address entries in
      List.iter (fun at -> check "pending bond could be withdrawn"
        (withdraw leaving at [] = Error "validator unbonding period is not complete"))
        [activation; Int64.pred maturity];
      check "active withdrawal accepted" (withdraw leaving maturity [address] = Error "active validator cannot withdraw");
      let after, paid = withdraw leaving maturity [] |> ok in
      check "mature bond differs" (Z.equal paid amount && R.find address after = None);
      check "bond paid twice" (withdraw after maturity [] = Error "validator bond not found"))
      [G.Prior; G.Active])
    [F.standard.delay; F.participating.delay]

let () =
  pending ();
  check "concentrated bond was not reduced" (trial [20; 4; 3; 2; 2] [3] [0; 1; 2; 3] = 4);
  check "exchanged bonds differ" (trial [4; 20; 3; 2; 2] [3] [0; 1; 2; 3] = 4);
  check "balanced roster was reduced" (trial [4; 4; 4; 4; 2] [] [0; 1; 2; 3] = 4);
  check "incumbent weight was raised" (trial [21; 7; 5; 4; 2] [4] [0; 1; 2; 4] = 6);
  print_endline "status = pass test = snapshot_bond"