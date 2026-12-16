(* SPDX-License-Identifier: BSD-3-Clause *)
(* Copyright (c) 2023-2026 Octra Labs <dev@octra.org> *)

module X = Octra_core.Epoch_exec
module S = Octra_core.Store_irmin
module L = Octra_core.Ledger
module Tx = Octra_core.Transaction
module T = Octra_core.Reward_time
module W = Octra_core.Reward_ready
module R = Octra_core.Reward_cycle
module P = Octra_core.Reward_payout
module V = Octra_core.Validator_registry
module E = Mirage_crypto_ec.Ed25519
module Index = Octra_core.Epoch_index_commitment

let z = Z.of_int
let run = Lwt_main.run
let ok = function Ok value -> value | Error reason -> failwith reason
let need reason value = if not value then failwith reason

let bond ~chain_id ~address ~key ~pubkey ~stake registry =
  let message = V.bond_message ~chain_id ~address ~amount:stake ~nonce:1 ~pubkey in
  let pub = Base64.encode_exn pubkey in
  let parameters = Octra_core.Validator_entry.{min_bond = Z.one; max_validators = 20;
    activation_delay = 1L; unbonding_epochs = 2L} in
  V.apply_bond parameters ~chain_id ~epoch:1L ~address ~sender_pubkey_b64:pub ~amount:stake ~nonce:1
{consensus_pubkey_b64 = pub; proof_b64 = Base64.encode_exn (E.sign ~key message)} registry |> ok

let closed ~store ~ledger ~(env : X.env) ~(pay : Tx.t) =
  let before = run (S.state_hash store) and payer = L.find ledger pay.from in
  let original = X.make_live_backend store ledger in
  List.iter (fun (chain_id, epoch_id, reason) ->
    let begun = ref false in
    let backend = {original with begin_batch = (fun mode -> begun := true; original.begin_batch mode)} in
    let result = run (X.run ~backend ~env:{env with chain_id; epoch_id} ~txs:[pay] ~process_tx:X.process_standard_tx) in
    need "work payment envelope refusal differs" (result = Error ("transaction envelope: " ^ reason));
    need "closed work payment changed state"
      (not !begun && run (S.state_hash store) = before && L.find ledger pay.from = payer)) [
    "octra-mainnet", env.epoch_id, "compute transfers not active";
    "octra-devnet-9871-cluster", 1_845_001, "compute settlement not active"]

let roll ~store ~ledger ~(env : X.env) ~(context : W.context) ~policy ~key ~security ~payment ~directory marked =
  let name = if marked then "work-window-mark" else "work-window-empty" in
  let who = env.proposer_addr in
  let public = Base64.encode_exn (E.pub_of_priv key |> E.pub_to_octets) in
  let steps = if marked then 2 else 1 in
  let units = z steps in
  let pool = Z.add security (if marked then z 720 else Z.zero) in
  let earned = if marked then pool else Z.zero in
  let issued = if marked then Z.one else Z.zero in
  let supply = run (S.get_meta store "total_supply") |> Option.get |> Z.of_string in
  let leader = L.find ledger who in
  let finish = Z.(sub (add supply issued) (add (mul (of_int 200) units) (sub pool earned))) in
  let epoch store ledger (tree, index, next_id) close =
    let open Lwt.Syntax in
    let* stored = S.state_hash store in
    need "work window parent differs" (stored = tree);
    let root = Index.folded_state_root ~ledger_state_root:tree ~epoch_index_root:index in
    let* raw = S.get_meta store W.meta_key in
    let state = W.load context raw |> ok in
    let height = env.epoch_id + (if close then 2 else 1) in
    let timestamp = if close then 550. else 210. in
    let txs = if not close && not marked then [] else
      let message = if close then
        let proof = T.sign_clock state ~key ~now_ms:(z 550000) ~through:4 |> ok in
        Octra_core.Reward_close.encode {period = T.period_id state; through = 4; signature = proof.bytes}
      else W.prepare ~state ~key ~address:who ~now_ms:(z 210000)
        ~head:{height = Int64.of_int (height - 1); root} |> ok |> Option.get in
      let tx = Tx.{from = who; to_ = who; amount = Z.zero; nonce = (L.find ledger who).nonce + 1;
        ou = z 1000; timestamp; signature = ""; public_key = Some public; op_type = ValidatorReady;
        encrypted_data = None; message = Some message} in
      [Octra_core.Tx_signature.sign (Network env.chain_id) tx (Base64.encode_exn (E.priv_to_octets key))] in
    let backend = X.make_live_backend ~voting_set:(height, context.validators)
      ~reward_ready:context ~reward_policy:policy store ledger in
    let env = {env with epoch_id = height; epoch_ts = timestamp; prev_state_root = root} in
    let* result = X.run ~backend ~env ~txs ~process_tx:X.process_standard_tx in
    let result = ok result in
    need "work window transactions differ" (List.map fst result.artifacts.confirmed = txs
      && result.artifacts.rejected = [] && result.artifacts.confirmed_fees = z (1000 * List.length txs));
    let* rest = S.get_meta store Octra_core.Reward_epoch.pool_key in
    let held = if close then z 720 else pool in
    need "work window pool differs" (rest = Some (Z.to_string held) && (L.find ledger P.escrow).balance = held);
    let+ root = S.state_hash store in
    need "work window committed root differs" (root = result.post_state_root);
    let hashes = List.map (fun (tx, _) -> Tx.hash tx) result.artifacts.confirmed in
    let _, index = Index.next_root_from_hashes ~prev:index ~epoch_id:height ~start_txid:next_id hashes in
    root, index, Int64.add next_id (Int64.of_int (List.length hashes)) in
  let before = run (S.state_hash store) in
  let _, index = Index.next_root_from_hashes ~prev:Index.genesis_root ~epoch_id:env.epoch_id
    ~start_txid:1L [Tx.hash payment] in
  let opening = before, index, 2L in
  let compact = Filename.concat directory name in
  let commit = run (S.get_commit_hash store) |> Option.get in
  run (S.create_compact_store store ~expected_commit:commit ~target:compact) |> ok |> ignore;
  let first, last = run (Octra_core.State_preview.with_state ~base_store:store ~base_ledger:ledger
    ~epoch_id:(env.epoch_id + 1) ~proposal_id:name (fun view accounts ->
      let open Lwt.Syntax in
      let* first = epoch view accounts opening false in
      let+ last = epoch view accounts first true in Ok (first, last))) |> ok in
  need "work window preview changed base" (run (S.state_hash store) = before && L.find ledger who = leader);
  let opened action =
    let copy = run (S.open_store compact) in
    Fun.protect ~finally:(fun () -> run (S.close copy)) (fun () -> action copy (L.create_from_store copy)) in
  List.iter (fun (parent, expected, close) -> opened (fun copy accounts ->
    need "work window replay differs" (run (epoch copy accounts parent close) = expected)))
    [opening, first, false; first, last, true];
  opened (fun copy accounts ->
    let read name = run (S.get_meta copy name) |> Option.get in
    let money = R.decode policy (read P.money_key) |> ok in
    let recipient = L.find accounts who in
    let pay = Z.(add leader.balance (sub (add earned issued) (mul (of_int 920) units))) in
    need "work window payment differs" (recipient.balance = pay && recipient.nonce = leader.nonce + steps);
    need "work window burn differs" (read "total_supply" = Z.to_string finish && (Option.get (Octra_core.Reward_cycle.total money)) = finish
      && money.remaining = Z.sub Octra_core.Denomination.max_supply finish
      && read "emission_remaining" = Z.to_string money.remaining && Z.sub finish (L.get_total_supply accounts) = z 37);
    let last_tree, _, _ = last in
    need "work window did not turn" (run (S.state_hash copy) = last_tree && (Option.get money.period).id = 1L
      && read Octra_core.Reward_epoch.pool_key = "720" && (L.find accounts P.escrow).balance = z 720))