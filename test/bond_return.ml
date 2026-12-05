(* SPDX-License-Identifier: BSD-3-Clause *)
(* Copyright (c) 2023-2026 Octra Labs <dev@octra.org> *)

module C = Octra_core
module X = C.Epoch_exec
module S = C.Store_irmin
module R = C.Validator_registry
module T = C.Transaction
module Set = Octra_consensus.C_types

type phase = Prefix | Full | Resume | Paid

let run = Lwt_main.run
let ok = function Ok value -> value | Error why -> failwith why
let require reason value = if not value then failwith reason

let check ~rules ~chain ~set ~parent ~owner ~(bond : T.t) first dir phase =
  let leave = first + 1 in
  let due = leave + 8192 in
  let fee = bond.ou and stake = bond.amount in
  let balance = Z.(add stake (mul (of_int 4) fee)) in
  let action epoch nonce op_type =
    let tx = {bond with to_ = bond.from; amount = Z.zero; nonce; op_type; timestamp = float_of_int epoch;
      message = Some "{}"; signature = ""} in
    let key = Mirage_crypto_ec.Ed25519.priv_to_octets owner |> Base64.encode_exn in
    C.Tx_signature.sign (C.Tx_signature.at ~chain_id:chain ~epoch:(Int64.of_int epoch)) tx key in
  let keys = List.map (fun (v : Set.validator_info) -> v.address, Base64.encode_exn v.pubkey) set.Set.validators in
  let store = run (S.open_store dir) in
  Fun.protect ~finally:(fun () -> run (S.close store)) (fun () ->
    let ledger = C.Ledger.create store in
    let root () = run (S.state_hash store) in
    let execute epoch tx =
      let tx = ok (T.of_yojson (T.to_yojson tx)) in
      ok (C.Tx_signature.check (C.Tx_signature.at ~chain_id:chain ~epoch:(Int64.of_int epoch)) tx);
      let fold = ok (Octra_node_runtime.Set_rule.bind rules ~chain_id:chain ~parent:(Some (parent (epoch - 1))) ~epoch) in
      let backend = X.make_live_backend ~rules ~fold ~validator_policy:C.Validator_policy.Inactive
        ~voting_set:(epoch, set) store ledger in
      let env = X.{chain_id = chain; epoch_id = epoch; proposer_addr = fst (List.hd keys);
        validator_addrs = List.map fst keys; validator_pubkeys = keys; prev_state_root = root ();
        epoch_ts = float_of_int epoch; ready_state_root_at = None; ready_max_lag = 0} in
      let result = run (X.process_standard_tx ~backend ~env tx) in
      run (C.Ledger.flush_dirty_lwt ledger);
      result in
    let accepted epoch tx = match execute epoch tx with
      | Ok paid -> require "operator fee differs" (Z.equal paid fee)
      | Error (_, why) -> failwith ("operator transaction refused: " ^ why) in
    let state () =
      let wallet = C.Ledger.find ledger bond.from in
      let held = (C.Ledger.find ledger R.escrow_address).balance in
      let registry = run (S.get_meta store R.meta_key) |> Option.get |> R.of_string |> ok in
      wallet.balance, wallet.nonce, held, R.find bond.from registry in
    if phase = Full || phase = Prefix then begin
      ok (C.Ledger.add_account ledger bond.from balance);
      run (C.Ledger.flush_dirty_lwt ledger);
      accepted first bond;
      let raw = run (S.get_meta store R.meta_key) |> Option.get in
      let check_book ~stopped ~epoch balance raw =
        run (C.Reward_wait.registry ~stopped ~epoch ~balance raw) in
      let held who = require "waiting bond account differs" (who = R.escrow_address); S.get_balance store who in
      let at = check_book ~stopped:(first - 1) ~epoch:first in
      let changed delta who = Lwt.map (fun amount -> Z.add amount delta) (held who) in
      require "waiting registry refused a signed deposit" (at held raw = Ok () && run (held R.escrow_address) = stake);
      require "waiting registry counted a donated raw as bond" (at (changed Z.one) raw = Ok ());
      require "waiting registry accepted a missing raw"
        (at (changed Z.minus_one) raw = Error "waiting bond escrow is below registry");
      require "waiting registry accepted a deposit at opening"
        (check_book ~stopped:first ~epoch:first held raw = Error "waiting registry is not empty at opening");
      require "waiting registry accepted a future deposit"
        (check_book ~stopped:(first - 2) ~epoch:(first - 1) held raw = Error "waiting registry height differs");
      require "waiting registry accepted another encoding" (Result.is_error (at held (raw ^ " ")));
      accepted leave (action leave 2 T.ValidatorExit)
    end;
    let funds = Z.(sub (sub balance stake) (mul (of_int 2) fee)) in
    if phase <> Paid then begin
      let value, nonce, held, entry = state () in
      require "exit did not preserve the exact bond"
        (value = funds && nonce = 2 && held = stake
         && Option.fold ~none:false ~some:(fun (e : C.Validator_entry.entry) ->
           e.exit_epoch = Some (Int64.of_int leave) && e.bond = stake) entry)
    end;
    if phase = Prefix then root () else begin
      let tx = action (due - 1) 3 T.ValidatorWithdraw in
      let unchanged epoch why =
        let prior = root (), state () in
        require ("unexpected withdrawal result: " ^ why)
          (execute epoch tx = Error ("validator_withdraw_rejected", why));
        require "refused withdrawal changed persisted state" ((root (), state ()) = prior) in
      if phase <> Paid then begin
        unchanged (due - 1) "validator unbonding period is not complete";
        accepted due tx
      end;
      let paid, nonce, held, entry = state () in
      require "mature withdrawal did not pay exactly once"
        (paid = Z.(sub (add funds stake) fee) && nonce = 3 && held = Z.zero && entry = None);
      unchanged (due + 1) "validator bond not found";
      root ()
    end)