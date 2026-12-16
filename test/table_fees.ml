(* SPDX-License-Identifier: BSD-3-Clause *)
(* Copyright (c) 2023-2026 Octra Labs <dev@octra.org> *)

module K = Octra_core
module N = Octra_node_runtime
module H = K.Head_record
module T = K.Transaction
module X = K.Epoch_exec
module L = K.Ledger
module A = Opening_payment

let run = Lwt_main.run
let ok = A.ok
let need = A.require
let z = Z.of_int

let raised = 1062

let service = 100

let prices store graph (head : H.t) =
  let book = K.Fee_opening.read graph |> ok |> Option.get in
  book, run (K.Fee_state.block store book ~parent:head) |> ok

let offer (owner : Cipher_payment.wallet) op_type nonce fee =
  T.{from = owner.address; to_ = owner.address; public_key = Some owner.public; amount = Z.zero; nonce; ou = z fee;
    timestamp = 60.25; signature = ""; op_type; message = None; encrypted_data = None}

let unpriced graph lines store (head : H.t) owner =
  let book, block = prices store graph head in
  let three = K.Fee_opening.read lines |> ok |> Option.get in
  let epoch = head.epoch_id + 1 in
  let at = Some (graph, Int64.of_int epoch) and line = Some (lines, Int64.of_int epoch) in
  let unlisted = offer owner T.Op01Burn 1 5000 and none = "operation has no price" in
  need "operation without a row priced on a full table" (K.Fee_state.due (Some block) unlisted = Error none
    && K.Fee_state.threshold (Some block) unlisted = Error none
    && K.Fee_state.check_offers block ~rules:graph [T.Exact unlisted] = Error none
    && K.Fee_opening.floors book ~epoch [unlisted] = Error none && K.Fee_opening.assigned at T.Op01Burn);
  need "pool priced an operation without a row"
    (match run (K.Fee_state.pin store (Some book) ~head:(fun () -> Some head) ~at unlisted) with
    | Error why -> why = none
    | Ok _ -> false);
  need "three row table changed an operation without a row" (K.Fee_opening.floors three ~epoch [unlisted] = Ok ()
    && not (K.Fee_opening.assigned line T.Op01Burn) && not (K.Fee_opening.assigned line T.Standard)
    && K.Fee_opening.assigned at T.Standard);
  let evidence = offer owner T.ValidatorEvidence 1 (raised + 100) and transfer = offer owner T.Standard 1 1000 in
  need "table price under the constant refused" (T.ou_cost evidence = z 5000
    && K.Fee_state.threshold (Some block) evidence = Ok (z service)
    && K.Fee_state.due (Some block) evidence = Ok {K.Fee_policy.required = z service; charge = z service});
  need "constant under the table price accepted" (T.ou_cost transfer = z 1000
    && K.Fee_state.due (Some block) transfer = Error "verification fee is insufficient");
  need "pool floor differs from the table" (K.Fee_opening.least_at at evidence = Ok (z service)
    && K.Fee_opening.least_at line evidence = Ok (z 5000) && K.Fee_opening.least_at None evidence = Ok (z 5000));
  let stealth = offer owner T.StealthOp 1 1 and name = "OCTRA_STEALTH_MIN_OU" in
  let prior = Sys.getenv_opt name in
  Fun.protect ~finally:(fun () -> Unix.putenv name (Option.value prior ~default:"")) (fun () ->
    Unix.putenv name "10000000000";
    let min_ou = N.Rest_read_rpc.stealth_floor () in
    need "environment floor not read" (Z.equal min_ou (Z.pow (z 10) 10));
    need "environment floor removed a priced stealth" (N.Tx_view.low_fee_heavy_hashes ?at ~min_ou [stealth] = []
      && N.Tx_view.low_fee_heavy_hashes ~min_ou [stealth] = [T.hash stealth]))

let rows = T.[Standard, raised; ValidatorBond, raised; ValidatorEvidence, service; ValidatorExit, raised;
  ValidatorReady, service; ValidatorSetUpdate, raised; ValidatorWithdraw, raised; ComputeReturn, raised - 100;
  DecryptOp, 1100; EncryptOp, 1300; StealthOp, 2500; ClaimOp, 17; KeySwitch, 19]

let charged graph store (head : H.t) (owner : Cipher_payment.wallet) other =
  let _, block = prices store graph head in
  let ledger = L.create store in
  let overlay = X.make_overlay_backend store ledger (L.Overlay.create ledger) in
  let backend, taken = Fee_pay_case.observed {overlay with X.prices = Some block} in
  let state () = Fee_pay_case.funds backend owner.address in
  let next op_type fee = offer owner op_type (snd (state ()) + 1) fee in
  let paid tx expected =
    let balance, nonce = state () in
    X.pay ~backend tx = Ok (z expected) && taken () = [owner.address, z expected, nonce + 1]
      && state () = (Z.sub balance (z expected), nonce + 1) in
  List.iter (fun (op_type, required) ->
    need ("listed charge differs: " ^ T.op_type_to_string op_type) (paid (next op_type (5 * required)) required)) rows;
  need "work charge differs" (paid (next T.CircleCall 5000) 5000);
  let env = X.{chain_id = A.chain; epoch_id = head.epoch_id + 1; epoch_ts = 60.25; proposer_addr = other;
    validator_addrs = []; validator_pubkeys = []; prev_state_root = head.state_root; ready_state_root_at = None; ready_max_lag = 0} in
  let send = {(next T.Standard (5 * raised)) with to_ = other; amount = z 37} in
  let balance, nonce = state () and held = fst (Fee_pay_case.funds backend other) in
  need "transfer limit charge differs" (run (X.process_standard_tx ~backend ~env send) = Ok (z raised)
    && state () = (Z.sub balance (z (37 + raised)), nonce + 1) && fst (Fee_pay_case.funds backend other) = Z.add held (z 37)
    && taken () = [owner.address, z (37 + raised), nonce + 1])

let sign (owner : Cipher_payment.wallet) (tx : T.t) fee = K.Tx_signature.sign (Network A.chain) {tx with T.ou = z fee} owner.signing

let bonded (owner : Cipher_payment.wallet) (head : H.t) =
  let epoch = string_of_int head.epoch_id and hex = String.make 64 'a' in
  Yojson.Safe.to_string (`Assoc ["consensus_pubkey", `String owner.public; "head_epoch", `String epoch; "state_root", `String hex;
    "chain_id", `String A.chain; "config_hash", `String hex; "catchup_head_epoch", `String epoch])

let thresholds graph store (head : H.t) (owner : Cipher_payment.wallet) =
  let _, block = prices store graph head in
  let before = run (K.Store_irmin.state_hash store) in
  let context = (K.Reward_profile.decode ~chain_id:A.chain (run (K.Store_irmin.get_meta store K.Reward_profile.key) |> Option.get)
    |> ok).context in
  let ledger = L.create store in
  let overlay = X.make_overlay_backend store ledger (L.Overlay.create ledger) in
  let backend = {overlay with X.prices = Some block; rules = Some graph; reward_ready = Some context;
    set_meta = (fun _ _ -> Lwt.return_unit)} in
  let env = X.{chain_id = A.chain; epoch_id = head.epoch_id + 1; epoch_ts = 60.25; proposer_addr = owner.address;
    validator_addrs = []; validator_pubkeys = []; prev_state_root = head.state_root; ready_state_root_at = None; ready_max_lag = 0} in
  let fresh op message fee = sign owner {(offer owner op (snd (Fee_pay_case.funds backend owner.address) + 1) 0) with message} fee in
  let ready = service and compute = raised - 100 and short = "reward ready fee is insufficient" in
  let executor message fee = match run (X.process_validator_ready_tx ~backend ~env (fresh T.ValidatorReady message fee)) with
    | Error (_, why) -> why
    | Ok _ -> "accepted"
    | exception error -> Printexc.to_string error in
  let low = executor (Some "{}") (ready - 1) and why = executor (Some "{}") ready in
  need ("mark under the parent price passed the executor: " ^ low) (low = short);
  need ("mark at the parent price refused: " ^ why) (why <> short);
  let effect fee = match run (X.apply_compute_effect ~backend ~env (fresh T.ComputeReturn None fee)) with
    | Ok (X.Rejected_after_fee {fee; _}) -> "paid " ^ Z.to_string fee
    | Ok (X.Confirmed fee) -> "confirmed " ^ Z.to_string fee
    | Error (_, why) -> why
    | exception error -> Printexc.to_string error in
  need "compute under the parent price ran" (effect (compute - 1) = "compute fee or nonce differs");
  run (K.Store_irmin.begin_epoch_batch store);
  L.begin_journal ledger |> ok;
  let paid = Fun.protect ~finally:(fun () -> K.Store_irmin.abort_epoch_batch store; ignore (L.abort_journal ledger))
    (fun () -> effect compute) in
  need ("compute at the parent price differs: " ^ paid) (paid = "paid " ^ string_of_int compute);
  let epoch = Int64.of_int (head.epoch_id + 1) and nonce = (L.find ledger owner.address).nonce + 1 in
  let enrolled fee = sign owner {(offer owner T.ValidatorReady nonce 0) with message = Some (bonded owner head)} fee in
  let bond = fun ~automatic:_ ~address:_ ~pubkey:_ -> Ok (Some 1L) in
  let opening = N.Reward_pool.Unopened (context, epoch, bond) in
  let pool fee = match N.Reward_pool.pending ~at:(graph, epoch) (Ok (Some opening)) (enrolled fee) with
    | Ok () -> "accepted"
    | Error why -> why in
  need "pool accepted a mark under the row floor" (pool (service - 1) = short);
  need ("pool refused a mark at the row floor: " ^ pool service) (pool service <> short);
  let status fee = N.Ready_sender.classify ~rules:graph N.Ready_sender.reward_only opening (Some (nonce - 1))
    (N.Ready_sender.Enrollment (1L, enrolled fee)) in
  need "saved mark under the row floor kept" (status (service - 1) = Ok N.Ready_actor.Expired);
  need "saved mark at the row floor expired" (status service = Ok N.Ready_actor.Occupied);
  need "threshold checks changed the parent" (run (K.Store_irmin.state_hash store) = before)