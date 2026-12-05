(* SPDX-License-Identifier: BSD-3-Clause *)
(* Copyright (c) 2023-2026 Octra Labs <dev@octra.org> *)

module R = Reward_cycle
module T = Reward_time
module P = Reward_share
module S = Store_irmin
module L = Ledger
module V = Validator_registry
module Payees = Map.Make (String)
module C = Octra_consensus.C_types

type movement = { minted : Z.t; burned : Z.t }

let money_key = "reward_cycle"
let shares_key = "reward_shares"
let burn_key = "reward_burn_credit"
let credit_key = P.credit_key
let absent_key = "reward_absent_credit"
let escrow = "octra:reward:escrow" |> Digestif.SHA256.digest_string
  |> Digestif.SHA256.to_raw_string |> Base64.encode_exn |> Crypto.Address.address_from_pubkey
let surplus_key = "reward_escrow_deposits"
let backing_key = "reward_settled_funds"
let held_key = "reward_held_fees"
let cash_entry read key =
  let open Lwt.Syntax in
  let+ raw = read key in
  Option.fold ~none:Z.zero ~some:Reward_fee_book.number raw

let protected_cash read =
  let open Lwt.Syntax in
  let* deposits = cash_entry read surplus_key in
  let+ held = cash_entry read held_key in
  Z.add deposits held

let require reason = function true -> () | false -> failwith reason
let unwrap = function Ok value -> value | Error reason -> failwith reason
let present = function Some raw -> raw | None -> failwith "reward payout metadata is missing"

let with_deposit ?checkpoint ~timed ~store ~ledger apply =
  let open Lwt.Syntax in
  let commit () =
    let* result = apply () in
    match result with
    | Error _ -> Lwt.return result
    | Ok _ ->
      let received = L.balance_change ledger escrow |> unwrap in
      require "reward deposits decreased during transaction" (Z.sign received >= 0);
      if Z.equal received Z.zero then Lwt.return result else
      let* prior = cash_entry (S.get_meta store) surplus_key in
      let+ () = S.set_meta store surplus_key (Z.to_string (Z.add prior received)) in
      result in
  Tx_savepoint.run ?checkpoint ~ledger ~store (if timed then commit else apply)

let work_history ?rules store (context : Reward_ready.context) epoch (period : R.period) through =
  let open Lwt.Syntax in
  let windows = T.windows context.clock in
  let first = Z.mul (Z.of_int64 period.id) (Z.of_int windows) in
  let finish = min windows through in
  require "reward close cursor differs" (period.closed < finish);
  let stop = Z.add first (Z.of_int finish) in
  let* funding = match rules with None -> Lwt.return_none | Some rules ->
    Reward_assignment.funded_period (S.get_meta store) ~rules ~clock:context.clock ~epoch period in
  let skip, start, original = match funding with
    | Some row -> row.skipped, row.first, Some row.initial
    | None -> 0, first, None in
  let+ history = Reward_assignment.finalized store ~clock:context.clock ~epoch ~start ~stop in
  let opening = match original, history with
    | Some set, _ | None, (_, set) :: _ -> set
    | None, [] -> failwith "reward closing history is incomplete" in
  require "reward closing set differs" (C.same_voting_set opening context.validators);
  let last, before, work = List.fold_left (fun (left, before, work) (edge, set) ->
    let right = Z.to_int (Z.sub edge first) in
    let before = if left < period.closed then (min right period.closed, set) :: before else before in
    let work = if right > period.closed then (right, set) :: work else work in
    right, before, work) (skip, [], []) history in
  require "reward closing history is incomplete" (last = finish);
  skip, List.rev before, List.rev work

let apply_with ?rules authority ~epoch ~epoch_ts ~fee_pool ~context ~policy ~store ~ledger ~write ~through ~signatures =
  let open Lwt.Syntax in
  Lwt.catch (fun () -> Tx_savepoint.run ~ledger ~store (fun () ->
    let* raw_money = S.get_meta store money_key in
    let origin = Opening_funds.assigned rules in
    let* saved = S.get_meta store Opening_funds.origin in
    require "reward payout issuance origin differs" (saved = origin);
    let money = R.decode ?origin policy (present raw_money) |> unwrap in
    let* raw_time = S.get_meta store Reward_ready.meta_key in
    let* time = Reward_ready.load_at store ~epoch context raw_time in
    let time = unwrap time in
    let period = match money.period with Some period -> period | None -> failwith "reward share period is missing" in
    let* skip, history, work = work_history ?rules store context epoch period through in
    let* raw_shares = S.get_meta store shares_key in
    let* shares = P.restore ~skip ~read:(S.get_meta store) money ~validators:context.validators ~history (present raw_shares) in
    let shares = unwrap shares in
    let* total = S.get_meta store "total_supply" in
    let* reserve = S.get_meta store "emission_remaining" in
    let* retired = S.get_meta store "supply_retired" in
    require "reward payout supply differs"
      (total = Option.map Z.to_string (R.total money) && reserve = Some (Z.to_string money.remaining));
    require "reward payout requires supply migration" (retired = None || retired = Some "0");
    let* raw_burn = S.get_meta store burn_key in
    let burn_credit = Z.of_string (present raw_burn) in
    let scale = P.precision policy in
    require "invalid reward burn credit"
      (Z.sign burn_credit >= 0 && Z.lt burn_credit scale && Some (Z.to_string burn_credit) = raw_burn);
    let credits = P.credits shares in
    let accounts = Payees.of_seq (List.to_seq credits) in
    let arrivals = List.fold_left (fun names (_, (set : C.validator_set)) ->
      List.fold_left (fun names (address, _) ->
        if Payees.mem address accounts then names else Payees.add address () names) names set.weights)
      Payees.empty work in
    let* joining = Lwt_list.map_s (fun (address, ()) ->
      let+ saved = S.get_meta store (credit_key address) in
      address, Option.fold ~none:Z.zero ~some:Reward_fee_book.number saved) (Payees.bindings arrivals) in
    let* registry = S.get_meta store V.meta_key in
    let registry = V.of_string (present registry) |> unwrap in
    let records = List.fold_left (fun map row ->
      Payees.update row.V.offender (fun rows -> Some (row :: Option.value ~default:[] rows)) map)
      Payees.empty (V.slashes registry) in
    let stamp = Octra_consensus.Epoch_time.of_seconds epoch_ts |> unwrap in
    let read_cut map (address, _) =
      let records = Option.value ~default:[] (Payees.find_opt address records) in
      let* record = Reward_cut.history ~read:(S.get_meta store) ~address ~records in
      match unwrap record with
      | None -> Lwt.return map
      | Some cut ->
        require "reward penalty time differs" (cut.stamp <= stamp && (cut.epoch < Int64.of_int epoch
          || cut.epoch = Int64.of_int epoch && cut.stamp = stamp));
        Lwt.return (Payees.add address cut.stamp map) in
    let* cuts = Lwt_list.fold_left_s read_cut Payees.empty credits in
    let* cuts = Lwt_list.fold_left_s read_cut cuts joining in
    let bonded = List.fold_left (fun sum entry -> Z.add sum entry.Validator_entry.bond)
      Z.zero (V.entries registry) in
    let balance address = Option.fold ~none:Z.zero ~some:(fun account -> account.Ledger_types.balance)
      (L.find_opt ledger address) in
    require "reward payout bond escrow differs" (Z.geq (balance V.escrow_address) bonded);
    let time, progress = T.close_clocks ?authority ~work ~cut:(fun address -> Payees.find_opt address cuts)
      time ~through ~reward_hash:(R.commitment money) signatures |> unwrap in
    let edge = Z.add progress.first_slot (Z.of_int progress.through) in
    let stop = Z.add progress.first_slot (Z.of_int progress.horizon) in
    let* spans = if Z.equal edge stop then Lwt.return [] else
      Reward_assignment.spans store ~clock:context.clock ~epoch ~start:edge ~stop in
    let opening = C.weight_index context.validators in
    let outside sum (address, credit) =
      if C.String_map.mem address opening then sum else Z.add sum credit in
    let prior = List.fold_left outside (List.fold_left outside Z.zero joining) credits in
    let shares, payment = P.advance ~joining ~spans shares ~money ~progress |> unwrap in
    let payees = List.map fst payment.amounts in
    let* protected = protected_cash (S.get_meta store) in
    let* fees, loss, held = Reward_fee_settle.transfer ~payees ~clock:context.clock ~progress ~spans
      ~store ~write ~pool:fee_pool ~held:(Z.sub (balance escrow) protected) in
    let fees = Payees.of_seq (List.to_seq fees) in
    let amounts = List.map (fun (address, amount) -> address, Z.add amount (Payees.find address fees)) payment.amounts in
    let next, issue = R.settle money ~progress ~paid:[] ~burned:Z.zero |> unwrap in
    let amounts = List.filter (fun (address, amount) ->
      not (Payees.mem address cuts) || Z.sign amount > 0) amounts in
    let burn, burn_credit = Z.ediv_rem (Z.add burn_credit payment.loss) scale in
    let burn = Z.add loss burn in
    let next = R.burn next burn |> unwrap in
    let public = L.get_total_supply ledger in
    require "reward payout public exceeds total" (Z.leq public (R.ceiling money));
    if not (L.mem ledger escrow) then L.add_account ledger escrow Z.zero |> unwrap;
    L.credit ledger escrow issue.issued |> unwrap;
    let payout = List.fold_left (fun sum (_, amount) -> Z.add sum amount) Z.zero amounts in
    L.debit_amount_only ledger escrow (Z.add payout burn) |> unwrap;
    require "reward fee escrow spent" (Z.leq (Z.add held protected) (balance escrow));
    let* absent = S.get_meta store absent_key in
    let absent = Reward_fee_book.number (present absent) in
    require "returning reward credit exceeds absent claims" (Z.leq prior absent);
    let other = Z.sub absent prior in
    let liability = Z.(add other (add payment.liability burn_credit)) in
    let pending = Z.mul next.credit (P.factor (R.windows policy)) in
    let cash, fraction = Z.ediv_rem (Z.sub liability pending) scale in
    require "issuance credit differs from escrow" (Z.sign cash >= 0 && Z.equal fraction Z.zero
      && Z.equal (balance escrow) Z.(add protected (add held cash)));
    let* raw_pool = S.get_meta store Reward_fee_settle.pool_key in
    let pool = Reward_fee_book.number (present raw_pool) in
    let funds = Z.sub (Z.add held cash) pool in
    let* prior_funds = cash_entry (S.get_meta store) backing_key in
    let* () = if Z.equal prior_funds funds then Lwt.return_unit else write backing_key (Z.to_string funds) in
    List.iter (fun (address, amount) ->
      if Z.sign amount > 0 then begin
        if not (L.mem ledger address) then L.add_account ledger address Z.zero |> unwrap;
        L.credit ledger address amount |> unwrap
      end) amounts;
    require "reward payout changed private supply"
      (Z.sub (R.ceiling next) (L.get_total_supply ledger) = Z.sub (R.ceiling money) public);
    let* () = Lwt_list.iter_s (fun (address, credit) ->
      write (credit_key address) (Z.to_string credit)) payment.credits in
    let remaining = List.fold_left outside other payment.credits in
    let* () = if Z.equal remaining absent then Lwt.return_unit else write absent_key (Z.to_string remaining) in
    let* encoded = P.persist ~write shares in
    let* () = Lwt_list.iter_s (fun (key, value) -> write key value) ([
      money_key, R.encode next; Reward_ready.meta_key, T.encode time;
      shares_key, encoded; burn_key, Z.to_string burn_credit;
    ] @ R.counters next) in
    Lwt.return_ok (next, amounts, {minted = issue.issued; burned = burn}, payment.carry))) (function
      | Failure reason | Invalid_argument reason -> Lwt.return_error reason
      | error -> Lwt.fail error)

let apply_clock = apply_with None