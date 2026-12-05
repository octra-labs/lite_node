(* SPDX-License-Identifier: BSD-3-Clause *)
(* Copyright (c) 2023-2026 Octra Labs <dev@octra.org> *)

module R = Reward_cycle
module T = Reward_time
module P = Reward_payout
module S = Store_irmin
module L = Ledger
let unwrap = P.unwrap
let require = P.require
let pool_key = Reward_fee_settle.pool_key
let epoch_key = "reward_epoch"

type result = { issued : Z.t; burned : Z.t; fees : R.fees; amounts : (string * Z.t) list }

let number key raw =
  let raw = match raw with Some raw -> raw | None -> failwith ("missing " ^ key) in
  let value = Z.of_string raw in
  require ("invalid " ^ key) (Z.sign value >= 0 && Z.to_string value = raw);
  value

let escrow_pool ?rules read held =
  let open Lwt.Syntax in
  let* () = if Option.fold ~none:false ~some:Rule_graph.unearned_burn rules then
    let+ saved = read P.held_key in require "unearned fees remain held" (saved = None)
    else Lwt.return_unit in
  let* raw = read pool_key in
  let pool = number pool_key raw in
  let* protected = P.protected_cash read in
  let+ funds = P.cash_entry read P.backing_key in
  require "reward escrow balance differs" (Z.equal held Z.(add protected (add pool funds)));
  pool

let apply_with ?rules ?election authority ~voting_set ~context ~policy ~store ~ledger ~write ~epoch ~epoch_ts ~proposer ~paid =
  let open Lwt.Syntax in
  Lwt.catch (fun () -> Tx_savepoint.run ~ledger ~store (fun () ->
    require "invalid reward epoch" (epoch > 0);
    require "reward epoch clock differs" (R.uses_clock policy context.Reward_ready.clock);
    let* previous = S.get_meta store epoch_key in
    require "reward epoch cursor differs" (previous = Some (string_of_int (epoch - 1)));
    let* raw_time = S.get_meta store Reward_ready.meta_key in
    let waiting = raw_time = Some Reward_ready.awaiting_bonds in
    let* changed = match election with
    | Some receipt ->
      let rules = unwrap (Option.to_result ~none:"reward funding rules missing" rules) in
      require "reward funding context differs" (not waiting &&
        Octra_consensus.C_types.same_voting_set context.validators voting_set);
      let stamp = Octra_consensus.Epoch_time.of_seconds epoch_ts |> unwrap in
      let+ () = Reward_assignment.confirm_elected (S.get_meta store) ~rules ~clock:context.clock ~epoch
        ~stamp ~authority ~voters:voting_set receipt in true
    | None when waiting ->
      let stop = Reward_wait.pinned rules ~chain_id:(T.chain_id context.clock) ~epoch:(epoch - 1)
        |> Option.to_result ~none:"unbonded block differs from stopped voters" |> unwrap in
      let+ current = Reward_wait.term (Option.get rules) stop (S.get_meta store) ~epoch in
      require "unbonded block differs from stopped voters" (Reward_wait.child stop (unwrap current) ~epoch authority voting_set);
      false
    | None ->
      let* changed = Reward_assignment.changes (S.get_meta store) ~clock:context.clock ~epoch:(epoch - 1) ~authority voting_set in
      let+ () = Reward_assignment.note store ~ledger ~write ~clock:context.clock ~epoch ~epoch_ts voting_set in changed in
    let* raw = S.get_meta store P.money_key in
    let basis = Opening_funds.basis rules in
    let origin = Option.map snd basis in
    let* saved = S.get_meta store Opening_funds.origin in
    require "reward epoch issuance origin differs" (saved = origin);
    let before = R.decode ?origin policy (P.present raw) |> unwrap in
    let opening_room = before.remaining in
    let* total = S.get_meta store "total_supply" in
    let* reserve = S.get_meta store "emission_remaining" in
    let reserve = number "emission_remaining" reserve in
    let* registry = S.get_meta store Validator_registry.meta_key in
    let registry = Validator_registry.of_string (P.present registry) |> unwrap in
    let principal_burn = match R.total before with
      | Some prior -> Z.sub prior (number "total_supply" total)
      | None ->
        require "unexpected numerical supply" (total = None);
        match basis with
        | Some (Opening_funds.Fees_and_bonds, _) -> Validator_registry.burned_at registry ~epoch:(Int64.of_int epoch)
        | _ -> Z.zero in
    require "reward principal transition differs"
      (Z.sign principal_burn >= 0 && Z.sub reserve before.remaining = principal_burn);
    let before = R.burn before principal_burn |> unwrap in
    let* retired = S.get_meta store "supply_retired" in
    require "reward epoch requires supply migration" (retired = None || retired = Some "0");
    let* first, target = match before.period with
      | None when waiting ->
        let* () = Reward_origin.check_unopened ~ready:Reward_ready.awaiting_bonds (S.get_meta store) before in
        let stamp = Octra_consensus.Epoch_time.of_seconds epoch_ts |> unwrap in
        require "unbonded block precedes opening" (Z.geq (Z.of_int64 stamp) (T.opening_ms context.clock Z.zero));
        Lwt.return (Z.zero, None)
      | None ->
        let* () = Reward_origin.check_unopened (S.get_meta store) before in
        let stamp = Octra_consensus.Epoch_time.of_seconds epoch_ts |> unwrap in
        require "sealed reward period was not opened" (Z.equal (Z.of_int64 stamp) (T.opening_ms context.clock Z.zero));
        Lwt.return (Z.zero, None)
      | Some _ ->
        let* time = Reward_ready.load_at store ~epoch context raw_time in
        let time = unwrap time in
        let+ raw_votes = S.get_meta store Reward_close.meta_key in
        let votes = Reward_close.load ?authority time raw_votes |> unwrap in
        let target = Reward_close.target ~validators:(T.clock_set time authority) votes in
        Option.iter (fun through -> T.check_epoch time ~through ~epoch_ts |> unwrap) target;
        T.first_open time, Option.bind target (fun through ->
          let close = Some (time, votes, through) in
          if through < T.windows context.clock then close else
          let next = T.next_period time ~through |> unwrap in
          let slot = Z.mul (Z.of_int64 next) (Z.of_int (T.windows context.clock)) in
          let stamp = Octra_consensus.Epoch_time.of_seconds epoch_ts |> unwrap in
          if Z.lt (T.opening_ms context.clock slot) (Z.of_int64 stamp) then close else None) in
    let held = Option.fold ~none:Z.zero ~some:(fun account -> account.Ledger_types.balance)
      (L.find_opt ledger P.escrow) in
    let* pool = escrow_pool ?rules (S.get_meta store) held in
    let* penalty = S.get_meta store ("validator_penalty:" ^ proposer) in
    let excluded = penalty <> None || List.exists (fun item -> item.Validator_registry.offender = proposer)
      (Validator_registry.slashes registry) in
    let money, fees = R.collect before ~excluded paid |> unwrap in
    let* fee_window = if waiting then begin
      require "reward fees require an unopened period without credit" (before.period = None && Z.equal before.credit Z.zero);
      Lwt.return_none
    end else if Z.equal fees.security Z.zero then Lwt.return_none else
      let slot = T.fee_slot context.clock ~epoch_ts |> unwrap in
      if Z.geq slot.index first then Lwt.return_some slot else
      let* funding = match rules, before.period with
        | Some rules, Some period -> Reward_assignment.funded_period (S.get_meta store) ~rules ~clock:context.clock ~epoch period
        | _ -> Lwt.return_none in
      require "fee window already closed" (match funding, before.period with
        | Some row, Some period -> row.first = first && Z.succ slot.index = first
          && period.closed = row.skipped && period.active = 0 && Z.equal before.credit Z.zero
          && Octra_consensus.C_types.same_voting_set row.initial context.validators
        | _ -> false);
      Lwt.return_none in
    let* money, fees = match fee_window with
      | None when Option.fold ~none:false ~some:Rule_graph.unearned_burn rules ->
        let money = R.burn money fees.security |> unwrap in
        Lwt.return (money, {fees with burned = Z.add fees.burned fees.security; security = Z.zero})
      | None when waiting || Z.sign fees.security > 0 ->
        let* prior = P.cash_entry (S.get_meta store) P.held_key in
        let held = R.held_after before ~held:prior fees |> unwrap in
        let+ () = if Z.equal prior held then Lwt.return_unit else write P.held_key (Z.to_string held) in
        money, fees
      | _ -> Lwt.return (money, fees) in
    let book_fees = if Option.is_some fee_window then fees.security else Z.zero in
    let charged = List.fold_left Z.add Z.zero paid in
    let public = L.get_total_supply ledger in
    require "reward epoch public exceeds total" (Z.leq (Z.add public charged) (R.ceiling before));
    let credit address amount = if Z.sign amount > 0 then begin
      if not (L.mem ledger address) then L.add_account ledger address Z.zero |> unwrap;
      L.credit ledger address amount |> unwrap
    end in
    credit proposer fees.proposer;
    credit P.escrow fees.security;
    let* book = Reward_fee_book.load store context.clock pool in
    let* book = match fee_window with None -> Lwt.return book
      | Some slot -> Reward_fee_book.fund write book slot book_fees in
    let collected = Reward_fee_book.balance book in
    require "collected fees differ" (Z.equal collected (Z.add pool book_fees));
    let* () = if Z.equal book_fees Z.zero then Lwt.return_unit else Reward_fee_book.save write context.clock book in
    let* () = Lwt_list.iter_s (fun (key, value) -> write key value)
      ((P.money_key, R.encode money) :: R.counters money @ [pool_key, Z.to_string collected]) in
    let* money, amounts, movement = match target with
      | Some (time, votes, through) ->
        let final = through >= T.windows context.clock in
        let* settled = P.apply_with ?rules authority ~epoch ~epoch_ts ~fee_pool:collected
          ~context ~policy ~store ~ledger ~write ~through ~signatures:votes in
        let money, amounts, movement, carry = unwrap settled in
        let retained = if final || changed then [] else List.filter (fun (vote : T.clock_vote) -> vote.through > through) votes in
        let* () = write Reward_close.meta_key (Reward_close.save retained) in
        let* money = if not final then Lwt.return money else begin
          let id = T.next_period time ~through |> unwrap in
          let slot = Z.mul (Z.of_int64 id) (Z.of_int (T.windows context.clock)) in
          let* _, validators = Reward_assignment.at store ~clock:context.clock ~epoch ~slot in
          let next = R.start_period money ~id ~stake:validators.total_weight |> unwrap in
          let old = Octra_consensus.C_types.weight_index context.validators in
          let members = Octra_consensus.C_types.weight_index validators in
          let module Names = Octra_consensus.C_types.String_map in
          let shares = List.map fst validators.weights in
          let* credits = Lwt_list.map_s (fun address ->
            let* raw = S.get_meta store (P.credit_key address) in
            match raw with
            | None when not (Names.mem address old) ->
              let+ () = write (P.credit_key address) "0" in address, Z.zero
            | _ -> Lwt.return (address, number "reward account credit" raw)) shares in
          let* () = if Octra_consensus.C_types.same_voting_set context.validators validators then Lwt.return_unit else
            let* raw = S.get_meta store P.absent_key in
            let absent = number "absent reward credit" raw in
            let* left = Lwt_list.fold_left_s (fun sum (address, _) ->
              if Names.mem address members then Lwt.return sum else
              let+ raw = S.get_meta store (P.credit_key address) in Z.add sum (number "departing reward credit" raw))
              Z.zero context.validators.weights in
            let joined = List.fold_left (fun sum (address, credit) ->
              if Names.mem address old then sum else Z.add sum credit) Z.zero credits in
            require "returning reward credit exceeds absent claims" (Z.leq joined absent);
            let* () = write P.absent_key (Z.to_string Z.(add (sub absent joined) left)) in
            write Reward_profile.key (Reward_profile.encode {context = {context with validators}; policy}) in
          let shares = Reward_share.start ~carry next ~validators ~credits |> unwrap in
          let time = T.create context.clock ~period:id ~first:0
            ~opening:(Option.get next.period).opening ~validators |> unwrap in
          let* () = Lwt_list.iter_s (fun (key, value) -> write key value) [
            P.money_key, R.encode next; P.shares_key, Reward_share.encode shares;
            Reward_ready.meta_key, T.encode time;
          ] in
          Lwt.return next
        end in
        Lwt.return (money, amounts, movement)
      | _ ->
        let+ () = if changed then write Reward_close.meta_key (Reward_close.save []) else Lwt.return_unit in
        money, [], P.{minted = Z.zero; burned = Z.zero} in
    let issued = movement.minted in
    let burned = Z.add principal_burn (Z.add fees.burned movement.burned) in
    let room = R.issue_room ~prior:opening_room ~burned ~issued |> unwrap in
    require "reward issuance differs from reserve" (Z.equal room money.remaining);
    let amounts = if Z.equal fees.proposer Z.zero then amounts else
      let previous = Option.value ~default:Z.zero (List.assoc_opt proposer amounts) in
      List.sort (fun (a, _) (b, _) -> String.compare a b)
        ((proposer, Z.add previous fees.proposer) :: List.remove_assoc proposer amounts) in
    require "reward epoch changed private supply"
      (Z.sub (R.ceiling money) (L.get_total_supply ledger) = Z.sub (R.ceiling before) (Z.add public charged));
    let* () = write epoch_key (string_of_int epoch) in
    Lwt.return_ok {issued; burned; fees; amounts})) (function
    | Failure reason | Invalid_argument reason -> Lwt.return_error reason
    | error -> Lwt.fail error)

let apply = apply_with None