(* SPDX-License-Identifier: BSD-3-Clause *)
(* Copyright (c) 2023-2026 Octra Labs <dev@octra.org> *)

module R = Reward_cycle
module T = Reward_time
module P = Reward_profile
open Lwt.Syntax

let money ?rules ~read ~epoch policy =
  let open Lwt_result.Syntax in
  let required name =
    let* value = Lwt_result.ok (read name) in
    Lwt.return (Option.to_result ~none:("restart missing " ^ name) value) in
  let expect name value =
    let* actual = required name in
    if actual = value then Lwt.return_ok () else Lwt.return_error ("restart value differs: " ^ name) in
  let* bytes = required Reward_payout.money_key in
  let origin = Opening_funds.assigned rules in
  let* saved = Lwt_result.ok (read Opening_funds.origin) in
  if saved <> origin then Lwt.return_error "restart issuance origin differs" else
  let* state = Lwt.return (R.decode ?origin policy bytes) in
  if R.encode state <> bytes then Lwt.return_error "restart reward encoding differs" else
  let* total = Lwt_result.ok (read "total_supply") in
  if total <> Option.map Z.to_string (R.total state) then Lwt.return_error "restart value differs: total_supply" else
  let* () = expect "emission_remaining" (Z.to_string state.remaining) in
  let* () = expect Reward_epoch.epoch_key (string_of_int epoch) in
  let* retired = Lwt_result.ok (read "supply_retired") in
  if retired = None || retired = Some "0" then Lwt.return_ok state
  else Lwt.return_error "restart reward requires supply migration"

let check rules ~read ~balance ~epoch ~stamp =
  let chain_id = Rule_graph.chain_id rules in
  let get = Reward_payout.unwrap and require = Reward_payout.require in
  Lwt.catch (fun () ->
    let* outputs = Reward_origin.check_outputs ~epoch read rules in
    let () = get outputs in
    if not (get (P.active (Some rules) ~chain_id ~epoch)) then Lwt.return_ok () else
    let source = Option.to_result ~none:"opening reward profile missing" (Rule_graph.opening_profile rules) |> get in
    let opening = P.decode ~chain_id source |> get in
    let required name =
      let+ value = read name in Option.to_result ~none:("restart missing " ^ name) value |> get in
    let* raw = required P.key in
    let terms = P.decode ~chain_id raw |> get in
    let clock = terms.context.clock in
    require "restart reward terms differ" (T.identity clock = T.identity opening.context.clock
      && R.policy_id terms.policy = R.policy_id opening.policy);
    let* saved = money ~rules ~read ~epoch terms.policy in
    let money = get saved in
    let* held = balance Reward_payout.escrow in
    let* _ = Reward_epoch.escrow_pool ~rules read held in
    let* () = match money.period with
      | None ->
        let ms = get (Octra_consensus.Epoch_time.of_seconds stamp) in
        let* time = read Reward_ready.meta_key in
        if time = Some Reward_ready.awaiting_bonds then begin
          require "unbonded block precedes opening" (Z.geq (Z.of_int64 ms) (T.opening_ms clock Z.zero));
          let* () = Reward_origin.check_waiting `Successor rules read ~balance ~epoch terms in
          let stop = Option.to_result ~none:"restart waiting membership has no opening" (Rule_graph.stopped_parent rules) |> get in
          let+ current = Reward_wait.term rules stop read ~epoch in ignore (get current)
        end else begin
          require "restart unopened reward differs" (raw = source && Z.equal (Z.of_int64 ms) (T.opening_ms clock Z.zero));
          let* _ = Reward_assignment.origin_members read ~clock ~epoch in
          Reward_origin.check_unopened read money
        end
      | Some period ->
        let start = Z.mul (Z.of_int64 period.id) (Z.of_int (T.windows clock)) in
        let stamp = get (Octra_consensus.Epoch_time.of_seconds stamp) in
        let* members = Reward_assignment.committed read ~clock ~epoch ~stamp in
        let* funding = Reward_assignment.funded_period read ~rules ~clock ~epoch period in
        let* set = match funding with
          | Some row -> Lwt.return row.initial
          | None -> members start in
        require "restart reward members differ" (Z.equal set.total_weight period.stake
          && Octra_consensus.C_types.same_voting_set terms.context.validators set);
        let lookup slot = Lwt.map Result.ok (members slot) in
        let* saved = read Reward_ready.meta_key in
        let+ time = Reward_ready.load_using ~lookup terms.context saved in
        require "restart reward cursor differs" (T.matches_period (get time) ~id:period.id
          ~closed:period.closed ~opening:period.opening) in
    Fee_state.check_saved rules ~read ~epoch ~stamp) (function
    | Failure reason | Invalid_argument reason -> Lwt.return_error reason
    | exn -> Lwt.fail exn)