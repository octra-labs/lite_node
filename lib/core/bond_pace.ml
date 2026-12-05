(* SPDX-License-Identifier: BSD-3-Clause *)
(* Copyright (c) 2023-2026 Octra Labs <dev@octra.org> *)

module C = Octra_consensus.C_types
module U = Validator_set_update

let ( let* ) = Result.bind

let portion prior target =
  let known = List.fold_left (fun rows (v, w) -> C.String_map.add v.C.address (v.pubkey, w) rows)
    C.String_map.empty (C.weights_of_set prior) in
  let rows = C.weights_of_set target |> List.map (fun (v, limit) ->
    let was = match C.String_map.find_opt v.C.address known with
      | Some (key, weight) when key = v.pubkey -> Z.min weight limit
      | _ -> Z.zero in
    v, was, limit) in
  let shared = List.fold_left (fun n (_, w, _) -> Z.add n w) Z.zero rows in
  if Z.lt shared prior.total_weight then List.map (fun (v, w, _) -> v, w) rows
  else
    let budget = Z.(div (pred shared) (of_int 2)) in
    let cap = Z.(div (pred (shared + budget)) (of_int 3)) in
    let rooms = List.map (fun (v, w, limit) -> v, w, Z.(max zero (min limit cap - w))) rows in
    let total = List.fold_left (fun n (_, _, room) -> Z.add n room) Z.zero rooms in
    if Z.equal total Z.zero then []
    else
      let amount = Z.min total budget in
      List.fold_left_map (fun (used, assigned) (v, w, room) ->
        let used = Z.add used room in
        let next = Z.(div (used * amount) total) in
        (used, next), (v, Z.(w + next - assigned))) (Z.zero, Z.zero) rooms |> snd

let schedule ~rules ~first ~current (update : U.t) =
  match rules with
  | Some rules when not first && Rule_graph.paced_bonds rules ~epoch:update.activate_epoch ->
    let* prior = current () in
    let* target = U.validator_set update in
    let policy = Rule_graph.table_quorum rules and chain_id = Rule_graph.chain_id rules in
    let choose set = C.pending_set_for_epoch ?policy ~chain_id ~epoch_id:update.activate_epoch
      ~active:(Some prior) set |> Result.map_error C.set_error_message in
    let* choice = choose target in
    (match choice with
     | C.Pending_set _ -> Ok (Some update)
     | C.Active_set prior ->
       match C.validate_validator_set_for_epoch ?policy ~chain_id ~epoch_id:update.activate_epoch target with
       | Error C.Seat_cap -> Ok None
       | Error e -> Error (C.set_error_message e)
       | Ok target ->
         let rows = portion prior target |> List.filter (fun (_, w) -> Z.sign w > 0) in
         if rows = [] then Ok None
         else
           let* next = C.make_weighted_validator_set rows in
           let* choice = choose next in
           match choice, update.source_epoch with
           | C.Pending_set set, Some source_epoch when not (C.same_voting_set prior set) ->
             C.weights_of_set set |> List.map (fun (v, weight) ->
               Validator_entry.{address = v.C.address; pubkey = v.pubkey; weight})
             |> U.make_weighted ~source_epoch ~activate_epoch:update.activate_epoch |> Result.map Option.some
           | _, None -> Error "paced bond snapshot requires a source epoch"
           | _ -> Ok None)
  | _ -> Ok (Some update)