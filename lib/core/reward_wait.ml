(* SPDX-License-Identifier: BSD-3-Clause *)
(* Copyright (c) 2023-2026 Octra Labs <dev@octra.org> *)

let time_key = "reward_time"
let marker = "[\"reward_awaiting_bonds\"]"
let profile_key = "reward_profile"

let book ~stopped ~epoch ~balance raw =
  let module V = Validator_registry in
  if epoch < stopped then Lwt.return_error "waiting registry precedes opening"
  else if raw = V.to_string V.empty then Lwt.return_ok V.empty
  else if epoch = stopped then Lwt.return_error "waiting registry is not empty at opening"
  else match V.of_string raw with
    | Error why -> Lwt.return_error why
    | Ok book ->
      let first = Int64.of_int stopped and last = Int64.of_int epoch in
      let within h = first < h && h <= last in
      let rows = V.entries book in
      if raw <> V.to_string book then Lwt.return_error "waiting registry encoding differs"
      else if not (List.for_all (fun (row : Validator_entry.entry) ->
        within row.bonded_epoch && Option.fold ~none:true ~some:within row.ready_epoch &&
        Option.fold ~none:true ~some:within row.exit_epoch) rows &&
        List.for_all (fun (row : V.slash_record) -> within row.applied_epoch) (V.slashes book))
      then Lwt.return_error "waiting registry height differs"
      else
        let total = List.fold_left (fun sum (row : Validator_entry.entry) -> Z.add sum row.bond) Z.zero rows in
        let open Lwt.Syntax in
        let+ held = balance V.escrow_address in
        if Z.geq held total then Ok book else Error "waiting bond escrow is below registry"

let registry ~stopped ~epoch ~balance raw =
  Lwt.map (Result.map (fun _ -> ())) (book ~stopped ~epoch ~balance raw)

let pinned rules ~chain_id ~epoch =
  Option.bind rules (fun graph ->
    if Rule_graph.chain_id graph <> chain_id || Option.is_none (Rule_graph.bonded_plan graph) then None else
    Option.bind (Rule_graph.stopped_parent graph) (fun stop ->
      if epoch < stop.head.epoch_id then None else Some stop))

type term = { since : int64; members : Octra_consensus.C_types.validator_set;
  previous : Octra_consensus.C_types.validator_set option }

let follows_evictions rules = match Opening_funds.basis (Some rules) with
  | Some (Fees_and_bonds, _) -> true
  | _ -> false

let term rules (stop : Rule_graph.stopped) find ~epoch =
  let module U = Validator_set_update in
  let module C = Octra_consensus.C_types in
  let first = Rule_graph.successor_height stop in
  let opening = {since = first; members = stop.voters; previous = None} in
  if not (follows_evictions rules) then Lwt.return_ok opening else
  let open Lwt.Syntax in
  let* saved = find U.active_meta_key in
  let checked = match saved with
  | None -> Ok (opening, [])
  | Some raw ->
    let ( let* ) = Result.bind in
    let* update = U.of_string raw in
    let* row = Option.to_result ~none:"waiting membership is not an eviction" update.eviction in
    let* policy = Option.to_result ~none:"waiting membership has no voting policy" (Rule_graph.table_quorum rules) in
    let* () = U.check_set_at ~policy ~chain_id:(Rule_graph.chain_id rules) ~epoch_id:update.activate_epoch update in
    let original = List.fold_left (fun map (v, w) -> C.String_map.add v.C.address (v.pubkey, w) map)
      C.String_map.empty (C.weights_of_set stop.voters) in
    if row.epoch < first || update.activate_epoch > Int64.of_int epoch ||
      (row.epoch = first && not (C.same_voting_set row.source stop.voters)) ||
      not (List.for_all (fun (v, w) -> C.String_map.find_opt v.C.address original = Some (v.pubkey, w))
        (C.weights_of_set row.source))
    then Error "waiting eviction differs from the opening roster" else
    let* members = U.validator_set update in
    let present = C.weight_index members in
    let removed = C.String_map.fold (fun address _ ids ->
      if C.String_map.mem address present then ids else address :: ids) original [] in
    Ok ({since = update.activate_epoch; members; previous = Some row.source}, removed) in
  let open Lwt_result.Syntax in
  let* term, removed = Lwt.return checked in
  let* marked = Lwt_result.ok (Lwt_list.for_all_s (fun address ->
    let open Lwt.Syntax in
    let+ raw = find ("validator_penalty:" ^ address) in
    Option.fold ~none:false ~some:(fun raw -> match Base64.decode raw with
      | Ok id -> String.length id = 32 && Base64.encode_exn id = raw
      | Error _ -> false) raw) removed) in
  Lwt.return (if marked then Ok term else Error "waiting eviction lacks a recorded penalty")

let matches term authority = Option.fold ~none:false ~some:(fun active ->
  fst (Reward_time.closing_term active) = term.since &&
  Octra_consensus.C_types.same_voting_set (Reward_time.closing_members active) term.members) authority

let child (stop : Rule_graph.stopped) term ~epoch authority members =
  let module C = Octra_consensus.C_types in
  let first = Rule_graph.successor_height stop and at = Int64.of_int epoch in
  C.same_voting_set term.members members &&
  if at = first then term.previous = None && Option.is_none authority
  else if at <= first then false else
  match term.previous with
  | Some source when at = term.since -> Option.fold ~none:false ~some:(fun active ->
    let since, _ = Reward_time.closing_term active in
    since >= first && since < at && C.same_voting_set source (Reward_time.closing_members active)) authority
  | _ -> matches term authority

let backed ~source (v : Octra_consensus.C_types.validator_info) weight (row : Validator_entry.entry) =
  row.address = v.address && row.pubkey = v.pubkey && row.bonded_epoch <= source && Z.geq row.bond weight
  && Option.fold ~none:false ~some:(fun at -> at <= source) row.ready_epoch
  && Option.fold ~none:true ~some:(fun at -> at > source) row.exit_epoch

let bond_member opening (tx : Transaction.t) (payload : Validator_registry.bond_payload) =
  match Octra_consensus.C_types.pubkey_of_addr opening tx.from with
  | Some key when tx.public_key = Some payload.consensus_pubkey_b64
    && Base64.encode_exn key = payload.consensus_pubkey_b64 -> Ok ()
  | _ -> Error "validator bond requires an opening member"

let covers (opening : Octra_consensus.C_types.validator_set) weight =
  Z.geq weight (Octra_consensus.C_measure.quota opening.total_weight)

let first_roster ~opening elected =
  let module C = Octra_consensus.C_types in
  let ( let* ) = Result.bind in
  let checked set = Result.map_error C.set_error_message (C.validate_validator_set_shape set) in
  let* opening = checked opening in
  let* elected = checked elected in
  let roster = List.fold_left (fun index (v, weight) ->
    C.String_map.add v.C.address (v.pubkey, weight) index) C.String_map.empty (C.weights_of_set opening) in
  let rec sum represented ratio = function
    | [] when not (covers opening represented) -> Error "first election lacks opening quorum"
    | [] -> Ok elected.C.total_weight
    | (v, weight) :: rest ->
      match C.String_map.find_opt v.C.address roster with
      | Some (key, original) when key = v.pubkey ->
        if Option.fold ~none:false ~some:(fun (prior, funded) ->
          not (Z.equal (Z.mul prior weight) (Z.mul original funded))) ratio
        then Error "first election changes voting proportions"
        else
          let anchor = match ratio with None -> Some (original, weight) | some -> some in
          sum (Z.add represented original) anchor rest
      | _ -> Error "first election member differs" in
  sum Z.zero None (C.weights_of_set elected)

let first_funded ~opening ~source ~registry elected =
  let module C = Octra_consensus.C_types in
  let rows = List.fold_left (fun index (row : Validator_entry.entry) ->
    C.String_map.add row.address row index) C.String_map.empty (Validator_registry.entries registry) in
  Result.bind (first_roster ~opening elected) (fun stake ->
    if List.for_all (fun (v, weight) -> Option.fold ~none:false ~some:(backed ~source v weight)
      (C.String_map.find_opt v.C.address rows)) (C.weights_of_set elected)
    then Ok stake else Error "first election lacks ready backing")

let allot opening members =
  let module C = Octra_consensus.C_types in
  let module V = Validator_entry in
  let names = List.fold_left (fun map (v, w) -> C.String_map.add v.C.address (v.pubkey, w) map)
    C.String_map.empty (C.weights_of_set opening) in
  let rec collect remaining represented divisor rows = function
    | [] when Z.sign divisor > 0 && covers opening represented -> Some (divisor, List.rev rows)
    | [] -> None
    | (v : V.member) :: rest ->
      match C.String_map.find_opt v.address remaining with
      | Some (key, w) when key = v.pubkey && Z.sign w > 0 && Z.sign v.weight > 0 ->
        collect (C.String_map.remove v.address remaining) (Z.add represented w) (Z.gcd divisor w) ((v, w) :: rows) rest
      | _ -> None in
  let ( let* ) = Option.bind in
  let* divisor, rows = collect names Z.zero Z.zero [] members in
  let units = List.map (fun (v, w) -> v, Z.divexact w divisor) rows in
  let scale = List.fold_left (fun least ((v : V.member), unit) ->
    let n = Z.div v.weight unit in Some (Option.fold ~none:n ~some:(Z.min n) least)) None units in
  let* factor = scale in
  if Z.sign factor <= 0 then None else
    Some (List.map (fun ((v : V.member), unit) -> {v with weight = Z.mul factor unit}) units)