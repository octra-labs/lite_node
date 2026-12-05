(* SPDX-License-Identifier: BSD-3-Clause *)
(* Copyright (c) 2023-2026 Octra Labs <dev@octra.org> *)

type source = {
  rules : Octra_core.Rule_graph.t option;
  getenv : string -> string option;
  chain_id : string;
  current_height : unit -> int64;
  active_raw : unit -> string option;
  pending_raw : unit -> string option;
  relief : int64 -> (Octra_consensus.C_relief.mark option, string) result;
}

let entries source name =
  match source.getenv name with
  | Some raw when String.length raw > 3 ->
    raw
    |> String.split_on_char ','
    |> List.map String.trim
    |> List.filter (fun value -> String.length value > 3)
  | _ ->
    []

let activation_epoch source =
  let parse name =
    match source.getenv name with
    | Some raw ->
      begin
        try Some (Int64.of_string raw)
        with _ -> None
      end
    | None ->
      None
  in
  match parse "OCTRA_VALIDATORS_ACTIVATE_EPOCH" with
  | Some _ as value -> value
  | None -> parse "OCTRA_VALIDATORS_NEXT_EPOCH"

let config ?opening ?policy ?eviction_source source ~epoch =
  let ( let* ) = Result.bind in
  let current_height = source.current_height () in
  let active_raw = source.active_raw () in
  let* opening = match opening, source.rules with
    | Some _, Some rules when Octra_core.Rule_graph.has_table rules
        && not (Octra_core.Rule_graph.table_started rules ~epoch) ->
      let module U = Octra_core.Validator_set_update in
      (match active_raw with
       | None -> Error "opening validator set precedes its assignment"
       | Some raw ->
         let* update = U.of_string raw in
         if update.activate_epoch > epoch then Error "historical validator set is missing"
         else Result.map Option.some (U.validator_set update))
    | _ -> Ok opening in
  let pending_raw = source.pending_raw () in
  let chain_pending_entries = Validator_config.pending_entries_of_raw pending_raw in
  let base = match opening with
    | Some set -> Validator_config.from_opening ~policy ~chain_id:source.chain_id ~current_height ~chain_pending_entries set
    | None -> Validator_config.build_full ~policy ~runtime_profile_hash:None ~chain_id:source.chain_id
      ~consensus_mode:true ~current_height ~current_entries:(entries source "OCTRA_VALIDATORS")
      ~next_entries:(entries source "OCTRA_VALIDATORS_NEXT") ~chain_pending_entries
      ~next_activation_epoch:(activation_epoch source) ~program_trust_hash:None
  in
  match base.Validator_config.identity_errors with
  | error :: _ ->
    Error error
  | [] ->
    Validator_config.bind_persistent_updates ?policy
      ?eviction_source
      ~chain_id:source.chain_id
      ~consensus_mode:true
      ~current_height
      ~active_raw
      ~pending_raw
      base

let select ?eviction_source (config : Validator_config.t) ~epoch =
  match config.scheduled_driver_config with
  | Some scheduled when Int64.compare epoch scheduled.activate_epoch >= 0 ->
    Ok scheduled.validator_set
  | Some {eviction = Some eviction; _} when epoch = eviction.epoch ->
    (match eviction_source with
     | None -> Ok config.stake_vs
     | Some resolve ->
       let ( let* ) = Result.bind in
       let* source = resolve epoch in
       let* source = Octra_consensus.C_types.validate_validator_set_shape source
         |> Result.map_error Octra_consensus.C_types.set_error_message in
       if Octra_consensus.C_types.same_voting_set source eviction.source then Ok source
       else Error "validator eviction source differs from trusted voting set")
  | _ ->
    if config.active_vs.Octra_consensus.C_types.n = 0 then
      Error "trusted validator set is empty"
    else Ok config.stake_vs

let stake_set ?opening ?eviction_source source ~epoch =
  let ( let* ) = Result.bind in
  let* policy = Octra_core.Rule_graph.quorum_at ?rules:source.rules ~chain_id:source.chain_id epoch in
  let* config = config ?opening ?policy ?eviction_source source ~epoch in
  select ?eviction_source config ~epoch

let expected_set ?opening ?eviction_source ?round source ~epoch =
  let ( let* ) = Result.bind in
  let* policy = Octra_core.Rule_graph.quorum_at ?rules:source.rules ~chain_id:source.chain_id epoch in
  let* config = config ?opening ?policy ?eviction_source source ~epoch in
  let* stake = select ?eviction_source config ~epoch in
  let effective epoch set =
    Octra_consensus.C_types.structural_validator_set_for_epoch ?policy
      ~chain_id:source.chain_id ~epoch_id:epoch set
    |> Result.map_error Octra_consensus.C_types.set_error_message in
  let* current = effective epoch stake in
  match config.scheduled_driver_config with
  | Some {eviction = Some eviction; _} when epoch = eviction.epoch -> Ok current
  | Some plan when plan.eviction = None && Int64.compare epoch plan.activate_epoch < 0 ->
    let* mark = source.relief epoch in
    (match mark with
     | None -> Ok current
     | Some mark when Octra_consensus.C_quorum_policy.seatless
         (Option.value policy ~default:(Octra_consensus.C_quorum_policy.for_chain source.chain_id)) (source.current_height ())
         && Option.fold ~none:false ~some:(fun update ->
           mark.height < update.Octra_core.Validator_set_update.activate_epoch) config.active_update ->
       Ok current
     | Some mark when Int64.compare epoch mark.activate_epoch >= 0 -> Ok current
     | Some mark ->
       let* origin = match config.active_update with
         | Some update when update.Octra_core.Validator_set_update.activate_epoch <= mark.height ->
           Validator_config.checked_update_set ?policy ~chain_id:source.chain_id ~epoch:mark.height update
         | _ -> Ok current in
       let* target = effective plan.activate_epoch plan.validator_set in
       let* selected = Octra_consensus.C_relief.restore ?policy
         ~chain_id:source.chain_id ~height:epoch ~current:origin
         ~activate_epoch:plan.activate_epoch
         ~target
         ~fingerprint:plan.fingerprint mark in
       (match round with
        | Some round when round < 0 -> Error "pending round is negative"
        | Some round when Int64.equal epoch mark.height && round <= mark.round ->
          Ok current
        | _ -> Ok (Option.value selected ~default:current)))
  | _ -> Ok current