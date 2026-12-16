(* SPDX-License-Identifier: BSD-3-Clause *)
(* Copyright (c) 2023-2026 Octra Labs <dev@octra.org> *)

module Epoch_exec = Octra_core.Epoch_exec
module Emission_policy = Octra_core.Emission_policy
module Emission_schedule = Octra_core.Emission_schedule
module Rewards = Consensus_epoch_apply_rewards

type meta = {
  emission_remaining : Z.t;
  prev_supply : Z.t option;
  supply_retired : Z.t;
}

type trace = {
  replay : bool;
  layera : bool;
}

type validator_context = {
  active : string list;
  count : int;
  sha : string;
}

type node_deps = {
  get_meta : string -> string option;
  set_meta : string -> string -> unit Lwt.t;
  policy : Emission_policy.t;
  schedule : Emission_schedule.t;
  legacy_total : string option;
  public_supply : unit -> Z.t;
  apply_footer :
    Epoch_exec.env ->
    Consensus_reward_attribution.t ->
    Epoch_exec.reward_plan ->
    unit Lwt.t;
  log : string -> unit;
}

type node_request = {
  chain_id : string;
  epoch_id : int;
  epoch_ts : float;
  proposer_addr : string;
  validator_pubkeys : (string * string) list;
  reward : Consensus_reward_attribution.t;
  ready_state_root_at : int -> string option Lwt.t;
  ready_max_lag : int;
  confirmed_fees : Z.t;
  short : string -> string;
}

type node_result = {
  meta : meta;
  plan : Epoch_exec.reward_plan;
  reward_recipients : Octra_core.Epochlog.reward_recipient list;
}

let z_of_meta key = function
  | None -> Error ("missing " ^ key)
  | Some raw ->
    try Ok (Z.of_string raw)
    with _ -> Error ("invalid " ^ key)

let meta ~supply_retired ~emission_remaining ~total_supply =
  match Emission_policy.remaining emission_remaining with
  | Error error -> Error error
  | Ok emission_remaining ->
    match z_of_meta "total_supply" total_supply with
    | Error error -> Error error
    | Ok prev_supply ->
      begin
        match supply_retired with
        | None ->
          Ok {
            emission_remaining;
            prev_supply = Some prev_supply;
            supply_retired = Z.zero;
          }
        | Some raw ->
          begin
            match z_of_meta "supply_retired" (Some raw) with
            | Error error -> Error error
            | Ok retired when Z.sign retired < 0 ->
              Error "negative retired supply"
            | Ok supply_retired ->
              Ok { emission_remaining; prev_supply = Some prev_supply; supply_retired }
          end
      end

let runtime_meta deps ~emission ~total ~retired =
  match
    Emission_policy.runtime_state
      ~policy:deps.policy
      ~public_supply:(deps.public_supply ())
      ~emission
      ~total
      ~legacy:deps.legacy_total
  with
  | Error error -> Error error
  | Ok state ->
    meta
      ~supply_retired:retired
      ~emission_remaining:(Some (Z.to_string state.Emission_policy.emission_remaining))
      ~total_supply:(Some (Z.to_string state.total_supply))

let set_missing deps key current value =
  match current with
  | Some _ -> Lwt.return_unit
  | None -> deps.set_meta key (Z.to_string value)

let persist_meta deps ~emission ~total ~force_emission plan =
  let open Lwt.Syntax in
  let* () =
    if force_emission then
      deps.set_meta
        "emission_remaining"
        (Z.to_string plan.Epoch_exec.new_emission_remaining)
    else
      set_missing
        deps
        "emission_remaining"
        emission
        plan.Epoch_exec.new_emission_remaining
  in
  let* () =
    if Z.gt plan.Epoch_exec.reward_burned Z.zero then
      deps.set_meta "total_supply" (Z.to_string (Option.get plan.Epoch_exec.new_total_supply))
    else set_missing deps "total_supply" total (Option.get plan.Epoch_exec.new_total_supply)
  in
  if plan.Epoch_exec.supply_tracking_active || Z.gt plan.reward_burned Z.zero then
    deps.set_meta
      Emission_schedule.retired_key
      (Z.to_string plan.Epoch_exec.new_supply_retired)
  else
    Lwt.return_unit

let scheduled_reward_plan deps request ~validator_count meta =
  let headroom =
    Z.sub Octra_core.Denomination.max_supply (Option.get meta.prev_supply)
  in
  let binding =
    Emission_schedule.bind
      ~schedule:deps.schedule
      ~epoch_id:request.epoch_id
      ~remaining:meta.emission_remaining
      ~headroom
      ~stored_standard:(deps.get_meta Emission_schedule.standard_key)
      ~stored_activation:(deps.get_meta Emission_schedule.activation_key)
      ~stored_initial:(deps.get_meta Emission_schedule.initial_key)
      ~stored_retired:(deps.get_meta Emission_schedule.retired_key)
  in
  match binding with
  | Error error -> Error error
  | Ok binding ->
    begin
      match
        Emission_schedule.reward
          ~schedule:deps.schedule
          ~epoch_id:request.epoch_id
          binding
      with
      | Error error -> Error error
      | Ok base_reward ->
        Result.map
          (fun plan -> plan, binding)
          (Epoch_exec.build_reward_plan_with_base ~base_reward ~fee_burn_active:binding.active
            ~supply_retired:binding.retired ~validator_count ~emission_remaining:binding.remaining
            ~confirmed_fees:request.confirmed_fees ~prev_supply:(Option.get meta.prev_supply))
    end

let trace ~env =
  {
    replay = env "OCTRA_REPLAY_TRACE" = Some "1";
    layera = env "OCTRA_LAYERA_DIAG" = Some "1";
  }

let validators_sha ~hash ~raw_to_hex validators =
  hash "octra:replay:validators:v1" (String.concat "," validators)
  |> raw_to_hex

let validator_context ~hash ~raw_to_hex validator_pubkeys =
  let active = List.map fst validator_pubkeys in
  {
    active;
    count = List.length active;
    sha = validators_sha ~hash ~raw_to_hex active;
  }

let replay_proposer_line ~epoch_id ~proposer_source ~proposer ~validators_sha =
  Printf.sprintf
    "event = replay_proposer epoch = %d proposer_source = %s proposer = %s validators_sha = %s"
    epoch_id
    proposer_source
    proposer
    validators_sha

let emit_replay_proposer trace ~emit ~epoch_id ~proposer_source ~proposer
    ~validators_sha =
  if trace.replay then
    emit
      (replay_proposer_line
        ~epoch_id
        ~proposer_source
        ~proposer
        ~validators_sha)

let reward_line ~fees ~proposer ~short ~validator_count plan =
  Printf.sprintf
    "event = reward base = %s fees = %s fee_burn = %s fees_rewarded = %s total = %s proposer = %s proposer_total = %s each = %s validators = %d"
    (Z.to_string plan.Epoch_exec.base_reward)
    (Z.to_string fees)
    (Z.to_string plan.fees_burned)
    (Z.to_string plan.fees_rewarded)
    (Z.to_string plan.total_reward)
    (short proposer)
    (Z.to_string plan.proposer_total)
    (Z.to_string plan.each_validator)
    validator_count

let env ~chain_id ~epoch_id ~epoch_ts ~proposer_addr ~validator_pubkeys
    ~ready_state_root_at ~ready_max_lag =
  Epoch_exec.{
    chain_id;
    epoch_id;
    proposer_addr;
    validator_addrs = List.map fst validator_pubkeys;
    validator_pubkeys;
    prev_state_root = "";
    epoch_ts;
    ready_state_root_at = Some ready_state_root_at;
    ready_max_lag;
  }

let run_timed ~rules ~paid ~apply deps request =
  let open Lwt.Syntax in
  if not (Z.equal (List.fold_left Z.add Z.zero paid) request.confirmed_fees) then
    Lwt.fail_with "reward fee receipts differ" else
  let origin = Octra_core.Opening_funds.assigned rules in
  let read () =
    let total = deps.get_meta "total_supply" and retired = deps.get_meta "supply_retired" in
    let room = deps.get_meta "emission_remaining" in
    if deps.get_meta Octra_core.Opening_funds.origin <> origin then failwith "footer issuance origin differs";
    match origin with
    | None -> meta ~supply_retired:retired ~emission_remaining:room ~total_supply:total |> Octra_core.Reward_payout.unwrap
    | Some _ ->
      if total <> None then failwith "unexpected numerical supply";
      let supply_retired = match retired with
        | None -> Z.zero
        | Some _ -> Octra_core.Reward_epoch.number "supply_retired" retired in
      let emission_remaining = Octra_core.Reward_epoch.number "emission_remaining" room in
      if Z.gt (Z.add supply_retired emission_remaining) Octra_core.Denomination.max_supply then
        failwith "invalid emission_remaining";
      {prev_supply = None; emission_remaining; supply_retired} in
  let before = read () in
  let env = env ~chain_id:request.chain_id ~epoch_id:request.epoch_id ~epoch_ts:request.epoch_ts
    ~proposer_addr:request.proposer_addr ~validator_pubkeys:request.validator_pubkeys
    ~ready_state_root_at:request.ready_state_root_at ~ready_max_lag:request.ready_max_lag in
  let* result = apply env paid in
  let after = read () in
  let total_reward = List.fold_left (fun sum (_, amount) -> Z.add sum amount)
    Z.zero result.Octra_core.Reward_epoch.amounts in
  let reward_recipients = List.map (fun (address, amount) -> Epoch_exec.{
    address; amount;
    proposer = address = request.proposer_addr && Z.sign result.fees.proposer > 0;
    validator = address <> request.proposer_addr || Z.gt amount result.fees.proposer;
  }) result.amounts |> Rewards.recipients in
  let plan = Epoch_exec.{
    base_reward = result.issued; fees_burned = result.fees.burned;
    fees_rewarded = Z.add result.fees.proposer result.fees.security;
    total_reward; reward_burned = result.burned; excluded = [];
    proposer_total = result.fees.proposer;
    each_validator = Z.zero; remainder = Z.zero;
    new_emission_remaining = after.emission_remaining; new_total_supply = after.prev_supply;
    new_supply_retired = after.supply_retired; supply_tracking_active = true;
  } in
  deps.log (Printf.sprintf "event = timed_reward issued = %s burned = %s paid = %s"
    (Z.to_string result.issued) (Z.to_string result.burned) (Z.to_string total_reward));
  Lwt.return {meta = before; plan; reward_recipients}

let run_node ?rules ?timed ?(paid = []) deps request =
  let open Lwt.Syntax in
  match Emission_schedule.check_chain ~chain_id:request.chain_id deps.schedule with
  | Error reason -> Lwt.fail_with reason
  | Ok () ->
  match timed with
  | Some apply -> run_timed ~rules ~paid ~apply deps request
  | None ->
  let validator_count = List.length request.reward.validators in
  let emission = deps.get_meta "emission_remaining" in
  let total = deps.get_meta "total_supply" in
  let retired = deps.get_meta Emission_schedule.retired_key in
  let meta =
    match runtime_meta deps ~emission ~total ~retired with
    | Ok meta -> meta
    | Error error -> failwith error
  in
  let plan =
    match
      scheduled_reward_plan
        deps
        request
        ~validator_count
        meta
    with
    | Ok value -> value
    | Error error -> failwith error
  in
  let plan, schedule_binding = plan in
  let registry =
    match Octra_core.Rule_graph.seatless_at ~chain_id:request.chain_id ~epoch:request.epoch_id with
    | Octra_core.Rule_graph.Prior -> None
    | Octra_core.Rule_graph.Active -> deps.get_meta Octra_core.Validator_registry.meta_key in
  let* penalized = Epoch_exec.validator_penalties ~read:(fun key -> Lwt.return (deps.get_meta key))
    ~chain_id:request.chain_id ~epoch_id:request.epoch_id (Epoch_exec.reward_addresses request.reward) in
  let plan = match Epoch_exec.prepare_reward_plan ~penalized ~chain_id:request.chain_id
    ~epoch_id:request.epoch_id ~registry ~reward:request.reward plan with
    | Ok plan -> plan
    | Error error -> failwith error in
  let reward_meta =
    {
      meta with
      emission_remaining = schedule_binding.Emission_schedule.remaining;
      supply_retired = schedule_binding.Emission_schedule.retired;
    }
  in
  let footer_env =
    env
      ~chain_id:request.chain_id
      ~epoch_id:request.epoch_id
      ~epoch_ts:request.epoch_ts
      ~proposer_addr:request.proposer_addr
      ~validator_pubkeys:request.validator_pubkeys
      ~ready_state_root_at:request.ready_state_root_at
      ~ready_max_lag:request.ready_max_lag
  in
  let reward_credits =
    match Epoch_exec.reward_credits_at ~penalized ~chain_id:request.chain_id ~epoch_id:request.epoch_id
      ~registry ~reward:request.reward plan with
    | Ok credits -> credits
    | Error error -> failwith error
  in
  let reward_recipients = Rewards.recipients reward_credits in
  let* () = deps.apply_footer footer_env request.reward plan in
  let* () =
    Lwt_list.iter_s
      (fun (key, value) -> deps.set_meta key value)
      schedule_binding.Emission_schedule.writes
  in
  let* () =
    persist_meta
      deps
      ~emission
      ~total
      ~force_emission:schedule_binding.Emission_schedule.activated
      plan
  in
  deps.log
    (reward_line
       ~fees:request.confirmed_fees
       ~proposer:request.reward.proposer_addr
       ~short:request.short
       ~validator_count
       plan);
  Lwt.return { meta = reward_meta; plan; reward_recipients }