(* SPDX-License-Identifier: BSD-3-Clause *)
(* Copyright (c) 2023-2026 Octra Labs <dev@octra.org> *)

type transition =
  | No_transition
  | Already_active of {
      activate_epoch : int64;
    }
  | Scheduled of {
      activate_epoch : int64;
      n : int;
      quorum : int;
      fingerprint : string;
    }

type t = {
  allowed_pubkeys : string list;
  identity_errors : string list;
  program_trust_hash : string option;
  runtime_profile_hash : string option;
  current_validator_list : Octra_consensus.C_types.validator_info list;
  next_validator_list : Octra_consensus.C_types.validator_info list;
  active_validator_list : Octra_consensus.C_types.validator_info list;
  stake_vs : Octra_consensus.C_types.validator_set;
  active_vs : Octra_consensus.C_types.validator_set;
  active_update : Octra_core.Validator_set_update.t option;
  scheduled_driver_config : Octra_consensus.C_driver.scheduled_validator_set_config option;
  light_scheduled_validator_set : Octra_consensus.C_config.scheduled option;
  consensus_config_hash : string;
  transition : transition;
}

type persistent_update_deps = {
  read_pending : unit -> string option Lwt.t;
  log_invalid : string -> unit;
}

type persistent_update_node_deps = {
  read_pending : unit -> string option Lwt.t;
  warn : string -> unit;
}

type self_membership =
  | Self_active
  | Self_scheduled
  | Self_observer of string
  | Self_refused of string

type quorum_check =
  | Quorum_ok
  | Quorum_refused of string list
  | Quorum_unsafe_allowed of string

type startup_event =
  | Startup_info of string
  | Startup_warn of string
  | Startup_refuse of string list

type startup_event_deps = {
  info : string -> unit;
  warn : string -> unit;
  refuse : string list -> unit;
}

let validator_info_of_entry entry =
  Option.map
    (fun (address, pubkey) -> Octra_consensus.C_types.{ address; pubkey })
    (Validators.parsed_entry entry)

let validator_list_of_entries entries =
  List.filter_map validator_info_of_entry entries

let driver_config_of_update update =
  match Octra_core.Validator_set_update.validator_set update with
  | Error _ -> None
  | Ok validator_set ->
    Some Octra_consensus.C_driver.{
      activate_epoch = update.activate_epoch;
      validator_set;
      fingerprint = update.fingerprint;
      eviction = update.eviction;
    }

let pending_entries_of_raw = function
  | None -> []
  | Some raw ->
    match Octra_core.Validator_set_update.of_string raw with
    | Error _ -> []
    | Ok update when update.weighted ->
      List.map
        (fun v ->
          v.Octra_core.Validator_set_update.address ^ ":" ^ v.pubkey_b64)
        update.validators
    | Ok _ -> []

let load_persistent_update ?check (deps : persistent_update_deps) =
  let open Lwt.Syntax in
  let* pending_opt = deps.read_pending () in
  match pending_opt with
  | None -> Lwt.return_none
  | Some raw ->
    match Octra_core.Validator_set_update.of_string raw with
    | Error e ->
      deps.log_invalid e;
      Lwt.return_none
    | Ok update when update.weighted ->
      begin
        match driver_config_of_update update with
        | Some config ->
          let checked = match check, config.eviction with
            | Some check, _ -> check config
            | None, None -> Ok ()
            | None, Some _ -> Error "validator eviction requires trusted source" in
          (match checked with
           | Ok () -> Lwt.return_some config
           | Error reason -> deps.log_invalid reason; Lwt.return_none)
        | None ->
          deps.log_invalid "weighted validator set is invalid";
          Lwt.return_none
      end
    | Ok _ ->
      deps.log_invalid "manual validator updates are disabled";
      Lwt.return_none

let load_node_persistent_update ?check (deps : persistent_update_node_deps) =
  let update_deps = {
    read_pending = deps.read_pending;
    log_invalid = (fun e ->
      deps.warn
        (Printf.sprintf "persistent validator_set_update ignored: %s" e));
  } in
  load_persistent_update ?check update_deps

let fingerprint_of_validator_set vs =
  let entries =
    vs.Octra_consensus.C_types.validators
    |> List.map (fun v ->
      Octra_core.Validator_set_update.{
        address = v.Octra_consensus.C_types.address;
        pubkey_b64 = Base64.encode_exn v.Octra_consensus.C_types.pubkey;
        weight =
          Option.value
            ~default:Z.one
            (Octra_consensus.C_types.weight_of_addr vs v.address);
      })
  in
  let fingerprint = Octra_core.Validator_set_update.fingerprint entries in
  String.sub fingerprint 0 (min 16 (String.length fingerprint))

let light_scheduled_of_driver ?policy ~chain_id = function
  | None -> None
  | Some cfg ->
    Some Octra_consensus.C_config.{
      activate_epoch = cfg.Octra_consensus.C_driver.activate_epoch;
      validator_set =
        Octra_consensus.C_types.validator_set_for_epoch
          ?policy
          ~chain_id
          ~epoch_id:cfg.activate_epoch
          cfg.validator_set;
    }

let persistent_update label = function
  | None -> Ok None
  | Some raw ->
    begin
      match Octra_core.Validator_set_update.of_string raw with
      | Ok update -> Ok (Some update)
      | Error error -> Error (label ^ " validator set is invalid: " ^ error)
    end

let required_driver_config label update =
  match driver_config_of_update update with
  | Some config -> Ok config
  | None -> Error (label ^ " validator set cannot build consensus config")

let checked_update_set ?policy ~chain_id ~epoch update =
  let module C = Octra_consensus.C_types in
  let ( let* ) = Result.bind in
  let* config = required_driver_config "persistent" update in
  match config.eviction with
  | None ->
    let* _ = C.checked_validator_set_for_epoch ?policy ~chain_id
      ~epoch_id:config.activate_epoch config.validator_set in
    C.structural_validator_set_for_epoch ?policy ~chain_id ~epoch_id:epoch config.validator_set
    |> Result.map_error C.set_error_message
  | Some eviction ->
    let* _ = Octra_consensus.C_driver.check_eviction_set ?policy ~chain_id
      ~activate_epoch:config.activate_epoch ~validator_set:config.validator_set eviction in
    C.structural_validator_set_for_epoch ?policy ~chain_id ~epoch_id:epoch config.validator_set
    |> Result.map_error C.set_error_message

let validate_active_update ~current_height update =
  if not update.Octra_core.Validator_set_update.weighted then
    Error "active validator set must use bonded weights"
  else if Int64.compare update.activate_epoch current_height > 0 then
    Error "active validator set activation is in the future"
  else
    required_driver_config "active" update

let validate_pending_update ~current_height ~active
    (update : Octra_core.Validator_set_update.t) =
  if not update.Octra_core.Validator_set_update.weighted then
    Error "pending validator set must use bonded weights"
  else
    match active with
    | None ->
      if Int64.compare update.activate_epoch current_height < 0 then
        Error "activated pending validator set has no durable active marker"
      else
        Result.map Option.some (required_driver_config "pending" update)
    | Some (active_update : Octra_core.Validator_set_update.t) ->
      if String.equal update.fingerprint active_update.fingerprint then
        Ok None
      else if Int64.compare update.activate_epoch active_update.activate_epoch <= 0 then
        Error "pending validator set does not follow durable active set"
      else if Int64.compare update.activate_epoch current_height <= 0 then
        Error "pending validator set activation is not durable"
      else
        Result.map Option.some (required_driver_config "pending" update)

let validator_pubkeys validator_set =
  validator_set.Octra_consensus.C_types.validators
  |> List.map (fun validator ->
    validator.Octra_consensus.C_types.pubkey)

let transition_of_persistent ~active_config ~scheduled_config =
  match scheduled_config, active_config with
  | Some scheduled, _ ->
    Scheduled {
      activate_epoch = scheduled.Octra_consensus.C_driver.activate_epoch;
      n = scheduled.validator_set.n;
      quorum = scheduled.validator_set.quorum;
      fingerprint = scheduled.fingerprint;
    }
  | None, Some active ->
    Already_active { activate_epoch = active.Octra_consensus.C_driver.activate_epoch }
  | None, None -> No_transition

let bind_persistent_updates ?policy ?eviction_source ~chain_id ~consensus_mode ~current_height
    ~active_raw ~pending_raw cfg =
  let ( let* ) = Result.bind in
  match
    persistent_update "active" active_raw,
    persistent_update "pending" pending_raw
  with
  | Error error, _
  | _, Error error -> Error error
  | _, Ok (Some pending) when not pending.weighted ->
    Error "manual validator updates are disabled"
  | Ok None, Ok None ->
    let policy = Option.value policy ~default:(Octra_consensus.C_quorum_policy.for_chain chain_id) in
    let* _ = Octra_consensus.C_types.checked_validator_set_for_epoch
      ~policy ~chain_id ~epoch_id:current_height cfg.stake_vs in
    if Octra_consensus.C_types.weights_valid
      (Octra_consensus.C_quorum_policy.select policy current_height) cfg.stake_vs then Ok cfg
    else Error "stake weights are missing"
  | Ok active_update, Ok pending_update ->
    let active_config =
      match active_update with
      | None -> Ok None
      | Some update ->
        Result.map Option.some (validate_active_update ~current_height update)
    in
    begin
      match active_config with
      | Error error -> Error error
      | Ok active_config ->
        let pending_config =
          match pending_update with
          | None -> Ok None
          | Some update ->
            validate_pending_update
              ~current_height
              ~active:active_update
              update
        in
        begin
          match pending_config with
          | Error error -> Error error
          | Ok pending_config ->
            let marker_vs =
              match active_config with
              | None -> cfg.stake_vs
              | Some active -> active.validator_set
            in
            let* marked_vs = match active_update with
              | Some update -> checked_update_set ?policy ~chain_id ~epoch:current_height update
              | None -> Octra_consensus.C_types.checked_validator_set_for_epoch
                ?policy ~chain_id ~epoch_id:current_height marker_vs
            in
            let policy = Option.value policy
              ~default:(Octra_consensus.C_quorum_policy.for_chain chain_id) in
            let trusted_height = Octra_consensus.C_quorum_policy.seatless policy current_height
              || (current_height < Int64.max_int
                && Octra_consensus.C_quorum_policy.seatless policy (Int64.succ current_height)) in
            let* active_vs = match eviction_source with
              | Some resolve when trusted_height ->
                let* current = resolve current_height in
                Octra_consensus.C_types.structural_validator_set_for_epoch ~policy ~chain_id
                  ~epoch_id:current_height current
                |> Result.map_error Octra_consensus.C_types.set_error_message
              | _ -> Ok marked_vs in
            let stake_vs = if Option.is_some eviction_source && trusted_height
              then active_vs else marker_vs in
            let scheduled_driver_config_raw =
              match pending_config with
              | Some scheduled -> Some scheduled
              | None when Option.is_some active_config -> None
              | None -> cfg.scheduled_driver_config
            in
            let* scheduled_driver_config = match scheduled_driver_config_raw with
              | Some scheduled when scheduled.eviction = None ->
                (match Octra_consensus.C_types.validate_validator_set_for_epoch ~policy ~chain_id
                  ~epoch_id:scheduled.activate_epoch scheduled.validator_set with
                 | Ok _ -> Ok scheduled_driver_config_raw
                 | Error Octra_consensus.C_types.Seat_cap
                   when Octra_consensus.C_quorum_policy.seatless policy current_height ->
                   if Option.is_some eviction_source
                      && Octra_consensus.C_types.same_voting_set active_vs scheduled.validator_set
                   then Ok scheduled_driver_config_raw else Ok None
                 | Error Octra_consensus.C_types.Seat_cap -> Ok scheduled_driver_config_raw
                 | Error error -> Error (Octra_consensus.C_types.set_error_message error))
              | _ -> Ok scheduled_driver_config_raw in
            let* () = match scheduled_driver_config with
              | Some scheduled when Option.is_some scheduled.eviction ->
                let eviction = Option.get scheduled.eviction in
                let* () = match active_update with
                  | Some active when eviction.epoch < active.activate_epoch ->
                    Error "validator eviction precedes durable active set"
                  | _ -> Ok () in
                let* current =
                  if eviction.epoch > current_height then
                    Error "validator eviction source is not durable"
                  else match eviction_source with
                    | None -> Ok (Octra_consensus.C_types.validator_set_for_epoch
                        ~policy ~chain_id ~epoch_id:eviction.epoch stake_vs)
                    | Some resolve ->
                      let* source = resolve eviction.epoch in
                      Octra_consensus.C_types.structural_validator_set_for_epoch
                        ~policy ~chain_id ~epoch_id:eviction.epoch source
                      |> Result.map_error Octra_consensus.C_types.set_error_message
                in
                Octra_consensus.C_driver.check_validator_plan ~policy ~chain_id
                  ~head:current_height ~current_epoch:eviction.epoch ~current
                  ~finalized:None scheduled
              | _ -> Ok () in
            let light_scheduled_validator_set =
              light_scheduled_of_driver ~policy ~chain_id scheduled_driver_config
            in
            let active_validator_list = active_vs.validators in
            let next_validator_list =
              match scheduled_driver_config with
              | None -> []
              | Some scheduled -> scheduled.validator_set.validators
            in
            let allowed_pubkeys =
              validator_pubkeys active_vs
              @
              match scheduled_driver_config with
              | None -> []
              | Some scheduled ->
                validator_pubkeys scheduled.validator_set
              |> List.sort_uniq String.compare
            in
            let consensus_config_hash =
              if consensus_mode && active_validator_list <> [] then
                Octra_consensus.C_config.hash
                  ~chain_id
                  ~validator_set:active_vs
                  ?scheduled:light_scheduled_validator_set
                  ?program_trust_hash:cfg.program_trust_hash
                  ?runtime_profile_hash:cfg.runtime_profile_hash
                  ()
              else
                String.make 32 '\x00'
            in
            Ok {
              cfg with
              allowed_pubkeys;
              current_validator_list = active_validator_list;
              next_validator_list;
              active_validator_list;
              stake_vs;
              active_vs;
              active_update;
              scheduled_driver_config;
              light_scheduled_validator_set;
              consensus_config_hash;
              transition =
                transition_of_persistent
                  ~active_config
                  ~scheduled_config:scheduled_driver_config;
            }
        end
    end

let transition_message ~current_height cfg =
  match cfg.transition with
  | No_transition -> None
  | Already_active { activate_epoch } ->
    Some
      (Printf.sprintf
         "validator_set transition already active at height = %Ld activate_epoch = %Ld"
         current_height
         activate_epoch)
  | Scheduled { activate_epoch; n; quorum; fingerprint } ->
    Some
      (Printf.sprintf
         "validator_set transition scheduled activate_epoch = %Ld n = %d quorum = %d fingerprint = %s"
         activate_epoch
         n
         quorum
         fingerprint)

let contains_validator address validators =
  List.exists
    (fun p -> p.Octra_consensus.C_types.address = address)
    validators

let self_membership ?(permissionless = false) ~address ~voting ~role_label cfg =
  let active = contains_validator address cfg.active_validator_list in
  let scheduled = contains_validator address cfg.next_validator_list in
  match active, scheduled, voting with
  | true, _, _ -> Self_active
  | false, true, _ -> Self_scheduled
  | false, false, true when permissionless ->
    Self_observer
      "validator follows finality until selected by the bonded validator lifecycle"
  | false, false, true ->
    Self_refused
      "event = startup_refused reason = validator_membership_missing"
  | false, false, false ->
    Self_observer
      (Printf.sprintf
         "wallet is not in active or scheduled validator set; role = %s follows finality without voting"
         role_label)

let scheduled_self_warning ~address ~voting cfg =
  if voting
     && not (contains_validator address cfg.active_validator_list)
     && contains_validator address cfg.next_validator_list then
    Some
      "wallet is not in active validator set yet; running catchup/non-voting until scheduled activation"
  else None

let quorum_check ~allow_unsafe cfg =
  let vs = cfg.active_vs in
  let evicted = match cfg.active_update with
    | Some update when Option.is_some update.eviction ->
      (match Octra_core.Validator_set_update.validator_set update with
       | Ok set -> Octra_consensus.C_types.same_voting_set vs set
       | Error _ -> false)
    | _ -> false in
  if vs.n >= 4 || (vs.n > 0 && evicted) then Quorum_ok
  else if allow_unsafe then
    Quorum_unsafe_allowed
      (Printf.sprintf
         "event = unsafe_quorum n = %d env = OCTRA_ALLOW_UNSAFE_QUORUM value = 1 production = false"
         vs.n)
  else
    Quorum_refused [
      Printf.sprintf
        "event = startup_refused reason = validator_count n = %d f = %d quorum = %d minimum = 4"
        vs.n vs.f vs.quorum;
      "safety = false production = false";
      "env = OCTRA_CONSENSUS_MODE local_action = unset";
      "env = OCTRA_ALLOW_UNSAFE_QUORUM test_value = 1 production = false";
    ]

let startup_check ?(permissionless = false) ~address ~voting ~role_label
    ~allow_unsafe_quorum ~next_activation_epoch cfg =
  if cfg.identity_errors <> [] then
    [Startup_refuse cfg.identity_errors]
  else if cfg.allowed_pubkeys = [] then
    [Startup_refuse [
       "event = startup_refused reason = validator_pubkeys_missing env = OCTRA_VALIDATORS";
     ]]
  else if cfg.current_validator_list = [] then
    [Startup_refuse [
       "event = startup_refused reason = validator_peers_missing env = OCTRA_VALIDATORS";
     ]]
  else if cfg.next_validator_list <> [] && next_activation_epoch = None then
    [Startup_refuse [
       "event = startup_refused reason = validator_activation_missing env = OCTRA_VALIDATORS_ACTIVATE_EPOCH";
     ]]
  else
    let self_events =
      match
        self_membership
          ~permissionless
          ~address
          ~voting
          ~role_label
          cfg
      with
      | Self_active
      | Self_scheduled -> []
      | Self_observer message -> [Startup_info message]
      | Self_refused message -> [Startup_refuse [message]]
    in
    match self_events with
    | [Startup_refuse _] -> self_events
    | _ ->
      let scheduled_events =
        match scheduled_self_warning ~address ~voting cfg with
        | None -> []
        | Some message -> [Startup_warn message]
      in
      let quorum_events =
        match quorum_check ~allow_unsafe:allow_unsafe_quorum cfg with
        | Quorum_ok -> []
        | Quorum_unsafe_allowed message -> [Startup_warn message]
        | Quorum_refused messages -> [Startup_refuse messages]
      in
      self_events @ scheduled_events @ quorum_events

let node_startup_check ?enrollment ~getenv ~activation_epoch ~address ~voting
    ~role_label cfg =
  match Octra_core.Validator_policy.configured enrollment getenv with
  | Error error -> [Startup_refuse [error]]
  | Ok policy ->
    let next_activation_epoch =
      match cfg.transition with
      | Scheduled { activate_epoch; _ }
      | Already_active { activate_epoch } -> Some activate_epoch
      | No_transition -> activation_epoch ()
    in
    startup_check
      ~permissionless:(Octra_core.Validator_policy.lifecycle_enabled policy)
      ~address
      ~voting
      ~role_label
      ~allow_unsafe_quorum:(getenv "OCTRA_ALLOW_UNSAFE_QUORUM" = Some "1")
      ~next_activation_epoch
      cfg

let emit_startup_events deps =
  List.iter
    (function
      | Startup_info message -> deps.info message
      | Startup_warn message -> deps.warn message
      | Startup_refuse messages -> deps.refuse messages)

let build_inputs ~opening ~policy ~chain_id ~consensus_mode ~current_height ~current_entries
    ~next_entries ~chain_pending_entries ~next_activation_epoch
    ~program_trust_hash ~runtime_profile_hash =
  let identity_errors =
    Validators.entry_errors ~label:"current" current_entries
    @ Validators.entry_errors ~label:"next" next_entries
    @ Validators.entry_errors ~label:"pending" chain_pending_entries
  in
  let allowed_pubkeys =
    Validators.raw_pubkeys_of_entries
      (current_entries @ next_entries @ chain_pending_entries)
  in
  let current_validator_list = validator_list_of_entries current_entries in
  let next_validator_list = validator_list_of_entries next_entries in
  let active_validator_list, scheduled_driver_config, transition =
    match next_validator_list, next_activation_epoch with
    | [], _ -> current_validator_list, None, No_transition
    | _, None -> current_validator_list, None, No_transition
    | next_list, Some activate_epoch
      when Int64.compare current_height activate_epoch >= 0 ->
      next_list, None, Already_active { activate_epoch }
    | next_list, Some activate_epoch ->
      let next_vs = Octra_consensus.C_engine.make_validator_set next_list in
      let fingerprint = fingerprint_of_validator_set next_vs in
      current_validator_list,
      Some Octra_consensus.C_driver.{
        activate_epoch;
        validator_set = next_vs;
        fingerprint;
        eviction = None;
      },
      Scheduled {
        activate_epoch;
        n = next_vs.n;
        quorum = next_vs.quorum;
        fingerprint;
      }
  in
  let stake_vs =
    match opening with
    | Some set -> set
    | None -> Octra_consensus.C_engine.make_validator_set active_validator_list
  in
  let active_vs =
    stake_vs
    |> Octra_consensus.C_types.validator_set_for_epoch ?policy ~chain_id ~epoch_id:current_height
  in
  let light_scheduled_validator_set =
    light_scheduled_of_driver ?policy ~chain_id scheduled_driver_config
  in
  let consensus_config_hash =
    if consensus_mode && active_validator_list <> [] then
      Octra_consensus.C_config.hash
        ~chain_id
        ~validator_set:active_vs
        ?scheduled:light_scheduled_validator_set
        ?program_trust_hash
        ?runtime_profile_hash
        ()
    else String.make 32 '\x00'
  in
  {
    allowed_pubkeys;
    identity_errors;
    program_trust_hash;
    runtime_profile_hash;
    current_validator_list;
    next_validator_list;
    active_validator_list;
    stake_vs;
    active_vs;
    active_update = None;
    scheduled_driver_config;
    light_scheduled_validator_set;
    consensus_config_hash;
    transition;
  }

let build_full = build_inputs ~opening:None

let from_opening ?program_trust_hash ?runtime_profile_hash ~policy ~chain_id ~current_height ~chain_pending_entries set =
  let entry (v : Octra_consensus.C_types.validator_info) = v.address ^ ":" ^ Base64.encode_exn v.pubkey in
  build_inputs ~opening:(Some set) ~policy ~chain_id ~consensus_mode:true ~current_height
    ~current_entries:(List.map entry set.validators) ~next_entries:[] ~chain_pending_entries
    ~next_activation_epoch:None ~program_trust_hash ~runtime_profile_hash

let build ~chain_id ~consensus_mode ~current_height ~current_entries
    ~next_entries ~chain_pending_entries ~next_activation_epoch
    ~program_trust_hash =
  build_full ~policy:None
    ~chain_id
    ~consensus_mode
    ~current_height
    ~current_entries
    ~next_entries
    ~chain_pending_entries
    ~next_activation_epoch
    ~program_trust_hash
    ~runtime_profile_hash:None