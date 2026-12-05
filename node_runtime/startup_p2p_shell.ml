(* SPDX-License-Identifier: BSD-3-Clause *)
(* Copyright (c) 2023-2026 Octra Labs <dev@octra.org> *)

type network = {
  chain_id : string;
  consensus_mode : bool;
  consensus_port : int;
  consensus_peers : string list;
}

type wallet = {
  address : string;
  priv_b64 : string;
  pub_b64 : string;
}

type install = {
  set_consensus_config_hash : string -> unit;
  set_consensus_validator_set : Octra_consensus.C_types.validator_set -> unit;
  set_scheduled_validator_set : Octra_consensus.C_config.scheduled option -> unit;
  set_swarm : Octra_net.P2p_swarm.t -> unit;
}

type deps = {
  getenv : string -> string option;
  info : string -> unit;
  warn : string -> unit;
  current_height : unit -> int64;
  read_active_validator_meta : unit -> string option;
  read_pending_validator_meta : unit -> string option;
  read_head_hash : unit -> string option;
  root_of_head_hash : string -> string;
  install : install;
}

type node_request = {
  getenv : string -> string option;
  info : string -> unit;
  warn : string -> unit;
  current_height : unit -> int64;
  read_active_validator_meta : unit -> string option;
  read_pending_validator_meta : unit -> string option;
  read_head_hash : unit -> string option;
  root_of_head_hash : string -> string;
  install : install;
  chain_id : string;
  consensus_mode : bool;
  consensus_port : int;
  consensus_peers : string list;
  address : string;
  priv_b64 : string;
  pub_b64 : string;
}

type check_deps = {
  getenv : string -> string option;
  activation_epoch : unit -> int64 option;
  info : string -> unit;
  warn : string -> unit;
  refuse : string list -> unit;
}

type persistent_update_deps = {
  read_pending : unit -> string option Lwt.t;
  warn : string -> unit;
}

type node_view = {
  validator_config : Validator_config.t;
  stake_vs : Octra_consensus.C_types.validator_set;
  active_vs : Octra_consensus.C_types.validator_set;
  scheduled_validator_set_config : Octra_consensus.C_driver.scheduled_validator_set_config option;
  consensus_config_hash : string;
  p2p_config : P2p_config.t;
  swarm_params : P2p_config.swarm_params;
  swarm : Octra_net.P2p_swarm.t;
}

type node_start_runtime = {
  getenv : string -> string option;
  info : string -> unit;
  warn : string -> unit;
  fatal : string -> unit;
  read_active_validator_meta : unit -> string option;
  read_pending_validator_meta : unit -> string option;
  read_head_hash : unit -> string option;
  root_of_head_hash : string -> string;
  install : install;
  activation_epoch : unit -> int64 option;
  chain_id : string;
  consensus_mode : bool;
  consensus_port : int;
  consensus_peers : string list;
  address : string;
  priv_b64 : string;
  pub_b64 : string;
  voting : bool;
  role_label : string;
  read_persistent_pending : unit -> string option Lwt.t;
  current_height : unit -> int64;
}

type node_start = {
  view : node_view;
  prepare_set : epoch:int64 -> Octra_consensus.C_types.validator_set -> (unit, string) result;
  load_scheduled_validator_set_config :
    unit ->
    Octra_consensus.C_driver.scheduled_validator_set_config option Lwt.t;
  activate_validator_set :
    Octra_consensus.C_types.validator_set ->
    string ->
    unit Lwt.t;
  activate_validator_set_relief :
    Octra_consensus.C_types.validator_set ->
    string ->
    unit Lwt.t;
}

let raw32_zero = String.make 32 '\x00'

let install_refs ~consensus_config_hash ~consensus_validator_set
    ~scheduled_validator_set ~set_swarm =
  {
    set_consensus_config_hash = (fun hash ->
      consensus_config_hash := hash);
    set_consensus_validator_set = (fun vs ->
      consensus_validator_set := vs);
    set_scheduled_validator_set = (fun scheduled ->
      scheduled_validator_set := scheduled);
    set_swarm;
  }

let current_height (deps : deps) =
  deps.current_height ()

let best_root (deps : deps) =
  match deps.read_head_hash () with
  | Some hash -> deps.root_of_head_hash hash
  | None -> raw32_zero

let node_stack_deps (deps : deps) (network : network) (wallet : wallet) =
  let active_raw = deps.read_active_validator_meta () in
  let pending_raw = deps.read_pending_validator_meta () in
  P2p_config.{
    getenv = deps.getenv;
    chain_id = network.chain_id;
    consensus_mode = network.consensus_mode;
    current_height = current_height deps;
    chain_active_raw = active_raw;
    chain_pending_raw = pending_raw;
    chain_pending_entries =
      Validator_config.pending_entries_of_raw pending_raw;
    install = {
      info = deps.info;
      warn = deps.warn;
      set_consensus_config_hash = deps.install.set_consensus_config_hash;
      set_consensus_validator_set = deps.install.set_consensus_validator_set;
      set_scheduled_validator_set = deps.install.set_scheduled_validator_set;
    };
    swarm = {
      info = deps.info;
      set_swarm = deps.install.set_swarm;
    };
    listen_port = network.consensus_port;
    node_addr = wallet.address;
    priv_b64 = wallet.priv_b64;
    pub_b64 = wallet.pub_b64;
    bootstrap_peers = network.consensus_peers;
    best_epoch_fn = (fun () -> current_height deps);
    best_root_fn = (fun () -> best_root deps);
  }

let build ?opening ?profile ?policy ?local ?eviction_source (deps : deps) (network : network) (wallet : wallet) =
  P2p_config.node_stack ?opening ?profile ?policy ?local ?eviction_source (node_stack_deps deps network wallet)

let deps_of_request (request : node_request) =
  {
    getenv = request.getenv;
    info = request.info;
    warn = request.warn;
    current_height = request.current_height;
    read_active_validator_meta = request.read_active_validator_meta;
    read_pending_validator_meta = request.read_pending_validator_meta;
    read_head_hash = request.read_head_hash;
    root_of_head_hash = request.root_of_head_hash;
    install = request.install;
  }

let network_of_request (request : node_request) =
  {
    chain_id = request.chain_id;
    consensus_mode = request.consensus_mode;
    consensus_port = request.consensus_port;
    consensus_peers = request.consensus_peers;
  }

let wallet_of_request (request : node_request) =
  {
    address = request.address;
    priv_b64 = request.priv_b64;
    pub_b64 = request.pub_b64;
  }

let stack_view (stack : P2p_config.node_stack) =
  let P2p_config.{ startup; runtime; swarm_start } = stack in
  {
    validator_config = startup.validator;
    stake_vs = runtime.stake_vs;
    active_vs = runtime.active_vs;
    scheduled_validator_set_config = runtime.scheduled_driver_config;
    consensus_config_hash = runtime.consensus_config_hash;
    p2p_config = runtime.handshake;
    swarm_params = swarm_start.params;
    swarm = swarm_start.swarm;
  }

let build_node_view ?opening ?profile ?policy ?local ?eviction_source (request : node_request) =
  match
    build ?opening ?profile ?policy ?local
      ?eviction_source
      (deps_of_request request)
      (network_of_request request)
      (wallet_of_request request)
  with
  | Ok stack -> Ok (stack_view stack)
  | Error e -> Error e

let request_of_runtime runtime =
  {
    getenv = runtime.getenv;
    info = runtime.info;
    warn = runtime.warn;
    current_height = runtime.current_height;
    read_active_validator_meta = runtime.read_active_validator_meta;
    read_pending_validator_meta = runtime.read_pending_validator_meta;
    read_head_hash = runtime.read_head_hash;
    root_of_head_hash = runtime.root_of_head_hash;
    install = runtime.install;
    chain_id = runtime.chain_id;
    consensus_mode = runtime.consensus_mode;
    consensus_port = runtime.consensus_port;
    consensus_peers = runtime.consensus_peers;
    address = runtime.address;
    priv_b64 = runtime.priv_b64;
    pub_b64 = runtime.pub_b64;
  }

let admit_validator_startup ?enrollment (deps : check_deps) ~address ~voting
    ~role_label validator =
  Validator_config.node_startup_check
    ?enrollment
    ~getenv:deps.getenv
    ~activation_epoch:deps.activation_epoch
    ~address
    ~voting
    ~role_label
    validator
  |> Validator_config.emit_startup_events
       {
         info = deps.info;
         warn = deps.warn;
         refuse = deps.refuse;
       }

let load_persistent_update ?check (deps : persistent_update_deps) =
  Validator_config.load_node_persistent_update ?check
    Validator_config.{
      read_pending = deps.read_pending;
      warn = deps.warn;
    }

let check_deps_of_runtime runtime =
  {
    getenv = runtime.getenv;
    activation_epoch = runtime.activation_epoch;
    info = runtime.info;
    warn = runtime.warn;
    refuse = (fun messages ->
      List.iter runtime.fatal messages;
      failwith "p2p_start_refused");
  }

let persistent_update_deps_of_runtime runtime =
  {
    read_pending = runtime.read_persistent_pending;
    warn = runtime.warn;
  }

let load_runtime_persistent_update ?check runtime =
  load_persistent_update ?check (persistent_update_deps_of_runtime runtime)

let validator_pubkeys validator_set =
  validator_set.Octra_consensus.C_types.validators
  |> List.map (fun validator ->
    validator.Octra_consensus.C_types.pubkey)

let same_validator_set left right =
  String.equal
    (Octra_consensus.C_config.validator_set_hash left)
    (Octra_consensus.C_config.validator_set_hash right)

let same_scheduled
    (left : Octra_consensus.C_driver.scheduled_validator_set_config option)
    (right : Octra_consensus.C_driver.scheduled_validator_set_config option) =
  match left, right with
  | None, None -> true
  | Some left, Some right ->
    Int64.equal left.activate_epoch right.activate_epoch
    && String.equal left.fingerprint right.fingerprint
    && same_validator_set left.validator_set right.validator_set
    && left.eviction = right.eviction
  | None, Some _
  | Some _, None -> false

let runtime_profile_hash ?profile ?policy runtime =
  let head = runtime.current_height () in
  let epoch =
    if Int64.compare head (Int64.of_int (max_int - 1)) >= 0 then max_int
    else Int64.to_int (Int64.succ head)
  in
  Consensus_profile.peer_hash ?profile ?policy ~chain_id:runtime.chain_id ~epoch runtime.getenv

let runtime_config_hash ?profile ?policy runtime view active scheduled =
  if runtime.consensus_mode then
    Octra_consensus.C_config.hash
      ~chain_id:runtime.chain_id
      ~validator_set:active
      ?scheduled
      ?program_trust_hash:view.validator_config.program_trust_hash
      ~runtime_profile_hash:(runtime_profile_hash ?profile ?policy runtime)
      ()
  else
    raw32_zero

let set_transport view active (scheduled : Octra_consensus.C_config.scheduled option) =
  let planned = Option.fold ~none:[] ~some:(fun (s : Octra_consensus.C_config.scheduled) ->
    validator_pubkeys s.validator_set) scheduled in
  Octra_net.P2p_swarm.set_validator_pubkeys ~planned view.swarm (validator_pubkeys active)

let install_set ?profile ?policy runtime view active scheduled =
  let config_hash = runtime_config_hash ?profile ?policy runtime view active scheduled in
  match set_transport view active scheduled with
  | Error _ as error -> error
  | Ok () ->
    runtime.install.set_consensus_validator_set active;
    runtime.install.set_scheduled_validator_set scheduled;
    runtime.install.set_consensus_config_hash config_hash;
    Ok ()

let install_runtime_validator_config ?profile ?policy runtime view active scheduled =
  match install_set ?profile ?policy runtime view active scheduled with
  | Ok () -> Lwt.return_unit
  | Error reason -> Lwt.fail_with reason

let start_node ?opening ?profile ?policy ?local ?eviction_source runtime =
  let policy = Consensus_profile.peer_policy profile policy in
  match build_node_view ?opening ?profile ?policy ?local ?eviction_source (request_of_runtime runtime) with
  | Error e ->
    runtime.fatal e;
    failwith e
  | Ok view ->
    if Option.is_some opening && runtime.voting then begin
      let cfg = view.validator_config in
      let different (v : Octra_consensus.C_types.validator_info) =
        v.address = runtime.address && Base64.encode_exn v.pubkey <> runtime.pub_b64 in
      if List.exists different (cfg.active_validator_list @ cfg.next_validator_list) then
        failwith "validator wallet key differs from committed set"
    end;
    if runtime.consensus_mode then
      admit_validator_startup ?enrollment:(Consensus_profile.peer_enrollment profile)
        (check_deps_of_runtime runtime)
        ~address:runtime.address
        ~voting:runtime.voting
        ~role_label:runtime.role_label
        view.validator_config;
    let quorum = Option.value policy ~default:(Octra_consensus.C_quorum_policy.for_chain runtime.chain_id) in
    let weighted () = Octra_consensus.C_quorum_policy.select quorum (runtime.current_height ()) = Octra_consensus.C_quorum_policy.Stake in
    let active = ref view.active_vs in
    let stake = ref view.stake_vs in
    let scheduled = ref view.scheduled_validator_set_config in
    if runtime.consensus_mode && !active.validators <> [] then
      (match set_transport view !active (Validator_config.light_scheduled_of_driver
         ~policy:quorum ~chain_id:runtime.chain_id !scheduled) with
       | Ok () -> () | Error reason -> failwith reason);
    let check_plan config =
      let module Driver = Octra_consensus.C_driver in
      let module Types = Octra_consensus.C_types in
      let ( let* ) = Result.bind in
      let head = runtime.current_height () in
      let* current_epoch, current, persisted = match config.Driver.eviction, eviction_source with
        | Some eviction, Some resolve ->
          if eviction.epoch <> head then Error "validator eviction source differs from durable head"
          else
            let* source = resolve eviction.epoch in
            let* source = Types.structural_validator_set_for_epoch ~policy:quorum ~chain_id:runtime.chain_id
              ~epoch_id:eviction.epoch source |> Result.map_error Types.set_error_message in
            Ok (eviction.epoch, source, None)
        | None, Some resolve when Octra_consensus.C_quorum_policy.seatless quorum head ->
          (match Types.validate_validator_set_for_epoch ~policy:quorum ~chain_id:runtime.chain_id
            ~epoch_id:config.activate_epoch config.validator_set with
           | Error Types.Seat_cap ->
             let* source = resolve head in
             let* source = Types.structural_validator_set_for_epoch ~policy:quorum ~chain_id:runtime.chain_id
               ~epoch_id:head source |> Result.map_error Types.set_error_message in
             Ok (head, source, None)
           | _ -> Ok (head, !active, None))
        | _ ->
          let persisted = match config.eviction, runtime.read_active_validator_meta () with
            | Some eviction, Some raw ->
              (match Octra_core.Validator_set_update.of_string raw with
               | Ok update when update.activate_epoch <= eviction.epoch
                   && eviction.epoch <= head ->
                 (match Validator_config.checked_update_set ~policy:quorum ~chain_id:runtime.chain_id
                   ~epoch:eviction.epoch update with
                  | Ok set -> Some (eviction.epoch, set)
                  | Error _ -> None)
               | _ -> None)
            | _ -> None in
          Ok (head, !active, persisted)
      in
      let* () = Driver.check_validator_plan ~policy:quorum ~chain_id:runtime.chain_id ~head
        ~current_epoch ~current ~finalized:persisted config in
      let prior = Option.map (fun plan -> plan.Driver.activate_epoch, plan.fingerprint) !scheduled in
      let* () = Driver.check_plan_order ~prior config in
      match config.eviction with
      | None -> Ok ()
      | Some eviction ->
        if Types.same_voting_set !active config.validator_set then
          Error "validator eviction is already active"
        else if config.activate_epoch < head then
          Error "validator eviction activation precedes durable head"
        else if eviction.epoch <> head then
          Error "validator eviction source differs from durable head"
        else Ok ()
    in
    let select validator_set fingerprint =
      let next, next_stake =
        match !scheduled with
        | Some config when
            ((weighted ()
              && same_validator_set validator_set config.validator_set)
             || same_validator_set validator_set
              (Octra_consensus.C_types.validator_set_for_epoch ~policy:quorum
                 ~chain_id:runtime.chain_id ~epoch_id:config.activate_epoch
                 config.validator_set))
            && String.equal fingerprint config.fingerprint ->
              None, config.validator_set
        | current -> current, !stake
      in
      let light = Validator_config.light_scheduled_of_driver ~policy:quorum
        ~chain_id:runtime.chain_id next in
      match install_set ?profile ?policy runtime view validator_set light with
      | Error _ as error -> error
      | Ok () ->
        active := validator_set;
        stake := next_stake;
        scheduled := next;
        Ok ()
    in
    let install scheduled_driver =
      let light =
        Validator_config.light_scheduled_of_driver ~policy:quorum
          ~chain_id:runtime.chain_id
          scheduled_driver
      in
      let open Lwt.Syntax in
      let* () =
        install_runtime_validator_config ?profile ?policy
          runtime
          view
          !active
          light
      in
      scheduled := scheduled_driver;
      Lwt.return_unit
    in
    {
      view;
      prepare_set = (fun ~epoch validator_set ->
        let fingerprint = match !scheduled with
          | Some config when Int64.compare epoch config.activate_epoch >= 0 -> config.fingerprint
          | _ -> "" in
        select validator_set fingerprint);
      load_scheduled_validator_set_config = (fun () ->
        let open Lwt.Syntax in
        let* loaded = load_runtime_persistent_update ~check:check_plan runtime in
        match loaded with
        | None -> Lwt.return_none
        | Some config ->
          let current, projected =
            if weighted ()
            then !stake, config.validator_set
            else !active, Octra_consensus.C_types.validator_set_for_epoch ~policy:quorum
              ~chain_id:runtime.chain_id ~epoch_id:(runtime.current_height ()) config.validator_set in
          let next =
            if same_validator_set current projected
               && Int64.compare config.activate_epoch (runtime.current_height ()) <= 0 then
              None
            else
              Some config
          in
          let* () =
            if same_scheduled !scheduled next then Lwt.return_unit
            else install next
          in
          Lwt.return next);
      activate_validator_set = (fun validator_set fingerprint ->
        match select validator_set fingerprint with
        | Ok () -> Lwt.return_unit
        | Error reason -> Lwt.fail_with reason);
      activate_validator_set_relief = (fun validator_set _ ->
        active := validator_set;
        install !scheduled);
    }