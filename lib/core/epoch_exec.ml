(* SPDX-License-Identifier: BSD-3-Clause *)
(* Copyright (c) 2023-2026 Octra Labs <dev@octra.org> *)

type reward_validator = {
  address : string;
  public_key : string option;
  weight : Z.t;
}

type reward_attribution = {
  proposer_addr : string;
  proposer_public_key : string option;
  validators : reward_validator list;
}

type env = {
  chain_id : string;
  epoch_id : int;
  proposer_addr : string;
  validator_addrs : string list;
  validator_pubkeys : (string * string) list;
  prev_state_root : string;
  epoch_ts : float;
  ready_state_root_at : (int -> string option Lwt.t) option;
  ready_max_lag : int;
}

type 'a rejection = {
  tx : 'a;
  error_type : string;
  reason : string;
  charged : bool;
}

type tx_reject = Transaction.t rejection

type tx_effect =
  | Confirmed of Z.t
  | Rejected_after_fee of {
      fee : Z.t;
      error_type : string;
      reason : string;
    }

type 'a entries = {
  confirmed : ('a * int) list;
  rejected : 'a rejection list;
  confirmed_fees : Z.t;
  tx_count : int;
}

type artifacts = Transaction.t entries

type 'a executed = {
  post_state_root : string;
  artifacts : 'a entries;
}

type exec_result = Transaction.t executed

type account_ops = {
  mem : string -> bool;
  find_opt : string -> Ledger_types.account option;
  total_supply : unit -> Z.t;
  debit : string -> Z.t -> int -> (unit, string) Stdlib.result;
  debit_amount_only : string -> Z.t -> (unit, string) Stdlib.result;
  credit : string -> Z.t -> (unit, string) Stdlib.result;
  add_account : string -> Z.t -> (unit, string) Stdlib.result;
  add_account_with_pubkey : string -> Z.t -> string -> (unit, string) Stdlib.result;
  register_public_key : string -> string -> unit;
  apply_op01_burn : from:string -> to_:string -> Z.t -> int ->
    (unit, string) Stdlib.result;
}

type fold_ctx = {
  mode : Rule_graph.mode;
  ready_mode : Rule_graph.mode;
  ready_ref_mode : Rule_graph.mode;
  live_mode : Rule_graph.mode;
  seat_mode : Rule_graph.mode;
  open_mode : Rule_graph.mode;
  account_mode : Rule_graph.mode;
  standard_mode : Rule_graph.mode;
  plan_mode : Rule_graph.mode;
  exit_mode : Rule_graph.mode;
  ready_exec_mode : Rule_graph.mode;
  program_mode : Rule_graph.mode;
  program_overlap : bool;
  fhe_work : Rule_graph.mode;
  proof_exec : Rule_graph.mode;
  proof_key : Rule_graph.mode;
  registered : bool;
  slots : bool;
  scalar_work : bool option;
  vm_bytes : Rule_graph.mode;
  program_records : Rule_graph.mode;
  duty_marks : Rule_graph.mode;
  wasm_float : Rule_graph.mode;
  math : bool;
  cap_mode : Set_fold.cap_mode;
  ready_config_hash : string option;
  start : int64;
  profile_start : int64;
  parent : Octra_consensus.C_types.parent_commit option;
  members : string list;
  terms : Set_terms.t option;
}

let ledger_ops (l : Ledger.t) : account_ops = {
  mem = (fun a -> Ledger.mem l a);
  find_opt = (fun a -> Ledger.find_opt l a);
  total_supply = (fun () -> Ledger.get_total_supply l);
  debit = (fun a amt n -> Ledger.debit l a amt n);
  debit_amount_only = (fun a amt -> Ledger.debit_amount_only l a amt);
  credit = (fun a amt -> Ledger.credit l a amt);
  add_account = (fun a amt -> Ledger.add_account l a amt);
  add_account_with_pubkey = (fun a amt pk -> Ledger.add_account_with_pubkey l a amt pk);
  register_public_key = (fun a pk -> Ledger.register_public_key l a pk);
  apply_op01_burn = (fun ~from ~to_ amt n ->
    Ledger.apply_op01_burn l ~from ~to_ amt n);
}

let overlay_ops (o : Ledger.Overlay.overlay) : account_ops = {
  mem = (fun a -> Ledger.Overlay.mem o a);
  find_opt = (fun a -> Ledger.Overlay.find_opt o a);
  total_supply = (fun () -> Ledger.Overlay.total_supply o);
  debit = (fun a amt n -> Ledger.Overlay.debit o a amt n);
  debit_amount_only = (fun a amt -> Ledger.Overlay.debit_amount_only o a amt);
  credit = (fun a amt -> Ledger.Overlay.credit o a amt);
  add_account = (fun a amt -> Ledger.Overlay.add_account o a amt);
  add_account_with_pubkey = (fun a amt pk -> Ledger.Overlay.add_account_with_pubkey o a amt pk);
  register_public_key = (fun a pk -> Ledger.Overlay.register_public_key o a pk);
  apply_op01_burn = (fun ~from ~to_ amt nonce ->
    Ledger.Overlay.apply_op01_burn o ~from ~to_ amt nonce);
}

type closing = {
  quorum : Octra_consensus.C_quorum_policy.t;
  authority : Reward_time.authority option;
  election : Reward_assignment.election option;
}
type elect = Octra_consensus.C_types.validator_set -> (Reward_assignment.election option, string) result Lwt.t
type closing_source = {
  quorum_at : Octra_consensus.C_quorum_policy.t option;
  parent : Reward_time.schedule -> (Reward_time.authority * elect option, string) result Lwt.t;
}

type backend = {
  store : Store_irmin.t;
  ledger : Ledger.t;
  ops : account_ops;
  compute : Compute_bill.verifier option;
  emission_policy : Emission_policy.t;
  emission_schedule : Emission_schedule.t;
  legacy_total_supply : string option;
  private_result_policy : int -> Private_result_policy.t;
  validator_policy : Validator_policy.t;
  proof_mode : Rule_graph.mode;
  math : bool;
  fold : int -> (fold_ctx, string) result;
  execution_profile : chain_id:string -> epoch:int -> string option;
  voting_set : (int * Octra_consensus.C_types.validator_set) option;
  reward_ready : Reward_ready.context option;
  rules : Rule_graph.t option;
  prices : Fee_state.block option;
  closing_source : closing_source option;
  closing : closing option;
  reward_policy : Reward_cycle.policy option;
  fold_parent : (Set_fold.parent_view, string) result option;
  begin_batch : Rule_graph.mode -> unit Lwt.t;
  commit_batch : unit -> unit Lwt.t;
  flush_dirty : unit -> unit Lwt.t;
  get_head_hash : unit -> string option Lwt.t;
  set_meta : string -> string -> unit Lwt.t;
}

type execution_marker = {
  epoch : int;
  profile : string;
}

let execution_meta_key = "execution_profile"

let execution_marker_to_string (marker : execution_marker) =
  if marker.epoch < 0 || marker.epoch = max_int then
    Error "execution profile epoch is invalid"
  else if String.length marker.profile <> 32 then
    Error "execution profile hash is invalid"
  else
    let hex = "0123456789abcdef" in
    let bytes = Bytes.create 64 in
    String.iteri (fun index value ->
      let byte = Char.code value in
      Bytes.set bytes (index * 2) hex.[byte lsr 4];
      Bytes.set bytes (index * 2 + 1) hex.[byte land 15]) marker.profile;
    Ok (Yojson.Safe.to_string (`Assoc [
      "epoch", `Int marker.epoch;
      "profile", `String (Bytes.unsafe_to_string bytes);
    ]))

let execution_marker_of_string raw =
  let invalid () = Error "execution profile marker is invalid" in
  if String.length raw > 256 then invalid ()
  else
    try
      match Yojson.Safe.from_string raw with
      | `Assoc fields ->
        begin match List.sort (fun (left, _) (right, _) -> String.compare left right) fields with
        | ["epoch", `Int epoch; "profile", `String hex]
          when epoch >= 0 && epoch < max_int && String.length hex = 64
            && String.for_all (function '0' .. '9' | 'a' .. 'f' -> true | _ -> false) hex ->
          let digit = function
            | '0' .. '9' as value -> Char.code value - Char.code '0'
            | value -> Char.code value - Char.code 'a' + 10 in
          let profile = String.init 32 (fun index ->
            Char.chr ((digit hex.[index * 2] lsl 4) lor digit hex.[index * 2 + 1])) in
          Ok { epoch; profile }
        | _ -> invalid ()
        end
      | _ -> invalid ()
    with Yojson.Json_error _ -> invalid ()

let check_execution ?(different = fun ~stored:_ ~expected:_ -> "execution profile hash differs")
    ~profile ~chain_id ~epoch marker =
  match profile ~chain_id ~epoch, marker with
  | None, None -> Ok ()
  | None, Some _ -> Error "execution profile marker is unexpected"
  | Some expected, _ when String.length expected <> 32 ->
    Error "execution profile hash is invalid"
  | Some _, None -> Error "execution profile marker is missing"
  | Some expected, Some raw ->
    Result.bind (execution_marker_of_string raw) (fun marker ->
      if marker.epoch <> epoch then Error "execution profile epoch differs"
      else if marker.profile <> expected then Error (different ~stored:marker.profile ~expected)
      else Ok ())

let check_execution_epochs ~epoch ~last ~current =
  if epoch < 0 || epoch = max_int then Error "execution profile epoch is invalid"
  else if last <> Some (string_of_int epoch) then
    Error "execution profile last epoch differs"
  else if current <> Some (string_of_int (epoch + 1)) then
    Error "execution profile current epoch differs"
  else Ok ()

let check_execution_read ?different ~profile ~chain_id ~epoch read =
  let open Lwt.Syntax in
  let expected = profile ~chain_id ~epoch in
  let* marker = read execution_meta_key in
  match check_execution ?different ~profile:(fun ~chain_id:_ ~epoch:_ -> expected)
    ~chain_id ~epoch marker with
  | Error error -> Lwt.return_error error
  | Ok () ->
    match expected with
    | None -> Lwt.return_ok ()
    | Some _ ->
      let* last = read "last_epoch" in
      let* current = read "current_epoch" in
      Lwt.return (check_execution_epochs ~epoch ~last ~current)

let check_execution_state ~profile ~chain_id ~epoch store =
  check_execution_read ~profile ~chain_id ~epoch (Store_irmin.get_meta store)

let membership_mode backend (env : env) =
  Validator_policy.seatless backend.rules ~chain_id:env.chain_id ~epoch:env.epoch_id

let capture_execution ~backend ~(env : env) =
  let expected = backend.execution_profile ~chain_id:env.chain_id ~epoch:env.epoch_id in
  let previous = match expected with
    | Some _ when env.epoch_id > 0 ->
      backend.execution_profile ~chain_id:env.chain_id ~epoch:(env.epoch_id - 1)
    | _ -> None in
  let fold_parent =
    if membership_mode backend env <> Rule_graph.Active then None
    else match backend.fold env.epoch_id with
      | Ok {mode = Rule_graph.Active; parent = Some parent; duty_marks; _} ->
        Some (Set_fold.prepare_parent ?rules:backend.rules ~marks:(duty_marks = Rule_graph.Active) ~chain_id:env.chain_id parent)
      | Error _ | Ok _ -> None in
  { backend with fold_parent; execution_profile = (fun ~chain_id ~epoch ->
      if chain_id = env.chain_id && epoch = env.epoch_id then expected
      else if env.epoch_id > 0 && chain_id = env.chain_id && epoch = env.epoch_id - 1 then previous
      else backend.execution_profile ~chain_id ~epoch) }

let check_execution_parent ~backend ~(env : env) =
  let open Lwt.Syntax in
  let* outputs = match backend.rules with
    | Some rules -> Reward_origin.check_outputs ~epoch:env.epoch_id (Store_irmin.get_meta backend.store) rules
    | None -> Lwt.return_ok () in
  match outputs with
  | Error reason -> Lwt.return_error reason
  | Ok () ->
  match backend.execution_profile ~chain_id:env.chain_id ~epoch:env.epoch_id with
  | None -> Lwt.return_ok ()
  | Some expected ->
    if env.epoch_id <= 0 || env.epoch_id = max_int then
      Lwt.return_error "execution profile epoch is invalid"
    else if String.length expected <> 32 then
      Lwt.return_error "execution profile hash is invalid"
    else
      let previous = env.epoch_id - 1 in
      let* last = Store_irmin.get_meta backend.store "last_epoch" in
      let* current = Store_irmin.get_meta backend.store "current_epoch" in
      match check_execution_epochs ~epoch:previous ~last ~current with
      | Error error -> Lwt.return_error error
      | Ok () ->
        let* marker = Store_irmin.get_meta backend.store execution_meta_key in
        Lwt.return (check_execution ~profile:backend.execution_profile
          ~chain_id:env.chain_id ~epoch:previous marker)

let resolve_legacy_total = function
  | Some _ as value -> value
  | None -> Emission_policy.legacy_total Sys.getenv_opt

let prior_fold _ =
  Ok {
    mode = Rule_graph.Prior;
    ready_mode = Rule_graph.Prior;
    ready_ref_mode = Rule_graph.Prior;
    live_mode = Rule_graph.Prior;
    seat_mode = Rule_graph.Prior;
    open_mode = Rule_graph.Prior;
    account_mode = Rule_graph.Prior;
    standard_mode = Rule_graph.Prior;
    plan_mode = Rule_graph.Prior;
    exit_mode = Rule_graph.Prior;
    ready_exec_mode = Rule_graph.Prior;
    program_mode = Rule_graph.Prior;
    program_overlap = false;
    fhe_work = Rule_graph.Prior;
    proof_exec = Rule_graph.Prior;
    proof_key = Rule_graph.Prior;
    registered = false;
    slots = false;
    scalar_work = None;
    vm_bytes = Rule_graph.Prior;
    program_records = Rule_graph.Prior;
    duty_marks = Rule_graph.Prior;
    wasm_float = Rule_graph.Prior;
    math = false;
    cap_mode = Set_fold.Reject;
    ready_config_hash = None;
    start = 0L;
    profile_start = 0L;
    parent = None;
    members = [];
    terms = None;
  }

let make_live_backend ?compute ?emission_policy ?emission_schedule ?legacy_total_supply
    ?sender_key_activation_epoch ?private_result_policy ?validator_policy
    ?rules ?voting_set ?reward_ready ?reward_policy ?closing_source ?closing
    ?(execution_profile = fun ~chain_id:_ ~epoch:_ -> None)
    ?(proof_mode=Rule_graph.Active) ?(math=false) ?(fold=prior_fold)
    store ledger = {
  store;
  ledger;
  ops = ledger_ops ledger;
  compute;
  emission_policy = Option.value emission_policy ~default:(Emission_policy.of_env Sys.getenv_opt);
  emission_schedule =
    (match emission_schedule with
    | Some schedule -> schedule
    | None -> Emission_schedule.of_env_exn Sys.getenv_opt);
  legacy_total_supply = resolve_legacy_total legacy_total_supply;
  private_result_policy = Sender_key_policy.resolve ?activation_epoch:sender_key_activation_epoch private_result_policy;
  validator_policy =
    (match validator_policy with
    | Some policy -> policy
    | None -> Validator_policy.historical rules Sys.getenv_opt);
  proof_mode;
  math;
  fold;
  execution_profile;
  voting_set;
  reward_ready;
  rules;
  prices = None;
  closing_source;
  closing;
  reward_policy;
  fold_parent = None;
  begin_batch = (fun mode -> Store_irmin.begin_epoch_batch ~mode store);
  commit_batch = (fun () -> Store_irmin.commit_epoch_batch store "epoch");
  flush_dirty = (fun () -> Ledger.flush_dirty_lwt ledger);
  get_head_hash = (fun () -> Store_irmin.get_head_hash store);
  set_meta = (fun k v -> Store_irmin.set_meta store k v);
}

let make_overlay_backend ?compute ?emission_policy ?emission_schedule
    ?legacy_total_supply ?sender_key_activation_epoch ?private_result_policy ?validator_policy
    ?voting_set ?reward_ready
    ?(execution_profile = fun ~chain_id:_ ~epoch:_ -> None)
    ?(proof_mode=Rule_graph.Active) ?(math=false) ?(fold=prior_fold) store ledger overlay = {
  store;
  ledger;
  ops = overlay_ops overlay;
  compute;
  emission_policy = Option.value emission_policy ~default:(Emission_policy.of_env Sys.getenv_opt);
  emission_schedule =
    (match emission_schedule with
    | Some schedule -> schedule
    | None -> Emission_schedule.of_env_exn Sys.getenv_opt);
  legacy_total_supply = resolve_legacy_total legacy_total_supply;
  private_result_policy = Sender_key_policy.resolve ?activation_epoch:sender_key_activation_epoch private_result_policy;
  validator_policy =
    (match validator_policy with
    | Some policy -> policy
    | None -> Validator_policy.of_env_exn Sys.getenv_opt);
  proof_mode;
  math;
  fold;
  execution_profile;
  voting_set;
  reward_ready;
  rules = None;
  prices = None;
  closing_source = None;
  closing = None;
  reward_policy = None;
  fold_parent = None;
  begin_batch = (fun mode -> Store_irmin.begin_epoch_batch ~mode store);
  commit_batch = (fun () -> Store_irmin.commit_epoch_batch store "epoch_overlay");
  flush_dirty = (fun () -> Lwt.return_unit);
  get_head_hash = (fun () -> Store_irmin.get_head_hash store);
  set_meta = (fun k v -> Store_irmin.set_meta store k v);
}

type reward_plan = {
  base_reward : Z.t;
  fees_burned : Z.t;
  fees_rewarded : Z.t;
  total_reward : Z.t;
  reward_burned : Z.t;
  excluded : string list;
  proposer_total : Z.t;
  each_validator : Z.t;
  remainder : Z.t;
  new_emission_remaining : Z.t;
  new_total_supply : Z.t option;
  new_supply_retired : Z.t;
  supply_tracking_active : bool;
}

let build_reward_plan_with_base ~fee_burn_active ~supply_retired
    ~base_reward ~validator_count ~emission_remaining ~confirmed_fees
    ~prev_supply =
  if validator_count <= 0 then
    Error "reward plan requires active validators"
  else if Z.sign supply_retired < 0 then
    Error "negative retired supply"
  else
    match Fee_policy.split ~active:fee_burn_active confirmed_fees with
    | Error error -> Error error
    | Ok fee_split ->
      match Emission_policy.validate_state
        ~emission_remaining
        ~total_supply:prev_supply with
      | Error error -> Error error
      | Ok headroom ->
      if Z.sign base_reward < 0 then
        Error "negative base reward"
      else if Z.gt base_reward emission_remaining then
        Error "base reward exceeds emission reserve"
      else if Z.gt base_reward headroom then
        Error "base reward exceeds supply headroom"
      else
        let total_reward = Z.add base_reward fee_split.rewarded in
        let n = Z.of_int validator_count in
        begin
          match Reward_policy.split total_reward with
          | Error error -> Error error
          | Ok (proposer_cut, validator_pool) ->
            let each_validator = Z.div validator_pool n in
            let remainder = Z.sub validator_pool (Z.mul each_validator n) in
            let proposer_total = Z.add proposer_cut remainder in
            let new_emission_remaining = Z.sub emission_remaining base_reward in
            let new_total_supply =
              Z.sub
                (Z.add prev_supply base_reward)
                fee_split.burned
            in
            let new_supply_retired = Z.add supply_retired fee_split.burned in
            if Z.sign new_total_supply < 0 then
              Error "fee burn exceeds total supply"
            else if fee_burn_active
                    && not
                      (Z.equal
                         (Z.add
                            new_total_supply
                            (Z.add new_emission_remaining new_supply_retired))
                         Denomination.max_supply) then
              Error "supply envelope transition mismatch"
            else
              Ok {
                base_reward;
                fees_burned = fee_split.burned;
                fees_rewarded = fee_split.rewarded;
                total_reward;
                reward_burned = Z.zero;
                excluded = [];
                proposer_total;
                each_validator;
                remainder;
                new_emission_remaining;
                new_total_supply = Some new_total_supply;
                new_supply_retired;
                supply_tracking_active = fee_burn_active;
              }
        end

let reward_public_key env (reward : reward_attribution) addr =
  if String.equal addr reward.proposer_addr then
    reward.proposer_public_key
  else
    match
      reward.validators
      |> List.find_opt (fun validator -> String.equal validator.address addr)
    with
    | Some validator ->
      begin
        match validator.public_key with
        | Some _ as public_key -> public_key
        | None -> List.assoc_opt addr env.validator_pubkeys
      end
    | None -> List.assoc_opt addr env.validator_pubkeys

let ensure_reward_account ~backend ~env
    ~(reward : reward_attribution) addr =
  let known_pk = reward_public_key env reward addr in
  match backend.ops.find_opt addr with
  | Some a ->
    (match a.Ledger_types.public_key, known_pk with
     | None, Some pk -> backend.ops.register_public_key addr pk
     | _ -> ());
    Lwt.return_unit
  | None ->
    let result =
      match known_pk with
      | Some pk -> backend.ops.add_account_with_pubkey addr Z.zero pk
      | None -> backend.ops.add_account addr Z.zero
    in
    match result with
    | Ok () -> Lwt.return_unit
    | Error error ->
      Lwt.fail_with (Printf.sprintf "reward account failed addr = %s reason = %s" addr error)

let check_reward_supply backend plan =
  if Z.leq plan.total_reward Z.zero then
    Lwt.return_unit
  else if Z.gt (Z.add (backend.ops.total_supply ()) plan.total_reward)
      Denomination.max_supply then
    Lwt.fail_with "reward supply cap rejected"
  else
    Lwt.return_unit

let credit_reward backend addr amount =
  if Z.leq amount Z.zero then
    Lwt.return_unit
  else
    match backend.ops.credit addr amount with
    | Ok () -> Lwt.return_unit
    | Error error ->
      Lwt.fail_with (Printf.sprintf "reward credit failed addr = %s reason = %s" addr error)

let check_reward_credits backend ~before plan =
  let actual = backend.ops.total_supply () in
  let expected = Z.add before plan.total_reward in
  if Z.equal actual expected then
    Lwt.return_unit
  else
    Lwt.fail_with
      (Printf.sprintf
         "reward credit mismatch expected = %s actual = %s"
         (Z.to_string expected)
         (Z.to_string actual))

type reward_credit = {
  address : string;
  proposer : bool;
  validator : bool;
  amount : Z.t;
}

let sum_reward_credits credits =
  List.fold_left (fun total (credit : reward_credit) -> Z.add total credit.amount) Z.zero credits

let net_reward_credits plan credits =
  if Z.sign plan.total_reward < 0 || Z.sign plan.reward_burned < 0 then
    Error "reward amounts are negative"
  else if plan.excluded <> List.sort_uniq String.compare plan.excluded then
    Error "reward exclusions are not ordered and unique"
  else if not (Z.equal (sum_reward_credits credits)
      (Z.add plan.total_reward plan.reward_burned)) then
    Error "reward distribution total mismatch"
  else
    let burned, credits = List.partition (fun (credit : reward_credit) ->
      List.mem credit.address plan.excluded) credits in
    if not (Z.equal (sum_reward_credits burned) plan.reward_burned)
       || not (Z.equal (sum_reward_credits credits) plan.total_reward) then
      Error "reward burn distribution mismatch"
    else Ok credits

let canonical_reward_validators (validators : reward_validator list) =
  List.sort
    (fun (left : reward_validator) (right : reward_validator) ->
      String.compare left.address right.address)
    validators

let reward_credits (reward : reward_attribution) plan =
  let validators = canonical_reward_validators reward.validators in
  let addresses =
    List.map
      (fun (validator : reward_validator) -> validator.address)
      validators
  in
  if validators = [] then
    Error "reward distribution requires validators"
  else if addresses <> List.sort_uniq String.compare addresses then
    Error "reward distribution has duplicate validators"
  else if
    List.exists
      (fun (validator : reward_validator) -> Z.sign validator.weight <= 0)
      validators
  then
    Error "reward distribution has non-positive weight"
  else
    let total_weight =
      List.fold_left
        (fun total (validator : reward_validator) ->
          Z.add total validator.weight)
        Z.zero
        validators
    in
    if Z.sign total_weight <= 0 then
      Error "reward distribution total weight is not positive"
    else
      let validator_count = Z.of_int (List.length validators) in
      let validator_pool =
        Z.add
          (Z.mul plan.each_validator validator_count)
          plan.remainder
      in
      let proposer_base = Z.sub plan.proposer_total plan.remainder in
      if Z.sign proposer_base < 0 then
        Error "reward proposer base is negative"
      else
        let shares =
          List.map
            (fun (validator : reward_validator) ->
              validator,
              Z.div
                (Z.mul validator_pool validator.weight)
                total_weight)
            validators
        in
        let distributed =
          List.fold_left
            (fun total (_, amount) -> Z.add total amount)
            Z.zero
            shares
        in
        let proposer_amount =
          Z.add proposer_base (Z.sub validator_pool distributed)
        in
        let table = Hashtbl.create (List.length validators + 1) in
        let add address ~proposer ~validator amount =
          let prior =
            Option.value
              ~default:{
                address;
                proposer = false;
                validator = false;
                amount = Z.zero;
              }
              (Hashtbl.find_opt table address)
          in
          Hashtbl.replace table address {
            address;
            proposer = prior.proposer || proposer;
            validator = prior.validator || validator;
            amount = Z.add prior.amount amount;
          }
        in
        List.iter
          (fun ((validator : reward_validator), amount) ->
            add
              validator.address
              ~proposer:false
              ~validator:true
              amount)
          shares;
        add
          reward.proposer_addr
          ~proposer:true
          ~validator:false
          proposer_amount;
        let credits =
          Hashtbl.to_seq_values table
          |> List.of_seq
          |> List.filter (fun credit -> Z.sign credit.amount > 0)
          |> List.sort (fun left right -> String.compare left.address right.address)
        in
        net_reward_credits plan credits

let validator_penalty_key address = "validator_penalty:" ^ address

let validator_penalties ?rules ~read ~chain_id ~epoch_id addresses =
  if Validator_policy.seatless rules ~chain_id ~epoch:epoch_id <> Rule_graph.Active then Lwt.return []
  else Lwt_list.filter_s (fun address ->
    Lwt.map Option.is_some (read (validator_penalty_key address)))
    (List.sort_uniq String.compare addresses)

let reward_addresses (reward : reward_attribution) =
  reward.proposer_addr :: List.map (fun (member : reward_validator) -> member.address) reward.validators

let reward_exclusions ?rules ?(penalized = []) ~chain_id ~epoch_id ~registry ~(reward : reward_attribution) () =
  match Validator_policy.seatless rules ~chain_id ~epoch:epoch_id with
  | Rule_graph.Prior -> Ok []
  | Rule_graph.Active ->
    let ( let* ) = Result.bind in
    let* registry = match registry with
      | None -> Ok Validator_registry.empty
      | Some raw -> Validator_registry.of_string raw in
    let addresses = reward_addresses reward in
    let records = Validator_registry.slashes registry |> List.filter_map
      (fun (record : Validator_registry.slash_record) ->
        let epoch = Int64.of_int epoch_id in
        if record.applied_epoch <= epoch
           && List.mem record.offender addresses
        then Some record.offender else None) in
    Ok (List.sort_uniq String.compare (records @ List.filter (fun address -> List.mem address addresses) penalized))

let prepare_reward_plan ?rules ?penalized ~chain_id ~epoch_id ~registry ~reward plan =
  let ( let* ) = Result.bind in
  if not (Z.equal plan.reward_burned Z.zero) || plan.excluded <> [] then
    Error "reward plan is already prepared"
  else
    let* excluded = reward_exclusions ?rules ?penalized ~chain_id ~epoch_id ~registry ~reward () in
    if excluded = [] then Ok plan
    else
      let* credits = reward_credits reward plan in
      let burned = List.filter (fun (credit : reward_credit) ->
        List.mem credit.address excluded) credits |> sum_reward_credits in
      let next = {plan with excluded; reward_burned = burned;
        total_reward = Z.sub plan.total_reward burned;
        new_total_supply = Option.map (fun supply -> Z.sub supply burned) plan.new_total_supply;
        new_supply_retired = Z.add plan.new_supply_retired burned} in
      if not (Option.fold ~none:false ~some:(fun value -> Z.sign value >= 0) next.new_total_supply) then Error "reward burn exceeds total supply"
      else
        let* _ = reward_credits reward next in
        Ok next

let reward_credits_at ?rules ?penalized ~chain_id ~epoch_id ~registry ~reward plan =
  let ( let* ) = Result.bind in
  let* excluded = reward_exclusions ?rules ?penalized ~chain_id ~epoch_id ~registry ~reward () in
  if excluded <> plan.excluded then Error "reward exclusions differ from applied slashes"
  else reward_credits reward plan

let default_reward (env : env) : reward_attribution =
  let validators =
    match env.validator_addrs with
    | [] -> [env.proposer_addr]
    | values -> values
  in
  {
    proposer_addr = env.proposer_addr;
    proposer_public_key =
      List.assoc_opt env.proposer_addr env.validator_pubkeys;
    validators =
      List.map
        (fun address -> {
          address;
          public_key = List.assoc_opt address env.validator_pubkeys;
          weight = Z.one;
        })
        validators;
  }

let finish_epoch ~backend ~env =
  let open Lwt.Syntax in
  let execution = backend.execution_profile ~chain_id:env.chain_id ~epoch:env.epoch_id in
  let* () = match execution with
    | None -> Lwt.return_unit
    | Some profile ->
      begin match execution_marker_to_string { epoch = env.epoch_id; profile } with
      | Error error -> Lwt.fail_with error
      | Ok raw -> backend.set_meta execution_meta_key raw
      end in
  let* () = backend.set_meta "last_epoch" (string_of_int env.epoch_id) in
  backend.set_meta "current_epoch" (string_of_int (env.epoch_id + 1))

let with_reward_profile backend = function
  | None -> backend
  | Some (profile : Reward_profile.t) -> {backend with
      reward_ready = Some profile.context; reward_policy = Some profile.policy}

let reward_backend ~backend ~env =
  let open Lwt.Syntax in
  let* selected = Reward_profile.load ~rules:backend.rules ~read:(Store_irmin.get_meta backend.store)
    ~chain_id:env.chain_id ~epoch:env.epoch_id in
  match selected with
  | Error reason -> Lwt.fail_with reason
  | Ok None when Option.fold ~none:false ~some:Rule_graph.has_table backend.rules ->
    Lwt.return {backend with reward_ready = None; reward_policy = None; closing = None}
  | Ok profile -> Lwt.return (with_reward_profile backend profile)

let voting_set_with policy ~backend ~(env : env) =
  let module C = Octra_consensus.C_types in
  let ( let* ) = Result.bind in
  match backend.voting_set with
  | None -> Error "epoch voting set is missing"
  | Some (epoch, _) when epoch <> env.epoch_id -> Error "epoch voting set height differs"
  | Some (_, set) ->
    let* set = C.structural_validator_set_for_epoch ?policy
      ~chain_id:env.chain_id ~epoch_id:(Int64.of_int env.epoch_id) set
      |> Result.map_error C.set_error_message in
    let members = List.map (fun member ->
      member.C.address, Base64.encode_exn member.pubkey) set.C.validators
      |> List.sort compare in
    if members <> List.sort compare env.validator_pubkeys
      || List.map fst members <> List.sort String.compare env.validator_addrs then
      Error "epoch voting set members differ"
    else Ok set

let current_voting_set ~backend ~(env : env) =
  voting_set_with (Validator_policy.voting backend.rules ~chain_id:env.chain_id) ~backend ~env

let prepare_reward_period ~backend ~(env : env) =
  match backend.reward_policy, backend.reward_ready with
  | Some policy, Some context ->
    let open Lwt.Syntax in
    let* closing = if not (Reward_time.uses_finalized_clock context.clock) then Lwt.return_none else
      match backend.closing_source with
      | Some {quorum_at = Some quorum; parent} ->
        let* state = Store_irmin.get_meta backend.store Reward_ready.meta_key in
        let waiting = state = Some Reward_ready.awaiting_bonds in
        let initial = waiting && Option.is_some (Rule_graph.first_parent backend.rules ~epoch:(Int64.of_int env.epoch_id)) in
        let+ authority, election = if state = Some Reward_ready.unopened || initial then Lwt.return (None, None) else
          let* result = parent context.clock in
          let active, elect = Reward_payout.unwrap result in
          let+ election = match waiting, elect with
            | false, _ -> Lwt.return_none
            | true, Some read ->
              let set = voting_set_with (Some quorum) ~backend ~env |> Reward_payout.unwrap in
              Lwt.map Reward_payout.unwrap (read set)
            | true, None -> Lwt.fail_with "reward election reader is missing" in
          Some active, election in
        Some {quorum; authority; election}
      | _ -> Lwt.fail_with "reward closing policy is missing" in
    let election = Option.bind closing (fun term -> term.election) in
    let+ profile = Reward_origin.prepare ?rules:backend.rules ?election backend.store ~write:backend.set_meta ~epoch:env.epoch_id
      ~epoch_ts:env.epoch_ts Reward_profile.{policy; context} in
    with_reward_profile {backend with closing} (Some profile)
  | _ -> Lwt.return backend

let settle_timed_epoch ~backend ~env ~paid =
  let open Lwt.Syntax in
  let backend = capture_execution ~backend ~env in
  let* checked = check_execution_parent ~backend ~env in
  let () = match checked with Ok () -> () | Error reason -> failwith reason in
  let policy = Option.map (fun closing -> closing.quorum) backend.closing in
  let set = voting_set_with policy ~backend ~env |> Reward_payout.unwrap in
  match backend.reward_policy, backend.reward_ready with
  | Some policy, Some context ->
    let* result = Tx_savepoint.run ~store:backend.store ~ledger:backend.ledger (fun () ->
      let authority = Option.bind backend.closing (fun closing -> closing.authority) in
      let election = Option.bind backend.closing (fun closing -> closing.election) in
      let* result = Reward_epoch.apply_with ?rules:backend.rules ?election authority ~voting_set:set ~context ~policy ~store:backend.store ~ledger:backend.ledger
        ~write:backend.set_meta ~epoch:env.epoch_id ~epoch_ts:env.epoch_ts ~proposer:env.proposer_addr ~paid in
      match result with
      | Error _ as error -> Lwt.return error
      | Ok result ->
        let* () = finish_epoch ~backend ~env in
        Lwt.return_ok result) in
    begin match result with Ok result -> Lwt.return result | Error reason -> Lwt.fail_with reason end
  | _ -> Lwt.fail_with "timed reward profile is incomplete"

let apply_epoch_footer_with_reward ~reward ~backend ~env ~plan =
  let open Lwt.Syntax in
  let backend = capture_execution ~backend ~env in
  let* () =
    let* checked = check_execution_parent ~backend ~env in
    match checked with
    | Ok () -> Lwt.return_unit
    | Error error -> Lwt.fail_with error in
  let* () =
    match Emission_policy.check_reward backend.emission_policy plan.base_reward with
    | Ok () -> Lwt.return_unit
    | Error error -> Lwt.fail_with error
  in
  let* () = check_reward_supply backend plan in
  let supply_before_rewards = backend.ops.total_supply () in
  let* registry = match membership_mode backend env with
    | Rule_graph.Prior -> Lwt.return_none
    | Rule_graph.Active -> Store_irmin.get_meta backend.store Validator_registry.meta_key in
  let* penalized = validator_penalties ?rules:backend.rules ~read:(Store_irmin.get_meta backend.store) ~chain_id:env.chain_id ~epoch_id:env.epoch_id
    (reward_addresses reward) in
  let credits =
    if Z.leq plan.total_reward Z.zero && Z.equal plan.reward_burned Z.zero && plan.excluded = []
       && membership_mode backend env = Rule_graph.Prior
    then []
    else match reward_credits_at ?rules:backend.rules ~penalized ~chain_id:env.chain_id ~epoch_id:env.epoch_id
      ~registry ~reward plan with
      | Ok credits -> credits
      | Error error -> failwith error in
  let* () =
    if Z.leq plan.total_reward Z.zero then Lwt.return_unit
    else begin
      let reward_addrs =
        List.map (fun credit -> credit.address) credits
      in
      let* () =
        Lwt_list.iter_s
          (ensure_reward_account ~backend ~env ~reward)
          reward_addrs
      in
      let* () =
        Lwt_list.iter_s
          (fun credit -> credit_reward backend credit.address credit.amount)
          credits
      in
      check_reward_credits backend ~before:supply_before_rewards plan
    end
  in
  let* () =
    if Z.gt plan.base_reward Z.zero || Z.gt plan.fees_burned Z.zero
       || Z.gt plan.reward_burned Z.zero then begin
      let* () = backend.set_meta "emission_remaining" (Z.to_string plan.new_emission_remaining) in
      let* () = backend.set_meta "total_supply" (Z.to_string (Option.get plan.new_total_supply)) in
      if plan.supply_tracking_active || Z.gt plan.reward_burned Z.zero then
        backend.set_meta "supply_retired" (Z.to_string plan.new_supply_retired)
      else Lwt.return_unit
    end else Lwt.return_unit in
  finish_epoch ~backend ~env

let apply_epoch_footer ~backend ~env ~plan =
  apply_epoch_footer_with_reward
    ~reward:(default_reward env)
    ~backend
    ~env
    ~plan

let parse_circle_deploy_payload ?(resource_errors = false) tx =
  match tx.Transaction.message with
  | None -> Stdlib.Error ("malformed_transaction", "deploy_circle requires message payload")
  | Some payload_json ->
    begin
      try
        Chaos.fail_at_phase "circle_payload";
        let json = if resource_errors then Json_tree.read_plain payload_json
          else Json_tree.read payload_json in
        match Circles.deploy_payload_of_yojson json with
        | Ok payload -> Stdlib.Ok payload
        | Error e -> Stdlib.Error ("malformed_transaction", e)
      with
      | (Out_of_memory | Stack_overflow | Lwt.Canceled | Exec_resource.Unavailable _) as error
          when resource_errors -> raise error
      | e ->
        Stdlib.Error ("malformed_transaction_exception", Printexc.to_string e)
    end

let parse_circle_program_update_payload ?(resource_errors = false) tx =
  match tx.Transaction.message with
  | None -> Stdlib.Error ("malformed_transaction", "circle_program_update requires message payload")
  | Some payload_json ->
    begin
      try
        Chaos.fail_at_phase "circle_payload";
        let json = if resource_errors then Json_tree.read_plain payload_json
          else Json_tree.read payload_json in
        match Circles.program_update_payload_of_yojson json with
        | Ok payload -> Stdlib.Ok payload
        | Error e -> Stdlib.Error ("malformed_transaction", e)
      with
      | (Out_of_memory | Stack_overflow | Lwt.Canceled | Exec_resource.Unavailable _) as error
          when resource_errors -> raise error
      | e ->
        Stdlib.Error ("malformed_transaction_exception", Printexc.to_string e)
    end

let circle_update_input ?at ~resource_errors store tx =
  let open Lwt.Syntax in
  let parse () = parse_circle_program_update_payload ~resource_errors tx in
  let target () = Store_irmin.get_circle_info store tx.Transaction.to_ in
  match at with
  | Some (graph, epoch) when Rule_graph.table_started graph ~epoch:(Int64.of_int epoch) ->
    let* info = target () in
    begin match info with
    | Some {Circles.privacy_class = Public; _} ->
      Lwt.return (Result.map (fun payload -> payload, info) (parse ()))
    | _ -> Lwt.return_error Tx_envelope.update_refusal
    end
  | _ ->
    match parse () with
    | Error error -> Lwt.return_error error
    | Ok payload ->
      let* info = target () in
      Lwt.return_ok (payload, info)

let parse_circle_asset_put_payload tx =
  match tx.Transaction.message with
  | None -> Stdlib.Error ("malformed_transaction", "circle_asset_put requires message payload")
  | Some payload_json ->
    begin
      try
        match Circles.asset_put_payload_of_yojson (Json_tree.read payload_json) with
        | Ok payload -> Stdlib.Ok payload
        | Error e -> Stdlib.Error ("malformed_transaction", e)
      with e ->
        Stdlib.Error ("malformed_transaction_exception", Printexc.to_string e)
    end

let parse_circle_asset_put_encrypted_payload tx =
  match tx.Transaction.message with
  | None -> Stdlib.Error ("malformed_transaction", "circle_asset_put_encrypted requires message payload")
  | Some payload_json ->
    begin
      try
        match Circles.encrypted_asset_put_payload_of_yojson (Json_tree.read payload_json) with
        | Ok payload -> Stdlib.Ok payload
        | Error e -> Stdlib.Error ("malformed_transaction", e)
      with e ->
        Stdlib.Error ("malformed_transaction_exception", Printexc.to_string e)
    end

let parse_circle_sealed_slot_put_payload tx =
  match tx.Transaction.message with
  | None -> Stdlib.Error ("malformed_transaction", "circle_sealed_slot_put requires message payload")
  | Some payload_json ->
    begin
      try
        match Circles.sealed_slot_put_payload_of_yojson (Json_tree.read payload_json) with
        | Ok payload -> Stdlib.Ok payload
        | Error e -> Stdlib.Error ("malformed_transaction", e)
      with e ->
        Stdlib.Error ("malformed_transaction_exception", Printexc.to_string e)
    end

let parse_circle_slot_policy_put_payload tx =
  match tx.Transaction.message with
  | None -> Stdlib.Error ("malformed_transaction", "circle_slot_policy_put requires message payload")
  | Some payload_json ->
    begin
      try
        match Circles.slot_policy_put_payload_of_yojson (Json_tree.read payload_json) with
        | Ok payload -> Stdlib.Ok payload
        | Error e -> Stdlib.Error ("malformed_transaction", e)
      with e ->
        Stdlib.Error ("malformed_transaction_exception", Printexc.to_string e)
    end

let parse_circle_state_descriptor_put_payload tx =
  match tx.Transaction.message with
  | None -> Stdlib.Error ("malformed_transaction", "circle_state_descriptor_put requires message payload")
  | Some payload_json ->
    begin
      try
        match Circles.state_descriptor_put_payload_of_yojson (Json_tree.read payload_json) with
        | Ok payload -> Stdlib.Ok payload
        | Error e -> Stdlib.Error ("malformed_transaction", e)
      with e ->
        Stdlib.Error ("malformed_transaction_exception", Printexc.to_string e)
    end

let parse_circle_balance_cell_put_payload tx =
  match tx.Transaction.message with
  | None -> Stdlib.Error ("malformed_transaction", "circle_balance_cell_put requires message payload")
  | Some payload_json ->
    begin
      try
        match Circle_balance_cell.put_payload_of_yojson (Json_tree.read payload_json) with
        | Ok payload -> Stdlib.Ok payload
        | Error e -> Stdlib.Error ("malformed_transaction", e)
      with e ->
        Stdlib.Error ("malformed_transaction_exception", Printexc.to_string e)
    end

let parse_circle_register_cell_put_payload tx =
  match tx.Transaction.message with
  | None -> Stdlib.Error ("malformed_transaction", "circle_register_cell_put requires message payload")
  | Some payload_json ->
    begin
      try
        match Circle_register_cell.put_payload_of_yojson (Json_tree.read payload_json) with
        | Ok payload -> Stdlib.Ok payload
        | Error e -> Stdlib.Error ("malformed_transaction", e)
      with e ->
        Stdlib.Error ("malformed_transaction_exception", Printexc.to_string e)
    end

let parse_circle_transport_policy_put_payload tx =
  match tx.Transaction.message with
  | None -> Stdlib.Error ("malformed_transaction", "circle_transport_policy_put requires message payload")
  | Some payload_json ->
    begin
      try
        match Circles.transport_policy_put_payload_of_yojson (Json_tree.read payload_json) with
        | Ok payload -> Stdlib.Ok payload
        | Error e -> Stdlib.Error ("malformed_transaction", e)
      with e ->
        Stdlib.Error ("malformed_transaction_exception", Printexc.to_string e)
    end

let parse_circle_hfhe_policy_put_payload tx =
  match tx.Transaction.message with
  | None -> Stdlib.Error ("malformed_transaction", "circle_hfhe_policy_put requires message payload")
  | Some payload_json ->
    begin
      try
        match Circles.hfhe_policy_put_payload_of_yojson (Json_tree.read payload_json) with
        | Ok payload -> Stdlib.Ok payload
        | Error e -> Stdlib.Error ("malformed_transaction", e)
      with e ->
        Stdlib.Error ("malformed_transaction_exception", Printexc.to_string e)
    end

let parse_circle_key_policy_put_payload tx =
  match tx.Transaction.message with
  | None -> Stdlib.Error ("malformed_transaction", "circle_key_policy_put requires message payload")
  | Some payload_json ->
    begin
      try
        match Circles.key_policy_put_payload_of_yojson (Json_tree.read payload_json) with
        | Ok payload -> Stdlib.Ok payload
        | Error e -> Stdlib.Error ("malformed_transaction", e)
      with e ->
        Stdlib.Error ("malformed_transaction_exception", Printexc.to_string e)
    end

let parse_circle_key_grant_payload tx =
  match tx.Transaction.message with
  | None -> Stdlib.Error ("malformed_transaction", "circle_key_grant requires message payload")
  | Some payload_json ->
    begin
      try
        match Circles.key_grant_payload_of_yojson (Json_tree.read payload_json) with
        | Ok payload -> Stdlib.Ok payload
        | Error e -> Stdlib.Error ("malformed_transaction", e)
      with e ->
        Stdlib.Error ("malformed_transaction_exception", Printexc.to_string e)
    end

let parse_circle_key_extend_payload tx =
  match tx.Transaction.message with
  | None -> Stdlib.Error ("malformed_transaction", "circle_key_extend requires message payload")
  | Some payload_json ->
    begin
      try
        match Circles.key_extend_payload_of_yojson (Json_tree.read payload_json) with
        | Ok payload -> Stdlib.Ok payload
        | Error e -> Stdlib.Error ("malformed_transaction", e)
      with e ->
        Stdlib.Error ("malformed_transaction_exception", Printexc.to_string e)
    end

let parse_circle_key_revoke_payload tx =
  match tx.Transaction.message with
  | None -> Stdlib.Error ("malformed_transaction", "circle_key_revoke requires message payload")
  | Some payload_json ->
    begin
      try
        match Circles.key_revoke_payload_of_yojson (Json_tree.read payload_json) with
        | Ok payload -> Stdlib.Ok payload
        | Error e -> Stdlib.Error ("malformed_transaction", e)
      with e ->
        Stdlib.Error ("malformed_transaction_exception", Printexc.to_string e)
    end

let parse_circle_key_erase_payload tx =
  match tx.Transaction.message with
  | None -> Stdlib.Error ("malformed_transaction", "circle_key_erase requires message payload")
  | Some payload_json ->
    begin
      try
        match Circles.key_erase_payload_of_yojson (Json_tree.read payload_json) with
        | Ok payload -> Stdlib.Ok payload
        | Error e -> Stdlib.Error ("malformed_transaction", e)
      with e ->
        Stdlib.Error ("malformed_transaction_exception", Printexc.to_string e)
    end

let parse_circle_outbox_open_payload tx =
  match tx.Transaction.message with
  | None -> Stdlib.Error ("malformed_transaction", "circle_outbox_open requires message payload")
  | Some payload_json ->
    begin
      try
        match Circles.outbox_open_payload_of_yojson (Json_tree.read payload_json) with
        | Ok payload -> Stdlib.Ok payload
        | Error e -> Stdlib.Error ("malformed_transaction", e)
      with e ->
        Stdlib.Error ("malformed_transaction_exception", Printexc.to_string e)
    end

let parse_circle_relay_claim_payload tx =
  match tx.Transaction.message with
  | None -> Stdlib.Error ("malformed_transaction", "circle_relay_claim requires message payload")
  | Some payload_json ->
    begin
      try
        match Circles.relay_claim_of_yojson (Json_tree.read payload_json) with
        | Ok payload -> Stdlib.Ok payload
        | Error e -> Stdlib.Error ("malformed_transaction", e)
      with e ->
        Stdlib.Error ("malformed_transaction_exception", Printexc.to_string e)
    end

let parse_circle_relay_cancel_payload tx =
  match tx.Transaction.message with
  | None -> Stdlib.Error ("malformed_transaction", "circle_relay_cancel requires message payload")
  | Some payload_json ->
    begin
      try
        match Circles.relay_cancel_payload_of_yojson (Json_tree.read payload_json) with
        | Ok payload -> Stdlib.Ok payload
        | Error e -> Stdlib.Error ("malformed_transaction", e)
      with e ->
        Stdlib.Error ("malformed_transaction_exception", Printexc.to_string e)
    end

let parse_circle_ingress_commit_payload tx =
  match tx.Transaction.message with
  | None -> Stdlib.Error ("malformed_transaction", "circle_ingress_commit requires message payload")
  | Some payload_json ->
    begin
      try
        match Circles.ingress_commit_payload_of_yojson (Json_tree.read payload_json) with
        | Ok payload -> Stdlib.Ok payload
        | Error e -> Stdlib.Error ("malformed_transaction", e)
      with e ->
        Stdlib.Error ("malformed_transaction_exception", Printexc.to_string e)
    end

let resolve_encrypted_circle_locator circle_id (payload : Circles.encrypted_asset_put_payload) =
  match payload.Circles.path, payload.Circles.slot_ref, payload.Circles.state_ref with
  | Some _, Some _, _
  | Some _, _, Some _
  | None, Some _, Some _ ->
    Stdlib.Error ("invalid_circle_locator", "provide exactly one of path, slot_ref, or state_ref")
  | None, None, None ->
    Stdlib.Error ("invalid_circle_locator", "path, slot_ref, or state_ref is required")
  | Some raw_path, None, None ->
    begin
      match Circles.path_key_of_raw_path raw_path with
      | Ok (canonical_path, path_key) ->
        Stdlib.Ok (canonical_path, path_key, Circles.resource_key_of_path ~circle_id ~canonical_path, Circles.Path_locator, None)
      | Error e ->
        Stdlib.Error ("invalid_circle_path", e)
    end
  | None, Some raw_slot_ref, None ->
    begin
      match Circles.path_key_of_slot_ref raw_slot_ref with
      | Ok (slot_ref, canonical_path, path_key) ->
        Stdlib.Ok (canonical_path, path_key, Circles.resource_key_of_slot_ref ~circle_id ~slot_ref, Circles.Slot_locator, Some slot_ref)
      | Error e ->
        Stdlib.Error ("invalid_circle_slot_ref", e)
    end
  | None, None, Some raw_state_ref ->
    begin
      match Circles.path_key_of_state_ref raw_state_ref with
      | Ok (_state_ref, canonical_path, path_key) ->
        Stdlib.Ok (canonical_path, path_key, Circles.resource_key_of_state_ref ~circle_id ~state_ref:raw_state_ref, Circles.State_locator, None)
      | Error e ->
        Stdlib.Error ("invalid_circle_state_ref", e)
    end

let resolve_sealed_object_locator circle_id (payload : Circles.sealed_slot_put_payload) =
  match payload.slot_ref, payload.state_ref with
  | Some raw_slot_ref, None ->
    begin
      match Circles.path_key_of_slot_ref raw_slot_ref with
      | Ok (slot_ref, canonical_path, path_key) ->
        Stdlib.Ok (canonical_path, path_key, Circles.resource_key_of_slot_ref ~circle_id ~slot_ref, Circles.Slot_locator, Some slot_ref)
      | Error e ->
        Stdlib.Error ("invalid_circle_slot_ref", e)
    end
  | None, Some raw_state_ref ->
    begin
      match Circles.path_key_of_state_ref raw_state_ref with
      | Ok (state_ref, canonical_path, path_key) ->
        Stdlib.Ok (canonical_path, path_key, Circles.resource_key_of_state_ref ~circle_id ~state_ref, Circles.State_locator, None)
      | Error e ->
        Stdlib.Error ("invalid_circle_state_ref", e)
    end
  | Some _, Some _ ->
    Stdlib.Error ("invalid_circle_locator", "sealed object payload requires exactly one of slot_ref or state_ref")
  | None, None ->
    Stdlib.Error ("invalid_circle_locator", "sealed object payload requires slot_ref or state_ref")

let set_or_clear_slot_policy_key storage_tbl key value_opt =
  match value_opt with
  | Some value -> Hashtbl.replace storage_tbl key value
  | None -> Hashtbl.remove storage_tbl key

let apply_slot_policy_snapshot storage_tbl locator_mode path_key (payload : Circles.slot_policy_put_payload) =
  let delivery_key_key, activate_after_key, expire_after_key, tombstone_key, revoked_key =
    match locator_mode with
    | Circles.State_locator ->
      ( Circles.state_policy_delivery_key_key path_key,
        Circles.state_policy_activate_after_key path_key,
        Circles.state_policy_expire_after_key path_key,
        Circles.state_policy_tombstone_key path_key,
        Circles.state_policy_revoked_key path_key )
    | Circles.Path_locator
    | Circles.Slot_locator ->
      ( Circles.slot_policy_delivery_key_key path_key,
        Circles.slot_policy_activate_after_key path_key,
        Circles.slot_policy_expire_after_key path_key,
        Circles.slot_policy_tombstone_key path_key,
        Circles.slot_policy_revoked_key path_key )
  in
  set_or_clear_slot_policy_key
    storage_tbl
    delivery_key_key
    payload.delivery_key_id;
  set_or_clear_slot_policy_key
    storage_tbl
    activate_after_key
    (Option.map Int64.to_string payload.activate_after_epoch);
  set_or_clear_slot_policy_key
    storage_tbl
    expire_after_key
    (Option.map Int64.to_string payload.expire_after_epoch);
  set_or_clear_slot_policy_key
    storage_tbl
    tombstone_key
    (if payload.tombstone then Some "true" else None);
  set_or_clear_slot_policy_key
    storage_tbl
    revoked_key
    (if payload.revoked then Some "true" else None);
  Hashtbl.remove storage_tbl (Circles.mailbox_activate_after_key path_key);
  Hashtbl.remove storage_tbl (Circles.mailbox_expire_after_key path_key);
  Hashtbl.remove storage_tbl (Circles.mailbox_tombstone_key path_key);
  Hashtbl.remove storage_tbl (Circles.mailbox_revoked_key path_key)

let validate_address_list name values =
  if List.for_all Crypto.Address.is_valid_address values then
    Stdlib.Ok ()
  else
    Stdlib.Error (name, name ^ " must contain valid octra addresses")

let validate_epoch_window name activate_after_epoch expire_after_epoch =
  match activate_after_epoch, expire_after_epoch with
  | Some activate_after_epoch, Some expire_after_epoch ->
    if Int64.compare expire_after_epoch activate_after_epoch <= 0 then
      Stdlib.Error (name, "expire_after_epoch must be greater than activate_after_epoch")
    else
      Stdlib.Ok ()
  | _ ->
    Stdlib.Ok ()

let decode_circle_body_b64 tx =
  match tx.Transaction.encrypted_data with
  | None -> Stdlib.Error ("malformed_transaction", "circle asset body missing")
  | Some body_b64 ->
    if String.length body_b64 > Transaction.circle_asset_max_encrypted_data_len then
      Stdlib.Error ("malformed_transaction", "circle asset body exceeds max encoded size")
    else
      begin
        try
          Stdlib.Ok (body_b64, Base64.decode_exn body_b64)
        with e ->
          Stdlib.Error ("malformed_transaction_exception", Printexc.to_string e)
      end

let pay ?(amount = Z.zero) ~(backend : backend) (tx : Transaction.t) =
  match Fee_state.due backend.prices tx with
  | Error why -> failwith why
  | Ok fee -> Result.map (fun () -> fee.charge) (backend.ops.debit tx.from (Z.add amount fee.charge) tx.nonce)

let debit_fee ~(backend : backend) (tx : Transaction.t) =
  Result.map_error (fun err -> "insufficient_balance", err) (pay ~backend tx)

let process_circle_deploy_tx
    ?(calls = false)
    ?(wasm_profile=Circle_wasm_host.Standard)
    ?(float_mode=Rule_graph.Prior)
    ?(inspect_mode = Rule_graph.Prior)
    ~table_mode
    ~(backend : backend)
    (tx : Transaction.t) =
  let open Lwt.Syntax in
  match parse_circle_deploy_payload ~resource_errors:calls tx with
  | Stdlib.Error e -> Lwt.return (Stdlib.Error e)
  | Stdlib.Ok payload ->
    let src = Circle_deploy.Direct { deployer = tx.from; nonce = tx.nonce } in
    let circle_id = Circle_deploy.circle_id_of_source src payload in
    if tx.to_ <> circle_id then
      Lwt.return (Stdlib.Error ("circle_id_mismatch", "recipient does not match derived circle id"))
    else
      let* checked =
        Circle_deploy.check_available
          ~resource_errors:calls
          ~execution_profile:wasm_profile
          ~float_mode
          ~inspect_mode
          ~table_mode
          backend.store
          src
          payload in
      match checked with
      | Stdlib.Error e ->
        Lwt.return (Stdlib.Error e)
      | Stdlib.Ok prepared ->
        match debit_fee ~backend tx with
        | Stdlib.Error e -> Lwt.return (Stdlib.Error e)
        | Stdlib.Ok fee ->
          let* written =
            Circle_deploy.write_prepared ~calls backend.store src prepared payload in
          match written with
          | Stdlib.Error e -> Lwt.return (Stdlib.Error e)
          | Stdlib.Ok _ -> Lwt.return (Stdlib.Ok fee)

let process_circle_program_update_tx
    ~epoch
    ?(calls = false)
    ?(wasm_profile=Circle_wasm_host.Standard)
    ?(float_mode=Rule_graph.Prior)
    ?(inspect_mode = Rule_graph.Prior)
    ~table_mode
    ~(backend : backend)
    (tx : Transaction.t) =
  let open Lwt.Syntax in
  let at = Option.map (fun graph -> graph, epoch) backend.rules in
  let* input = circle_update_input ?at ~resource_errors:calls backend.store tx in
  match input with
  | Stdlib.Error e -> Lwt.return (Stdlib.Error e)
  | Stdlib.Ok (payload, info_opt) ->
    begin
      match info_opt with
      | None ->
        Lwt.return (Stdlib.Error ("circle_not_found", "circle does not exist"))
      | Some info ->
        if info.owner <> tx.from then
          Lwt.return (Stdlib.Error ("circle_access_denied", "only the owner can update circle code"))
        else
          begin
            try
              Chaos.fail_at_phase "circle_update";
              let code_raw = Base64.decode_exn payload.Circles.code_b64 in
              let code_size = Int64.of_int (String.length code_raw) in
              if Int64.compare code_size info.limits.max_wasm_bytes > 0 then
                Lwt.return (Stdlib.Error ("circle_code_too_large", "circle code exceeds declared max_wasm_bytes"))
              else
                let* runtime_ok =
                  match info.runtime with
                  | Circles.Octb ->
                    Lwt.return (Stdlib.Ok ())
                  | Circles.Wasm ->
                    let inspect = match inspect_mode with
                      | Rule_graph.Prior -> Circle_wasm_host.validate
                      | Rule_graph.Active -> Circle_wasm_host.describe in
                    let* validate_result =
                      inspect
                        ~execution_profile:wasm_profile
                        ~float_mode
                        ~inspect_mode
                        ~table_mode
                        payload.code_b64 in
                    begin
                      match validate_result with
                      | Ok _ ->
                        Lwt.return (Stdlib.Ok ())
                      | Error (Circle_wasm_host.Unavailable _) when calls ->
                        Lwt.fail (Exec_resource.Unavailable Host)
                      | Error e ->
                        Lwt.return
                          (Stdlib.Error
                             ("circle_runtime_invalid",
                              Circle_wasm_host.error_message e))
                    end
                in
                begin
                  match runtime_ok with
                  | Stdlib.Error e ->
                    Lwt.return (Stdlib.Error e)
                  | Stdlib.Ok () ->
                    let* paid = Lwt.wrap (fun () -> debit_fee ~backend tx) in
                    match paid with
                    | Stdlib.Error e -> Lwt.return (Stdlib.Error e)
                    | Stdlib.Ok fee ->
                      let next_version = Int64.succ info.version in
                      let code_hash =
                        if String.length code_raw = 0 then Circles.zero_hash_hex
                        else Circles.sha256_hex code_raw in
                      let* () =
                        Store_irmin.update_circle_program
                          backend.store
                          tx.to_
                          ~version:next_version
                          ~code_hash
                          ~code_b64:payload.code_b64 in
                      let* () = if calls then
                        Circle_deploy.allow_calls backend.store {info with code_hash}
                      else Lwt.return_unit in
                      Lwt.return (Stdlib.Ok fee)
                end
            with
            | (Out_of_memory | Stack_overflow | Lwt.Canceled | Exec_resource.Unavailable _) as error ->
              if calls then raise error else
                Lwt.return (Stdlib.Error ("malformed_transaction_exception", Printexc.to_string error))
            | e ->
              Lwt.return (Stdlib.Error ("malformed_transaction_exception", Printexc.to_string e))
          end
    end

let process_circle_asset_put_tx ~(backend : backend) (tx : Transaction.t) =
  let open Lwt.Syntax in
  match parse_circle_asset_put_payload tx, decode_circle_body_b64 tx with
  | Stdlib.Error e, _ -> Lwt.return (Stdlib.Error e)
  | _, Stdlib.Error e -> Lwt.return (Stdlib.Error e)
  | Stdlib.Ok payload, Stdlib.Ok (body_b64, raw_body) ->
    let* info_opt = Store_irmin.get_circle_info backend.store tx.to_ in
    begin
      match info_opt with
      | None ->
        Lwt.return (Stdlib.Error ("circle_not_found", "circle does not exist"))
      | Some info ->
        if info.owner <> tx.from then
          Lwt.return (Stdlib.Error ("circle_access_denied", "only the owner can modify circle assets"))
        else if info.resource_mode = Circles.Sealed_read then
          Lwt.return (Stdlib.Error ("circle_mode_invalid", "sealed_read circles require encrypted asset updates"))
        else
          match Circles.path_key_of_raw_path payload.path with
          | Stdlib.Error e ->
            Lwt.return (Stdlib.Error ("invalid_circle_path", e))
          | Stdlib.Ok (canonical_path, path_key) ->
            let size_bytes = Int64.of_int (String.length raw_body) in
            if Int64.compare size_bytes info.limits.max_assets_bytes > 0 then
              Lwt.return (Stdlib.Error ("circle_asset_too_large", "asset exceeds circle asset limit"))
            else if String.length payload.content_type = 0 then
              Lwt.return (Stdlib.Error ("invalid_circle_content_type", "content_type must not be empty"))
            else
              let* existing_meta_opt = Store_irmin.get_circle_asset_meta backend.store tx.to_ path_key in
              let old_size =
                match existing_meta_opt with
                | Some meta -> meta.size_bytes
                | None -> 0L
              in
              let* usage_bytes = Store_irmin.get_circle_asset_usage_bytes backend.store tx.to_ in
              let next_usage = Int64.add (Int64.sub usage_bytes old_size) size_bytes in
              if Int64.compare next_usage info.limits.max_assets_bytes > 0 then
                Lwt.return (Stdlib.Error ("circle_assets_limit_exceeded", "asset update exceeds circle asset budget"))
              else
                match debit_fee ~backend tx with
                | Stdlib.Error e -> Lwt.return (Stdlib.Error e)
                | Stdlib.Ok fee ->
                    let meta = {
                      Circles.path_key;
                      canonical_path;
                      content_type = payload.content_type;
                      encoding = Option.value ~default:"identity" payload.encoding;
                      size_bytes;
                      blob_hash = Circles.asset_blob_hash raw_body;
                    body_mode = Circles.Public_resources;
                    plaintext_hash = Some (Circles.sha256_hex raw_body);
                    key_id = None;
                    padding_class = None;
                    resource_key = Circles.resource_key_of_path ~circle_id:tx.to_ ~canonical_path;
                    locator_mode = Circles.Path_locator;
                    slot_ref = None;
                    activate_after_epoch = None;
                    expire_after_epoch = None;
                    metadata_mode = Circles.Metadata_reveal;
                  } in
                  let* () = Store_irmin.save_circle_asset_meta backend.store tx.to_ meta in
                  let* () = Store_irmin.save_circle_asset_body_b64 backend.store tx.to_ path_key body_b64 in
                  let* () = Store_irmin.save_circle_asset_resource_index backend.store tx.to_ meta.resource_key path_key in
                  let* () = Store_irmin.set_circle_asset_usage_bytes backend.store tx.to_ next_usage in
                  let* assets_root_opt =
                    Store_irmin.get_tree_hash_at_path backend.store ["circles"; tx.to_; "assets"; "by_hash"]
                  in
                  let assets_root = Option.value ~default:Circles.zero_hash_hex assets_root_opt in
                  let* () = Store_irmin.set_circle_assets_root backend.store tx.to_ assets_root in
                  Lwt.return (Stdlib.Ok fee)
    end

let process_circle_asset_put_encrypted_tx ~(backend : backend) (tx : Transaction.t) =
  let open Lwt.Syntax in
  match parse_circle_asset_put_encrypted_payload tx, decode_circle_body_b64 tx with
  | Stdlib.Error e, _ -> Lwt.return (Stdlib.Error e)
  | _, Stdlib.Error e -> Lwt.return (Stdlib.Error e)
  | Stdlib.Ok payload, Stdlib.Ok (ciphertext_b64, ciphertext_raw) ->
    let* info_opt = Store_irmin.get_circle_info backend.store tx.to_ in
    begin
      match info_opt with
      | None ->
        Lwt.return (Stdlib.Error ("circle_not_found", "circle does not exist"))
      | Some info ->
        if info.owner <> tx.from then
          Lwt.return (Stdlib.Error ("circle_access_denied", "only the owner can modify circle assets"))
        else if info.resource_mode <> Circles.Sealed_read then
          Lwt.return (Stdlib.Error ("circle_mode_invalid", "encrypted asset updates require sealed_read circle mode"))
        else
          match resolve_encrypted_circle_locator tx.to_ payload with
          | Stdlib.Error e ->
            Lwt.return (Stdlib.Error e)
          | Stdlib.Ok (canonical_path, path_key, resource_key, locator_mode, slot_ref) ->
            let size_bytes = Int64.of_int (String.length ciphertext_raw) in
            let metadata_mode = Option.value ~default:Circles.Metadata_reveal payload.metadata_mode in
            if Int64.compare size_bytes info.limits.max_assets_bytes > 0 then
              Lwt.return (Stdlib.Error ("circle_asset_too_large", "asset exceeds circle asset limit"))
            else if String.length payload.content_type = 0 then
              Lwt.return (Stdlib.Error ("invalid_circle_content_type", "content_type must not be empty"))
            else if String.length payload.key_id = 0 then
              Lwt.return (Stdlib.Error ("invalid_circle_key_id", "key_id must not be empty"))
            else if String.length payload.plaintext_hash <> 64 then
              Lwt.return (Stdlib.Error ("invalid_circle_plaintext_hash", "plaintext_hash must be a 64-char hex string"))
            else if
              match payload.activate_after_epoch, payload.expire_after_epoch with
              | Some activate_after_epoch, Some expire_after_epoch ->
                Int64.compare expire_after_epoch activate_after_epoch <= 0
              | _ ->
                false
            then
              Lwt.return (Stdlib.Error ("invalid_circle_access_window", "expire_after_epoch must be greater than activate_after_epoch"))
            else
              let* existing_meta_opt = Store_irmin.get_circle_asset_meta backend.store tx.to_ path_key in
              let old_size =
                match existing_meta_opt with
                | Some meta -> meta.size_bytes
                | None -> 0L
              in
              let* usage_bytes = Store_irmin.get_circle_asset_usage_bytes backend.store tx.to_ in
              let next_usage = Int64.add (Int64.sub usage_bytes old_size) size_bytes in
              if Int64.compare next_usage info.limits.max_assets_bytes > 0 then
                Lwt.return (Stdlib.Error ("circle_assets_limit_exceeded", "asset update exceeds circle asset budget"))
              else
                match debit_fee ~backend tx with
                | Stdlib.Error e -> Lwt.return (Stdlib.Error e)
                | Stdlib.Ok fee ->
                  let meta = {
                    Circles.path_key;
                    canonical_path;
                    content_type = payload.content_type;
                    encoding = Option.value ~default:"identity" payload.encoding;
                    size_bytes;
                    blob_hash = Circles.asset_blob_hash ciphertext_raw;
                    body_mode = Circles.Sealed_read;
                    plaintext_hash = Some payload.plaintext_hash;
                    key_id = Some payload.key_id;
                    padding_class = payload.padding_class;
                    resource_key;
                    locator_mode;
                    slot_ref;
                    activate_after_epoch = payload.activate_after_epoch;
                    expire_after_epoch = payload.expire_after_epoch;
                    metadata_mode;
                  } in
                  let* () = Store_irmin.save_circle_asset_meta backend.store tx.to_ meta in
                  let* () = Store_irmin.save_circle_asset_ciphertext_b64 backend.store tx.to_ path_key ciphertext_b64 in
                  let* () = Store_irmin.save_circle_asset_resource_index backend.store tx.to_ meta.resource_key path_key in
                  let* () = Store_irmin.set_circle_asset_usage_bytes backend.store tx.to_ next_usage in
                  let* assets_root_opt =
                    Store_irmin.get_tree_hash_at_path backend.store ["circles"; tx.to_; "assets"; "by_hash"]
                  in
                  let assets_root = Option.value ~default:Circles.zero_hash_hex assets_root_opt in
                  let* () = Store_irmin.set_circle_assets_root backend.store tx.to_ assets_root in
                  Lwt.return (Stdlib.Ok fee)
    end

let process_circle_sealed_slot_put_tx ~(backend : backend) (tx : Transaction.t) =
  let open Lwt.Syntax in
  match parse_circle_sealed_slot_put_payload tx, decode_circle_body_b64 tx with
  | Stdlib.Error e, _ -> Lwt.return (Stdlib.Error e)
  | _, Stdlib.Error e -> Lwt.return (Stdlib.Error e)
  | Stdlib.Ok payload, Stdlib.Ok (ciphertext_b64, ciphertext_raw) ->
    let* info_opt = Store_irmin.get_circle_info backend.store tx.to_ in
    begin
      match info_opt with
      | None ->
        Lwt.return (Stdlib.Error ("circle_not_found", "circle does not exist"))
      | Some info ->
        if info.owner <> tx.from then
          Lwt.return (Stdlib.Error ("circle_access_denied", "only the owner can modify circle sealed slots"))
        else if info.resource_mode <> Circles.Sealed_read then
          Lwt.return (Stdlib.Error ("circle_mode_invalid", "sealed slot updates require sealed_read circle mode"))
        else
          match resolve_sealed_object_locator tx.to_ payload with
          | Stdlib.Error e ->
            Lwt.return (Stdlib.Error e)
          | Stdlib.Ok (canonical_path, path_key, resource_key, locator_mode, slot_ref) ->
            let metadata_mode = Option.value ~default:Circles.Metadata_opaque payload.metadata_mode in
            let size_bytes = Int64.of_int (String.length ciphertext_raw) in
            if Int64.compare size_bytes info.limits.max_assets_bytes > 0 then
              Lwt.return (Stdlib.Error ("circle_asset_too_large", "sealed slot payload exceeds circle asset limit"))
            else if String.length payload.content_type = 0 then
              Lwt.return (Stdlib.Error ("invalid_circle_content_type", "content_type must not be empty"))
            else if String.length payload.key_id = 0 then
              Lwt.return (Stdlib.Error ("invalid_circle_key_id", "key_id must not be empty"))
            else if String.length payload.plaintext_hash <> 64 then
              Lwt.return (Stdlib.Error ("invalid_circle_plaintext_hash", "plaintext_hash must be a 64-char hex string"))
            else if
              match payload.activate_after_epoch, payload.expire_after_epoch with
              | Some activate_after_epoch, Some expire_after_epoch ->
                Int64.compare expire_after_epoch activate_after_epoch <= 0
              | _ ->
                false
            then
              Lwt.return (Stdlib.Error ("invalid_circle_access_window", "expire_after_epoch must be greater than activate_after_epoch"))
            else
              let* existing_meta_opt = Store_irmin.get_circle_asset_meta backend.store tx.to_ path_key in
              let old_size =
                match existing_meta_opt with
                | Some meta -> meta.size_bytes
                | None -> 0L
              in
              let* usage_bytes = Store_irmin.get_circle_asset_usage_bytes backend.store tx.to_ in
              let next_usage = Int64.add (Int64.sub usage_bytes old_size) size_bytes in
              if Int64.compare next_usage info.limits.max_assets_bytes > 0 then
                Lwt.return (Stdlib.Error ("circle_assets_limit_exceeded", "sealed slot update exceeds circle asset budget"))
              else
                match debit_fee ~backend tx with
                | Stdlib.Error e -> Lwt.return (Stdlib.Error e)
                | Stdlib.Ok fee ->
                  let meta = {
                    Circles.path_key;
                    canonical_path;
                    content_type = payload.content_type;
                    encoding = Option.value ~default:"identity" payload.encoding;
                    size_bytes;
                    blob_hash = Circles.asset_blob_hash ciphertext_raw;
                    body_mode = Circles.Sealed_read;
                    plaintext_hash = Some payload.plaintext_hash;
                    key_id = Some payload.key_id;
                    padding_class = payload.padding_class;
                    resource_key;
                    locator_mode;
                    slot_ref;
                    activate_after_epoch = payload.activate_after_epoch;
                    expire_after_epoch = payload.expire_after_epoch;
                    metadata_mode;
                  } in
                  let* () = Store_irmin.save_circle_asset_meta backend.store tx.to_ meta in
                  let* () = Store_irmin.save_circle_asset_ciphertext_b64 backend.store tx.to_ path_key ciphertext_b64 in
                  let* () = Store_irmin.save_circle_asset_resource_index backend.store tx.to_ meta.resource_key path_key in
                  let* () = Store_irmin.set_circle_asset_usage_bytes backend.store tx.to_ next_usage in
                  let* assets_root_opt =
                    Store_irmin.get_tree_hash_at_path backend.store ["circles"; tx.to_; "assets"; "by_hash"]
                  in
                  let assets_root = Option.value ~default:Circles.zero_hash_hex assets_root_opt in
                  let* () = Store_irmin.set_circle_assets_root backend.store tx.to_ assets_root in
                  Lwt.return (Stdlib.Ok fee)
    end

let process_circle_slot_policy_put_tx ~(backend : backend) (tx : Transaction.t) ~(current_epoch : int) =
  let open Lwt.Syntax in
  ignore current_epoch;
  match parse_circle_slot_policy_put_payload tx with
  | Stdlib.Error e -> Lwt.return (Stdlib.Error e)
  | Stdlib.Ok payload ->
    let* info_opt = Store_irmin.get_circle_info backend.store tx.to_ in
    begin
      match info_opt with
      | None ->
        Lwt.return (Stdlib.Error ("circle_not_found", "circle does not exist"))
      | Some info ->
        if info.owner <> tx.from then
          Lwt.return (Stdlib.Error ("circle_access_denied", "only the owner can modify circle slot policy"))
        else if info.resource_mode <> Circles.Sealed_read then
          Lwt.return (Stdlib.Error ("circle_mode_invalid", "slot policy updates require sealed_read circle mode"))
        else
          match resolve_sealed_object_locator
                  tx.to_
                  {
                    Circles.slot_ref = payload.slot_ref;
                    state_ref = payload.state_ref;
                    content_type = "";
                    encoding = None;
                    key_id = "";
                    plaintext_hash = "";
                    padding_class = None;
                    activate_after_epoch = None;
                    expire_after_epoch = None;
                    metadata_mode = None;
                  } with
          | Stdlib.Error e ->
            Lwt.return (Stdlib.Error e)
          | Stdlib.Ok (_canonical_path, path_key, _resource_key, locator_mode, _slot_ref) ->
            if
              match payload.delivery_key_id with
              | Some key_id -> String.length key_id = 0
              | None -> false
            then
              Lwt.return (Stdlib.Error ("invalid_circle_delivery_key_id", "delivery_key_id must not be empty"))
            else if
              match payload.activate_after_epoch, payload.expire_after_epoch with
              | Some activate_after_epoch, Some expire_after_epoch ->
                Int64.compare expire_after_epoch activate_after_epoch <= 0
              | _ ->
                false
            then
              Lwt.return (Stdlib.Error ("invalid_circle_access_window", "expire_after_epoch must be greater than activate_after_epoch"))
            else
              match debit_fee ~backend tx with
              | Stdlib.Error e -> Lwt.return (Stdlib.Error e)
              | Stdlib.Ok fee ->
                let* storage_result = Store_irmin.load_circle_stable_storage backend.store tx.to_ in
                begin
                  match storage_result with
                  | Error e ->
                    Lwt.return (Stdlib.Error ("circle_stable_storage_invalid", e))
                  | Ok storage_tbl ->
                    apply_slot_policy_snapshot storage_tbl locator_mode path_key payload;
                  let* save_result =
                    Store_irmin.save_circle_stable_storage_checked
                      backend.store
                      tx.to_
                      info.limits
                      storage_tbl in
                    begin
                      match save_result with
                      | Ok _ ->
                        Lwt.return (Stdlib.Ok fee)
                      | Error e ->
                        Lwt.return (Stdlib.Error ("circle_stable_storage_invalid", e))
                    end
                end
    end

let process_circle_state_descriptor_put_tx ~(backend : backend) (tx : Transaction.t) =
  let open Lwt.Syntax in
  match parse_circle_state_descriptor_put_payload tx with
  | Stdlib.Error e -> Lwt.return (Stdlib.Error e)
  | Stdlib.Ok payload ->
    let* info_opt = Store_irmin.get_circle_info backend.store tx.to_ in
    begin
      match info_opt with
      | None ->
        Lwt.return (Stdlib.Error ("circle_not_found", "circle does not exist"))
      | Some info ->
        if info.owner <> tx.from then
          Lwt.return (Stdlib.Error ("circle_access_denied", "only the owner can modify circle state descriptors"))
        else if info.resource_mode <> Circles.Sealed_read then
          Lwt.return (Stdlib.Error ("circle_mode_invalid", "state descriptor updates require sealed_read circle mode"))
        else
          begin
            match Circle_state_descriptor.resolve_put_payload payload with
            | Stdlib.Error e ->
              Lwt.return (Stdlib.Error ("invalid_circle_state_descriptor", e))
            | Stdlib.Ok _ ->
              begin
                match Circles.path_key_of_state_ref payload.state_ref with
                | Stdlib.Error e ->
                  Lwt.return (Stdlib.Error ("invalid_circle_state_ref", e))
                | Stdlib.Ok (_state_ref, _canonical_path, path_key) ->
                  match debit_fee ~backend tx with
                  | Stdlib.Error e -> Lwt.return (Stdlib.Error e)
                  | Stdlib.Ok fee ->
                    let* storage_result = Store_irmin.load_circle_stable_storage backend.store tx.to_ in
                    begin
                      match storage_result with
                      | Error e ->
                        Lwt.return (Stdlib.Error ("circle_stable_storage_invalid", e))
                      | Ok storage_tbl ->
                        Circle_state_descriptor.write_snapshot storage_tbl path_key payload;
                        let* save_result =
                          Store_irmin.save_circle_stable_storage_checked
                            backend.store
                            tx.to_
                            info.limits
                            storage_tbl in
                        begin
                          match save_result with
                          | Ok _ ->
                            Lwt.return (Stdlib.Ok fee)
                          | Error e ->
                            Lwt.return (Stdlib.Error ("circle_stable_storage_invalid", e))
                        end
                    end
              end
          end
    end

let process_private_state_cell_write
    ~(backend : backend)
    ~(tx : Transaction.t)
    ~(resolved :
       < state_ref : string
       ; content_type : string
       ; encoding : string option
       ; key_id : string
       ; plaintext_hash : string
       ; padding_class : string option
       ; delivery_key_id : string option
       ; activate_after_epoch : int64 option
       ; expire_after_epoch : int64 option
       ; metadata_mode : Circles.metadata_mode
       ; descriptor : Circle_state_descriptor.t
       >)
    ~write_cell_snapshot =
  let open Lwt.Syntax in
  let* info_opt = Store_irmin.get_circle_info backend.store tx.to_ in
  match info_opt with
  | None ->
    Lwt.return (Stdlib.Error ("circle_not_found", "circle does not exist"))
  | Some info ->
    if info.owner <> tx.from then
      Lwt.return (Stdlib.Error ("circle_access_denied", "only the owner can modify circle private state cells"))
    else if info.resource_mode <> Circles.Sealed_read then
      Lwt.return (Stdlib.Error ("circle_mode_invalid", "private state cells require sealed_read circle mode"))
    else
      match Circles.path_key_of_state_ref resolved#state_ref with
      | Stdlib.Error e ->
        Lwt.return (Stdlib.Error ("invalid_circle_state_ref", e))
      | Stdlib.Ok (_, canonical_path, path_key) ->
        begin
          match debit_fee ~backend tx with
          | Stdlib.Error e ->
            Lwt.return (Stdlib.Error e)
          | Stdlib.Ok fee ->
            let ciphertext_raw =
              match tx.Transaction.encrypted_data with
              | Some body_b64 -> Base64.decode_exn body_b64
              | None -> ""
            in
            let size_bytes = Int64.of_int (String.length ciphertext_raw) in
            let* existing_meta_opt =
              Store_irmin.get_circle_asset_meta backend.store tx.to_ path_key in
            let old_size =
              match existing_meta_opt with
              | Some meta -> meta.size_bytes
              | None -> 0L in
            let* usage_bytes =
              Store_irmin.get_circle_asset_usage_bytes backend.store tx.to_ in
            let next_usage =
              Int64.add (Int64.sub usage_bytes old_size) size_bytes in
            if Int64.compare size_bytes info.limits.max_assets_bytes > 0 then
              Lwt.return (Stdlib.Error ("circle_asset_too_large", "private state cell exceeds circle asset limit"))
            else if Int64.compare next_usage info.limits.max_assets_bytes > 0 then
              Lwt.return (Stdlib.Error ("circle_assets_limit_exceeded", "private state cell exceeds circle asset budget"))
            else
              let meta = {
                Circles.path_key;
                canonical_path;
                content_type = resolved#content_type;
                encoding = Option.value ~default:"identity" resolved#encoding;
                size_bytes;
                blob_hash = Circles.asset_blob_hash ciphertext_raw;
                body_mode = Circles.Sealed_read;
                plaintext_hash = Some resolved#plaintext_hash;
                key_id = Some resolved#key_id;
                padding_class = resolved#padding_class;
                resource_key = Circles.resource_key_of_state_ref ~circle_id:tx.to_ ~state_ref:resolved#state_ref;
                locator_mode = Circles.State_locator;
                slot_ref = None;
                activate_after_epoch = resolved#activate_after_epoch;
                expire_after_epoch = resolved#expire_after_epoch;
                metadata_mode = resolved#metadata_mode;
              } in
              let* storage_result =
                Store_irmin.load_circle_stable_storage backend.store tx.to_ in
              begin
                match storage_result with
                | Error e ->
                  Lwt.return (Stdlib.Error ("circle_stable_storage_invalid", e))
                | Ok storage_tbl ->
                  Circle_state_descriptor.write_snapshot
                    storage_tbl
                    path_key
                    (Circle_private_common.descriptor_payload_of_resolved
                       resolved#state_ref
                       resolved#descriptor);
                  apply_slot_policy_snapshot
                    storage_tbl
                    Circles.State_locator
                    path_key
                    (Circle_private_common.state_policy_payload_of_resolved
                       resolved#state_ref
                       resolved#delivery_key_id
                       resolved#activate_after_epoch
                       resolved#expire_after_epoch);
                  write_cell_snapshot storage_tbl path_key;
                  let* save_result =
                    Store_irmin.save_circle_stable_storage_checked
                      backend.store
                      tx.to_
                      info.limits
                      storage_tbl in
                  begin
                    match save_result with
                    | Error e ->
                      Lwt.return (Stdlib.Error ("circle_stable_storage_invalid", e))
                    | Ok _ ->
                      let* () = Store_irmin.save_circle_asset_meta backend.store tx.to_ meta in
                      let* () =
                        Store_irmin.save_circle_asset_ciphertext_b64
                          backend.store
                          tx.to_
                          path_key
                          (Option.value ~default:"" tx.Transaction.encrypted_data) in
                      let* () =
                        Store_irmin.save_circle_asset_resource_index
                          backend.store
                          tx.to_
                          meta.resource_key
                          path_key in
                      let* () =
                        Store_irmin.set_circle_asset_usage_bytes
                          backend.store
                          tx.to_
                          next_usage in
                      let* assets_root_opt =
                        Store_irmin.get_tree_hash_at_path
                          backend.store
                          ["circles"; tx.to_; "assets"; "by_hash"] in
                      let assets_root =
                        Option.value ~default:Circles.zero_hash_hex assets_root_opt in
                      let* () =
                        Store_irmin.set_circle_assets_root backend.store tx.to_ assets_root in
                      Lwt.return (Stdlib.Ok fee)
                  end
              end
        end

let circle_cell_plan ~backend ~current_epoch ~expected_transition_hash tx =
  let open Lwt.Syntax in
  match expected_transition_hash with
  | None -> Lwt.return_error "circle cell preverify receipt is required"
  | Some expected ->
    let* plan =
      Circle_cell_transition.prepare
        ~store:backend.store
        ~ledger:backend.ledger
        ~current_epoch
        tx
    in
    begin
      match plan with
      | Error error -> Lwt.return_error error
      | Ok plan when plan.Circle_cell_transition.transition_hash <> expected ->
        Lwt.return_error "circle cell transition hash mismatch"
      | Ok plan when backend.proof_mode = Rule_graph.Prior ->
        Lwt.return_ok plan
      | Ok plan ->
        let keyed = match backend.fold current_epoch with
          | Ok ctx -> ctx.proof_key = Rule_graph.Active
          | Error reason -> failwith reason in
        let* verified =
          Circle_cell_transition.verify_classified
            ~keyed
            ~math:backend.math ~strict:true plan
        in
        begin
          match verified with
          | Ok () -> Lwt.return_ok plan
          | Error (Pvac_verify_worker.Proof_rejected reason) ->
            Lwt.return_error reason
          | Error failure ->
            Lwt.fail
              (Private_ledger.Worker_retry
                 (Pvac_verify_worker.verification_failure_message failure))
        end
    end

let process_circle_balance_cell_put_tx
    ~(backend : backend)
    ~current_epoch
    ?expected_transition_hash
    (tx : Transaction.t) =
  let open Lwt.Syntax in
  let* plan =
    circle_cell_plan
      ~backend
      ~current_epoch
      ~expected_transition_hash
      tx
  in
  match plan with
  | Error error ->
    Lwt.return (Stdlib.Error ("invalid_circle_balance_cell", error))
  | Ok { Circle_cell_transition.cell = Register _; _ } ->
    Lwt.return
      (Stdlib.Error
         ("invalid_circle_balance_cell", "circle cell plan type mismatch"))
  | Ok { cell = Balance request; _ } ->
    process_private_state_cell_write
      ~backend
      ~tx
      ~resolved:(object
        method state_ref = request.state_ref
        method content_type = request.content_type
        method encoding = request.encoding
        method key_id = request.key_id
        method plaintext_hash = request.plaintext_hash
        method padding_class = request.padding_class
        method delivery_key_id = request.delivery_key_id
        method activate_after_epoch = request.activate_after_epoch
        method expire_after_epoch = request.expire_after_epoch
        method metadata_mode = request.metadata_mode
        method descriptor = request.descriptor
      end)
      ~write_cell_snapshot:(fun storage_tbl path_key ->
        Circle_balance_cell.write_snapshot storage_tbl path_key request.cell)

let process_circle_register_cell_put_tx
    ~(backend : backend)
    ~current_epoch
    ?expected_transition_hash
    (tx : Transaction.t) =
  let open Lwt.Syntax in
  let* plan =
    circle_cell_plan
      ~backend
      ~current_epoch
      ~expected_transition_hash
      tx
  in
  match plan with
  | Error error ->
    Lwt.return (Stdlib.Error ("invalid_circle_register_cell", error))
  | Ok { Circle_cell_transition.cell = Balance _; _ } ->
    Lwt.return
      (Stdlib.Error
         ("invalid_circle_register_cell", "circle cell plan type mismatch"))
  | Ok { cell = Register request; _ } ->
    process_private_state_cell_write
      ~backend
      ~tx
      ~resolved:(object
        method state_ref = request.state_ref
        method content_type = request.content_type
        method encoding = request.encoding
        method key_id = request.key_id
        method plaintext_hash = request.plaintext_hash
        method padding_class = request.padding_class
        method delivery_key_id = request.delivery_key_id
        method activate_after_epoch = request.activate_after_epoch
        method expire_after_epoch = request.expire_after_epoch
        method metadata_mode = request.metadata_mode
        method descriptor = request.descriptor
      end)
      ~write_cell_snapshot:(fun storage_tbl path_key ->
        Circle_register_cell.write_snapshot storage_tbl path_key request.cell)

let process_circle_transport_policy_put_tx ~(backend : backend) (tx : Transaction.t) =
  let open Lwt.Syntax in
  match parse_circle_transport_policy_put_payload tx with
  | Stdlib.Error e -> Lwt.return (Stdlib.Error e)
  | Stdlib.Ok payload ->
    let* info_opt = Store_irmin.get_circle_info backend.store tx.to_ in
    begin
      match info_opt with
      | None ->
        Lwt.return (Stdlib.Error ("circle_not_found", "circle does not exist"))
      | Some info ->
        if info.owner <> tx.from then
          Lwt.return (Stdlib.Error ("circle_access_denied", "only the owner can modify circle transport policy"))
        else
          begin
            match Circle_transport_write.transport_policy_put payload with
            | Stdlib.Error e ->
              Lwt.return (Stdlib.Error e)
            | Stdlib.Ok _plan ->
              match debit_fee ~backend tx with
              | Stdlib.Error e -> Lwt.return (Stdlib.Error e)
              | Stdlib.Ok fee ->
                let* storage_result = Store_irmin.load_circle_stable_storage backend.store tx.to_ in
                begin
                  match storage_result with
                  | Error e ->
                    Lwt.return (Stdlib.Error ("circle_stable_storage_invalid", e))
                  | Ok storage_tbl ->
                    Circle_transport_policy.write_snapshot storage_tbl payload;
                    let* save_result =
                      Store_irmin.save_circle_stable_storage_checked
                        backend.store
                        tx.to_
                        info.limits
                        storage_tbl in
                    begin
                      match save_result with
                      | Ok _ ->
                        Lwt.return (Stdlib.Ok fee)
                      | Error e ->
                        Lwt.return (Stdlib.Error ("circle_stable_storage_invalid", e))
                    end
                end
          end
    end

let process_circle_hfhe_policy_put_tx ~(backend : backend) (tx : Transaction.t) =
  let open Lwt.Syntax in
  match parse_circle_hfhe_policy_put_payload tx with
  | Stdlib.Error e -> Lwt.return (Stdlib.Error e)
  | Stdlib.Ok payload ->
    let* info_opt = Store_irmin.get_circle_info backend.store tx.to_ in
    begin
      match info_opt with
      | None ->
        Lwt.return (Stdlib.Error ("circle_not_found", "circle does not exist"))
      | Some info ->
        let pk_allowlist = Option.value ~default:[] payload.pk_allowlist in
        if info.owner <> tx.from then
          Lwt.return (Stdlib.Error ("circle_access_denied", "only the owner can modify circle hfhe policy"))
        else
          begin
            match validate_address_list "invalid_circle_hfhe_allowlist" pk_allowlist with
            | Stdlib.Error e ->
              Lwt.return (Stdlib.Error e)
            | Stdlib.Ok () ->
              match debit_fee ~backend tx with
              | Stdlib.Error e -> Lwt.return (Stdlib.Error e)
              | Stdlib.Ok fee ->
                let* storage_result = Store_irmin.load_circle_stable_storage backend.store tx.to_ in
                begin
                  match storage_result with
                  | Error e ->
                    Lwt.return (Stdlib.Error ("circle_stable_storage_invalid", e))
                  | Ok storage_tbl ->
                    Circle_hfhe_policy.write_snapshot storage_tbl payload;
                    let* save_result =
                      Store_irmin.save_circle_stable_storage_checked
                        backend.store
                        tx.to_
                        info.limits
                        storage_tbl in
                    begin
                      match save_result with
                      | Ok _ ->
                        Lwt.return (Stdlib.Ok fee)
                      | Error e ->
                        Lwt.return (Stdlib.Error ("circle_stable_storage_invalid", e))
                    end
                end
          end
    end

let materialize_circle_delivery_key_shutdown
    ~(backend : backend)
    ~(circle_id : string)
    ~(key_id : string)
    ~(current_epoch : int)
    (policy : Circle_key_policy.t) =
  let open Lwt.Syntax in
  match
    Circle_key_resolution.outbox_reason_of_state
      (Circle_key_state.classify policy (Int64.of_int current_epoch))
  with
  | None ->
    Lwt.return_unit
  | Some reason ->
    let resolved_epoch = Int64.of_int current_epoch in
    let* intent_ids =
      Store_irmin.list_circle_outbox_intents_by_delivery_key
        backend.store
        circle_id
        key_id in
    Lwt_list.iter_s
      (fun intent_id ->
        let* intent_opt =
          Store_irmin.get_circle_outbox_intent backend.store circle_id intent_id in
        match intent_opt with
        | None ->
          Lwt.return_unit
        | Some _ ->
          let* status_opt =
            Store_irmin.get_circle_outbox_status backend.store circle_id intent_id in
          let status = Option.value ~default:Circles.Open status_opt in
          begin
            match status with
            | Circles.Fulfilled
            | Cancelled
            | Expired ->
              Lwt.return_unit
            | Open
            | Claimed ->
              let resolution =
                Circle_transport_resolution.make
                  ~intent_id
                  ~resolved_epoch
                  ~related_key_id:key_id
                  reason in
              let* active_claims =
                Circle_transport_state.active_outbox_claims
                  backend.store
                  circle_id
                  intent_id
                  current_epoch in
              let* () =
                Lwt_list.iter_s
                  (fun (claim : Circles.relay_claim) ->
                    Store_irmin.save_circle_outbox_claim_resolution
                      backend.store
                      circle_id
                      claim.relay_id
                      resolution)
                  active_claims in
              let* () =
                Store_irmin.save_circle_outbox_resolution
                  backend.store
                  circle_id
                  resolution in
              Store_irmin.set_circle_outbox_status
                backend.store
                circle_id
                intent_id
                Circles.Cancelled
          end)
      intent_ids

let process_circle_key_policy_put_tx ~(backend : backend) ~(current_epoch : int) (tx : Transaction.t) =
  let open Lwt.Syntax in
  match parse_circle_key_policy_put_payload tx with
  | Stdlib.Error e -> Lwt.return (Stdlib.Error e)
  | Stdlib.Ok payload ->
    let* info_opt = Store_irmin.get_circle_info backend.store tx.to_ in
    begin
      match info_opt with
      | None ->
        Lwt.return (Stdlib.Error ("circle_not_found", "circle does not exist"))
      | Some info ->
        if info.owner <> tx.from then
          Lwt.return (Stdlib.Error ("circle_access_denied", "only the owner can modify circle key policy"))
        else if String.length payload.key_id = 0 then
          Lwt.return (Stdlib.Error ("invalid_circle_key_id", "key_id must not be empty"))
        else
          begin
            match validate_epoch_window "invalid_circle_key_window" payload.activate_after_epoch payload.expire_after_epoch with
            | Stdlib.Error e ->
              Lwt.return (Stdlib.Error e)
            | Stdlib.Ok () ->
              match debit_fee ~backend tx with
              | Stdlib.Error e -> Lwt.return (Stdlib.Error e)
              | Stdlib.Ok fee ->
                let* storage_result = Store_irmin.load_circle_stable_storage backend.store tx.to_ in
                begin
                  match storage_result with
                  | Error e ->
                    Lwt.return (Stdlib.Error ("circle_stable_storage_invalid", e))
                  | Ok storage_tbl ->
                    Circle_key_policy.write_snapshot storage_tbl payload;
                    let* save_result =
                      Store_irmin.save_circle_stable_storage_checked
                        backend.store
                        tx.to_
                        info.limits
                        storage_tbl in
                    begin
                      match save_result with
                      | Ok _ ->
                        let policy = {
                          Circle_key_policy.activate_after_epoch = payload.activate_after_epoch;
                          expire_after_epoch = payload.expire_after_epoch;
                          revoked = payload.revoked;
                          erased = payload.erased;
                        } in
                        let* () =
                          materialize_circle_delivery_key_shutdown
                            ~backend
                            ~circle_id:tx.to_
                            ~key_id:payload.key_id
                            ~current_epoch
                            policy in
                        Lwt.return (Stdlib.Ok fee)
                      | Error e ->
                        Lwt.return (Stdlib.Error ("circle_stable_storage_invalid", e))
                    end
                end
          end
    end

let load_circle_key_policy store circle_id key_id =
  Circle_policy_store.load_key_policy store circle_id key_id

let save_circle_key_policy_state ~backend ~circle_id ~limits key_id (policy : Circle_key_policy.t) =
  let open Lwt.Syntax in
  let* storage_result = Store_irmin.load_circle_stable_storage backend.store circle_id in
  match storage_result with
  | Error e ->
    Lwt.return (Stdlib.Error ("circle_stable_storage_invalid", e))
  | Ok storage_tbl ->
    Circle_key_policy.write_snapshot storage_tbl (Circle_key_policy.put_payload_of_t key_id policy);
    let* save_result =
      Store_irmin.save_circle_stable_storage_checked
        backend.store
        circle_id
        limits
        storage_tbl in
    begin
      match save_result with
      | Ok _ ->
        Lwt.return (Stdlib.Ok ())
      | Error e ->
        Lwt.return (Stdlib.Error ("circle_stable_storage_invalid", e))
    end

let process_circle_key_transition_tx
    ~(backend : backend)
    ~(current_epoch : int)
    (tx : Transaction.t)
    ~(key_id : string)
    ~(apply :
       current_epoch:Int64.t ->
       Circle_key_policy.t ->
       ((Circle_key_policy.t, string * string) Stdlib.result)) =
  let open Lwt.Syntax in
  let* info_opt = Store_irmin.get_circle_info backend.store tx.to_ in
  match info_opt with
  | None ->
    Lwt.return (Stdlib.Error ("circle_not_found", "circle does not exist"))
  | Some info ->
    if info.owner <> tx.from then
      Lwt.return (Stdlib.Error ("circle_access_denied", "only the owner can modify circle key policy"))
    else if String.length key_id = 0 then
      Lwt.return (Stdlib.Error ("invalid_circle_key_id", "key_id must not be empty"))
    else
      match debit_fee ~backend tx with
      | Stdlib.Error e ->
        Lwt.return (Stdlib.Error e)
      | Stdlib.Ok fee ->
        let current_epoch_i64 = Int64.of_int current_epoch in
        let* current_policy = load_circle_key_policy backend.store tx.to_ key_id in
        begin
          match apply ~current_epoch:current_epoch_i64 current_policy with
          | Stdlib.Error e ->
            Lwt.return (Stdlib.Error e)
          | Stdlib.Ok next_policy ->
            let* save_result =
              save_circle_key_policy_state
                ~backend
                ~circle_id:tx.to_
                ~limits:info.limits
                key_id
                next_policy in
            begin
              match save_result with
              | Stdlib.Ok () ->
                let* () =
                  materialize_circle_delivery_key_shutdown
                    ~backend
                    ~circle_id:tx.to_
                    ~key_id
                    ~current_epoch
                    next_policy in
                Lwt.return (Stdlib.Ok fee)
              | Stdlib.Error e ->
                Lwt.return (Stdlib.Error e)
            end
        end

let process_circle_key_grant_tx ~(backend : backend) ~(current_epoch : int) (tx : Transaction.t) =
  match parse_circle_key_grant_payload tx with
  | Stdlib.Error e ->
    Lwt.return (Stdlib.Error e)
  | Stdlib.Ok payload ->
    process_circle_key_transition_tx
      ~backend
      ~current_epoch
      tx
      ~key_id:payload.key_id
      ~apply:(fun ~current_epoch policy ->
        Circle_key_transition.grant ~current_epoch policy payload)

let process_circle_key_extend_tx ~(backend : backend) ~(current_epoch : int) (tx : Transaction.t) =
  match parse_circle_key_extend_payload tx with
  | Stdlib.Error e ->
    Lwt.return (Stdlib.Error e)
  | Stdlib.Ok payload ->
    process_circle_key_transition_tx
      ~backend
      ~current_epoch
      tx
      ~key_id:payload.key_id
      ~apply:(fun ~current_epoch policy ->
        Circle_key_transition.extend ~current_epoch policy payload)

let process_circle_key_revoke_tx ~(backend : backend) ~(current_epoch : int) (tx : Transaction.t) =
  match parse_circle_key_revoke_payload tx with
  | Stdlib.Error e ->
    Lwt.return (Stdlib.Error e)
  | Stdlib.Ok payload ->
    process_circle_key_transition_tx
      ~backend
      ~current_epoch
      tx
      ~key_id:payload.key_id
      ~apply:(fun ~current_epoch:_ policy ->
        Circle_key_transition.revoke policy)

let process_circle_key_erase_tx ~(backend : backend) ~(current_epoch : int) (tx : Transaction.t) =
  match parse_circle_key_erase_payload tx with
  | Stdlib.Error e ->
    Lwt.return (Stdlib.Error e)
  | Stdlib.Ok payload ->
    process_circle_key_transition_tx
      ~backend
      ~current_epoch
      tx
      ~key_id:payload.key_id
      ~apply:(fun ~current_epoch:_ policy ->
        Circle_key_transition.erase policy)

let process_circle_outbox_open_tx ~(backend : backend) (tx : Transaction.t) ~(current_epoch : int) =
  let open Lwt.Syntax in
  match parse_circle_outbox_open_payload tx with
  | Stdlib.Error e -> Lwt.return (Stdlib.Error e)
  | Stdlib.Ok payload ->
    let* info_opt = Store_irmin.get_circle_info backend.store tx.to_ in
    begin
      match info_opt with
      | None ->
        Lwt.return (Stdlib.Error ("circle_not_found", "circle does not exist"))
      | Some info ->
        if info.owner <> tx.from then
          Lwt.return (Stdlib.Error ("circle_access_denied", "only the owner can open circle outbox intents"))
        else
          match Circle_transport_write.open_envelope ~current_epoch payload with
          | Stdlib.Error e ->
            Lwt.return (Stdlib.Error e)
          | Stdlib.Ok () ->
          let* transport_policy = Circle_policy_store.load_transport_policy backend.store tx.to_ in
          let* delivery_key_deliverable =
            match payload.delivery_key_id with
            | Some key_id ->
              let* key_policy = Circle_policy_store.load_key_policy backend.store tx.to_ key_id in
              Lwt.return
                (Circle_key_state.deliverable_by_deadline
                   ~current_epoch:(Int64.of_int current_epoch)
                   ~deadline_epoch:payload.expiry_epoch
                   key_policy)
            | None ->
              Lwt.return true
          in
          let* existing_intent = Store_irmin.get_circle_outbox_intent backend.store tx.to_ payload.intent_id in
          match
            Circle_transport_write.open_intent
              ~current_epoch
              ~transport_policy
              ~delivery_key_deliverable
              ~existing_intent:(Option.is_some existing_intent)
              payload
          with
          | Stdlib.Error e ->
            Lwt.return (Stdlib.Error e)
          | Stdlib.Ok plan ->
              match debit_fee ~backend tx with
              | Stdlib.Error e -> Lwt.return (Stdlib.Error e)
              | Stdlib.Ok fee ->
                let* () = Store_irmin.save_circle_outbox_intent backend.store tx.to_ plan.intent in
                Lwt.return (Stdlib.Ok fee)
    end

let process_circle_relay_claim_tx ~(backend : backend) (tx : Transaction.t) ~(current_epoch : int) =
  let open Lwt.Syntax in
  match parse_circle_relay_claim_payload tx with
  | Stdlib.Error e -> Lwt.return (Stdlib.Error e)
  | Stdlib.Ok claim ->
    let* info_opt = Store_irmin.get_circle_info backend.store tx.to_ in
    begin
      match info_opt with
      | None ->
        Lwt.return (Stdlib.Error ("circle_not_found", "circle does not exist"))
      | Some _info ->
        match Circle_transport_write.relay_claim_envelope ~sender:tx.from ~current_epoch claim with
        | Stdlib.Error e ->
          Lwt.return (Stdlib.Error e)
        | Stdlib.Ok () ->
          let* transport_policy = Circle_policy_store.load_transport_policy backend.store tx.to_ in
          if not (Circle_transport_policy.relay_allowed transport_policy claim.relay_id) then
            Lwt.return (Stdlib.Error ("circle_transport_policy_violation", "relay is not allowed by circle transport policy"))
          else if
            match transport_policy.max_claim_window_epochs with
            | Some max_claim_window_epochs ->
              Int64.compare (Int64.sub claim.claim_expiry_epoch claim.claim_epoch) max_claim_window_epochs > 0
            | None ->
              false
          then
            Lwt.return (Stdlib.Error ("circle_transport_policy_violation", "relay claim window exceeds circle transport policy"))
          else
          begin
            match Circle_transport_verify.verify_claim_signature backend.ledger tx.to_ claim with
            | Stdlib.Error e ->
              Lwt.return (Stdlib.Error e)
            | Stdlib.Ok () ->
              let* outbox_intent_opt = Store_irmin.get_circle_outbox_intent backend.store tx.to_ claim.intent_id in
              begin
                match outbox_intent_opt with
                | None ->
                  Lwt.return (Stdlib.Error ("circle_outbox_not_found", "outbox intent does not exist"))
                | Some outbox_intent ->
                  let* status_opt = Store_irmin.get_circle_outbox_status backend.store tx.to_ claim.intent_id in
                  let status = Option.value ~default:Circles.Open status_opt in
                  let* existing_claims = Circle_transport_state.get_outbox_claims backend.store tx.to_ claim.intent_id in
                  let* active_claims = Circle_transport_state.active_outbox_claims backend.store tx.to_ claim.intent_id current_epoch in
                  let* delivery_key_deliverable =
                    Circle_transport_state.delivery_key_deliverable_for_deadline
                      backend.store
                      tx.to_
                      current_epoch
                      claim.claim_expiry_epoch
                      outbox_intent in
                  begin
                    match Circle_transport_write.relay_claim
                      ~current_epoch
                      ~transport_policy
                      ~intent:outbox_intent
                      ~status
                      ~delivery_key_deliverable
                      ~existing_claims
                      ~active_claims
                      claim with
                    | Stdlib.Error e ->
                      Lwt.return (Stdlib.Error e)
                    | Stdlib.Ok plan ->
                      match debit_fee ~backend tx with
                      | Stdlib.Error e ->
                        Lwt.return (Stdlib.Error e)
                      | Stdlib.Ok fee ->
                        let* () = Store_irmin.save_circle_outbox_claim backend.store tx.to_ plan.claim in
                        let* () = Store_irmin.set_circle_outbox_status backend.store tx.to_ plan.claim.intent_id plan.status in
                        Lwt.return (Stdlib.Ok fee)
                  end
              end
          end
    end

let process_circle_relay_cancel_tx ~(backend : backend) (tx : Transaction.t) ~(current_epoch : int) =
  let open Lwt.Syntax in
  match parse_circle_relay_cancel_payload tx with
  | Stdlib.Error e -> Lwt.return (Stdlib.Error e)
  | Stdlib.Ok cancel ->
    let* info_opt = Store_irmin.get_circle_info backend.store tx.to_ in
    begin
      match info_opt with
      | None ->
        Lwt.return (Stdlib.Error ("circle_not_found", "circle does not exist"))
      | Some _info ->
        match Circle_transport_write.relay_cancel_envelope ~sender:tx.from ~current_epoch cancel with
        | Stdlib.Error e ->
          Lwt.return (Stdlib.Error e)
        | Stdlib.Ok () ->
          begin
            match Circle_transport_verify.verify_cancel_signature backend.ledger tx.to_ cancel with
            | Stdlib.Error e ->
              Lwt.return (Stdlib.Error e)
            | Stdlib.Ok () ->
              let* outbox_intent_opt = Store_irmin.get_circle_outbox_intent backend.store tx.to_ cancel.intent_id in
              begin
                match outbox_intent_opt with
                | None ->
                  Lwt.return (Stdlib.Error ("circle_outbox_not_found", "outbox intent does not exist"))
                | Some outbox_intent ->
                  let* status_opt = Store_irmin.get_circle_outbox_status backend.store tx.to_ cancel.intent_id in
                  let status = Option.value ~default:Circles.Open status_opt in
                  let* existing_claims = Circle_transport_state.get_outbox_claims backend.store tx.to_ cancel.intent_id in
                  let* active_claims = Circle_transport_state.active_outbox_claims backend.store tx.to_ cancel.intent_id current_epoch in
                  let* delivery_key_status =
                    Circle_transport_state.delivery_key_status backend.store tx.to_ current_epoch outbox_intent in
                  begin
                    match Circle_transport_write.relay_cancel
                      ~current_epoch
                      ~intent:outbox_intent
                      ~status
                      ~delivery_key_status
                      ~existing_claims
                      ~active_claims
                      cancel with
                    | Stdlib.Error e ->
                      Lwt.return (Stdlib.Error e)
                    | Stdlib.Ok plan ->
                      match debit_fee ~backend tx with
                      | Stdlib.Error e ->
                        Lwt.return (Stdlib.Error e)
                      | Stdlib.Ok fee ->
                        let* () =
                          Store_irmin.save_circle_outbox_claim_resolution backend.store tx.to_ cancel.relay_id plan.claim_resolution in
                        let* () =
                          match plan.outbox_resolution with
                          | Some resolution ->
                            Store_irmin.save_circle_outbox_resolution backend.store tx.to_ resolution
                          | None ->
                            Lwt.return_unit in
                        let* () =
                          Store_irmin.set_circle_outbox_status backend.store tx.to_ cancel.intent_id plan.status in
                        Lwt.return (Stdlib.Ok fee)
                  end
              end
          end
    end

let process_circle_ingress_commit_tx ~(backend : backend) (tx : Transaction.t) ~(current_epoch : int) =
  let open Lwt.Syntax in
  match parse_circle_ingress_commit_payload tx with
  | Stdlib.Error e -> Lwt.return (Stdlib.Error e)
  | Stdlib.Ok payload ->
    let* info_opt = Store_irmin.get_circle_info backend.store tx.to_ in
    begin
      match info_opt with
      | None ->
        Lwt.return (Stdlib.Error ("circle_not_found", "circle does not exist"))
      | Some info ->
        ignore info;
        match Circle_transport_write.ingress_envelope ~sender:tx.from payload with
        | Stdlib.Error e ->
          Lwt.return (Stdlib.Error e)
        | Stdlib.Ok () ->
          begin
            match Circle_transport_verify.verify_ingress_signature backend.ledger tx.to_ payload with
            | Stdlib.Error ("circle_relay_signature_invalid", reason) ->
              Lwt.return (Stdlib.Error ("circle_ingress_signature_invalid", reason))
            | Stdlib.Error e ->
              Lwt.return (Stdlib.Error e)
            | Stdlib.Ok () ->
              let* outbox_intent_opt = Store_irmin.get_circle_outbox_intent backend.store tx.to_ payload.intent_id in
              begin
                match outbox_intent_opt with
                | None ->
                  Lwt.return (Stdlib.Error ("circle_outbox_not_found", "outbox intent does not exist"))
                | Some outbox_intent ->
                  let* status_opt = Store_irmin.get_circle_outbox_status backend.store tx.to_ payload.intent_id in
                  let status = Option.value ~default:Circles.Open status_opt in
                  let* active_claims = Circle_transport_state.active_outbox_claims backend.store tx.to_ payload.intent_id current_epoch in
                  let* transport_policy = Circle_policy_store.load_transport_policy backend.store tx.to_ in
                  let* delivery_key_status =
                    Circle_transport_state.delivery_key_status backend.store tx.to_ current_epoch outbox_intent in
                  begin
                    let* existing_packet = Store_irmin.get_circle_ingress_packet backend.store tx.to_ payload.intent_id in
                    match Circle_transport_write.ingress_commit
                      ~current_epoch
                      ~transport_policy
                      ~intent:outbox_intent
                      ~status
                      ~delivery_key_status
                      ~active_claims
                      ~existing_packet:(Option.is_some existing_packet)
                      payload with
                    | Stdlib.Error e ->
                      Lwt.return (Stdlib.Error e)
                    | Stdlib.Ok plan ->
                      match debit_fee ~backend tx with
                      | Stdlib.Error e -> Lwt.return (Stdlib.Error e)
                      | Stdlib.Ok fee ->
                        let* () = Store_irmin.save_circle_ingress_packet backend.store tx.to_ plan.packet in
                        let* () = Store_irmin.save_circle_outbox_resolution backend.store tx.to_ plan.resolution in
                        let* () = Store_irmin.set_circle_outbox_status backend.store tx.to_ payload.intent_id plan.status in
                        Lwt.return (Stdlib.Ok fee)
                  end
              end
          end
    end

let load_validator_registry backend =
  let open Lwt.Syntax in
  let* stored =
    Store_irmin.get_meta backend.store Validator_registry.meta_key
  in
  match stored with
  | None -> Lwt.return (Ok Validator_registry.empty)
  | Some raw -> Lwt.return (Validator_registry.of_string raw)

let save_validator_registry backend registry =
  backend.set_meta
    Validator_registry.meta_key
    (Validator_registry.to_string registry)

let load_set_fold backend =
  let open Lwt.Syntax in
  let* stored = Store_irmin.get_meta backend.store Set_fold.meta_key in
  match stored with
  | None -> Lwt.return (Ok Set_fold.empty)
  | Some raw -> Lwt.return (Set_fold.of_string raw)

let save_set_fold backend state =
  backend.set_meta Set_fold.meta_key (Set_fold.to_string state)

let fold_at backend epoch =
  match backend.fold epoch with
  | Ok ctx -> ctx
  | Error error -> failwith ("validator set fold rule rejected: " ^ error)

let std_value ctx prior active =
  match ctx.standard_mode with
  | Rule_graph.Prior -> prior
  | Rule_graph.Active -> active

let set_fold_cfg ctx =
  std_value ctx Set_fold.standard
    (Option.fold ~none:Set_fold.participating ~some:(fun (terms : Set_terms.t) -> terms.fold) ctx.terms)

let set_fold_start ctx =
  std_value ctx ctx.start ctx.profile_start

let next_set_fold ~backend ~env ctx state =
  let ( let* ) = Result.bind in
  let cfg = set_fold_cfg ctx in
  let* prepared = match backend.fold_parent with
    | None -> Ok None | Some value -> Result.map Option.some value in
  let* next, reason, changed = Set_fold.advance ?rules:backend.rules ?prepared
    ~cap_mode:ctx.cap_mode ~marks:(ctx.duty_marks = Rule_graph.Active)
    cfg ~chain_id:env.chain_id ~start:(set_fold_start ctx)
    ~at:(Int64.of_int env.epoch_id) ~parent:ctx.parent state in
  let* next, locked = match ctx.seat_mode with
    | Rule_graph.Prior -> Ok (next, false)
    | Rule_graph.Active ->
      Set_fold.lock cfg ~active:(std_value ctx env.validator_addrs ctx.members) next in
  Ok (next, reason, changed || locked)

let apply_set_fold ~backend ~env =
  let open Lwt.Syntax in
  let ctx = fold_at backend env.epoch_id in
  match ctx.mode with
  | Rule_graph.Prior -> Lwt.return_unit
  | Rule_graph.Active ->
    let at = Int64.of_int env.epoch_id in
    let* stored = load_set_fold backend in
    let state =
      match stored with
      | Ok state -> state
      | Error error -> failwith ("validator set fold state corrupt: " ^ error)
    in
    begin
      match
        next_set_fold ~backend ~env ctx state
      with
      | Error error -> failwith ("validator set fold update rejected: " ^ error)
      | Ok (next, reason, changed) ->
        Option.iter
          (fun reason ->
            Octra_log.warn
              "validator"
              "event = set_fold_delayed epoch = %Ld reason = %s"
              at
              reason)
          reason;
        if changed then save_set_fold backend next
        else Lwt.return_unit
    end

let validator_promotion ?policy ~chain_id ~epoch_id ~active update =
  let module C = Octra_consensus.C_types in
  let ( let* ) = Result.bind in
  let* pending = Validator_set_update.validator_set update in
  match update.Validator_set_update.eviction with
  | Some _ ->
    let* () = Validator_set_update.check_set_at ?policy ~chain_id ~epoch_id update in
    Ok (C.Pending_set pending)
  | None -> C.pending_set_for_epoch ?policy ~chain_id ~epoch_id ~active pending
    |> Result.map_error C.set_error_message

let fold_set ~cfg ~mode ~source ~active state =
  match mode with
  | Rule_graph.Prior -> Ok (state, false)
  | Rule_graph.Active ->
    Set_fold.note_set cfg ~epoch:source ~active state
    |> Result.map (fun next -> next, next <> state)

let snapshot_parameters ctx (policy : Validator_policy.active) ~active state =
  let cfg = set_fold_cfg ctx in
  let limit, incumbents = match ctx.seat_mode with
    | Rule_graph.Prior -> cfg.max_members, []
    | Rule_graph.Active ->
      match Set_fold.seats state with
      | Some seats -> (match ctx.open_mode with
        | Rule_graph.Prior -> seats, active
        | Rule_graph.Active -> cfg.max_members, [])
      | None -> failwith "validator seat limit is missing" in
  let max_validators = std_value ctx limit (Option.fold ~none:limit ~some:(fun (terms : Set_terms.t) -> min limit terms.max_validators) ctx.terms) in
  let activation_delay = std_value ctx policy.Validator_policy.parameters.activation_delay cfg.delay in
  {policy.parameters with Validator_entry.max_validators; activation_delay}, incumbents

let bond_floor (backend : backend) (policy : Validator_policy.active) =
  match backend.rules with
  | Some graph when Rule_graph.has_table graph -> Validator_policy.min_bond_at graph
  | _ -> fun _ -> policy.parameters.min_bond

let check_registry_change ?fold ~backend ~(env : env) (policy : Validator_policy.active) ~before ~after () =
  let open Lwt.Syntax in
  if membership_mode backend env <> Rule_graph.Active then
    Lwt.return_ok ()
  else
    let ctx = fold_at backend env.epoch_id in
    let cfg = set_fold_cfg ctx in
    let at = Int64.of_int env.epoch_id in
    let* stored = load_set_fold backend in
    let* raw = Store_irmin.get_meta backend.store Validator_set_update.pending_meta_key in
    let pending = match raw with None -> Ok None
      | Some raw -> Validator_set_update.of_string raw |> Result.map Option.some in
    let entries = Validator_registry.entries before @ Validator_registry.entries after in
    let pending_addresses = match pending with
      | Ok (Some update) -> List.map (fun (member : Validator_set_update.validator_entry) -> member.address) update.validators
      | Ok None | Error _ -> [] in
    let* opening = Reward_origin.entry_roster `Applied backend.rules (Store_irmin.get_meta backend.store) ~epoch:env.epoch_id in
    let* penalized = validator_penalties ?rules:backend.rules ~read:(Store_irmin.get_meta backend.store) ~chain_id:env.chain_id ~epoch_id:env.epoch_id
      (pending_addresses @ List.map (fun (entry : Validator_entry.entry) -> entry.address) entries) in
    Lwt.return (let ( let* ) = Result.bind in
      let* base = stored in
      let* state, _, _ = next_set_fold ~backend ~env ctx base in
      let* next = match fold with
        | None -> Ok state
        | Some changed -> next_set_fold ~backend ~env ctx changed
          |> Result.map (fun (state, _, _) -> state) in
      let* pending = pending in
      let* active = current_voting_set ~backend ~env in
      let cadence = match ctx.standard_mode with
        | Rule_graph.Prior -> policy.snapshot_interval
        | Rule_graph.Active -> cfg.cadence in
      let delay = std_value ctx policy.parameters.activation_delay cfg.delay in
      let first_source = Int64.sub (Int64.of_int policy.activation_epoch) delay in
      let align epoch =
        let epoch = Int64.max first_source (Int64.max at epoch) in
        let rest = Int64.rem (Int64.sub epoch first_source) cadence in
        if rest = 0L then epoch else Int64.add epoch (Int64.sub cadence rest) in
      let* promotion = match pending with
        | Some update when update.weighted && not (List.exists
            (fun (member : Validator_set_update.validator_entry) -> List.mem member.address penalized) update.validators) ->
          let source = Int64.max at update.activate_epoch in
          validator_promotion ?policy:(Validator_policy.voting backend.rules ~chain_id:env.chain_id)
            ~chain_id:env.chain_id ~epoch_id:source ~active:(Some active) update
          |> Result.map (function
            | Octra_consensus.C_types.Active_set set
            | Octra_consensus.C_types.Pending_set set ->
              Some (source, List.map (fun member -> member.Octra_consensus.C_types.address) set.validators))
        | _ -> Ok None in
      let source = align (match promotion with Some (epoch, _) -> epoch | None -> at) in
      let advance folded =
        let* folded, _ = fold_set ~cfg ~mode:ctx.live_mode ~source:at ~active:env.validator_addrs folded in
        match promotion with
        | Some (epoch, members) when epoch <= source ->
          fold_set ~cfg ~mode:ctx.live_mode ~source:epoch ~active:members folded
          |> Result.map (fun (state, _) -> state, members)
        | _ -> Ok (folded, env.validator_addrs) in
      let select registry (folded, members) =
        let parameters, incumbents = snapshot_parameters ctx policy ~active:members folded in
        let entries, _ = Set_fold.filter cfg ~start:(set_fold_start ctx) ~source
          (Validator_registry.entries registry) folded in
        let entries = List.filter (fun (entry : Validator_entry.entry) ->
          not (List.mem entry.address penalized)) entries in
        let selected = Validator_entry.select_members ~floor:(bond_floor backend policy) ~incumbents parameters
          ~source_epoch:source entries in
        match opening, promotion with
        | Some founders, None ->
          (match Reward_wait.allot founders selected with
          | Some funded -> funded
          | None -> List.map (fun (v, weight) ->
            Validator_entry.{address = v.Octra_consensus.C_types.address; pubkey = v.pubkey; weight})
            (Octra_consensus.C_types.weights_of_set active))
        | _ -> selected in
      let* state = advance state in
      let* next = advance next in
      Validator_entry.check_weight_change ~before:(select before state) ~after:(select after next))

let remember_validator_penalty ~backend ~address ~id =
  let open Lwt.Syntax in
  let key = validator_penalty_key address in
  let* recorded = Store_irmin.get_meta backend.store key in
  match recorded with
  | Some _ -> Lwt.return_unit
  | None -> backend.set_meta key id

let remember_validator_penalties ~backend ~(env : env) registry =
  let open Lwt.Syntax in
  if membership_mode backend env <> Rule_graph.Active then
    Lwt.return_unit
  else
    let key = "validator_penalty_epoch" in
    let epoch = Int64.of_int env.epoch_id in
    let* saved = Store_irmin.get_meta backend.store key in
    match saved with
    | Some raw ->
      let applied = try Int64.of_string raw with _ -> failwith "validator penalty epoch is invalid" in
      if applied < 0L || applied > epoch then Lwt.fail_with "validator penalty epoch differs"
      else Lwt.return_unit
    | None ->
      let* () = Lwt_list.iter_s (fun (record : Validator_registry.slash_record) ->
        if record.applied_epoch > epoch then Lwt.return_unit
        else remember_validator_penalty ~backend ~address:record.offender ~id:record.id)
        (Validator_registry.slashes registry) in
      backend.set_meta key (Int64.to_string epoch)

let prepare_validator_penalties ~backend ~(env : env) =
  let open Lwt.Syntax in
  if membership_mode backend env <> Rule_graph.Active then
    Lwt.return_unit
  else
    let* registry = load_validator_registry backend in
    match registry with
    | Ok registry -> remember_validator_penalties ~backend ~env registry
    | Error reason -> Lwt.fail_with ("validator penalty registry corrupt: " ^ reason)

let ensure_validator_escrow backend =
  if backend.ops.mem Validator_registry.escrow_address then
    Ok ()
  else
    backend.ops.add_account Validator_registry.escrow_address Z.zero

let enrollment_policy (backend : backend) (env : env) =
  match Validator_policy.at backend.rules ~chain_id:env.chain_id ~epoch:env.epoch_id backend.validator_policy with
  | Ok policy -> policy
  | Error reason -> invalid_arg reason

let exit_terms ~(backend : backend) ~(env : env) (policy : Validator_policy.active) entry =
  match Option.bind entry (fun (entry : Validator_entry.entry) -> entry.exit_epoch) with
  | None -> policy
  | Some at ->
    match Validator_policy.at backend.rules ~chain_id:env.chain_id ~epoch:(Int64.to_int at) backend.validator_policy with
    | Ok (Validator_policy.Bonded value) -> value
    | Ok Validator_policy.Inactive -> policy
    | Error reason -> invalid_arg reason

let process_validator_bond_tx ~backend ~env tx =
  let open Lwt.Syntax in
  match enrollment_policy backend env with
  | Validator_policy.Inactive ->
    Lwt.return
      (Stdlib.Error
         ("validator_bond_rejected", "validator admission is inactive"))
  | Validator_policy.Bonded policy ->
    if not (String.equal tx.Transaction.to_ Validator_registry.escrow_address) then
      Lwt.return
        (Stdlib.Error
           ("validator_bond_rejected", "recipient must be validator escrow"))
    else
      match Validator_registry.bond_payload_of_message tx.Transaction.message with
      | Error error ->
        Lwt.return (Stdlib.Error ("malformed_transaction", error))
      | Ok payload ->
        let* opening = Reward_origin.entry_roster `Parent backend.rules (Store_irmin.get_meta backend.store) ~epoch:env.epoch_id in
        match Option.fold ~none:(Ok ()) ~some:(fun set -> Reward_wait.bond_member set tx payload) opening with
        | Error why -> Lwt.return_error ("validator_bond_rejected", why)
        | Ok () ->
        let* penalized = validator_penalties ?rules:backend.rules ~read:(Store_irmin.get_meta backend.store) ~chain_id:env.chain_id
          ~epoch_id:env.epoch_id [tx.from] in
        if penalized <> [] then
          Lwt.return (Stdlib.Error ("validator_bond_rejected", "validator was disqualified by evidence"))
        else
        let* registry_result = load_validator_registry backend in
        begin
          match registry_result with
          | Error error ->
            Lwt.return
              (Stdlib.Error ("validator_registry_corrupt", error))
          | Ok registry ->
            begin
              match
                Validator_registry.apply_bond
                  policy.parameters
                  ~chain_id:env.chain_id
                  ~epoch:(Int64.of_int env.epoch_id)
                  ~address:tx.from
                  ~sender_pubkey_b64:
                    (Option.value tx.public_key ~default:"")
                  ~amount:tx.amount
                  ~nonce:tx.nonce
                  payload
                  registry
              with
              | Error error ->
                Lwt.return
                  (Stdlib.Error ("validator_bond_rejected", error))
              | Ok next ->
                let* checked = check_registry_change ~backend ~env policy
                  ~before:registry ~after:next () in
                match checked with
                | Error error -> Lwt.return (Stdlib.Error ("validator_bond_rejected", error))
                | Ok () ->
                begin
                  match pay ~amount:tx.amount ~backend tx with
                  | Error error ->
                    Lwt.return
                      (Stdlib.Error ("insufficient_balance", error))
                  | Ok fee ->
                    begin
                      match ensure_validator_escrow backend with
                      | Error error ->
                        Lwt.return
                          (Stdlib.Error ("validator_escrow_rejected", error))
                      | Ok () ->
                        begin
                          match
                            backend.ops.credit
                              Validator_registry.escrow_address
                              tx.amount
                          with
                          | Error error ->
                            Lwt.return
                              (Stdlib.Error
                                 ("validator_escrow_rejected", error))
                          | Ok () ->
                            let* () = save_validator_registry backend next in
                            Lwt.return (Stdlib.Ok fee)
                        end
                    end
                end
            end
        end

let process_validator_exit_tx ~backend ~env tx =
  let open Lwt.Syntax in
  match enrollment_policy backend env with
  | Validator_policy.Inactive ->
    Lwt.return
      (Stdlib.Error
         ("validator_exit_rejected", "validator admission is inactive"))
  | Validator_policy.Bonded policy ->
    if Z.sign tx.Transaction.amount <> 0 then
      Lwt.return
        (Stdlib.Error
           ("validator_exit_rejected", "amount must be zero"))
    else if not (String.equal tx.from tx.to_) then
      Lwt.return
        (Stdlib.Error
           ("validator_exit_rejected", "validator exit must be self-directed"))
    else
      let* registry_result = load_validator_registry backend in
      begin
        match registry_result with
        | Error error ->
          Lwt.return (Stdlib.Error ("validator_registry_corrupt", error))
        | Ok registry ->
          begin
            match
              Validator_registry.request_exit
                ~epoch:(Int64.of_int env.epoch_id)
                ~address:tx.from
                registry
            with
            | Error error ->
              Lwt.return
                (Stdlib.Error ("validator_exit_rejected", error))
            | Ok next ->
              let* checked = check_registry_change ~backend ~env policy
                ~before:registry ~after:next () in
              match checked with
              | Error error -> Lwt.return (Stdlib.Error ("validator_exit_rejected", error))
              | Ok () ->
              begin
                match pay ~backend tx with
                | Error error ->
                  Lwt.return
                    (Stdlib.Error ("insufficient_balance", error))
                | Ok fee ->
                  let* () = save_validator_registry backend next in
                  Lwt.return (Stdlib.Ok fee)
              end
          end
      end

let process_validator_withdraw_tx ~backend ~env tx =
  let open Lwt.Syntax in
  match enrollment_policy backend env with
  | Validator_policy.Inactive ->
    Lwt.return
      (Stdlib.Error
         ("validator_withdraw_rejected", "validator admission is inactive"))
  | Validator_policy.Bonded policy ->
    if Z.sign tx.Transaction.amount <> 0 then
      Lwt.return
        (Stdlib.Error
           ("validator_withdraw_rejected", "amount must be zero"))
    else if not (String.equal tx.from tx.to_) then
      Lwt.return
        (Stdlib.Error
           ("validator_withdraw_rejected",
            "validator withdrawal must be self-directed"))
    else
      let ctx = fold_at backend env.epoch_id in
      let active_addresses = std_value ctx env.validator_addrs ctx.members in
      let* registry_result = load_validator_registry backend in
      begin
        match registry_result with
        | Error error ->
          Lwt.return (Stdlib.Error ("validator_registry_corrupt", error))
        | Ok registry ->
          begin
            match
              Validator_registry.withdraw
                (Validator_policy.withdraw_parameters ctx.exit_mode
                   (exit_terms ~backend ~env policy (Validator_registry.find tx.from registry)))
                ~current_epoch:(Int64.of_int env.epoch_id)
                ~active_addresses
                ~address:tx.from
                registry
            with
            | Error error ->
              Lwt.return
                (Stdlib.Error ("validator_withdraw_rejected", error))
            | Ok (next, amount) ->
              begin
                match pay ~backend tx with
                | Error error ->
                  Lwt.return
                    (Stdlib.Error ("insufficient_balance", error))
                | Ok fee ->
                  begin
                    match
                      backend.ops.debit_amount_only
                        Validator_registry.escrow_address
                        amount
                    with
                    | Error error ->
                      Lwt.return
                        (Stdlib.Error ("validator_escrow_rejected", error))
                    | Ok () ->
                      begin
                        match backend.ops.credit tx.from amount with
                        | Error error ->
                          Lwt.return
                            (Stdlib.Error
                               ("validator_withdraw_rejected", error))
                        | Ok () ->
                          let* () = save_validator_registry backend next in
                          Lwt.return (Stdlib.Ok fee)
                      end
                  end
              end
          end
      end

let parse_nonnegative_meta ~exact label = function
  | None -> Error (label ^ " is unavailable")
  | Some raw ->
    begin
      try
        let value = Z.of_string raw in
        if Z.sign value < 0 then Error (label ^ " is negative")
        else if exact && Z.to_string value <> raw then Error ("invalid " ^ label)
        else Ok value
      with _ ->
        Error ("invalid " ^ label)
    end

type slash_supply = { counted : Z.t option; available : Z.t; sink : string; prior : Z.t }

let load_slash_supply backend ~epoch registry =
  let open Lwt.Syntax in
  let* total =
    Store_irmin.get_meta backend.store "total_supply"
  in
  let* remaining =
    Store_irmin.get_meta backend.store "emission_remaining"
  in
  let* retired =
    Store_irmin.get_meta
      backend.store
      Emission_schedule.retired_key
  in
  let timed = Option.is_some backend.reward_policy in
  let sink = if timed then
      if retired = None || retired = Some "0" then Ok Z.zero
      else Error "reward epoch requires supply migration"
    else parse_nonnegative_meta ~exact:false "retired supply" retired in
  match Opening_funds.basis backend.rules with
  | Some (Opening_funds.Fees_and_bonds, origin) ->
    let read = Store_irmin.get_meta backend.store in
    let* saved = read Opening_funds.origin in
    let* cash = read Reward_payout.money_key in
    let* cursor = read Reward_epoch.epoch_key in
    let held = Option.fold ~none:Z.zero ~some:(fun a -> a.Ledger_types.balance)
      (backend.ops.find_opt Validator_registry.escrow_address) in
    let bonded = List.fold_left (fun sum (row : Validator_entry.entry) -> Z.add sum row.bond)
      Z.zero (Validator_registry.entries registry) in
    Lwt.return (let ( let* ) = Result.bind in
      let* policy = Option.to_result ~none:"bond retirement requires the reward profile" backend.reward_policy in
      let* _ = sink in
      let* bytes = Option.to_result ~none:"bond retirement reward state missing" cash in
      let* money = Reward_cycle.decode ~origin policy bytes in
      let* room = parse_nonnegative_meta ~exact:true "emission remaining" remaining in
      if total <> None || saved <> Some origin || cursor <> Some (Int64.to_string (Int64.pred epoch))
        || Z.gt room Denomination.max_supply || room <> Z.add money.remaining (Validator_registry.burned_at registry ~epoch)
      then Error "bond retirement reserve differs"
      else if Z.lt held bonded then Error "bond retirement escrow is below registry"
      else Ok {counted = None; available = Z.sub Denomination.max_supply room; sink = "emission_remaining"; prior = room})
  | _ -> match
    parse_nonnegative_meta ~exact:timed "total supply" total,
    parse_nonnegative_meta ~exact:timed "emission remaining" remaining,
    sink
  with
  | Ok total, Ok remaining, Ok retired ->
    if
      Z.equal
        (Z.add total (Z.add remaining retired))
        Denomination.max_supply
    then
      let key, value = if timed then "emission_remaining", remaining
        else Emission_schedule.retired_key, retired in
      Lwt.return (Ok {counted = Some total; available = total; sink = key; prior = value})
    else
      Lwt.return (Error "validator slash supply envelope mismatch")
  | Error error, _, _
  | _, Error error, _
  | _, _, Error error -> Lwt.return (Error error)

let check_evidence_set ~backend ~(env : env) registry =
  if membership_mode backend env <> Rule_graph.Active then Ok ()
  else
    let ( let* ) = Result.bind in
    let* current = current_voting_set ~backend ~env in
    let* offenders = Validator_set_update.offenders_at (membership_mode backend env)
      ~epoch:env.epoch_id ~registry ~current in
    if offenders = [] then Ok ()
    else Octra_consensus.C_types.plan_eviction ~offenders current |> Result.map (fun _ -> ())

let process_validator_evidence_tx ~backend ~env tx =
  let open Lwt.Syntax in
  match enrollment_policy backend env with
  | Validator_policy.Inactive ->
    Lwt.return
      (Stdlib.Error
         ("validator_evidence_rejected", "validator admission is inactive"))
  | Validator_policy.Bonded policy ->
    let current_epoch = Int64.of_int env.epoch_id in
    let ctx = fold_at backend env.epoch_id in
    if env.epoch_id < policy.activation_epoch then
      Lwt.return
        (Stdlib.Error
           ("validator_evidence_rejected",
            "validator admission is not active"))
    else if Z.sign tx.Transaction.amount <> 0 then
      Lwt.return
        (Stdlib.Error
           ("validator_evidence_rejected", "amount must be zero"))
    else
      match Validator_evidence.proof_of_message tx.Transaction.message with
      | Error error ->
        Lwt.return (Stdlib.Error ("malformed_transaction", error))
      | Ok proof ->
        let* registry_result = load_validator_registry backend in
        begin
          match registry_result with
          | Error error ->
            Lwt.return
              (Stdlib.Error ("validator_registry_corrupt", error))
          | Ok registry ->
            begin
              match Validator_registry.find tx.to_ registry with
              | None ->
                Lwt.return
                  (Stdlib.Error
                     ("validator_evidence_rejected",
                      "validator bond not found"))
              | Some entry ->
                let evidence_epochs = Validator_policy.evidence_window ctx.exit_mode
                  (exit_terms ~backend ~env policy (Some entry)) in
                begin
                  match
                    Validator_evidence.verify
                      ~chain_id:env.chain_id
                      ~current_epoch
                      ~evidence_epochs
                      ~bonded_epoch:
                        entry.Validator_entry.bonded_epoch
                      ~address:tx.to_
                      ~pubkey:entry.Validator_entry.pubkey
                      proof
                  with
                  | Error error ->
                    Lwt.return
                      (Stdlib.Error
                         ("validator_evidence_rejected", error))
                  | Ok evidence ->
                    let* () = remember_validator_penalties ~backend ~env registry in
                    begin
                      let checked =
                        let ( let* ) = Result.bind in
                        let active = membership_mode backend env = Rule_graph.Active in
                        let* retain_offenders = if not active then Ok []
                          else current_voting_set ~backend ~env |> Result.map (fun (set : Octra_consensus.C_types.validator_set) ->
                            List.map (fun member -> member.Octra_consensus.C_types.address) set.validators) in
                        let* next, amount = Validator_registry.apply_slash
                          ~retain_rewards:active ~retain_offenders
                          ~current_epoch
                          ~evidence_epochs:(Validator_policy.evidence_window ctx.exit_mode policy)
                          evidence
                          registry in
                        let* () = check_evidence_set ~backend ~env next in
                        Ok (next, amount) in
                      match checked with
                      | Error error ->
                        Lwt.return
                          (Stdlib.Error
                             ("validator_evidence_rejected", error))
                      | Ok (next, amount) ->
                        let* cut = match backend.reward_policy with
                          | None -> Lwt.return_ok None
                          | Some _ ->
                            begin match Reward_cut.make evidence ~epoch:current_epoch ~epoch_ts:env.epoch_ts with
                            | Error reason -> Lwt.return_error reason
                            | Ok cut ->
                              let records = List.filter (fun row -> row.Validator_registry.offender = tx.to_)
                                (Validator_registry.slashes registry) in
                              Reward_cut.prepare ~read:(Store_irmin.get_meta backend.store) ~records cut
                            end in
                        let* supply = match cut with
                          | Error reason -> Lwt.return_error reason
                          | Ok cut -> Lwt.map (Result.map (fun supply -> supply, cut))
                            (load_slash_supply backend ~epoch:current_epoch registry) in
                        begin
                          match supply with
                          | Error error ->
                            Lwt.return
                              (Stdlib.Error
                                 ("validator_evidence_rejected", error))
                          | Ok (supply, cut) ->
                            if Z.lt supply.available amount then
                              Lwt.return
                                (Stdlib.Error
                                   ("validator_evidence_rejected",
                                    "validator slash exceeds total supply"))
                            else
                              begin
                                match pay ~backend tx with
                                | Error error ->
                                  Lwt.return
                                    (Stdlib.Error
                                       ("insufficient_balance", error))
                                | Ok fee ->
                                  begin
                                    match
                                      backend.ops.debit_amount_only
                                        Validator_registry.escrow_address
                                        amount
                                    with
                                    | Error error ->
                                      Lwt.return
                                        (Stdlib.Error
                                           ("validator_escrow_rejected",
                                            error))
                                    | Ok () ->
                                      let* () =
                                        save_validator_registry
                                          backend
                                          next
                                      in
                                      let* () = match cut with
                                        | None -> Lwt.return_unit
                                        | Some cut -> backend.set_meta (Reward_cut.key tx.to_) (Reward_cut.encode cut) in
                                      let* () = if Option.is_none backend.reward_policy
                                          && membership_mode backend env <> Rule_graph.Active then Lwt.return_unit
                                        else remember_validator_penalty ~backend ~address:evidence.offender ~id:evidence.id in
                                      let* () = match supply.counted with
                                        | None -> Lwt.return_unit
                                        | Some total -> backend.set_meta "total_supply" (Z.to_string (Z.sub total amount)) in
                                      let* () =
                                        backend.set_meta
                                          supply.sink
                                          (Z.to_string (Z.add supply.prior amount))
                                      in
                                      Octra_log.warn
                                        "validator"
                                        "event = bond_slashed offender = %s evidence = %s evidence_epoch = %Ld apply_epoch = %Ld amount = %s"
                                        evidence.offender
                                        evidence.id
                                        evidence.evidence_epoch
                                        current_epoch
                                        (Z.to_string amount);
                                      Lwt.return (Stdlib.Ok fee)
                                  end
                              end
                        end
                    end
                end
            end
        end

let process_validator_set_update_tx ~backend:_ ~env:_ _tx =
  Lwt.return
    (Stdlib.Error
       ("validator_set_update_rejected",
        "manual validator updates are disabled"))

let normalize_ready_state_root value =
  if String.length value = 32 then
    String.concat "" (List.init 32 (fun index ->
      Printf.sprintf "%02x" (Char.code value.[index])))
  else if String.length value >= 64 then
    String.sub value 0 64
  else
    value

let prior_ready_reference ~env ~head_epoch ~state_root =
  let open Lwt.Syntax in
  let current_head = env.epoch_id - 1 in
  let env_prev_state_root = normalize_ready_state_root env.prev_state_root in
  let root_for_ready_head ready_head =
    match env.ready_state_root_at with
    | Some lookup -> lookup ready_head
    | None ->
      if ready_head = current_head then Lwt.return_some env_prev_state_root
      else Lwt.return_none
  in
  let ready_head = Int64.to_int head_epoch in
  if ready_head > current_head then
    Lwt.return (Error "head_epoch is in the future")
  else if env.ready_max_lag >= 0 && current_head - ready_head > env.ready_max_lag then
    Lwt.return (Error "head_epoch too stale")
  else
    let* expected_root_opt = root_for_ready_head ready_head in
    match expected_root_opt with
    | None -> Lwt.return (Error "state_root reference unavailable")
    | Some expected_root ->
      if normalize_ready_state_root state_root
         <> normalize_ready_state_root expected_root then
        Lwt.return (Error "state_root does not match referenced chain head")
      else
        Lwt.return (Ok ())

let validate_validator_ready_reference ~mode ~env ~parent ~state ~proposal_id
    ~head_epoch ~state_root =
  match mode with
  | Rule_graph.Prior -> prior_ready_reference ~env ~head_epoch ~state_root
  | Rule_graph.Active ->
    Validator_ready_policy.reference
      ~epoch:(Int64.of_int env.epoch_id) ~head:head_epoch
      ~proposal:proposal_id ~parent ~state
    |> Lwt.return

let validator_ready_proof ctx tx =
  match ctx.mode with
  | Rule_graph.Prior -> Ok Set_fold.Pulse
  | Rule_graph.Active ->
    begin
      match Set_fold.evidence_of_message ~marks:(ctx.duty_marks = Rule_graph.Active)
        (set_fold_cfg ctx) tx.Transaction.message with
      | Error _ as error -> error
      | Ok (Set_fold.Pulse | Set_fold.Marks _) as result -> result
      | Ok (Set_fold.Commit proof) ->
        if String.equal proof.Set_fold.vote.validator tx.from then
          Ok (Set_fold.Commit proof)
        else
          Error "validator set fold proof owner mismatch"
    end

let validate_validator_ready_policy ~env ctx
    (ready : Validator_registry.ready_payload) =
  match ctx.ready_mode with
  | Rule_graph.Prior -> Ok ()
  | Rule_graph.Active ->
    begin
      match ctx.ready_config_hash with
      | None -> Error "validator ready config hash missing"
      | Some config_hash ->
        let runtime : Validator_ready_policy.runtime = {
          chain_id = env.chain_id;
          config_hash;
        } in
        let claim : Validator_ready_policy.claim = {
          chain_id = ready.chain_id;
          config_hash = ready.config_hash;
          catchup_head_epoch = ready.catchup_head_epoch;
        } in
        begin
          match ctx.ready_ref_mode with
          | Rule_graph.Prior ->
            Validator_ready_policy.validate_prior
              ~runtime
              ~head_epoch:ready.head_epoch
              claim
          | Rule_graph.Active ->
            let head_epoch = match ctx.ready_exec_mode with
              | Rule_graph.Active -> ready.head_epoch
              | Rule_graph.Prior -> Int64.of_int (env.epoch_id - 1)
            in
            if not (Int64.equal ready.head_epoch head_epoch) then
              Error "head_epoch mismatch"
            else
              Validator_ready_policy.validate
                ~runtime
                ~head_epoch
                claim
        end
    end

let update_ready_fold ~backend ~env ~head_epoch ~address proof =
  let open Lwt.Syntax in
  let ctx = fold_at backend env.epoch_id in
  match ctx.mode with
  | Rule_graph.Prior -> Lwt.return (Ok None)
  | Rule_graph.Active ->
    let cfg = set_fold_cfg ctx in
    let* stored = load_set_fold backend in
    begin
      match stored with
      | Error _ as error -> Lwt.return error
      | Ok state ->
        let active = List.mem address ctx.members in
        let* result =
          match proof with
          | Set_fold.Pulse ->
            Lwt.return (Set_fold.note_pulse
              ~cap_mode:ctx.cap_mode
              ?credit:(match ctx.ready_exec_mode with
                | Rule_graph.Prior -> None
                | Rule_graph.Active -> Some (Int64.succ head_epoch))
              cfg
              ~epoch:(Int64.of_int env.epoch_id)
              ~active
              ~address
              state)
          | Set_fold.Commit proof ->
            if ctx.duty_marks = Rule_graph.Active
                && Option.fold ~none:false ~some:(fun (final : Set_fold.final) -> final.round <> None)
                  (Set_fold.find_final proof.vote.epoch_id state) then
              Lwt.return_error "validator duty commit replaced by marks"
            else Lwt.return (Set_fold.apply_proof ?rules:backend.rules
              ~cap_mode:ctx.cap_mode
              cfg
              ~chain_id:env.chain_id
              ~epoch:(Int64.of_int env.epoch_id)
              ~active
              ~address
              proof
              state)
          | Set_fold.Marks claims ->
            let epoch = Int64.of_int env.epoch_id in
            begin match Set_fold.check_mark_claims cfg ~epoch claims state with
            | Error reason -> Lwt.return_error reason
            | Ok () ->
              let* sets = Lwt_list.filter_map_s (fun (claim : Set_fold.mark_claim) ->
                Compute_input.retained_set backend.store claim.epoch) claims in
              Lwt.return (Set_fold.apply_mark_claims ~cap_mode:ctx.cap_mode cfg
                ~chain_id:env.chain_id ~epoch ~active ~address ~sets claims state)
            end
        in
        Lwt.return (Result.map Option.some result)
    end

let ready_mark ~cfg ~mode ~start ~source ~address ~prior ~marked fold =
  match mode, fold with
  | Rule_graph.Prior, _ -> marked
  | Rule_graph.Active, None -> marked
  | Rule_graph.Active, Some state
    when Set_fold.allows cfg ~start ~source ~address state ->
    marked
  | Rule_graph.Active, Some _ -> prior

let ready_effect ~(backend : backend) writes =
  let open Lwt.Syntax in
  if not (Fee_state.full_book backend.prices) then Lwt.return_ok () else
  let+ stored = Lwt_list.map_s (fun (key, next) ->
    Lwt.map (fun raw -> raw, next) (Store_irmin.get_meta backend.store key)) writes in
  Ready_effect.check stored

let process_bonded_validator_ready_tx ~backend ~env ~ctx ~policy tx
    (ready : Validator_registry.ready_payload) =
  let open Lwt.Syntax in
  let* penalized = validator_penalties ?rules:backend.rules ~read:(Store_irmin.get_meta backend.store) ~chain_id:env.chain_id ~epoch_id:env.epoch_id [tx.Transaction.from] in
  if penalized <> [] then
    Lwt.return (Stdlib.Error ("validator_ready_rejected", "validator was disqualified by evidence"))
  else
  if not (String.equal tx.Transaction.from tx.to_) then
    Lwt.return
      (Stdlib.Error
         ("validator_ready_rejected",
          "bonded validator readiness must be self-directed"))
  else
    match validator_ready_proof ctx tx with
    | Error error ->
      Lwt.return (Stdlib.Error ("validator_ready_rejected", error))
    | Ok proof ->
      let* stored = match ctx.ready_exec_mode with
        | Rule_graph.Prior -> Lwt.return_ok Set_fold.empty
        | Rule_graph.Active -> load_set_fold backend
      in
      let* reference =
        match stored with
        | Error _ as error -> Lwt.return error
        | Ok state ->
        validate_validator_ready_reference
          ~mode:ctx.ready_exec_mode
          ~env
          ~parent:ctx.parent
          ~state
          ~proposal_id:ready.head_proposal_id
          ~head_epoch:ready.head_epoch
          ~state_root:ready.state_root
      in
      match reference with
      | Error error ->
        Lwt.return (Stdlib.Error ("validator_ready_rejected", error))
      | Ok () ->
        begin
          match validate_validator_ready_policy ~env ctx ready with
          | Error error ->
            Lwt.return (Stdlib.Error ("validator_ready_rejected", error))
          | Ok () ->
            let* registry_result = load_validator_registry backend in
            begin
              match registry_result with
              | Error error ->
                Lwt.return
                  (Stdlib.Error ("validator_registry_corrupt", error))
              | Ok registry ->
                begin
                  match
                    Validator_registry.mark_ready
                      ~epoch:(Int64.of_int env.epoch_id)
                      ~address:tx.from
                      ~consensus_pubkey_b64:ready.consensus_pubkey_b64
                      registry
                  with
                  | Error error ->
                    Lwt.return
                      (Stdlib.Error ("validator_ready_rejected", error))
                  | Ok next ->
                    let* fold =
                      update_ready_fold
                        ~backend
                        ~env
                        ~head_epoch:ready.head_epoch
                        ~address:tx.from
                        proof
                    in
                    begin
                      match fold with
                      | Error error ->
                        Lwt.return
                          (Stdlib.Error ("validator_ready_rejected", error))
                      | Ok fold ->
                        let next =
                          ready_mark
                            ~cfg:(set_fold_cfg ctx)
                            ~mode:
                              (std_value
                                 ctx
                                 ctx.ready_ref_mode
                                 ctx.live_mode)
                            ~start:(set_fold_start ctx)
                            ~source:(Int64.of_int env.epoch_id)
                            ~address:tx.from
                            ~prior:registry
                            ~marked:next
                            fold
                        in
                        let* checked = check_registry_change ?fold ~backend ~env policy
                          ~before:registry ~after:next () in
                        begin match checked with
                        | Error error -> Lwt.return (Stdlib.Error ("validator_ready_rejected", error))
                        | Ok () ->
                          let writes = (Validator_registry.meta_key, Validator_registry.to_string next)
                            :: Option.fold ~none:[] ~some:(fun state -> [Set_fold.meta_key, Set_fold.to_string state]) fold in
                          let* effect = ready_effect ~backend writes in
                          match effect with
                          | Error error -> Lwt.return (Stdlib.Error ("validator_ready_rejected", error))
                          | Ok () ->
                          match pay ~backend tx with
                          | Error error ->
                            Lwt.return
                              (Stdlib.Error ("insufficient_balance", error))
                          | Ok fee ->
                            let* () = save_validator_registry backend next in
                            let* () =
                              match fold with
                              | None -> Lwt.return_unit
                              | Some state -> save_set_fold backend state
                            in
                            Lwt.return (Stdlib.Ok fee)
                        end
                    end
                end
            end
        end

let process_legacy_validator_ready_tx ~backend ~env tx =
  let open Lwt.Syntax in
  match Validator_set_update.ready_ext_of_message tx.Transaction.message with
  | Error error ->
    Lwt.return (Stdlib.Error ("malformed_transaction", error))
  | Ok ready_ext ->
    let ready = ready_ext.Validator_set_update.ready in
    let* pending_opt =
      Store_irmin.get_meta backend.store Validator_set_update.pending_meta_key
    in
    match pending_opt with
    | None ->
      Lwt.return
        (Stdlib.Error
           ("validator_ready_rejected", "no pending validator set update"))
    | Some pending_raw ->
      match Validator_set_update.of_string pending_raw with
      | Error error ->
        Lwt.return (Stdlib.Error ("validator_ready_rejected", error))
      | Ok update ->
        let in_pending =
          List.exists
            (fun validator ->
              String.equal
                validator.Validator_set_update.address
                tx.from)
            update.Validator_set_update.validators
        in
        if not in_pending then
          Lwt.return
            (Stdlib.Error
               ("validator_ready_rejected",
                "sender is not in pending validator set"))
        else if
          not
            (String.equal
               ready.Validator_set_update.fingerprint
               update.Validator_set_update.fingerprint)
        then
          Lwt.return
            (Stdlib.Error
               ("validator_ready_rejected",
                "fingerprint does not match pending validator set"))
        else
          let ctx = fold_at backend env.epoch_id in
          let* reference =
            validate_validator_ready_reference
              ~mode:ctx.ready_exec_mode
              ~env
              ~parent:ctx.parent
              ~state:Set_fold.empty
              ~proposal_id:None
              ~head_epoch:ready.Validator_set_update.head_epoch
              ~state_root:ready.Validator_set_update.state_root
          in
          match reference with
          | Error error ->
            Lwt.return
              (Stdlib.Error ("validator_ready_rejected", error))
          | Ok () ->
            let key =
              Validator_set_update.ready_meta_key
                ~fingerprint:update.Validator_set_update.fingerprint
                ~address:tx.from
            in
            let value = Validator_set_update.ready_ext_to_string ready_ext in
            let* effect = ready_effect ~backend [key, value] in
            match effect with
            | Error error -> Lwt.return (Stdlib.Error ("validator_ready_rejected", error))
            | Ok () ->
            match pay ~backend tx with
            | Error error ->
              Lwt.return (Stdlib.Error ("insufficient_balance", error))
            | Ok fee ->
              let* () = backend.set_meta key value in
              Lwt.return (Stdlib.Ok fee)

let pin_reward_roots ~backend ~env txs =
  if Option.is_none backend.reward_ready || not (Reward_roots.assigned backend.rules env.chain_id) then Lwt.return_ok env
  else
    let open Lwt_result.Syntax in
    let read = Option.value env.ready_state_root_at ~default:(fun _ -> Lwt.return_none) in
    let+ read = Reward_roots.prepare ?rules:backend.rules ~epoch:(Int64.of_int env.epoch_id) ~parent:env.prev_state_root ~read txs in
    {env with ready_state_root_at = Some read}

let process_reward_ready ~context ~backend ~env tx =
  let open Lwt.Syntax in
  let reject reason = Lwt.return_error ("validator_ready_rejected", reason) in
  let epoch = Int64.of_int env.epoch_id in
  let signed = Result.bind (Tx_signature.assigned backend.rules ~chain_id:env.chain_id ~epoch)
    (fun signing -> Result.bind (Fee_state.threshold backend.prices tx)
      (fun least -> Reward_ready.check_envelope ~context ~chain_id:env.chain_id ~signing ~least tx)) in
  let read = Reward_assignment.in_block backend.store
    ~clock:context.Reward_ready.clock ~epoch:env.epoch_id ~epoch_ts:env.epoch_ts in
  let lookup slot = Reward_ready.lookup (fun () -> read ~slot) in
  let* state = match signed with
    | Error _ as error -> Lwt.return error
    | Ok () ->
      let* stored = Store_irmin.get_meta backend.store Reward_ready.meta_key in
      Reward_ready.load_using ~lookup context stored in
  match state with
  | Error reason -> reject reason
  | Ok state ->
    let* checked = if Reward_close.is_close tx.Transaction.message then begin
      let* raw = Store_irmin.get_meta backend.store Reward_close.meta_key in
      let result =
        let ( let* ) = Result.bind in
        let authority = Option.bind backend.closing (fun closing -> closing.authority) in
        let* votes = Reward_close.load ?authority state raw in
        let* votes = Reward_close.check ?authority ~epoch_ts:env.epoch_ts ~state ~votes tx in
        Ok (Reward_time.clock_set state authority, Reward_close.meta_key, Reward_close.save votes) in
      Lwt.return result
    end else match Reward_ready.decode tx.message with
    | Error reason -> Lwt.return_error reason
    | Ok mark ->
    let* root =
      if Reward_roots.assigned backend.rules env.chain_id then
        (match Reward_roots.resolve ?rules:backend.rules ~epoch ~parent:env.prev_state_root mark.head.height with
         | `Outside -> Lwt.return_none
         | `Root root -> Lwt.return_some root
         | `Read at -> Option.fold ~none:Lwt.return_none ~some:(fun read -> read at) env.ready_state_root_at)
      else if mark.head.height < 0L || mark.head.height >= Int64.of_int env.epoch_id then Lwt.return_none
      else if mark.head.height = Int64.pred (Int64.of_int env.epoch_id) then
        Lwt.return_some env.prev_state_root
      else match env.ready_state_root_at with
        | Some read -> read (Int64.to_int mark.head.height)
        | None -> Lwt.return_none in
    match Reward_ready.check_head ~state ~epoch ~root:(Option.map normalize_ready_state_root root) mark with
    | Error _ as error -> Lwt.return error
    | Ok slot ->
      let+ assigned = lookup slot in
      let ( let* ) = Result.bind in
      let* validators = assigned in
      let* next = Reward_time.note_at ~validators state ~epoch_ts:env.epoch_ts ~window:mark.window ~head:mark.head
        {signer = tx.from; bytes = mark.signature} in
      Ok (validators, Reward_ready.meta_key, Reward_time.encode next) in
    match checked with
    | Error reason -> reject reason
    | Ok (validators, key, value) ->
      let* penalty = Store_irmin.get_meta backend.store (validator_penalty_key tx.from) in
      if penalty <> None then reject "reward ready sender is excluded" else
      let* registry = load_validator_registry backend in
      match registry with
      | Error reason -> reject reason
      | Ok registry ->
        match Validator_registry.find tx.from registry with
        | None -> reject "reward ready sender has no bond"
        | Some entry when Z.sign entry.Validator_entry.bond <= 0
            || Some entry.pubkey <> Octra_consensus.C_types.pubkey_of_addr validators tx.from
            || List.exists (fun record -> record.Validator_registry.offender = tx.from)
              (Validator_registry.slashes registry) -> reject "reward ready bond is not eligible"
        | Some entry ->
          let bonded = List.fold_left (fun total item -> Z.add total item.Validator_entry.bond)
            Z.zero (Validator_registry.entries registry) in
          let escrow = Option.fold ~none:Z.zero
            ~some:(fun account -> account.Ledger_types.balance)
            (backend.ops.find_opt Validator_registry.escrow_address) in
          let weight = Octra_consensus.C_types.weight_of_addr validators tx.from in
          if Z.lt escrow bonded || Option.fold ~none:true ~some:(Z.lt entry.bond) weight then
            reject "reward ready escrow is insufficient"
          else
          let* effect = ready_effect ~backend [key, value] in
          match effect with
          | Error reason -> reject reason
          | Ok () ->
          match pay ~backend tx with
          | Error reason -> reject reason
          | Ok fee ->
            let* () = backend.set_meta key value in
            Lwt.return_ok fee

let process_validator_ready_tx ~backend ~env tx =
  match backend.reward_ready with
  | Some context when Tx_payload.bonded_message ~chain_id:env.chain_id ~cfg:(Set_terms.duty backend.rules ~epoch:env.epoch_id)
      ~marks:(Rule_graph.paid_marks (Option.bind backend.rules (fun graph ->
        if Rule_graph.chain_id graph = env.chain_id then Some (graph, Int64.of_int env.epoch_id) else None)))
      tx.Transaction.message ->
    begin match enrollment_policy backend env with
    | Validator_policy.Inactive ->
      Lwt.return_error ("validator_ready_rejected", "bonded validator policy is inactive")
    | Validator_policy.Bonded policy ->
      let checked =
        let ( let* ) = Result.bind in
        let* signing = Tx_signature.assigned backend.rules ~chain_id:env.chain_id ~epoch:(Int64.of_int env.epoch_id) in
        let* least = Fee_state.threshold backend.prices tx in
        let* () = Reward_ready.check_envelope ~context ~chain_id:env.chain_id ~signing ~least tx in
        Validator_registry.ready_payload_of_message tx.message in
      match checked with
      | Error reason -> Lwt.return_error ("validator_ready_rejected", reason)
      | Ok ready ->
        let ctx = fold_at backend env.epoch_id in
        process_bonded_validator_ready_tx ~backend ~env ~ctx ~policy tx ready
    end
  | Some context -> process_reward_ready ~context ~backend ~env tx
  | None ->
  if Z.sign tx.Transaction.amount <> 0 then
    Lwt.return
      (Stdlib.Error ("validator_ready_rejected", "amount must be zero"))
  else
    match enrollment_policy backend env with
    | Validator_policy.Inactive ->
      process_legacy_validator_ready_tx ~backend ~env tx
    | Validator_policy.Bonded policy ->
      let ctx = fold_at backend env.epoch_id in
      begin
        match
          Validator_registry.ready_payload_of_message tx.Transaction.message
        with
        | Ok ready ->
          process_bonded_validator_ready_tx ~backend ~env ~ctx ~policy tx ready
        | Error error ->
          begin
            match ctx.ready_mode with
            | Rule_graph.Prior ->
              process_legacy_validator_ready_tx ~backend ~env tx
            | Rule_graph.Active ->
              Lwt.return
                (Stdlib.Error ("validator_ready_rejected", error))
          end
      end

let process_circle_operation_tx
    ?(wasm_profile=Circle_wasm_host.Standard)
    ?(inspect_mode = Rule_graph.Prior)
    ?expected_transition_hash
    ~(backend : backend) ~(current_epoch : int) (tx : Transaction.t) =
  let open Transaction in
  match Tx_envelope.circle_write backend.rules ~epoch:current_epoch tx with
  | Error error -> Lwt.return_error error
  | Ok () ->
  match tx.op_type with
  | CircleDeploy ->
    process_circle_deploy_tx ~wasm_profile ~inspect_mode
      ~table_mode:(fold_at backend current_epoch).proof_key
      ~calls:((fold_at backend current_epoch).proof_exec = Rule_graph.Active)
      ~float_mode:(fold_at backend current_epoch).wasm_float ~backend tx
  | CircleProgramUpdate ->
    process_circle_program_update_tx ~epoch:current_epoch ~wasm_profile ~inspect_mode
      ~table_mode:(fold_at backend current_epoch).proof_key
      ~calls:((fold_at backend current_epoch).proof_exec = Rule_graph.Active)
      ~float_mode:(fold_at backend current_epoch).wasm_float ~backend tx
  | CircleAssetPut ->
    process_circle_asset_put_tx ~backend tx
  | CircleAssetPutEncrypted ->
    process_circle_asset_put_encrypted_tx ~backend tx
  | CircleSealedSlotPut ->
    process_circle_sealed_slot_put_tx ~backend tx
  | CircleSlotPolicyPut ->
    process_circle_slot_policy_put_tx ~backend tx ~current_epoch
  | CircleStateDescriptorPut ->
    process_circle_state_descriptor_put_tx ~backend tx
  | CircleBalanceCellPut ->
    process_circle_balance_cell_put_tx
      ~backend
      ~current_epoch
      ?expected_transition_hash
      tx
  | CircleRegisterCellPut ->
    process_circle_register_cell_put_tx
      ~backend
      ~current_epoch
      ?expected_transition_hash
      tx
  | CircleTransportPolicyPut ->
    process_circle_transport_policy_put_tx ~backend tx
  | CircleHfhePolicyPut ->
    process_circle_hfhe_policy_put_tx ~backend tx
  | CircleKeyPolicyPut ->
    process_circle_key_policy_put_tx ~backend ~current_epoch tx
  | CircleKeyGrant ->
    process_circle_key_grant_tx ~backend ~current_epoch tx
  | CircleKeyExtend ->
    process_circle_key_extend_tx ~backend ~current_epoch tx
  | CircleKeyRevoke ->
    process_circle_key_revoke_tx ~backend ~current_epoch tx
  | CircleKeyErase ->
    process_circle_key_erase_tx ~backend ~current_epoch tx
  | CircleOutboxOpen ->
    process_circle_outbox_open_tx ~backend tx ~current_epoch
  | CircleRelayClaim ->
    process_circle_relay_claim_tx ~backend tx ~current_epoch
  | CircleRelayCancel ->
    process_circle_relay_cancel_tx ~backend tx ~current_epoch
  | CircleIngressCommit ->
    process_circle_ingress_commit_tx ~backend tx ~current_epoch
  | _ ->
    Lwt.return (Stdlib.Error ("malformed_transaction", "unsupported circle operation"))

let apply_compute_tx ?(inputs = false) ~(backend : backend) ~(env : env) (tx : Transaction.t) =
  let open Lwt.Syntax in
  let module Funding = Compute_funding in
  let refused reason = Lwt.return_error ("compute_request_refused", reason) in
  let epoch = Int64.of_int env.epoch_id in
  let required result = match result with
    | Ok () -> () | Error reason -> failwith ("compute transfer failed: " ^ reason) in
  let save deposit =
    Store_irmin.write backend.store (Funding.deposit_path deposit.Funding.request_id)
      (Funding.encode_deposit deposit) in
  let charge = Result.bind (Fee_state.threshold backend.prices tx) (fun least ->
    if Z.lt tx.ou least then Error "compute fee is insufficient"
    else Result.map (fun (due : Fee_policy.due) -> due.charge) (Fee_state.due backend.prices tx)) in
  if tx.to_ <> Funding.escrow || tx.from = Funding.escrow
      || tx.encrypted_data <> None || Z.sign tx.ou < 0 || Result.is_error charge then
    refused "compute transaction envelope differs"
  else match tx.op_type, tx.message with
  | Transaction.ComputeSettle, Some raw when Z.equal tx.amount Z.zero ->
    let payer = backend.ops.find_opt tx.from in
    if Option.fold ~none:true ~some:(fun (account : Ledger.account) ->
        Result.fold ~ok:(Z.lt account.balance) ~error:(fun _ -> true) charge || tx.nonce <> account.nonce + 1) payer then
      refused "compute payment payer balance or nonce differs"
    else (match backend.compute with
    | None -> Lwt.fail (Exec_resource.Unavailable Exec_resource.Host)
    | Some verify ->
      let funded (header : Compute_funding.Protocol.header) =
        let id = Octra_consensus.Resource_compute_certificate.request_id header.request in
        let* found = Funding.read backend.store ~id in
        Lwt.return (match found with
        | Error reason -> Error (Compute_bill.Unavailable reason)
        | Ok None -> Error (Compute_bill.Rejected "compute deposit missing")
        | Ok (Some deposit) ->
          let terms = Funding.terms deposit.permission in
          let valid = Funding.verify_header ~extended:true ~chain_id:env.chain_id ~epoch:deposit.opened_epoch
            ~nonce:terms.nonce ~target:Funding.escrow ~header deposit.permission in
          match valid with
          | Error reason -> Error (Compute_bill.Rejected reason)
          | Ok _ when deposit.returned_epoch <> None ->
            Error (Compute_bill.Rejected "compute deposit returned")
          | Ok _ when deposit.paid <> None -> Ok (Compute_bill.Paid deposit.opened_epoch)
          | Ok _ when epoch < deposit.opened_epoch || epoch > terms.expires_epoch ->
            Error (Compute_bill.Rejected "compute deposit epoch outside window")
          | Ok _ -> Ok (Compute_bill.Due deposit.opened_epoch)) in
      let* checked = verify ~store:backend.store ~epoch ~funded raw in
      match checked with
      | Error (Compute_bill.Rejected reason) -> refused reason
      | Error (Compute_bill.Unavailable _) ->
        Lwt.fail (Exec_resource.Unavailable Exec_resource.Host)
      | Ok bills ->
        let rec prepare seen saved = function
          | [] -> Lwt.return_ok (List.rev saved)
          | (bill : Compute_bill.t) :: rest ->
            let id = bill.measured.request_id in
            if List.mem id seen then Lwt.return_error "compute payment repeated request"
            else
              let* found = Funding.read backend.store ~id in
              match found with
              | Error reason -> Lwt.fail_with ("compute deposit unreadable: " ^ reason)
              | Ok None -> Lwt.return_error "compute deposit missing"
              | Ok (Some deposit) ->
                match deposit.paid with
                | Some (_, root) when root = bill.root -> prepare (id :: seen) saved rest
                | _ ->
                  match Funding.payment ~chain_id:env.chain_id ~epoch bill deposit with
                  | Error _ as error -> Lwt.return error
                  | Ok payment -> prepare (id :: seen) (payment :: saved) rest in
        let* prepared = prepare [] [] bills in
        match prepared with
        | Error reason -> refused reason
        | Ok [] -> refused "compute payment has no unpaid work"
        | Ok payments ->
          let amount = List.fold_left (fun total (deposit, _) ->
            Z.add total (Z.of_int64 (Funding.terms deposit.Funding.permission).amount)) Z.zero payments in
          let funds = match backend.ops.find_opt Funding.escrow with
            | None -> Z.zero | Some account -> account.balance in
          if Z.lt funds amount then Lwt.fail_with "compute escrow balance missing"
          else match pay ~backend tx with
          | Error reason -> refused reason
          | Ok fee ->
            required (backend.ops.debit_amount_only Funding.escrow amount);
            Chaos.inject "compute_pay_after_debit";
            let* () = Lwt_list.iter_s (fun (deposit, credits) ->
              List.iter (fun (address, amount) ->
                required (backend.ops.credit address amount);
                Chaos.inject "compute_pay_after_credit") credits;
              let* () = save deposit in
              Chaos.inject "compute_pay_after_record";
              Lwt.return_unit) payments in
            Lwt.return_ok fee)
  | Transaction.ComputeFund, Some raw ->
    (match Funding.decode_request raw with
    | Error reason -> refused reason
    | Ok (header, permission) ->
      let terms = Funding.terms permission in
      if terms.payer <> tx.from || tx.public_key <> Some (Base64.encode_exn terms.public_key)
          || not (Z.equal tx.amount (Z.of_int64 terms.amount)) then
        refused "compute funding transaction differs"
      else match Funding.reserve ~extended:inputs ~chain_id:env.chain_id ~epoch
          ~nonce:(Int64.of_int tx.nonce) ~header permission with
      | Error reason -> refused reason
      | Ok deposit ->
        let* input = if not inputs then Lwt.return_ok None else
          let* () = match (fold_at backend env.epoch_id).parent with
            | None -> Lwt.return_unit
            | Some parent -> Compute_input.remember backend.store
                ~epoch:env.epoch_id ~state:env.prev_state_root parent in
          Lwt.map (Result.map Option.some)
            (Compute_input.prepare backend.store ~max_fee:tx.ou ~header) in
        (match input with
        | Error reason -> refused reason
        | Ok input ->
        let* found = Funding.read backend.store ~id:deposit.request_id in
        match found with
        | Error reason -> Lwt.fail_with ("compute deposit unreadable: " ^ reason)
        | Ok (Some _) -> refused "compute deposit exists"
        | Ok None ->
          match pay ~amount:tx.amount ~backend tx with
          | Error reason -> refused reason
          | Ok fee ->
            Chaos.inject "compute_tx_after_debit";
            required (backend.ops.credit Funding.escrow tx.amount);
            let* () = save deposit in
            let* () = match input with None -> Lwt.return_unit
              | Some input -> Compute_input.commit backend.store deposit.request_id input in
            Chaos.inject "compute_tx_after_record";
            Lwt.return_ok fee))
  | Transaction.ComputeReturn, Some raw when Z.equal tx.amount Z.zero ->
    let id = if String.length raw <> 64 then None else
      try Some Digestif.SHA256.(to_raw_string (of_hex raw)) with _ -> None in
    (match id with
    | None -> refused "compute return id refused"
    | Some id ->
      let* found = Funding.read backend.store ~id in
      match found with
      | Error reason -> Lwt.fail_with ("compute deposit unreadable: " ^ reason)
      | Ok None -> refused "compute deposit missing"
      | Ok (Some deposit) ->
        let terms = Funding.terms deposit.permission in
        if terms.payer <> tx.from || tx.public_key <> Some (Base64.encode_exn terms.public_key) then
          refused "compute return payer differs"
        else match Funding.return_deposit ~chain_id:env.chain_id ~epoch deposit with
        | Error reason -> refused reason
        | Ok deposit ->
          let amount = Z.of_int64 terms.amount in
          let funds = match backend.ops.find_opt Funding.escrow with
            | None -> Z.zero | Some account -> account.balance in
          if Z.lt funds amount then failwith "compute escrow balance missing";
          match pay ~backend tx with
          | Error reason -> refused reason
          | Ok fee ->
            Chaos.inject "compute_tx_after_debit";
            required (backend.ops.debit_amount_only Funding.escrow amount);
            required (backend.ops.credit tx.from amount);
            let* () = save deposit in
            let* () = if inputs then Compute_input.release backend.store id else Lwt.return_unit in
            Chaos.inject "compute_tx_after_record";
            Lwt.return_ok fee)
  | _ -> refused "compute transaction body refused"

let compute_gate backend (env : env) tx =
  let ( let* ) = Result.bind in
  let chain_id = env.chain_id and epoch = env.epoch_id in
  let* table = Rule_graph.table_at ?rules:backend.rules ~chain_id (Int64.of_int epoch) in
  let* mode, settle = match table with
    | Some graph -> Tx_envelope.compute_modes graph ~epoch
    | None -> Ok ((fold_at backend epoch).vm_bytes, Rule_graph.settle_at ~chain_id ~epoch) in
  let* () = Tx_envelope.check_compute ~settle mode [tx] in
  Ok mode

let process_compute_tx ~(backend : backend) ~(env : env) tx =
  match compute_gate backend env tx with
  | Error reason -> Lwt.return_error ("compute_request_refused", reason)
  | Ok mode -> apply_compute_tx ~inputs:(mode = Rule_graph.Active) ~backend ~env tx

let apply_compute_effect ~backend ~env tx =
  let open Lwt.Syntax in
  let charge = Result.bind (Fee_state.threshold backend.prices tx) (fun least ->
    if Z.lt tx.Transaction.ou least then Error "compute fee is insufficient"
    else Result.map (fun (due : Fee_policy.due) -> due.charge) (Fee_state.due backend.prices tx)) in
  let ready = match backend.ops.find_opt tx.from, charge with
    | Some account, Ok charge -> account.nonce < max_int && tx.nonce = account.nonce + 1
        && Z.geq account.balance charge
    | _ -> false in
  if not ready then Lwt.return_error ("compute_request_refused", "compute fee or nonce differs")
  else
    let* result = Tx_savepoint.run ~ledger:backend.ledger ~store:backend.store
      (fun () -> apply_compute_tx ~inputs:true ~backend ~env tx) in
    match result with
    | Ok fee -> Lwt.return_ok (Confirmed fee)
    | Error (error_type, reason) ->
      match pay ~backend tx with
      | Error reason -> Lwt.return_error ("compute_request_refused", reason)
      | Ok fee -> Lwt.return_ok (Rejected_after_fee {fee; error_type; reason})

let process_compute_effect ~backend ~env tx =
  match compute_gate backend env tx with
  | Error reason -> Lwt.return_error ("compute_request_refused", reason)
  | Ok Rule_graph.Active -> apply_compute_effect ~backend ~env tx
  | Ok Rule_graph.Prior ->
    Lwt.map (Result.map (fun fee -> Confirmed fee)) (apply_compute_tx ~inputs:false ~backend ~env tx)

let process_standard_tx_with_wasm_profile
    ~wasm_profile
    ~(backend : backend)
    ~(env : env)
    (tx : Transaction.t) =
  let open Transaction in
  match tx.op_type with
  | ComputeFund | ComputeReturn | ComputeSettle -> process_compute_tx ~backend ~env tx
  | Standard ->
    (match pay ~amount:tx.amount ~backend tx with
     | Error err ->
       Lwt.return (Stdlib.Error ("insufficient_balance", err))
     | Ok fee ->
       if not (backend.ops.mem tx.to_) then
         ignore (backend.ops.add_account tx.to_ Z.zero);
       (match backend.ops.credit tx.to_ tx.amount with
        | Error err ->
          Lwt.return (Stdlib.Error ("supply_violation", err))
        | Ok () ->
          Lwt.return (Stdlib.Ok fee)))
  | LegacyDeploy | ProgramDeploy | LegacyCall | ProgramExec | MultiExec
  | LegacyUpgrade | CircleCall ->
    Lwt.return (debit_fee ~backend tx)
  | CircleDeploy | CircleProgramUpdate | CircleAssetPut | CircleAssetPutEncrypted
  | CircleSealedSlotPut | CircleSlotPolicyPut | CircleStateDescriptorPut
  | CircleBalanceCellPut | CircleRegisterCellPut | CircleTransportPolicyPut
  | CircleHfhePolicyPut | CircleKeyPolicyPut | CircleKeyGrant | CircleKeyExtend
  | CircleKeyRevoke | CircleKeyErase | CircleOutboxOpen | CircleRelayClaim
  | CircleRelayCancel | CircleIngressCommit ->
    process_circle_operation_tx
      ~wasm_profile
      ~inspect_mode:(fold_at backend env.epoch_id).vm_bytes
      ~backend
      ~current_epoch:env.epoch_id
      tx
  | ValidatorSetUpdate ->
    process_validator_set_update_tx ~backend ~env tx
  | ValidatorReady ->
    process_validator_ready_tx ~backend ~env tx
  | ValidatorBond ->
    process_validator_bond_tx ~backend ~env tx
  | ValidatorExit ->
    process_validator_exit_tx ~backend ~env tx
  | ValidatorWithdraw ->
    process_validator_withdraw_tx ~backend ~env tx
  | ValidatorEvidence ->
    process_validator_evidence_tx ~backend ~env tx
  | EncryptOp | DecryptOp | PrivateOp | StealthOp | ClaimOp | RecryptOp | KeySwitch ->
    Lwt.return (debit_fee ~backend tx)
  | Op01Burn ->
    (match backend.ops.apply_op01_burn ~from:tx.from ~to_:tx.to_ tx.amount tx.nonce with
     | Error err -> Lwt.return (Stdlib.Error ("op01_burn_rejected", err))
     | Ok () -> Lwt.return (Stdlib.Ok tx.ou))

let process_standard_tx ~(backend : backend) ~(env : env) tx =
  process_standard_tx_with_wasm_profile
    ~wasm_profile:Circle_wasm_host.Standard
    ~backend
    ~env
    tx

let validator_snapshot_input ?active ~backend ~env policy registry =
  let open Lwt.Syntax in
  let source = Int64.of_int env.epoch_id in
  let promoted = Option.value active ~default:env.validator_addrs in
  let ctx = fold_at backend env.epoch_id in
  let entries = Validator_registry.entries registry in
  let* penalized = validator_penalties ?rules:backend.rules ~read:(Store_irmin.get_meta backend.store) ~chain_id:env.chain_id ~epoch_id:env.epoch_id
    (List.map (fun (entry : Validator_entry.entry) -> entry.address) entries) in
  let entries = List.filter (fun (entry : Validator_entry.entry) ->
    not (List.mem entry.address penalized)) entries in
  let active =
    match ctx.live_mode with
    | Rule_graph.Prior -> env.validator_addrs
    | Rule_graph.Active -> promoted
  in
  match ctx.mode with
  | Rule_graph.Prior ->
    Lwt.return
      (policy.Validator_policy.parameters,
        entries,
        [])
  | Rule_graph.Active ->
    let cfg = set_fold_cfg ctx in
    let* stored = load_set_fold backend in
    let state =
      match stored with
      | Ok state -> state
      | Error error -> failwith ("validator set fold state corrupt: " ^ error)
    in
    let state, changed =
      match fold_set ~cfg ~mode:ctx.live_mode ~source ~active state with
      | Ok result -> result
      | Error error -> failwith ("validator set fold active set rejected: " ^ error)
    in
    let* () =
      if changed then save_set_fold backend state
      else Lwt.return_unit
    in
    let entries, counts =
      Set_fold.filter
        cfg
        ~start:(set_fold_start ctx)
        ~source
        entries
        state
    in
    Octra_log.info
      "validator"
      "event = set_fold_snapshot source_epoch = %Ld live = %d shadow = %d allowed = %d"
      source
      counts.Set_fold.live
      counts.shadow
      counts.allowed;
    Set_report.excluded cfg ~start:(set_fold_start ctx) ~source ~active state;
    let parameters, incumbents = snapshot_parameters ctx policy ~active state in
    Lwt.return (parameters, entries, incumbents)

let schedule_validator_snapshot ?active ~backend ~env () =
  let policy = enrollment_policy backend env in
  let open Lwt.Syntax in
  let source_epoch = Int64.of_int env.epoch_id in
  let ctx = fold_at backend env.epoch_id in
  let cfg = set_fold_cfg ctx in
  let activate_epoch =
    match ctx.standard_mode with
    | Rule_graph.Prior ->
      Validator_policy.snapshot_activation
        policy
        ~source_epoch
    | Rule_graph.Active ->
      Validator_policy.snapshot_at
        policy
        ~source_epoch
        ~cadence:cfg.Set_fold.cadence
        ~delay:cfg.Set_fold.delay
  in
  match activate_epoch with
  | None -> Lwt.return_unit
  | Some activate_epoch ->
    let* slot =
      match ctx.plan_mode with
      | Rule_graph.Prior -> Lwt.return_true
      | Rule_graph.Active ->
        let* stored =
          Store_irmin.get_meta backend.store Validator_set_update.pending_meta_key
        in
        let pending =
          match stored with
          | None -> None
          | Some raw ->
            match Validator_set_update.of_string raw with
            | Ok update -> Some update
            | Error error -> failwith ("pending validator set corrupt: " ^ error)
        in
        Lwt.return (Validator_set_update.snapshot_slot ~epoch:source_epoch pending)
    in
    if not slot then Lwt.return_unit
    else
    let* registry_result = load_validator_registry backend in
    begin
      match registry_result with
      | Error error ->
        failwith ("validator registry corrupt: " ^ error)
      | Ok registry ->
        begin
          match policy with
          | Validator_policy.Inactive -> Lwt.return_unit
          | Validator_policy.Bonded policy ->
            let* parameters, entries, incumbents =
              validator_snapshot_input ?active ~backend ~env policy registry
            in
            match
              Validator_entry.snapshot
                ~floor:(bond_floor backend policy)
                ~incumbents
                parameters
                ~activate_epoch
                entries
            with
            | Error "validator snapshot has fewer than four eligible members" ->
              Octra_log.info
                "validator"
                "event = snapshot_skipped source_epoch = %Ld activate_epoch = %Ld reason = insufficient_members"
                source_epoch
                activate_epoch;
              Lwt.return_unit
            | Error error ->
              failwith ("validator snapshot rejected: " ^ error)
            | Ok snapshot ->
              let* opening = Reward_origin.entry_roster `Applied backend.rules (Store_irmin.get_meta backend.store) ~epoch:env.epoch_id in
              match Option.fold ~none:(Some snapshot.validators)
                ~some:(fun set -> Reward_wait.allot set snapshot.validators) opening with
              | None -> Lwt.return_unit
              | Some members ->
              begin
                match
                  Validator_set_update.make_weighted
                    ~source_epoch:snapshot.Validator_entry.source_epoch
                    ~activate_epoch:snapshot.Validator_entry.activate_epoch
                    members
                with
                | Error error ->
                  failwith ("validator snapshot rejected: " ^ error)
                | Ok full ->
                  match Bond_pace.schedule ~rules:backend.rules ~first:(Option.is_some opening)
                    ~current:(fun () -> current_voting_set ~backend ~env) full |> Reward_payout.unwrap with
                  | None ->
                    Octra_log.info "validator"
                      "event = snapshot_skipped source_epoch = %Ld activate_epoch = %Ld reason = no_funded_step"
                      source_epoch activate_epoch;
                    Lwt.return_unit
                  | Some update ->
                  match Validator_set_update.check_set_at ?policy:(Validator_policy.voting backend.rules ~chain_id:env.chain_id) ~chain_id:env.chain_id
                    ~epoch_id:source_epoch update with
                  | Error reason ->
                    Octra_log.info "validator"
                      "event = snapshot_skipped source_epoch = %Ld activate_epoch = %Ld reason = %s"
                      source_epoch activate_epoch reason;
                    Lwt.return_unit
                  | Ok () ->
                  let* () =
                    backend.set_meta
                      Validator_set_update.pending_meta_key
                      (Validator_set_update.to_string update)
                  in
                  let total, quorum, fingerprint = match opening with
                    | None when update.fingerprint = full.fingerprint -> snapshot.total_weight, snapshot.quorum_weight, snapshot.fingerprint
                    | _ ->
                      let total = List.fold_left (fun n (v : Validator_set_update.validator_entry) -> Z.add n v.weight) Z.zero update.validators in
                      total, Reward_payout.unwrap (Validator_entry.quorum_weight total), update.fingerprint in
                  Octra_log.info
                    "validator"
                    "event = snapshot_scheduled source_epoch = %Ld activate_epoch = %Ld validators = %d total_weight = %s quorum_weight = %s fingerprint = %s"
                    snapshot.source_epoch
                    snapshot.activate_epoch
                    (List.length update.validators)
                    (Z.to_string total)
                    (Z.to_string quorum)
                    fingerprint;
                  Lwt.return_unit
              end
        end
    end

let promote_active_validator_set ~backend ~(env : env) =
  let open Lwt.Syntax in
  let module C = Octra_consensus.C_types in
  let* pending = Store_irmin.get_meta backend.store Validator_set_update.pending_meta_key in
  match pending with
  | None -> Lwt.return_none
  | Some raw ->
    let update = match Validator_set_update.of_string raw with
      | Ok update -> update
      | Error reason -> failwith ("pending validator set corrupt: " ^ reason) in
    if not update.weighted || update.activate_epoch > Int64.of_int env.epoch_id then Lwt.return_none
    else
      let epoch_id = Int64.of_int env.epoch_id in
      let decision =
        if membership_mode backend env <> Rule_graph.Active then
          Validator_set_update.validator_set update |> Result.map (fun set -> C.Pending_set set)
        else
          let active = match backend.voting_set with
            | None -> None
            | Some _ ->
              (match current_voting_set ~backend ~env with
               | Ok active -> Some active
               | Error reason -> failwith reason) in
          validator_promotion ?policy:(Validator_policy.voting backend.rules ~chain_id:env.chain_id)
            ~chain_id:env.chain_id ~epoch_id ~active update in
      match decision with
      | Error reason -> failwith ("pending validator set rejected: " ^ reason)
      | Ok (C.Active_set active) ->
        let* () = Store_irmin.remove_path backend.store ["meta"; Validator_set_update.pending_meta_key] in
        Lwt.return_some (List.map (fun member -> member.C.address) active.validators)
      | Ok (C.Pending_set _) ->
        let* () = backend.set_meta Validator_set_update.active_meta_key raw in
        let* () = match update.eviction with
          | None -> Lwt.return_unit
          | Some _ -> Store_irmin.remove_path backend.store ["meta"; Validator_set_update.pending_meta_key] in
        Lwt.return_some (List.map (fun item -> item.Validator_set_update.address) update.validators)

let eviction_wait_key = "validator_eviction_wait"

let write_eviction_wait ~backend ~current ~offenders ~weight =
  let open Lwt.Syntax in
  let value = `Assoc [
    "source", `String (Octra_consensus.C_codec.encode_validator_set current |> Base64.encode_exn);
    "offenders", `List (List.map (fun address -> `String address) offenders);
    "weight", `String (Z.to_string weight)] |> Yojson.Safe.to_string in
  let* stored = Store_irmin.get_meta backend.store eviction_wait_key in
  let* () = if stored = Some value then Lwt.return_unit
    else backend.set_meta eviction_wait_key value in
  Store_irmin.remove_path backend.store ["meta"; Validator_set_update.pending_meta_key]

let cancel_penalized_pending ~backend ~(env : env) =
  let open Lwt.Syntax in
  let* pending = Store_irmin.get_meta backend.store Validator_set_update.pending_meta_key in
  match pending with
  | None -> Lwt.return_false
  | Some raw ->
    let update = match Validator_set_update.of_string raw with
      | Ok update -> update
      | Error reason -> failwith ("pending validator set corrupt: " ^ reason) in
    if update.activate_epoch <= Int64.of_int env.epoch_id then Lwt.return_false
    else
      let* offenders = validator_penalties ?rules:backend.rules ~read:(Store_irmin.get_meta backend.store) ~chain_id:env.chain_id ~epoch_id:env.epoch_id
        (List.map (fun (member : Validator_set_update.validator_entry) -> member.address) update.validators) in
      if offenders = [] then Lwt.return_false
      else
        let* () = Store_irmin.remove_path backend.store ["meta"; Validator_set_update.pending_meta_key] in
        Lwt.return_true

let schedule_validator_eviction ~backend ~(env : env) =
  let open Lwt.Syntax in
  if membership_mode backend env
      <> Rule_graph.Active then Lwt.return_false
  else
    let* loaded = load_validator_registry backend in
    let registry = match loaded with
      | Ok registry -> registry
      | Error reason -> failwith ("validator eviction registry corrupt: " ^ reason) in
    let events = Validator_registry.slashes registry in
    if events = [] then cancel_penalized_pending ~backend ~env
    else
      let* () = remember_validator_penalties ~backend ~env registry in
      let current = match current_voting_set ~backend ~env with
        | Ok set -> set
        | Error reason -> failwith reason in
      let offenders = match Validator_set_update.offenders_at (membership_mode backend env)
        ~epoch:env.epoch_id ~registry ~current with
        | Ok offenders -> offenders
        | Error reason -> failwith ("validator eviction source rejected: " ^ reason) in
      if offenders <> [] then
        match Octra_consensus.C_types.plan_eviction ~offenders current with
        | Error reason -> failwith ("validator eviction source rejected: " ^ reason)
        | Ok (Octra_consensus.C_types.Retain_set weight) ->
          let* () = write_eviction_wait ~backend ~current ~offenders ~weight in
          Octra_log.warn "validator"
            "event = eviction_wait epoch = %d weight = %s total = %s"
            env.epoch_id (Z.to_string weight) (Z.to_string current.total_weight);
          Lwt.return_true
        | Ok (Octra_consensus.C_types.Remove_set _) ->
        let source_epoch = Int64.of_int env.epoch_id in
        let update = match Validator_set_update.make_eviction ~source_epoch
          ~activate_epoch:(Int64.succ source_epoch) ~offenders current with
          | Ok (update, _) -> update
          | Error reason -> failwith ("validator eviction rejected: " ^ reason) in
        let () = match Validator_set_update.check_eviction_state ?rules:backend.rules
          ~chain_id:env.chain_id ~epoch:env.epoch_id ~registry ~current update with
          | Ok _ -> ()
          | Error reason -> failwith ("validator eviction state rejected: " ^ reason) in
        let* () = backend.set_meta Validator_set_update.pending_meta_key
          (Validator_set_update.to_string update) in
        let* () = Store_irmin.remove_path backend.store ["meta"; eviction_wait_key] in
        Lwt.return_true
      else
        let* () = Store_irmin.remove_path backend.store ["meta"; eviction_wait_key] in
        cancel_penalized_pending ~backend ~env

let advance_validator_set ~backend ~env =
  let open Lwt.Syntax in
  let* () = match (fold_at backend env.epoch_id).vm_bytes,
      (fold_at backend env.epoch_id).parent with
    | Rule_graph.Active, Some parent ->
      Compute_input.remember backend.store ~epoch:env.epoch_id ~state:env.prev_state_root parent
    | _ -> Lwt.return_unit in
  let* () = apply_set_fold ~backend ~env in
  let* active = promote_active_validator_set ~backend ~env in
  let* evicted = schedule_validator_eviction ~backend ~env in
  if evicted then Lwt.return_unit
  else schedule_validator_snapshot ?active ~backend ~env ()

let register_confirmed_sender_key ~backend ~env (tx : _ Transaction.body) =
  let stored =
    match backend.ops.find_opt tx.from with
    | Some account -> account.Ledger_types.public_key
    | None -> None
  in
  match
    Sender_key_policy.for_result
      ~mode:(backend.private_result_policy env.epoch_id)
      ~stored
      ~carried:tx.public_key
  with
  | Sender_key_policy.Keep -> ()
  | Sender_key_policy.Register key ->
    backend.ops.register_public_key tx.from key

module Exec_senders = Set.Make (String)

let apply_ordered ~member ~compute ~program ~priced ~checkpoint ~backend ~env ~process_tx ordered =
  let open Lwt.Syntax in
  let execute = lazy (process_tx ~backend ~env) in
  let timed = Option.is_some backend.reward_policy in
  let at = Option.map (fun graph -> graph, env.epoch_id) backend.rules in
  let pays = Fee_state.pays_refusal backend.prices in
  let note input fee verified = match input with
    | Transaction.Exact tx when priced -> (tx, fee) :: verified
    | Exact _ | Budgeted _ -> verified in
  let rec apply skipped pos confirmed rejected total verified paid = function
    | [] -> Lwt.return ({confirmed = List.rev confirmed; rejected = List.rev rejected;
        confirmed_fees = total; tx_count = pos}, verified, List.rev paid)
    | tx :: rest ->
      let input = member tx in
      let sender, _ = Transaction.request_position input in
      let next skipped = apply skipped pos confirmed rejected total verified paid rest in
      if Exec_senders.mem sender skipped then next skipped else
      let hash = Transaction.request_id input in
      let defer () = next (Exec_senders.add sender skipped) in
      if not (Exec_resource.next ~hash ()) then defer () else
      let* result = Lwt.catch (fun () -> Lwt.map Option.some (
        Reward_payout.with_deposit ~timed ?checkpoint ~ledger:backend.ledger ~store:backend.store (fun () ->
          let+ result = (Lazy.force execute) tx in
          (match result, input with
           | Ok (Confirmed _), Transaction.Exact body -> register_confirmed_sender_key ~backend ~env body
           | Ok (Confirmed _), Budgeted body -> register_confirmed_sender_key ~backend ~env body
           | _ -> ());
          result))) (function
        | Exec_resource.Exhausted (seen, resource) when seen = hash && Exec_resource.defer hash resource -> Lwt.return_none
        | Exec_resource.Window_expired seen when seen = hash && Exec_resource.omit hash -> Lwt.return_none
        | Private_slots.Full when Exec_resource.defer hash Exec_resource.Host -> Lwt.return_none
        | Private_slots.Full -> Lwt.fail_with "block private units exceed slots"
        | error -> Lwt.fail error) in
      let finish confirmed rejected fee verified paid =
        apply skipped (pos + 1) confirmed rejected (Z.add total fee) verified paid rest in
      match result with
      | None -> defer ()
      | Some (Ok (Confirmed fee)) ->
        finish ((tx, pos) :: confirmed) rejected fee (note input fee verified) (if timed then fee :: paid else paid)
      | Some (Ok (Rejected_after_fee {fee; error_type; reason})) ->
        let charged = match input with
          | Transaction.Exact body -> Tx_envelope.charged_tx ?at ~pays ~compute ~program ~error_type body
          | Budgeted body -> Tx_envelope.charged_tx ?at ~pays ~compute ~program ~error_type body in
        finish confirmed ({tx; error_type; reason; charged} :: rejected) fee
          (if charged then note input fee verified else verified) (if timed then fee :: paid else paid)
      | Some (Error (error_type, reason)) ->
        finish confirmed ({tx; error_type; reason; charged = false} :: rejected) Z.zero verified paid in
  apply Exec_senders.empty 0 [] [] Z.zero [] [] ordered

type _ input_form = Bodies : Transaction.t input_form | Requests : Transaction.request input_form

let run_input_receipts (type item) (form : item input_form) ~captured ~capture ~checkpoint ~reward ~preverify ~backend ~env ~(txs : item list)
    ~(process_tx : prices:Fee_state.block option -> backend:backend -> env:env -> item ->
        (tx_effect, string * string) Stdlib.result Lwt.t) =
  let open Lwt.Syntax in
  match Emission_schedule.check_chain ~chain_id:env.chain_id backend.emission_schedule with
  | Error reason -> Lwt.return_error reason
  | Ok () ->
  let backend = capture_execution ~backend ~env in
  let* backend = reward_backend ~backend ~env in
  let epoch = Int64.of_int env.epoch_id in
  let member : item -> Transaction.request = match form with Bodies -> (fun tx -> Transaction.Exact tx) | Requests -> Fun.id in
  let requests = lazy (match form with Bodies -> List.map member txs | Requests -> (txs : Transaction.request list)) in
  let plain, measured = match form with
    | Bodies -> (txs : Transaction.t list), false
    | Requests ->
      let plain, measured = List.fold_left (fun (plain, measured) -> function
        | Transaction.Exact tx -> tx :: plain, measured | Budgeted _ -> plain, true) ([], false) txs in
      List.rev plain, measured in
  let* prices = if measured || Fee_state.active backend.rules epoch then
    Fee_state.execution backend.store ~rules:backend.rules ~chain_id:env.chain_id ~epoch
      ~root:env.prev_state_root ~head:Head_manifest.get_cached (Lazy.force requests)
    else Lwt.return_ok None in
  match prices with
  | Error reason -> Lwt.return_error reason
  | Ok prices ->
  let backend = {backend with prices} in
  let* checked = check_execution_parent ~backend ~env in
  let checked = Result.bind checked (fun () ->
    match backend.voting_set with
    | Some _ when membership_mode backend env
        = Rule_graph.Active -> current_voting_set ~backend ~env |> Result.map (fun _ -> ())
    | _ -> Ok ()) in
  match checked with
  | Error error -> Lwt.return_error error
  | Ok () ->
  let payment tx = env.chain_id = "octra-mainnet" && Tx_envelope.wallet_payment backend.rules ~epoch:env.epoch_id tx in
  let inputs =
    let ( let* ) = Result.bind in
    let* () = Tx_envelope.check_private ~payment ~chain_id:env.chain_id ~keyed:(fun () ->
      backend.fold env.epoch_id |> Result.map (fun ctx -> ctx.proof_key)) plain in
    let timed = Option.is_some backend.reward_ready in
    let* () = match measured, backend.rules with
      | true, Some graph -> Tx_envelope.check_requests ~timed graph ~epoch (Lazy.force requests)
      | true, None -> Error "priced inputs require an assigned table"
      | false, _ -> Tx_envelope.check_epoch ?rules:backend.rules ~timed ~chain_id:env.chain_id ~epoch plain in
    let* private_work = Rule_graph.private_work ?rules:backend.rules ~chain_id:env.chain_id (Int64.of_int env.epoch_id) in
    Result.map (fun program -> program, private_work) (Rule_graph.call_result backend.rules ~chain_id:env.chain_id ~epoch:env.epoch_id) in
  match inputs with
  | Error error -> Lwt.return (Error ("transaction envelope: " ^ error))
  | Ok (program, private_work) ->
  let preverify = Option.map (fun gate -> {gate with Preverify_commit.private_work}) preverify in
  let* pinned = pin_reward_roots ~backend ~env plain in
  match pinned with
  | Error reason -> Lwt.return_error reason
  | Ok env ->
  Ledger.clear_spent_nonces backend.ledger;
  let* gate_ok = Preverify_commit.check_inputs ~capture ~payment backend.ledger preverify plain in
  match gate_ok with
  | Error e -> Lwt.return (Error ("preverify_commit_gate:" ^ e))
  | Ok () ->
  let ordered_txs : item list = match form with
    | Bodies -> Transaction.consensus_order txs
    | Requests -> Transaction.request_order txs in
  match Ledger.begin_journal backend.ledger with
  | Error error -> Lwt.return (Error error)
  | Ok () ->
    Lwt.catch
      (fun () ->
      let ctx = fold_at backend env.epoch_id in
      let* () = backend.begin_batch ctx.account_mode in
      let* backend = prepare_reward_period ~backend ~env in
      let* () = prepare_validator_penalties ~backend ~env in
      let* artifacts, verified, paid = apply_ordered ~member ~compute:ctx.vm_bytes ~program
        ~priced:(Option.is_some prices) ~checkpoint ~backend ~env ~process_tx:(process_tx ~prices) ordered_txs in
      let* () = match prices, backend.rules with
        | None, _ -> Lwt.return_unit
        | Some _, None -> Lwt.fail_with "verification prices unavailable"
        | Some block, Some rules ->
          let receipts = Option.fold ~none:[] ~some:(fun gate -> gate.Preverify_commit.receipts) preverify in
          let receipts = if not (capture || Exec_resource.partial_preview ()) then receipts else
            let hashes = List.fold_left (fun seen (tx, _) -> Exec_senders.add (Transaction.hash tx) seen) Exec_senders.empty verified in
            let rows = if capture then receipts @ captured () else receipts in
            List.filter (fun r -> Exec_senders.mem r.Preverify_receipt.tx_hash hashes) rows in
          let* result = Fee_state.close backend.store block ~rules ~epoch_ts:env.epoch_ts ~paid:verified receipts in
          (match result with Ok () -> Lwt.return_unit | Error reason -> Lwt.fail_with reason) in
      let* () = advance_validator_set ~backend ~env in
      let* base_reward, fees_burned = match backend.reward_policy with
      | Some _ ->
        let* result = settle_timed_epoch ~backend ~env ~paid in
        Lwt.return (result.issued, result.fees.burned)
      | None ->
      let* emission_remaining_opt = Store_irmin.get_meta backend.store "emission_remaining" in
      let emission_remaining =
        match Emission_policy.remaining emission_remaining_opt with
        | Ok value -> value
        | Error error -> failwith error in
      let* prev_supply_opt = Store_irmin.get_meta backend.store "total_supply" in
      let prev_supply =
        match Emission_policy.resolve_total
          ~policy:backend.emission_policy
          ~stored:prev_supply_opt
          ~legacy:backend.legacy_total_supply
          ~public_supply:(backend.ops.total_supply ()) with
        | Ok value -> value
        | Error error -> failwith error in
      let headroom = Z.sub Denomination.max_supply prev_supply in
      let* schedule_standard =
        Store_irmin.get_meta backend.store Emission_schedule.standard_key in
      let* schedule_activation =
        Store_irmin.get_meta backend.store Emission_schedule.activation_key in
      let* schedule_initial =
        Store_irmin.get_meta backend.store Emission_schedule.initial_key in
      let* supply_retired =
        Store_irmin.get_meta backend.store Emission_schedule.retired_key in
      let schedule_binding =
        match
          Emission_schedule.bind
            ~schedule:backend.emission_schedule
            ~epoch_id:env.epoch_id
            ~remaining:emission_remaining
            ~headroom
            ~stored_standard:schedule_standard
            ~stored_activation:schedule_activation
            ~stored_initial:schedule_initial
            ~stored_retired:supply_retired
        with
        | Ok value -> value
        | Error error -> failwith error
      in
      let base_reward =
        match
          Emission_schedule.reward
            ~schedule:backend.emission_schedule
            ~epoch_id:env.epoch_id
            schedule_binding
        with
        | Ok value -> value
        | Error error -> failwith error
      in
      let emission_remaining = schedule_binding.Emission_schedule.remaining in
      let reward = Option.value ~default:(default_reward env) reward in
      let plan =
        match
          build_reward_plan_with_base ~base_reward ~fee_burn_active:schedule_binding.active
            ~supply_retired:schedule_binding.retired ~validator_count:(List.length reward.validators)
            ~emission_remaining ~confirmed_fees:artifacts.confirmed_fees ~prev_supply
        with
        | Ok plan -> plan
        | Error error -> failwith error in
      let* registry = match membership_mode backend env with
        | Rule_graph.Prior -> Lwt.return_none
        | Rule_graph.Active -> Store_irmin.get_meta backend.store Validator_registry.meta_key in
      let* penalized = validator_penalties ?rules:backend.rules ~read:(Store_irmin.get_meta backend.store) ~chain_id:env.chain_id ~epoch_id:env.epoch_id
        (reward_addresses reward) in
      let plan = match prepare_reward_plan ?rules:backend.rules ~penalized ~chain_id:env.chain_id ~epoch_id:env.epoch_id
        ~registry ~reward plan with
        | Ok plan -> plan
        | Error error -> failwith error in
      let* () =
        apply_epoch_footer_with_reward
          ~reward
          ~backend
          ~env
          ~plan
      in
      let* () =
        Lwt_list.iter_s
          (fun (key, value) -> backend.set_meta key value)
          schedule_binding.Emission_schedule.writes
      in
      let* () =
        if schedule_binding.Emission_schedule.activated
           || Option.is_none emission_remaining_opt then
          backend.set_meta
            "emission_remaining"
            (Z.to_string plan.new_emission_remaining)
        else
          Lwt.return_unit
      in
      let* () =
        if Option.is_none prev_supply_opt || Z.gt plan.reward_burned Z.zero then
          backend.set_meta "total_supply" (Z.to_string (Option.get plan.new_total_supply))
        else
          Lwt.return_unit
      in
      let* () =
        if (schedule_binding.Emission_schedule.active && Option.is_none supply_retired)
           || Z.gt plan.reward_burned Z.zero then
          backend.set_meta
            Emission_schedule.retired_key
            (Z.to_string plan.new_supply_retired)
        else
          Lwt.return_unit
      in
      Lwt.return (plan.base_reward, plan.fees_burned) in
      let* () = backend.flush_dirty () in
      if artifacts.tx_count > 0 then
        Octra_log.info "epoch"
          "event = apply_summary epoch = %d txs = %d confirmed = %d rejected = %d fees = %s fee_burn = %s base_reward = %s"
          env.epoch_id artifacts.tx_count (List.length artifacts.confirmed) (List.length artifacts.rejected)
          (Z.to_string artifacts.confirmed_fees) (Z.to_string fees_burned)
          (Z.to_string base_reward);
      let* batch_h = Store_irmin.get_batch_tree_hash backend.store in
      let post_state_root = match batch_h with
        | Some h -> h
        | None -> "" in
      let* () = backend.commit_batch () in
      begin
        match Ledger.commit_journal backend.ledger with
        | Ok () -> ()
        | Error error -> failwith error
      end;
      Ledger.clear_spent_nonces backend.ledger;
      Lwt.return (Ok {post_state_root; artifacts}))
      (fun exn ->
        Ledger.clear_spent_nonces backend.ledger;
        Store_irmin.abort_epoch_batch backend.store;
        ignore (Ledger.abort_journal backend.ledger);
        match exn with
        | Exec_resource.Exhausted _ | Exec_resource.Window_expired _ -> Lwt.fail exn
        | _ -> Lwt.return (Error (Printexc.to_string exn)))

let run_core_receipts ~captured ~capture ~checkpoint ~reward ~preverify ~backend ~env ~txs ~process_tx =
  run_input_receipts Bodies ~captured ~capture ~checkpoint ~reward ~preverify ~backend ~env ~txs
    ~process_tx:(fun ~prices:_ -> process_tx)

let run_core_with = run_core_receipts ~captured:(fun () -> [])

let run_core ~reward ~preverify ~backend ~env ~txs ~process_tx =
  run_core_with ~capture:false ~checkpoint:None ~reward ~preverify ~backend ~env ~txs ~process_tx

let confirmed_process process_tx ~backend ~env tx =
  let open Lwt.Syntax in
  match tx.Transaction.op_type with
  | ComputeFund | ComputeReturn | ComputeSettle when
      Option.fold ~none:false ~some:Rule_graph.has_table backend.rules
      || (fold_at backend env.epoch_id).vm_bytes = Rule_graph.Active ->
    process_compute_effect ~backend ~env tx
  | _ ->
    let* result = process_tx ~backend ~env tx in
    Lwt.return (Result.map (fun fee -> Confirmed fee) result)

let run ~backend ~env ~(txs : Transaction.t list) ~process_tx =
  run_core
    ~reward:None
    ~preverify:None
    ~backend
    ~env
    ~txs
    ~process_tx:(confirmed_process process_tx)

let run_checked ~preverify ~backend ~env ~(txs : Transaction.t list)
    ~process_tx =
  run_core
    ~reward:None
    ~preverify:(Some preverify)
    ~backend
    ~env
    ~txs
    ~process_tx:(confirmed_process process_tx)

let run_transition_checked ~preverify ~backend ~env
    ~(txs : Transaction.t list) ~process_tx =
  run_core
    ~reward:None
    ~preverify:(Some preverify)
    ~backend
    ~env
    ~txs
    ~process_tx

let run_transition_rewarded ~reward ~preverify ~backend ~env
    ~(txs : Transaction.t list) ~process_tx =
  run_core
    ~reward:(Some reward)
    ~preverify:(Some preverify)
    ~backend
    ~env
    ~txs
    ~process_tx