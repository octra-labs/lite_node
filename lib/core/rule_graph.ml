(* SPDX-License-Identifier: BSD-3-Clause *)
(* Copyright (c) 2023-2026 Octra Labs <dev@octra.org> *)

type mode = Prior | Active

type bond_release = After_election | Roster_only | Public_at of int64 | Stepped_at of int64 | Paced_at of int64

type root_read = Missing | Root of string | Unreadable of string

type fault =
  | Program_stamp_differs
  | Anchor_missing of int
  | Anchor_mismatch of {
      epoch : int;
      expected : string;
      actual : string;
    }
  | Anchor_unreadable of {
      epoch : int;
      reason : string;
    }

type activation = {
  anchor_epoch : int;
  anchor_state_root : string;
  activation_epoch : int;
}

type output_origin = {head_hash : string; height : int; first : int64}

type opening_ledger = { ledger : string; money : string; amounts : string }

type stopped = {head : Head_record.t; bytes : string; previous : string; voters : Octra_consensus.C_types.validator_set;
  files : Stopped_files.t option}

type table = {
  tx_domain : string option;
  plan : activation;
  digest : string;
  lookup : string -> activation option;
  slot_stamp : string option;
  circle_calls : bool;
  circle_writes : string list;
  shared_calls : bool;
  bonded_entry : bool;
  paid_marks : bool;
  encode_terms : capacity:int option -> bool -> string option -> string option -> string;
  founder_entry : bool;
  bond_release : bond_release;
  unearned_burn : bool;
  program_calls : bool;
  program_factory : string option;
  archived_calls : bool;
  circle_images : (address:string -> string -> bool) option;
  circle_hosts : Circle_host_names.t option;
  source_names : Opening_labels.t option;
  program_bytes : bool;
  program_xcalls : bool;
  stored_programs : (string -> (mode:string -> string -> bool) option) option;
  private_work : int option;
  fee_rows : string option;
  set_terms : string option;
  opening : opening_ledger option;
  circle_code : bool;
  public_debit : bool;
  first_output : int64 option;
  wallet_outputs : bool;
  wallet_entry : bool;
  deploy_capacity : int option;
  result_epoch : int option;
  quorum : Octra_consensus.C_quorum_policy.t;
}
type balance = { record_hash : string; head_hash : string; money_profile_hash : string; profile : string option; imported : (Head_record.t * opening_ledger) option; outputs : output_origin option; encrypt : bool; decrypt : bool; renew : bool }

type t = {
  chain_id : string;
  stopped : stopped option;
  origin : table option;
  changes : (int * table) list;
  view : bool;
  balance : balance option;
  ready_config_hash : string option;
  circle_activation : activation option;
  wasm_compute_activation : activation option;
  validator_quorum_activation : activation option;
  epoch_time_activation : activation option;
  owner_migration_activation : activation option;
  private_payload_activation : activation option;
  set_fold_activation : activation option;
  validator_ready_activation : activation option;
  ready_ref_activation : activation option;
  set_live_activation : activation option;
  set_fold_cap_activation : activation option;
  set_open_activation : activation option;
  object_cost_activation : activation option;
  account_pack_activation : activation option;
  standard_activation : activation option;
  set_plan_activation : activation option;
  math_activation : activation option;
  exit_activation : activation option;
  ready_exec_activation : activation option;
  program_source_activation : activation option;
  root_at : int -> root_read;
  verified : (int * string) list ref;
}

let devnet_chain_id = "octra-devnet-9871-cluster"

let devnet_tx_network_activation : activation option = None

let tx_network_activation_for_chain chain_id =
  if chain_id = devnet_chain_id then devnet_tx_network_activation else None

let control_network activation chain_id =
  if chain_id <> devnet_chain_id && chain_id <> "octra-mainnet" then Error "unsupported transaction network"
  else Ok (Option.map (fun plan -> Int64.of_int plan.activation_epoch) (activation chain_id))

let chain_id t = t.chain_id

let devnet_circle_activation = {
  anchor_epoch = 1_293_376;
  anchor_state_root =
    "564797e4554eece839e606a431c3f1251679949c48dea039270dd8c6e706aab9";
  activation_epoch = 1_299_000;
}

let devnet_private_transition_activation = {
  anchor_epoch = 1_325_398;
  anchor_state_root =
    "257254d363a6864cb28461d80b0d40885e561ee3d17a97bfccb3af906a010229";
  activation_epoch = 1_330_000;
}

let devnet_owner_migration_activation = devnet_private_transition_activation

let devnet_wasm_compute_activation = devnet_private_transition_activation

let devnet_private_payload_activation = devnet_private_transition_activation

let devnet_set_fold_activation = {
  anchor_epoch = 1_325_398;
  anchor_state_root =
    "257254d363a6864cb28461d80b0d40885e561ee3d17a97bfccb3af906a010229";
  activation_epoch = 1_334_000;
}

let devnet_validator_transition_activation = {
  anchor_epoch = 1_353_962;
  anchor_state_root =
    "1def67e4c5886e28f648972ab3275901e66def42147b1b8b0d57a7578d19dec4";
  activation_epoch = 1_380_000;
}

let devnet_ready_ref_activation = {
  anchor_epoch = 1_380_960;
  anchor_state_root =
    "20de716a0d578300de77508718d213db14c4164e229a5850eb0595324566c90e";
  activation_epoch = 1_450_000;
}

let devnet_set_live_activation = devnet_ready_ref_activation

let devnet_account_pack_activation = {
  anchor_epoch = 1_380_960;
  anchor_state_root =
    "20de716a0d578300de77508718d213db14c4164e229a5850eb0595324566c90e";
  activation_epoch = 1_480_000;
}

let devnet_standard_activation = {
  anchor_epoch = 1_380_960;
  anchor_state_root =
    "20de716a0d578300de77508718d213db14c4164e229a5850eb0595324566c90e";
  activation_epoch = 1_500_000;
}

let devnet_set_plan_activation = {
  anchor_epoch = 1_504_440;
  anchor_state_root =
    "8e7f0e5a6e582070c040a07e7439caf532973fa09cddc79357a5ed964468065d";
  activation_epoch = 1_510_000;
}

let devnet_exit_activation = {
  devnet_set_plan_activation with activation_epoch = 1_572_000;
}

let devnet_tx_envelope_activation = {
  devnet_set_plan_activation with activation_epoch = 1_614_500;
}

let devnet_set_open_activation = {
  anchor_epoch = 1_380_960;
  anchor_state_root =
    "20de716a0d578300de77508718d213db14c4164e229a5850eb0595324566c90e";
  activation_epoch = 1_425_040;
}

let circle_activation_for_chain chain_id =
  if String.equal chain_id devnet_chain_id then
    Some devnet_circle_activation
  else
    None

let owner_migration_activation_for_chain chain_id =
  if String.equal chain_id devnet_chain_id then
    Some devnet_owner_migration_activation
  else
    None

let wasm_compute_activation_for_chain chain_id =
  if String.equal chain_id devnet_chain_id then
    Some devnet_wasm_compute_activation
  else
    None

let private_payload_activation_for_chain chain_id =
  if String.equal chain_id devnet_chain_id then
    Some devnet_private_payload_activation
  else
    None

let set_fold_activation_for_chain chain_id =
  if String.equal chain_id devnet_chain_id then
    Some devnet_set_fold_activation
  else
    None

let validator_ready_activation_for_chain chain_id =
  if String.equal chain_id devnet_chain_id then
    Some devnet_validator_transition_activation
  else
    None

let ready_ref_activation_for_chain chain_id =
  if String.equal chain_id devnet_chain_id then
    Some devnet_ready_ref_activation
  else
    None

let set_live_activation_for_chain chain_id =
  if String.equal chain_id devnet_chain_id then
    Some devnet_set_live_activation
  else
    None

let set_fold_cap_activation_for_chain chain_id =
  if String.equal chain_id devnet_chain_id then
    Some devnet_validator_transition_activation
  else
    None

let set_open_activation_for_chain chain_id =
  if String.equal chain_id devnet_chain_id then
    Some devnet_set_open_activation
  else
    None

let object_cost_activation_for_chain chain_id =
  if String.equal chain_id devnet_chain_id then
    Some devnet_validator_transition_activation
  else
    None

let account_pack_activation_for_chain chain_id =
  if String.equal chain_id devnet_chain_id then
    Some devnet_account_pack_activation
  else
    None

let standard_activation_for_chain chain_id =
  if String.equal chain_id devnet_chain_id then
    Some devnet_standard_activation
  else
    None

let set_plan_activation_for_chain chain_id =
  if String.equal chain_id devnet_chain_id then
    Some devnet_set_plan_activation
  else
    None

let math_activation_for_chain chain_id =
  if String.equal chain_id devnet_chain_id then
    Some {
      anchor_epoch = 1_504_440;
      anchor_state_root =
        "8e7f0e5a6e582070c040a07e7439caf532973fa09cddc79357a5ed964468065d";
      activation_epoch = 1_510_000;
    }
  else
    None

let exit_activation_for_chain chain_id =
  if String.equal chain_id devnet_chain_id then Some devnet_exit_activation
  else None

let ready_exec_activation_for_chain chain_id =
  if String.equal chain_id devnet_chain_id then
    Some devnet_exit_activation
  else None

let program_source_activation_for_chain chain_id =
  if String.equal chain_id devnet_chain_id then
    Some devnet_exit_activation
  else None

let tx_envelope_activation_for_chain chain_id =
  if String.equal chain_id devnet_chain_id then Some devnet_tx_envelope_activation
  else None

let fhe_work_activation_for_chain = tx_envelope_activation_for_chain

let wasm_float_activation_for_chain = tx_envelope_activation_for_chain

let proof_activation_for_chain chain_id =
  if String.equal chain_id devnet_chain_id then
    Some { devnet_set_plan_activation with activation_epoch = 1_663_000 }
  else None

let batch_activation_for_chain = proof_activation_for_chain

let vm_bytes_activation_for_chain chain_id =
  if String.equal chain_id devnet_chain_id then
    Some { devnet_set_plan_activation with activation_epoch = 1_688_734 }
  else None

let cipher_activation_for_chain = vm_bytes_activation_for_chain

let devnet_work_activation = {
  anchor_epoch = 1_829_338;
  anchor_state_root = "621bc1164a85fc654cc8aeb34e8b23e8146edbc8448c4fbba5e8f9debcdd70af";
  activation_epoch = 1_845_000;
}

let scalar_work_activation_for_chain chain_id =
  if String.equal chain_id devnet_chain_id then Some devnet_work_activation else None

let settle_activation_for_chain _ : activation option = None

let source_create_activation_for_chain = scalar_work_activation_for_chain

let program_result_activation_for_chain = scalar_work_activation_for_chain

let program_result_order ~result ~program ~envelope ~bytes =
  match result with
  | None -> Ok ()
  | Some result ->
    ["program_source", program; "tx_envelope", envelope; "vm_bytes", bytes]
    |> List.fold_left (fun checked (name, plan) -> Result.bind checked (fun () ->
      match plan with
      | Some plan when plan.activation_epoch <= result.activation_epoch -> Ok ()
      | Some _ -> Error ("program_result precedes " ^ name)
      | None -> Error ("program_result requires " ^ name))) (Ok ())

let program_result_plan chain_id =
  let result = program_result_activation_for_chain chain_id in
  match program_result_order ~result
    ~program:(program_source_activation_for_chain chain_id)
    ~envelope:(tx_envelope_activation_for_chain chain_id)
    ~bytes:(vm_bytes_activation_for_chain chain_id) with
  | Ok () -> result
  | Error reason -> invalid_arg reason

let stake_activation_for_chain chain_id : activation option =
  Option.map (fun (plan : Octra_consensus.C_quorum_policy.activation) -> {
    anchor_epoch = plan.anchor_epoch;
    anchor_state_root = plan.anchor_state_root;
    activation_epoch = plan.activation_epoch;
  }) (Octra_consensus.C_quorum_policy.stake_activation_for_chain chain_id)

let program_records_activation_for_chain = stake_activation_for_chain

let seatless_activation_for_chain chain_id : activation option =
  Option.map (fun (plan : Octra_consensus.C_quorum_policy.activation) -> {
    anchor_epoch = plan.anchor_epoch;
    anchor_state_root = plan.anchor_state_root;
    activation_epoch = plan.activation_epoch;
  }) (Octra_consensus.C_quorum_policy.seatless_activation_for_chain chain_id)

let duty_marks_activation_for_chain = stake_activation_for_chain

let proof_key_activation_for_chain = stake_activation_for_chain

let source_order ~source ~program ~records ~scalar ~proof ~fhe ~bytes ~points =
  match source with
  | None -> Ok ()
  | Some source ->
    ["program_source", program; "program_records", records; "scalar_work", scalar;
     "proof_exec", proof; "fhe_work", fhe; "vm_bytes", bytes; "standard", points]
    |> List.fold_left (fun result (name, plan) -> Result.bind result (fun () ->
      match plan with
      | Some plan when plan.activation_epoch <= source.activation_epoch -> Ok ()
      | Some _ -> Error ("source_create precedes " ^ name)
      | None -> Error ("source_create requires " ^ name))) (Ok ())

let source_plan chain_id =
  let source = source_create_activation_for_chain chain_id in
  match source_order ~source ~program:(program_source_activation_for_chain chain_id)
    ~records:(program_records_activation_for_chain chain_id)
    ~scalar:(scalar_work_activation_for_chain chain_id) ~proof:(proof_activation_for_chain chain_id)
    ~fhe:(fhe_work_activation_for_chain chain_id) ~bytes:(vm_bytes_activation_for_chain chain_id)
    ~points:(standard_activation_for_chain chain_id) with
  | Ok () -> source
  | Error reason -> invalid_arg reason

let profile_epochs ~chain_id =
  [program_result_plan chain_id;
   source_plan chain_id;
   scalar_work_activation_for_chain chain_id;
   tx_network_activation_for_chain chain_id;
   standard_activation_for_chain chain_id;
   set_plan_activation_for_chain chain_id;
   math_activation_for_chain chain_id;
   exit_activation_for_chain chain_id;
   ready_exec_activation_for_chain chain_id;
   program_source_activation_for_chain chain_id;
   tx_envelope_activation_for_chain chain_id;
   fhe_work_activation_for_chain chain_id;
   wasm_float_activation_for_chain chain_id;
   batch_activation_for_chain chain_id;
   proof_activation_for_chain chain_id;
   vm_bytes_activation_for_chain chain_id;
   cipher_activation_for_chain chain_id;
   settle_activation_for_chain chain_id;
   program_records_activation_for_chain chain_id;
   duty_marks_activation_for_chain chain_id;
   proof_key_activation_for_chain chain_id;
   seatless_activation_for_chain chain_id]
  |> List.filter_map (Option.map (fun value -> value.activation_epoch))
  |> List.sort_uniq Int.compare

let validator_quorum_activation_for_chain chain_id : activation option =
  match Octra_consensus.C_quorum_policy.activation_for_chain chain_id with
  | None -> None
  | Some source ->
    Some {
      anchor_epoch = source.anchor_epoch;
      anchor_state_root = source.anchor_state_root;
      activation_epoch = source.activation_epoch;
    }

let epoch_time_activation_for_chain chain_id : activation option =
  match Octra_consensus.C_epoch_time_policy.activation_for_chain chain_id with
  | None -> None
  | Some source ->
    Some {
      anchor_epoch = source.anchor_epoch;
      anchor_state_root = source.anchor_state_root;
      activation_epoch = source.activation_epoch;
    }

let activation_id = function
  | None -> "none"
  | Some value ->
    String.concat ":" [
      string_of_int value.anchor_epoch;
      value.anchor_state_root;
      string_of_int value.activation_epoch;
    ]

let base_plans chain_id =
  [
    circle_activation_for_chain chain_id;
    wasm_compute_activation_for_chain chain_id;
    validator_quorum_activation_for_chain chain_id;
    epoch_time_activation_for_chain chain_id;
    owner_migration_activation_for_chain chain_id;
    private_payload_activation_for_chain chain_id;
    set_fold_activation_for_chain chain_id;
    validator_ready_activation_for_chain chain_id;
    ready_ref_activation_for_chain chain_id;
    set_live_activation_for_chain chain_id;
    set_fold_cap_activation_for_chain chain_id;
    set_open_activation_for_chain chain_id;
    object_cost_activation_for_chain chain_id;
    account_pack_activation_for_chain chain_id;
    standard_activation_for_chain chain_id;
  ]

let consensus_id ~chain_id ~epoch =
  let plans = base_plans chain_id in
  let plans =
    match set_plan_activation_for_chain chain_id with
    | Some plan when epoch >= plan.activation_epoch -> plans @ [Some plan]
    | Some _ | None -> plans
  in
  let plans =
    match math_activation_for_chain chain_id with
    | Some plan when epoch >= plan.activation_epoch -> plans @ [Some plan]
    | Some _ | None -> plans
  in
  plans
  |> (fun plans ->
    match exit_activation_for_chain chain_id with
    | Some plan when epoch >= plan.activation_epoch -> plans @ [Some plan]
    | Some _ | None -> plans)
  |> (fun plans ->
    match ready_exec_activation_for_chain chain_id with
    | Some plan when epoch >= plan.activation_epoch -> plans @ [Some plan]
    | Some _ | None -> plans)
  |> (fun plans ->
    match program_source_activation_for_chain chain_id with
    | Some plan when epoch >= plan.activation_epoch -> plans @ [Some plan]
    | Some _ | None -> plans)
  |> (fun plans ->
    match tx_envelope_activation_for_chain chain_id with
    | Some plan when epoch >= plan.activation_epoch -> plans @ [Some plan]
    | Some _ | None -> plans)
  |> (fun plans ->
    match fhe_work_activation_for_chain chain_id with
    | Some plan when epoch >= plan.activation_epoch -> plans @ [Some plan]
    | Some _ | None -> plans)
  |> (fun plans ->
    match wasm_float_activation_for_chain chain_id with
    | Some plan when epoch >= plan.activation_epoch -> plans @ [Some plan]
    | Some _ | None -> plans)
  |> (fun plans ->
    match batch_activation_for_chain chain_id with
    | Some plan when epoch >= plan.activation_epoch -> plans @ [Some plan]
    | Some _ | None -> plans)
  |> (fun plans ->
    match proof_activation_for_chain chain_id with
    | Some plan when epoch >= plan.activation_epoch -> plans @ [Some plan]
    | Some _ | None -> plans)
  |> (fun plans ->
    match vm_bytes_activation_for_chain chain_id with
    | Some plan when epoch >= plan.activation_epoch -> plans @ [Some plan]
    | Some _ | None -> plans)
  |> (fun plans ->
    match cipher_activation_for_chain chain_id with
    | Some plan when epoch >= plan.activation_epoch -> plans @ [Some plan]
    | Some _ | None -> plans)
  |> (fun plans ->
    match settle_activation_for_chain chain_id with
    | Some plan when epoch >= plan.activation_epoch -> plans @ [Some plan]
    | Some _ | None -> plans)
  |> (fun plans ->
    match stake_activation_for_chain chain_id with
    | Some plan when epoch >= plan.activation_epoch -> plans @ [Some plan]
    | Some _ | None -> plans)
  |> (fun plans ->
    match program_records_activation_for_chain chain_id with
    | Some plan when epoch >= plan.activation_epoch -> plans @ [Some plan]
    | Some _ | None -> plans)
  |> (fun plans ->
    match duty_marks_activation_for_chain chain_id with
    | Some plan when epoch >= plan.activation_epoch -> plans @ [Some plan]
    | Some _ | None -> plans)
  |> (fun plans ->
    match proof_key_activation_for_chain chain_id with
    | Some plan when epoch >= plan.activation_epoch -> plans @ [Some plan]
    | Some _ | None -> plans)
  |> (fun plans ->
    match tx_network_activation_for_chain chain_id with
    | Some plan when epoch >= plan.activation_epoch -> plans @ [Some plan]
    | Some _ | None -> plans)
  |> (fun plans ->
    match scalar_work_activation_for_chain chain_id with
    | Some plan when epoch >= plan.activation_epoch -> plans @ [Some plan]
    | Some _ | None -> plans)
  |> (fun plans ->
    match source_plan chain_id with
    | Some plan when epoch >= plan.activation_epoch -> plans @ [Some plan]
    | Some _ | None -> plans)
  |> (fun plans ->
    match program_result_plan chain_id with
    | Some plan when epoch >= plan.activation_epoch -> plans @ [Some plan]
    | Some _ | None -> plans)
  |> (fun plans ->
    match seatless_activation_for_chain chain_id with
    | Some plan when epoch >= plan.activation_epoch -> plans @ [Some plan]
    | Some _ | None -> plans)
  |> List.map activation_id
  |> String.concat "|"

let selected origin chain_id name prior =
  match origin with
  | None -> prior chain_id
  | Some table -> table.lookup name

let make ~origin ~ready_config_hash ~chain_id ~root_at =
  let pick = selected origin chain_id in
  {
    chain_id;
    origin;
    changes = [];
    view = false;
    balance = None;
    stopped = None;
    ready_config_hash;
    circle_activation = pick "circle" circle_activation_for_chain;
    wasm_compute_activation = pick "wasm_compute" wasm_compute_activation_for_chain;
    validator_quorum_activation =
      pick "validator_quorum" validator_quorum_activation_for_chain;
    epoch_time_activation = pick "epoch_time" epoch_time_activation_for_chain;
    owner_migration_activation = pick "owner_migration" owner_migration_activation_for_chain;
    private_payload_activation = pick "private_payload" private_payload_activation_for_chain;
    set_fold_activation = pick "set_fold" set_fold_activation_for_chain;
    validator_ready_activation = pick "validator_ready" validator_ready_activation_for_chain;
    ready_ref_activation = pick "ready_ref" ready_ref_activation_for_chain;
    set_live_activation = pick "set_live" set_live_activation_for_chain;
    set_fold_cap_activation = pick "set_fold_cap" set_fold_cap_activation_for_chain;
    set_open_activation = pick "set_open" set_open_activation_for_chain;
    object_cost_activation = pick "object_cost" object_cost_activation_for_chain;
    account_pack_activation = pick "account_pack" account_pack_activation_for_chain;
    standard_activation = pick "standard" standard_activation_for_chain;
    set_plan_activation = pick "set_plan" set_plan_activation_for_chain;
    math_activation = pick "math" math_activation_for_chain;
    exit_activation = pick "exit" exit_activation_for_chain;
    ready_exec_activation = pick "ready_exec" ready_exec_activation_for_chain;
    program_source_activation = pick "program_source" program_source_activation_for_chain;
    root_at;
    verified = ref [];
  }

let create ~chain_id ~root_at =
  make ~origin:None ~ready_config_hash:None ~chain_id ~root_at

let create_ready ~ready_config_hash ~chain_id ~root_at =
  make ~origin:None ~ready_config_hash:(Some ready_config_hash) ~chain_id ~root_at

let circle_activation t = t.circle_activation
let wasm_compute_activation t = t.wasm_compute_activation
let validator_quorum_activation t = t.validator_quorum_activation
let epoch_time_activation t = t.epoch_time_activation
let owner_migration_activation t = t.owner_migration_activation
let private_payload_activation t = t.private_payload_activation
let set_fold_activation t = t.set_fold_activation
let validator_ready_activation t = t.validator_ready_activation
let ready_ref_activation t = t.ready_ref_activation
let set_live_activation t = t.set_live_activation
let set_fold_cap_activation t = t.set_fold_cap_activation
let set_open_activation t = t.set_open_activation
let object_cost_activation t = t.object_cost_activation
let account_pack_activation t = t.account_pack_activation
let standard_activation t = t.standard_activation
let set_plan_activation t = t.set_plan_activation
let math_activation t = t.math_activation
let exit_activation t = t.exit_activation
let ready_config_hash t = t.ready_config_hash
let result_epoch t = Option.bind t.origin (fun table -> table.result_epoch)

let verify_anchor root_at activation =
  match root_at activation.anchor_epoch with
  | Missing ->
    Error (Anchor_missing activation.anchor_epoch)
  | Unreadable reason ->
    Error
      (Anchor_unreadable {
         epoch = activation.anchor_epoch;
         reason;
       })
  | Root actual when String.equal actual activation.anchor_state_root ->
    Ok ()
  | Root actual ->
    Error
      (Anchor_mismatch {
         epoch = activation.anchor_epoch;
         expected = activation.anchor_state_root;
         actual;
       })

let activation_mode ~root_at activation ~epoch =
  match activation with
  | None -> Ok Prior
  | Some activation when epoch < activation.activation_epoch -> Ok Prior
  | Some activation ->
    Result.map (fun () -> Active) (verify_anchor root_at activation)

let mode t activation ~epoch =
  match activation with
  | None -> Ok Prior
  | Some plan when epoch < plan.activation_epoch -> Ok Prior
  | Some plan ->
    let key = plan.anchor_epoch, plan.anchor_state_root in
    if List.mem key !(t.verified) then Ok Active
    else match verify_anchor t.root_at plan with
    | Error fault -> Error fault
    | Ok () ->
      t.verified := key :: !(t.verified);
      Ok Active

let rule_mode t name prior ~epoch =
  mode t (selected t.origin t.chain_id name prior) ~epoch

let circle t ~epoch = mode t t.circle_activation ~epoch

let wasm_compute t ~epoch =
  match t.wasm_compute_activation with
  | Some activation -> mode t (Some activation) ~epoch
  | None -> Ok (if Option.is_some t.origin then Prior else Active)

let validator_quorum t ~epoch =
  match mode t (selected t.origin t.chain_id "stake" stake_activation_for_chain) ~epoch with
  | Error _ as error -> error
  | Ok _ ->
    match t.validator_quorum_activation with
    | Some activation -> mode t (Some activation) ~epoch
    | None ->
      if
        Octra_consensus.C_quorum_policy.active
          ~chain_id:t.chain_id
          ~epoch_id:(Int64.of_int epoch)
      then Ok Active
      else Ok Prior

let epoch_time t ~epoch =
  match t.epoch_time_activation with
  | Some activation -> mode t (Some activation) ~epoch
  | None when Option.is_some t.origin -> Ok Prior
  | None ->
    match
      Octra_consensus.C_epoch_time_policy.rule_for_epoch
        ~chain_id:t.chain_id
        ~epoch_id:(Int64.of_int epoch)
    with
    | Octra_consensus.Epoch_time.Uniform
    | Octra_consensus.Epoch_time.Ready -> Ok Active
    | Octra_consensus.Epoch_time.Historical -> Ok Prior

let owner_migration t ~epoch =
  match t.owner_migration_activation with
  | Some activation -> mode t (Some activation) ~epoch
  | None -> Ok Prior

let private_payload t ~epoch =
  match t.private_payload_activation with
  | Some activation -> mode t (Some activation) ~epoch
  | None -> Ok (if Option.is_some t.origin then Prior else Active)

let set_fold t ~epoch =
  match t.set_fold_activation with
  | Some activation -> mode t (Some activation) ~epoch
  | None -> Ok Prior

let validator_ready t ~epoch =
  mode t t.validator_ready_activation ~epoch

let ready_ref t ~epoch =
  mode t t.ready_ref_activation ~epoch

let set_live t ~epoch =
  mode t t.set_live_activation ~epoch

let set_fold_cap t ~epoch =
  mode t t.set_fold_cap_activation ~epoch

let set_open t ~epoch =
  mode t t.set_open_activation ~epoch

let standard t ~epoch =
  mode t t.standard_activation ~epoch

let set_plan t ~epoch =
  mode t t.set_plan_activation ~epoch

let math t ~epoch =
  mode t t.math_activation ~epoch

let exit t ~epoch = mode t t.exit_activation ~epoch

let ready_exec t ~epoch = mode t t.ready_exec_activation ~epoch

let program_source t ~epoch = mode t t.program_source_activation ~epoch

let tx_envelope t ~epoch =
  rule_mode t "tx_envelope" tx_envelope_activation_for_chain ~epoch

let tx_network t ~epoch =
  rule_mode t "tx_network" tx_network_activation_for_chain ~epoch

let fhe_work t ~epoch = rule_mode t "fhe_work" fhe_work_activation_for_chain ~epoch

let wasm_float t ~epoch = rule_mode t "wasm_float" wasm_float_activation_for_chain ~epoch

let circle_batch t ~epoch = rule_mode t "circle_batch" batch_activation_for_chain ~epoch

let proof_exec t ~epoch = rule_mode t "proof_exec" proof_activation_for_chain ~epoch

let vm_bytes t ~epoch = rule_mode t "vm_bytes" vm_bytes_activation_for_chain ~epoch

let scalar_work t ~epoch = rule_mode t "scalar_work" scalar_work_activation_for_chain ~epoch

let source_create t ~epoch = rule_mode t "source_create" source_plan ~epoch

let program_result t ~epoch = rule_mode t "program_result" program_result_plan ~epoch

let settle t ~epoch = rule_mode t "settle" settle_activation_for_chain ~epoch

let stake t ~epoch = rule_mode t "stake" stake_activation_for_chain ~epoch

let seatless t ~epoch = rule_mode t "seatless" seatless_activation_for_chain ~epoch

let seatless_at ~chain_id ~epoch =
  match seatless_activation_for_chain chain_id with
  | Some plan when epoch >= plan.activation_epoch -> Active
  | Some _ | None -> Prior

let program_records t ~epoch =
  rule_mode t "program_records" program_records_activation_for_chain ~epoch

let proof_key t ~epoch = rule_mode t "proof_key" proof_key_activation_for_chain ~epoch

let proof_key_at ~chain_id ~epoch =
  match proof_key_activation_for_chain chain_id with
  | Some plan when epoch >= plan.activation_epoch -> Active
  | Some _ | None -> Prior

let duty_marks t ~epoch = rule_mode t "duty_marks" duty_marks_activation_for_chain ~epoch

let duty_marks_at ~chain_id ~epoch =
  match duty_marks_activation_for_chain chain_id with
  | Some plan when epoch >= plan.activation_epoch -> Active
  | Some _ | None -> Prior

let program_records_at ~chain_id ~epoch =
  match program_records_activation_for_chain chain_id with
  | Some plan when epoch >= plan.activation_epoch -> Active
  | Some _ | None -> Prior

let program_inputs_at ~chain_id ~epoch =
  match Octra_consensus.C_quorum_policy.round_epoch ~chain_id with
  | Some height when Int64.of_int epoch >= height -> Active
  | Some _ | None -> Prior

let program_inputs t ~epoch =
  match t.origin with
  | Some table -> mode t (Some table.plan) ~epoch
  | None -> Ok (program_inputs_at ~chain_id:t.chain_id ~epoch)

let program_inputs_id = "registered_pvac:private_registry:kat_independent:emission_counter:program_65536:legacy_1048576"

let settle_at ~chain_id ~epoch =
  match settle_activation_for_chain chain_id with
  | Some plan when epoch >= plan.activation_epoch -> Active
  | Some _ | None -> Prior

let cipher_migration t ~epoch =
  rule_mode t "cipher_migration" cipher_activation_for_chain ~epoch

let cipher_migration_at ~chain_id ~epoch =
  match cipher_activation_for_chain chain_id with
  | Some plan when epoch >= plan.activation_epoch -> Active
  | Some _ | None -> Prior

let vm_bytes_at ~chain_id ~epoch =
  match vm_bytes_activation_for_chain chain_id with
  | Some plan when epoch >= plan.activation_epoch -> Active
  | Some _ | None -> Prior

let scalar_work_at ~chain_id ~epoch =
  match scalar_work_activation_for_chain chain_id with
  | Some plan when epoch >= plan.activation_epoch -> Active
  | Some _ | None -> Prior

let source_create_at ~chain_id ~epoch =
  match source_plan chain_id with
  | Some plan when epoch >= plan.activation_epoch -> Active
  | Some _ | None -> Prior

let program_result_at ~chain_id ~epoch =
  match program_result_plan chain_id with
  | Some plan when epoch >= plan.activation_epoch -> Active
  | Some _ | None -> Prior

let proof_exec_at ~chain_id ~epoch =
  match proof_activation_for_chain chain_id with
  | Some plan when epoch >= plan.activation_epoch -> Active
  | Some _ | None -> Prior

let wasm_float_at ~chain_id ~epoch =
  match wasm_float_activation_for_chain chain_id with
  | Some plan when epoch >= plan.activation_epoch -> Active
  | Some _ | None -> Prior

let fhe_work_at ~chain_id ~epoch =
  match fhe_work_activation_for_chain chain_id with
  | Some plan when epoch >= plan.activation_epoch -> Active
  | Some _ | None -> Prior

let tx_envelope_at ~chain_id ~epoch =
  match tx_envelope_activation_for_chain chain_id with
  | Some plan when Int64.compare epoch (Int64.of_int plan.activation_epoch) >= 0 -> Active
  | Some _ | None -> Prior

let program_overlap_epochs = 64

let program_overlap t ~epoch =
  Result.map (fun mode ->
    match mode, t.program_source_activation with
    | Active, Some plan -> epoch - plan.activation_epoch < program_overlap_epochs
    | _ -> false) (program_source t ~epoch)

let program_source_at ~chain_id ~epoch =
  match program_source_activation_for_chain chain_id with
  | Some activation when epoch >= activation.activation_epoch -> Active
  | Some _ | None -> Prior

let ready_exec_at ~chain_id ~epoch =
  match ready_exec_activation_for_chain chain_id with
  | Some activation when epoch >= activation.activation_epoch -> Active
  | Some _ | None -> Prior

let exit_at ~chain_id ~epoch =
  match exit_activation_for_chain chain_id with
  | Some activation when epoch >= activation.activation_epoch -> Active
  | Some _ | None -> Prior

let math_at ~chain_id ~epoch =
  match math_activation_for_chain chain_id with
  | Some activation when epoch >= activation.activation_epoch -> Active
  | Some _ | None -> Prior

let set_plan_at ~chain_id ~epoch =
  match set_plan_activation_for_chain chain_id with
  | Some activation when epoch >= activation.activation_epoch -> Active
  | Some _ | None -> Prior

let object_cost t ~epoch =
  mode t t.object_cost_activation ~epoch

let account_pack t ~epoch =
  mode t t.account_pack_activation ~epoch

let standard_at ~chain_id ~epoch =
  match standard_activation_for_chain chain_id with
  | Some activation when epoch >= activation.activation_epoch -> Active
  | Some _
  | None -> Prior

type check = {
  name : string;
  activation : activation option;
  evaluate : epoch:int -> (mode, fault) result;
}

type start = Awaiting of activation | Checked of mode

let check_specs = [
  "circle", circle_activation_for_chain, circle;
  "validator_quorum", validator_quorum_activation_for_chain, validator_quorum;
  "epoch_time", epoch_time_activation_for_chain, epoch_time;
  "owner_migration", owner_migration_activation_for_chain, owner_migration;
  "wasm_compute", wasm_compute_activation_for_chain, wasm_compute;
  "private_payload", private_payload_activation_for_chain, private_payload;
  "set_fold", set_fold_activation_for_chain, set_fold;
  "validator_ready", validator_ready_activation_for_chain, validator_ready;
  "ready_ref", ready_ref_activation_for_chain, ready_ref;
  "set_live", set_live_activation_for_chain, set_live;
  "set_fold_cap", set_fold_cap_activation_for_chain, set_fold_cap;
  "set_open", set_open_activation_for_chain, set_open;
  "object_cost", object_cost_activation_for_chain, object_cost;
  "account_pack", account_pack_activation_for_chain, account_pack;
  "standard", standard_activation_for_chain, standard;
  "set_plan", set_plan_activation_for_chain, set_plan;
  "math", math_activation_for_chain, math;
  "exit", exit_activation_for_chain, exit;
  "ready_exec", ready_exec_activation_for_chain, ready_exec;
  "program_source", program_source_activation_for_chain, program_source;
  "tx_envelope", tx_envelope_activation_for_chain, tx_envelope;
  "fhe_work", fhe_work_activation_for_chain, fhe_work;
  "wasm_float", wasm_float_activation_for_chain, wasm_float;
  "circle_batch", batch_activation_for_chain, circle_batch;
  "proof_exec", proof_activation_for_chain, proof_exec;
  "vm_bytes", vm_bytes_activation_for_chain, vm_bytes;
  "scalar_work", scalar_work_activation_for_chain, scalar_work;
  "source_create", source_plan, source_create;
  "program_result", program_result_plan, program_result;
  "cipher_migration", cipher_activation_for_chain, cipher_migration;
  "settle", settle_activation_for_chain, settle;
  "stake", stake_activation_for_chain, stake;
  "program_records", program_records_activation_for_chain, program_records;
  "duty_marks", duty_marks_activation_for_chain, duty_marks;
  "proof_key", proof_key_activation_for_chain, proof_key;
  "tx_network", tx_network_activation_for_chain, tx_network;
  "seatless", seatless_activation_for_chain, seatless;
]

let inventory plans =
  let rows = List.sort (fun (a, _) (b, _) -> String.compare a b) plans in
  let names = List.map (fun (name, _, _) -> name) check_specs in
  if List.map fst rows = List.sort String.compare names then Ok rows
  else Error "mainnet rule inventory differs"

let quorum_plan plan round_epoch =
  let quorum : Octra_consensus.C_quorum_policy.activation = {
    anchor_epoch = plan.anchor_epoch;
    anchor_state_root = plan.anchor_state_root;
    activation_epoch = plan.activation_epoch;
  } in
  try
    Ok (Octra_consensus.C_quorum_policy.of_plans ~chain_id:"octra-mainnet"
      ~count:(Some quorum) ~stake:(Some quorum) ~seatless:(Some quorum) ~round_epoch)
  with Invalid_argument reason -> Error reason

let continuation_plan plans ~round_epoch =
  let ( let* ) = Result.bind in
  let* rows = inventory plans in
  if List.exists (fun (_, plan) -> Option.is_none plan) rows then
    Error "mainnet rule plan missing"
  else match List.find_map snd rows with
  | None -> Error "mainnet rule plan missing"
  | Some plan ->
    if List.exists (fun (_, other) -> other <> Some plan) rows then
      Error "mainnet rule plans differ"
    else Result.map (fun _ -> plan) (quorum_plan plan round_epoch)

let mainnet_plan () =
  let chain_id = "octra-mainnet" in
  let plans = List.map (fun (name, plan, _) -> name, plan chain_id) check_specs in
  continuation_plan plans ~round_epoch:(Octra_consensus.C_quorum_policy.round_epoch ~chain_id)

let check_chain ~chain_id =
  if String.equal chain_id "octra-mainnet" then Result.map (fun _ -> ()) (mainnet_plan ())
  else
    let plans = base_plans chain_id @ [
      set_plan_activation_for_chain chain_id;
      math_activation_for_chain chain_id;
      exit_activation_for_chain chain_id;
      ready_exec_activation_for_chain chain_id;
      program_source_activation_for_chain chain_id;
      tx_envelope_activation_for_chain chain_id;
    ] in
    if List.for_all Option.is_some plans then Ok () else Error "unsupported_chain"

let live_chain ~chain_id = Result.is_ok (check_chain ~chain_id)

let startup_checks t = List.map (fun (name, plan, evaluate) ->
  {name; activation = selected t.origin t.chain_id name plan; evaluate = evaluate t}) check_specs

let check_start check ~epoch = match check.activation with
  | Some activation when epoch <= activation.anchor_epoch -> Ok (Awaiting activation)
  | activation ->
    let at = Option.fold ~none:0 ~some:(fun plan -> plan.activation_epoch) activation in
    Result.map (fun mode -> Checked mode) (check.evaluate ~epoch:at)

let root_after_floor ~chain_id ~floor_epoch ~epoch =
  if String.equal chain_id devnet_chain_id
     && epoch = devnet_circle_activation.anchor_epoch
     && floor_epoch >= devnet_circle_activation.activation_epoch then
    Some devnet_circle_activation.anchor_state_root
  else List.find_map (fun (name, plan, _) ->
    match if name = "circle" then None else plan chain_id with
    | Some activation when epoch = activation.anchor_epoch
        && floor_epoch >= activation.anchor_epoch -> Some activation.anchor_state_root
    | Some _ | None -> None) check_specs

let fault_message = function
  | Program_stamp_differs -> "Program compiler stamp differs"
  | Anchor_missing epoch ->
    Printf.sprintf "rule anchor missing epoch = %d" epoch
  | Anchor_mismatch { epoch; expected; actual } ->
    Printf.sprintf
      "rule anchor mismatch epoch = %d expected = %s actual = %s"
      epoch
      expected
      actual
  | Anchor_unreadable { epoch; reason } ->
    Printf.sprintf
      "rule anchor unreadable epoch = %d reason = %s"
      epoch
      reason

module Plans = Map.Make (String)

let vm_floor = 1_000_000
let pvac_capacity = 20_000_000

let valid_output n = n >= 0L && n < 0x4000000000000000L

let program_directory addresses =
  let module W = Octra_net.Oce1 in
  Octra_net.Hash_domain.hash_encoded_hex "octra:opening_program_addresses" (fun buf -> W.put_list W.put_string buf addresses)

let table_digest = Octra_net.Hash_domain.hash_hex "octra:continuation_rules"

let marks_terms plan lookup bonded domain ledger =
  if lookup "vm_bytes" <> Some plan then Error "paid marks require retained validator sets"
  else if not (bonded && Option.is_some domain && Option.is_some ledger)
  then Error "paid marks require scoped bonds and an opening ledger" else Ok ()

let terms_limit = 1024

let circle_write_names = ["circle_asset_put"; "circle_asset_put_encrypted"; "circle_balance_cell_put"; "circle_hfhe_policy_put";
  "circle_ingress_commit"; "circle_key_erase"; "circle_key_extend"; "circle_key_grant"; "circle_key_policy_put";
  "circle_key_revoke"; "circle_outbox_open"; "circle_register_cell_put"; "circle_relay_cancel"; "circle_relay_claim";
  "circle_sealed_slot_put"; "circle_slot_policy_put"; "circle_state_descriptor_put"; "circle_transport_policy_put"]

let open_table ?source_names ?tx_domain ?(bonded_entry = false) ?(paid_marks = false) ?(founder_entry = false) ?(bond_release = After_election) ?(unearned_burn = false) ?slot_stamp ?(circle_calls = false) ?(circle_writes = []) ?circle_hosts ?circle_images ?(shared_calls = false) ?(program_calls = false) ?(program_factory = false) ?(archived_calls = false) ?(program_bytes = false) ?(program_xcalls = false) ?stored_programs ?private_work ?fee_rows ?set_terms ?opening ?(circle_code = false) ?(public_debit = false) ?first_output ?(wallet_outputs = false) ?(wallet_entry = false) ?deploy_capacity ?result_epoch
    ~chain_id ~table_hash ~root_at plans ~round_epoch =
  let ( let* ) = Result.bind in
  let* () = if chain_id = "octra-mainnet" then Ok () else Error "rule table network differs" in
  let* rows = inventory plans in
  let plans = Plans.of_seq (List.to_seq rows) in
  let lookup name = Plans.find name plans in
  let* plan = Option.to_result ~none:"mainnet rule plan missing" (lookup "validator_quorum") in
  let* quorum = quorum_plan plan round_epoch in
  let* () = match stored_programs with
    | Some (rows, _) when not program_calls || rows <> List.sort_uniq String.compare rows -> Error "stored program assignment differs"
    | _ -> Ok () in
  let* () = if program_xcalls && (not program_calls || slot_stamp = None || tx_domain = None || lookup "tx_envelope" <> Some plan)
    then Error "Program call sites require a scoped and stamped table" else Ok () in
  let* () = if program_bytes && (slot_stamp = None || lookup "scalar_work" <> Some plan)
    then Error "program bytes require a metered VM stamp" else Ok () in
  let* () = if Option.is_some circle_hosts && Option.is_none circle_images then Error "Circle host names require an image proof" else Ok () in
  let* () = match circle_images with
    | Some (pin, _) when not (circle_calls && circle_code && Option.is_some slot_stamp
        && String.length pin = 64 && String.for_all (function '0'..'9' | 'a'..'f' -> true | _ -> false) pin) ->
      Error "Circle images require assigned calls, code and stamp"
    | _ -> Ok () in
  let* () = if archived_calls && (stored_programs = None || slot_stamp = None || lookup "scalar_work" <> Some plan)
    then Error "archived calls require stored images and a metered VM stamp" else Ok () in
  let* () = match result_epoch with
    | Some at when at < 0 || at > plan.activation_epoch -> Error "private result epoch outside opening"
    | _ -> Ok () in
  let* () = if Int64.of_int plan.activation_epoch < Int64.of_int32 Int32.max_int then Ok ()
    else Error "rule table exceeds epoch index" in
  let required = ["stake"; "seatless"; "standard"; "math"; "proof_key"; "cipher_migration"] in
  let* () = if List.for_all (fun name -> lookup name = Some plan) required then Ok ()
    else Error "required mainnet rules differ" in
  let* () = match lookup "tx_network", tx_domain with
    | None, None -> Ok ()
    | Some _, Some domain when domain <> "" && String.for_all (function
      | 'a'..'z' | 'A'..'Z' | '0'..'9' | '.' | '-' | '_' -> true | _ -> false) domain -> Ok ()
    | _ -> Error "transaction network rule differs" in
  let* () = if paid_marks then marks_terms plan lookup bonded_entry tx_domain opening else Ok () in
  let* () = if founder_entry && not (bonded_entry && Option.is_some tx_domain && Option.is_some opening)
    then Error "founder entry requires scoped bonds and an opening ledger" else Ok () in
  let* () = match bond_release with
    | After_election -> Ok ()
    | Roster_only | Public_at _ | Stepped_at _ | Paced_at _ when not founder_entry -> Error "bond release requires founder entry"
    | Public_at height | Stepped_at height | Paced_at height when height <= Int64.of_int plan.activation_epoch || height > Int64.of_int32 Int32.max_int ->
      Error "bond release height outside opening"
    | Roster_only | Public_at _ | Stepped_at _ | Paced_at _ -> Ok () in
  let quorum = match bond_release with
    | Stepped_at height | Paced_at height -> Octra_consensus.C_quorum_policy.with_bond_step quorum height
    | _ -> quorum in
  let* () = if unearned_burn && not (bonded_entry && Option.is_some tx_domain && Option.is_some opening)
    then Error "unearned burn requires scoped bonds and an opening ledger" else Ok () in
  let* () = if bonded_entry && not (List.for_all (fun name -> lookup name = Some plan)
    ["set_fold"; "set_live"; "set_open"; "set_fold_cap"; "validator_ready"; "ready_ref";
     "ready_exec"; "duty_marks"; "set_plan"; "exit"; "epoch_time"])
    then Error "bonded entry requires membership, exit and timed duty rules" else Ok () in
  let* () = if List.for_all (function _, None -> true | _, Some other -> other = plan) rows
    then Ok () else Error "mainnet rule plans differ" in
  let* () = match deploy_capacity with
    | None -> Ok ()
    | Some n when n >= vm_floor && Int64.of_int n <= Int64.of_int32 Int32.max_int
        && List.for_all (fun name -> lookup name = Some plan)
          ["program_source"; "scalar_work"; "proof_exec"; "program_result"] -> Ok ()
    | Some _ -> Error "program deployment capacity differs" in
  let* () = if program_factory && (not program_calls || stored_programs = None || lookup "program_result" <> Some plan)
    then Error "program factories require stored calls and results" else Ok () in
  let* () = if circle_calls && lookup "circle" = None then Error "circle calls require circle execution" else Ok () in
  let* () = if circle_calls && lookup "vm_bytes" <> Some plan then Error "circle calls require vm_bytes at opening" else Ok () in
  let* () = if circle_writes = [] then Ok ()
    else if circle_writes <> List.filter (fun name -> List.mem name circle_writes) circle_write_names
    then Error "Circle write names differ"
    else if Option.is_none tx_domain || Option.is_none fee_rows || not (List.for_all (fun name -> lookup name = Some plan)
      ["circle"; "tx_envelope"; "proof_exec"; "epoch_time"]) then Error "Circle writes require scoped and priced execution"
    else Ok () in
  let* () = if program_calls && not (List.for_all (fun name -> lookup name = Some plan)
    ["program_source"; "tx_envelope"; "vm_bytes"; "proof_exec"; "scalar_work"])
    then Error "program calls require checked execution and metering" else Ok () in
  let* () = match private_work with
    | Some n when n <= 0 || n > pvac_capacity || lookup "private_payload" <> Some plan ->
      Error "private verification work differs"
    | _ -> Ok () in
  let hex n s = String.length s = n && String.for_all (function '0'..'9' | 'a'..'f' -> true | _ -> false) s in
  let* () = match opening with
    | Some row when not (hex 128 row.ledger && hex 64 row.money && hex 64 row.amounts && lookup "epoch_time" = Some plan) ->
      Error "opening ledger assignment differs"
    | _ -> Ok () in
  let* () = match set_terms with
    | Some _ when not bonded_entry -> Error "set terms require bonded entry"
    | Some raw when String.length raw > terms_limit -> Error "set terms exceed limit"
    | _ -> Ok () in
  let* () = match fee_rows with
    | Some rows when String.length rows > 8192 || lookup "epoch_time" <> Some plan || Option.is_none private_work ->
      Error "verification prices require timed work"
    | _ -> Ok () in
  let* () = if shared_calls && not (circle_calls && List.for_all (fun name -> lookup name = Some plan)
    ["circle_batch"; "proof_exec"; "wasm_compute"]) then Error "shared calls require ordered execution" else Ok () in
  let* () = if public_debit && lookup "private_payload" <> Some plan then Error "public debit requires checked fields" else Ok () in
  let* () = match first_output with
    | Some n when not (valid_output n) -> Error "opening output number is invalid"
    | Some _ when lookup "private_payload" <> Some plan || lookup "epoch_time" <> Some plan ->
      Error "opening outputs require checked fields and timed rewards"
    | _ -> Ok () in
  let* () = if wallet_outputs && (Option.is_none first_output || Option.is_none result_epoch)
    then Error "wallet outputs require an opening and result schedule" else Ok () in
  let* () = if wallet_entry && not (List.for_all (fun name -> lookup name = Some plan)
    ["private_payload"; "epoch_time"]) then Error "wallet entry requires checked payments" else Ok () in
  let* () = if circle_code && not (List.for_all (fun name -> lookup name = Some plan)
    ["circle"; "wasm_compute"; "scalar_work"]) then Error "circle code requires execution and work rules" else Ok () in
  let* () = if lookup "proof_exec" = None || lookup "circle" <> None && lookup "wasm_compute" <> None
    then Ok () else Error "nested circle execution requires circle and wasm compute" in
  let* () = source_order ~source:(lookup "source_create") ~program:(lookup "program_source")
    ~records:(lookup "program_records") ~scalar:(lookup "scalar_work") ~proof:(lookup "proof_exec")
    ~fhe:(lookup "fhe_work") ~bytes:(lookup "vm_bytes") ~points:(lookup "standard") in
  let* () = program_result_order ~result:(lookup "program_result") ~program:(lookup "program_source")
    ~envelope:(lookup "tx_envelope") ~bytes:(lookup "vm_bytes") in
  let* () = match slot_stamp with
    | None -> Ok ()
    | Some stamp ->
      if String.length stamp = 64 && String.for_all (function
        | '0'..'9' | 'a'..'f' -> true | _ -> false) stamp &&
        List.for_all (fun name -> lookup name = Some plan)
          ["program_source"; "proof_exec"; "fhe_work"; "program_records"; "scalar_work"]
      then Ok () else Error "invalid Program compiler assignment" in
  let encode_terms ~capacity marks prices terms = Octra_net.Oce1.encode (fun buf ->
    let module W = Octra_net.Oce1 in
    W.put_string buf chain_id;
    W.put_u64 buf (Int64.of_int plan.anchor_epoch);
    W.put_string buf plan.anchor_state_root;
    W.put_u64 buf (Int64.of_int plan.activation_epoch);
    W.put_option W.put_u64 buf round_epoch;
    W.put_list (fun buf (name, value) ->
      W.put_string buf name;
      W.put_bool buf (Option.is_some value)) buf rows;
    Option.iter (fun labels -> W.put_string buf "source_names"; W.put_string buf (Opening_labels.encode labels)) source_names;
    Option.iter (fun stamp ->
      W.put_string buf "program_slots";
      W.put_string buf stamp) slot_stamp;
    if circle_calls then W.put_string buf "circle_calls";
    if circle_code then W.put_string buf "circle_code";
    if circle_writes <> [] then (W.put_string buf "circle_writes"; W.put_list W.put_string buf circle_writes);
    Option.iter (fun names -> W.put_string buf "circle_hosts"; W.put_string buf (Circle_host_names.encode names)) circle_hosts;
    Option.iter (fun (pin, _) -> W.put_string buf "circle_images"; W.put_string buf pin) circle_images;
    if public_debit then W.put_string buf "public_debit";
    Option.iter (fun n -> W.put_string buf "first_output"; W.put_u64 buf n) first_output;
    if wallet_outputs then W.put_string buf "wallet_outputs";
    if wallet_entry then W.put_string buf "wallet_entry";
    Option.iter (fun n -> W.put_string buf "deploy_capacity"; W.put_u64 buf (Int64.of_int n)) capacity;
    Option.iter (fun at -> W.put_string buf "private_result_epoch"; W.put_u64 buf (Int64.of_int at)) result_epoch;
    if shared_calls then W.put_string buf "shared_calls";
    if program_calls then W.put_string buf "program_calls";
    Option.iter (fun (rows, _) -> W.put_string buf "stored_programs"; W.put_string buf (program_directory rows)) stored_programs;
    if program_factory then W.put_string buf "program_factory";
    if archived_calls then W.put_string buf "archived_calls";
    if program_bytes then W.put_string buf "program_bytes";
    if program_xcalls then W.put_string buf "program_xcalls";
    Option.iter (fun n -> W.put_string buf "private_work"; W.put_u64 buf (Int64.of_int n)) private_work;
    Option.iter (fun raw -> W.put_string buf "verification_prices"; W.put_string buf raw) prices;
    if bonded_entry then W.put_string buf "bonded_entry";
    Option.iter (fun raw -> W.put_string buf "set_terms"; W.put_string buf raw) terms;
    if marks then W.put_string buf "paid_marks";
    if founder_entry then W.put_string buf "founder_entry";
    (match bond_release with
    | After_election -> ()
    | Roster_only -> W.put_string buf "roster_bonds"
    | Public_at height -> W.put_string buf "public_bonds"; W.put_u64 buf height
    | Stepped_at height -> W.put_string buf "public_bond_step"; W.put_u64 buf height
    | Paced_at height -> W.put_string buf "paced_bonds"; W.put_u64 buf height);
    if unearned_burn then W.put_string buf "unearned_burn";
    Option.iter (fun domain -> W.put_string buf "tx_domain"; W.put_string buf domain) tx_domain;
    Option.iter (fun row -> W.put_string buf "opening_ledger"; W.put_string buf row.ledger;
      W.put_string buf row.money; W.put_string buf row.amounts) opening) in
  let digest = table_digest (encode_terms ~capacity:deploy_capacity paid_marks fee_rows set_terms) in
  let* () = if digest = table_hash then Ok () else Error "rule table hash differs" in
  let* () = Result.map_error fault_message (verify_anchor root_at plan) in
  let stored_programs = Option.map snd stored_programs in
  let program_factory = if program_factory then Some ("child:" ^ digest) else None in
  Ok (make ~origin:(Some {plan; digest; lookup; tx_domain; slot_stamp; circle_calls; circle_writes; shared_calls; bonded_entry; paid_marks;
    source_names; circle_hosts; circle_images = Option.map snd circle_images; encode_terms; founder_entry; bond_release; unearned_burn; program_calls; program_factory; archived_calls; program_bytes; program_xcalls; stored_programs; private_work; fee_rows; set_terms; opening; circle_code; public_debit; first_output; wallet_outputs; wallet_entry; deploy_capacity; result_epoch; quorum}) ~ready_config_hash:None ~chain_id ~root_at)

let unearned_burn t = Option.fold ~none:false ~some:(fun table -> table.unearned_burn) t.origin
let founder_entry t = Option.fold ~none:false ~some:(fun table -> table.founder_entry) t.origin
let planned_bonds t = match t.origin with
  | Some {bond_release = Roster_only | Paced_at _; _} -> true
  | _ -> false
let roster_bonds t ~epoch = match t.origin with
  | Some {bond_release = Roster_only; _} -> true
  | Some {bond_release = Public_at height | Stepped_at height | Paced_at height; _} -> epoch < height
  | _ -> false
let paced_bonds t ~epoch = match t.origin with
  | Some {bond_release = Paced_at height; _} -> epoch >= height
  | _ -> false

let bonded_plan t = Option.bind t.origin (fun table -> if table.bonded_entry then Some table.plan else None)

let bonded_entry t ~epoch = mode t (bonded_plan t) ~epoch

let restore_ready t ~chain_id ~ready_config_hash ~root_at =
  match t.origin with
  | None -> Error "mainnet rule table missing"
  | Some _ when t.chain_id <> chain_id -> Error "startup rule network differs"
  | Some _ when t.ready_config_hash <> Some ready_config_hash -> Error "startup ready configuration differs"
  | Some table ->
    let at = table.plan.anchor_epoch in
    let observed = root_at at in
    let root_at epoch = if epoch = at then observed else Missing in
    Result.map (fun () -> {t with root_at; verified = ref []})
      (Result.map_error fault_message (verify_anchor root_at table.plan))

let program_slots t ~epoch ~stamp =
  match t.origin with
  | Some {slot_stamp = Some expected; plan; _} when epoch >= plan.activation_epoch ->
    if expected = stamp then mode t (Some plan) ~epoch else Error Program_stamp_differs
  | _ -> Ok Prior

let circle_calls t ~epoch =
  match t.origin with
  | Some {circle_calls = true; plan; _} -> mode t (Some plan) ~epoch
  | _ -> Ok Prior

let circle_update t ~epoch =
  let ( let* ) = Result.bind in
  let* calls = circle_calls t ~epoch in
  let* proof = proof_exec t ~epoch in
  let* batch = circle_batch t ~epoch in
  Ok (calls = Active && proof = Active && batch = Active)

let circle_host_names t ~epoch = match t.origin with
  | Some {circle_hosts = Some names; plan; _} ->
    Result.map (function Active -> Some names | Prior -> None) (mode t (Some plan) ~epoch)
  | _ -> Ok None

let public_debit t ~epoch =
  match t.origin, t.balance with
  | Some {public_debit = true; plan; _}, Some {decrypt = true; _} -> mode t (Some plan) ~epoch
  | _ -> Ok Prior

let wallet_entry t ~epoch =
  match t.origin, t.balance with
  | Some {wallet_entry = true; plan; _}, Some {encrypt = true; _} -> mode t (Some plan) ~epoch
  | _ -> Ok Prior

let circle_code t ~epoch =
  match t.origin with
  | Some {circle_code = true; plan; _} -> mode t (Some plan) ~epoch
  | _ -> Ok Prior

let source_names t = Option.bind t.origin (fun table -> table.source_names)

let table_for_height t epoch =
  if epoch < 0 || Int64.of_int epoch > Int64.of_int32 Int32.max_int then None
  else match List.find_opt (fun (start, _) -> epoch >= start) t.changes with
    | Some (_, table) -> Some table
    | _ -> t.origin

let circle_write t name ~epoch = match table_for_height t epoch with
  | Some table when List.mem name table.circle_writes -> mode t (Some table.plan) ~epoch
  | _ -> Ok Prior

let stored_table t ~epoch =
  if epoch < 0 || Int64.of_int epoch > Int64.of_int32 Int32.max_int then Error "stored table epoch out of range"
  else match t.changes with
    | [] -> Ok t
    | _ -> Ok {t with origin = table_for_height t epoch; changes = []; view = true}

let table_view t = t.view

let last_table t = match t.changes with
  | row :: _ -> Some row
  | [] -> Option.map (fun table -> table.plan.activation_epoch, table) t.origin

let assign_table t ~chain_id ~domain ~packet ~prior ~next ~height ~check edit =
  let ( let* ) = Result.bind in
  match last_table t, t.stopped with
  | _ when t.view -> Error "table view cannot take a table change"
  | Some (previous, table), Some stop when t.chain_id = chain_id && table.tx_domain = Some domain
    && stop.previous = Octra_net.Hash_domain.hash "octra:stopped_ledger" packet
    && prior = table.digest && next <> prior
    && height > previous && Int64.of_int height <= Int64.of_int32 Int32.max_int ->
    let* successor = match edit with
      | `Paid_marks ->
        let* () = marks_terms table.plan table.lookup table.bonded_entry table.tx_domain table.opening in
        Ok {table with paid_marks = true; digest = next}
      | `Table graph -> Option.to_result ~none:"next table missing" graph.origin in
    let expected = table.encode_terms ~capacity:successor.deploy_capacity successor.paid_marks successor.fee_rows successor.set_terms in
    if successor.digest <> next || table_digest expected <> next
      || Option.is_some table.deploy_capacity && table.deploy_capacity <> successor.deploy_capacity
      || table.paid_marks && not successor.paid_marks || Option.is_some table.fee_rows && Option.is_none successor.fee_rows
      || Option.is_some table.set_terms && Option.is_none successor.set_terms
    then Error "next table differs from the permitted changes" else
    let successor = {successor with program_factory = table.program_factory} in
    let* () = check {t with origin = Some successor; changes = []} in
    Ok {t with changes = (height, successor) :: t.changes}
  | _ -> Error "table change pins differ"

let schedule_marks t ~chain_id ~domain ~packet ~prior ~next ~height =
  assign_table t ~chain_id ~domain ~packet ~prior ~next ~height ~check:(fun _ -> Ok ()) `Paid_marks

let marked_bytes t = match last_table t with
  | None -> Error "opening table missing"
  | Some (_, table) -> Ok (table.encode_terms ~capacity:table.deploy_capacity true table.fee_rows table.set_terms)

let paid_marks = function
  | Some (graph, at) when at >= 0L && at <= Int64.of_int32 Int32.max_int ->
    let epoch = Int64.to_int at in
    Option.fold ~none:false ~some:(fun table ->
      table.paid_marks && mode graph (Some table.plan) ~epoch = Ok Active) (table_for_height graph epoch)
  | _ -> false

let has_table t = Option.is_some t.origin
let table_started t ~epoch = Option.fold ~none:false ~some:(fun table -> epoch >= Int64.of_int table.plan.activation_epoch) t.origin
let table_hash t = Option.map (fun table -> table.digest) t.origin
let table_changes t = List.rev_map (fun (at, table) -> at, table.digest) t.changes
let table_hash_at t ~epoch = Option.map (fun table -> table.digest) (table_for_height t epoch)
let signing_plan t = Option.bind t.origin (fun table ->
  Option.map (fun domain -> table.plan, domain) table.tx_domain)
let table_quorum t = Option.map (fun table -> table.quorum) t.origin

let proposal_clock rules ~chain_id =
  let module P = Octra_consensus.C_epoch_time_policy in
  match rules with
  | Some t when t.chain_id <> chain_id -> Error "proposal clock network differs"
  | Some t when has_table t ->
    let plan = t.epoch_time_activation in
    let epoch = Option.fold ~none:0 ~some:(fun a -> a.activation_epoch) plan in
    Result.map (fun _ ->
      let activation = Option.map (fun (a : activation) -> P.{anchor_epoch = a.anchor_epoch;
        anchor_state_root = a.anchor_state_root; activation_epoch = a.activation_epoch}) plan in
      P.select ~chain_id ~activation) (Result.map_error fault_message (mode t plan ~epoch))
  | _ -> Ok (P.rule_for_epoch ~chain_id)

let table_at ?rules ~chain_id epoch =
  match rules with
  | Some graph when graph.chain_id <> chain_id -> Error "transaction rule network differs"
  | Some graph when has_table graph ->
    if epoch < 0L || epoch > Int64.of_int32 Int32.max_int then Error "transaction rule epoch out of range"
    else Ok (Some graph)
  | _ -> Ok None

let deploy_capacity ?rules ~chain_id epoch =
  Result.bind (table_at ?rules ~chain_id (Int64.of_int epoch)) (function
    | None -> Ok None
    | Some graph ->
      match table_for_height graph epoch with
      | Some {plan; deploy_capacity = Some n; _} ->
        Result.map (function Prior -> None | Active -> Some n)
          (Result.map_error fault_message (mode graph (Some plan) ~epoch))
      | _ -> Ok None)

let shared_calls t ~epoch =
  match t.origin with
  | Some {shared_calls = true; plan; _} -> mode t (Some plan) ~epoch
  | _ -> Ok Prior

let program_calls t ~epoch =
  match t.origin with
  | Some {program_calls = true; plan; _} -> mode t (Some plan) ~epoch
  | _ -> Ok Prior

let factory_key t ~epoch =
  match t.origin with
  | Some {program_factory = Some key; plan; _} ->
    Result.map (function Active -> Some key | Prior -> None) (mode t (Some plan) ~epoch)
  | _ -> Ok None

let stored_program t ~epoch address =
  match t.origin with
  | Some {stored_programs = Some find; plan; _} when Option.is_some (find address) -> mode t (Some plan) ~epoch
  | _ -> Ok Prior

let stored_image t ~epoch ~address ~mode:kind bytes =
  match table_for_height t epoch with
  | Some {stored_programs = Some find; plan; _} ->
    Result.map (function Prior -> false | Active ->
      Option.fold ~none:false ~some:(fun test -> test ~mode:kind bytes) (find address)) (mode t (Some plan) ~epoch)
  | _ -> Ok false

let program_xcalls t ~epoch =
  match table_for_height t epoch with
  | Some {program_xcalls = true; plan; _} -> mode t (Some plan) ~epoch
  | _ -> Ok Prior

let program_bytes t ~epoch =
  match table_for_height t epoch with
  | Some {program_bytes = true; plan; _} -> mode t (Some plan) ~epoch
  | _ -> Ok Prior

let circle_reader t ~epoch =
  match table_for_height t epoch with
  | Some {circle_images = Some matches; plan; _} ->
    Result.map (function Prior -> None | Active -> Some matches) (mode t (Some plan) ~epoch)
  | _ -> Ok None

let archived_reader t ~epoch =
  match table_for_height t epoch with
  | Some {archived_calls = true; stored_programs = Some find; plan; _} ->
    Result.map (function Prior -> None | Active -> Some (fun ~address ~mode encoded ->
      Option.fold ~none:false ~some:(fun test -> test ~mode encoded) (find address))) (mode t (Some plan) ~epoch)
  | _ -> Ok None

let private_work ?rules ~chain_id epoch =
  Result.bind (table_at ?rules ~chain_id epoch) (function
    | Some ({origin = Some {plan; private_work = Some n; _}; _} as graph) ->
      Result.map (function Prior -> None | Active -> Some n)
        (Result.map_error fault_message (mode graph (Some plan) ~epoch:(Int64.to_int epoch)))
    | _ -> Ok None)

let calls_at ?rules ~chain_id epoch =
  Result.bind (table_at ?rules ~chain_id epoch) (function
    | Some graph -> Result.map_error fault_message (shared_calls graph ~epoch:(Int64.to_int epoch))
    | None -> Ok Prior)

let receipt_terms ?rules ~chain_id epoch =
  Result.bind (calls_at ?rules ~chain_id epoch) (fun calls ->
    Result.map (fun work -> calls, work) (private_work ?rules ~chain_id epoch))

let host_names_at ?rules ~chain_id epoch =
  Result.bind (table_at ?rules ~chain_id epoch) (function
    | Some graph -> Result.map_error fault_message (circle_host_names graph ~epoch:(Int64.to_int epoch))
    | None -> Ok None)

let ready_modes rules ~chain_id at =
  let ( let* ) = Result.bind in
  let* table = table_at ?rules ~chain_id at in
  match table with
  | None when at < 0L || at > Int64.of_int max_int -> Ok (Prior, Prior)
  | None ->
    let epoch = Int64.to_int at in
    Ok (ready_exec_at ~chain_id ~epoch, duty_marks_at ~chain_id ~epoch)
  | Some graph ->
    let epoch = Int64.to_int at in
    let read rule = Result.map_error fault_message (rule graph ~epoch) in
    let* ready = read ready_exec in
    let* marks = read duty_marks in
    Ok (ready, marks)

let call_result rules ~chain_id ~epoch =
  Result.bind (table_at ?rules ~chain_id (Int64.of_int epoch)) (function
    | None -> Ok (program_result_at ~chain_id ~epoch)
    | Some graph -> Result.map_error fault_message (program_result graph ~epoch))

let quorum_at ?rules ~chain_id epoch =
  Result.map (fun graph -> Option.bind graph table_quorum) (table_at ?rules ~chain_id epoch)

let opening_prices t = Option.bind t.origin (fun table -> Option.map (fun raw -> table.plan, raw) table.fee_rows)
let prices_at t ~epoch = Option.bind (table_for_height t epoch) (fun table -> table.fee_rows)
let set_terms t = Option.bind t.origin (fun table -> table.set_terms)
let set_terms_at t ~epoch = Option.bind (table_for_height t epoch) (fun table -> table.set_terms)
let balance_record t = Option.map (fun grant -> grant.record_hash) t.balance
let opening_profile t = Option.bind t.balance (fun grant -> grant.profile)
let output_origin t = Option.bind t.balance (fun grant -> grant.outputs)
let opening_ledger t = Option.bind t.balance (fun grant -> grant.imported)

let stopped_parent t = t.stopped

let successor_height s = Int64.succ (Int64.of_int s.head.epoch_id)

let first_parent rules ~epoch =
  Option.bind rules (fun t -> Option.bind t.stopped (fun s ->
    if epoch = successor_height s then Some s else None))

let bind_stopped ?files t ~head:bytes ~sha256 ~voters =
  let ( let* ) = Result.bind in
  let* head, _ = Option.to_result ~none:"opening ledger missing" (opening_ledger t) in
  let hex n s = String.length s = n && String.for_all (function '0'..'9' | 'a'..'f' -> true | _ -> false) s in
  if t.stopped <> None || not (hex 64 sha256) || String.length bytes > Head_manifest.max_record_bytes
    || Option.map (fun grant -> grant.head_hash) t.balance <> Some Digestif.SHA256.(to_hex (digest_string bytes))
  then Error "opening predecessor differs"
  else if head.quorum_cert_hash <> None || not (hex 128 head.state_root)
    || not (Option.fold ~none:false ~some:(hex 128) head.irmin_commit)
    || head.txlog_seg = None || head.txlog_off = None || head.epochlog_off = None
  then Error "opening requires a stopped ledger with journal positions" else
  let* voters = Octra_consensus.C_types.validate_validator_set_shape voters |> Result.map_error Octra_consensus.C_types.set_error_message in
  let previous = Octra_net.Hash_domain.hash "octra:stopped_ledger" sha256 in
  Ok {t with stopped = Some {head; bytes; voters; previous; files}}

let wallet_outputs t ~epoch = match t.origin with
  | Some table when table.wallet_outputs && epoch >= table.plan.activation_epoch -> output_origin t
  | _ -> None

let balance_profile t = Option.bind t.balance (fun grant ->
  if grant.encrypt || grant.decrypt || grant.renew then Some grant.money_profile_hash else None)

let balance_mode t ~epoch op =
  let permitted = match t.origin, t.balance with
    | Some table, Some grant when epoch >= table.plan.activation_epoch ->
      (match op with `Encrypt -> grant.encrypt | `Decrypt -> grant.decrypt | `Renew -> grant.renew)
    | _ -> false in
  if permitted then Active else Prior

let bind_balance ?profile ?head ?(renew = false) t ~continuation_hash ~old_head_hash ~ready_config_hash ~money_profile_hash ~encrypt ~decrypt =
  let ( let* ) = Result.bind in
  let* table = Option.to_result ~none:"balance permission requires a rule table" t.origin in
  let hash value = String.length value = 64 && String.for_all (function
    | '0'..'9' | 'a'..'f' -> true | _ -> false) value in
  if Option.is_some t.ready_config_hash then Error "balance continuation already assigned"
  else if table.public_debit && not decrypt then Error "public debit requires withdrawals"
  else if table.wallet_outputs && not (encrypt && decrypt) then Error "wallet outputs require private payments"
  else if table.wallet_entry && not encrypt then Error "wallet entry requires deposits"
  else if not (List.for_all hash [continuation_hash; old_head_hash; ready_config_hash; money_profile_hash])
  then Error "invalid balance continuation identity"
  else if Option.fold ~none:false ~some:(fun raw -> String.length raw > 1048576
    || Digestif.SHA256.(to_hex (digest_string raw)) <> money_profile_hash) profile
  then Error "opening profile digest differs"
  else
    let digest = Octra_net.Hash_domain.hash_encoded_hex "octra:balance_continuation" (fun buf ->
      let module W = Octra_net.Oce1 in
      W.put_string buf t.chain_id;
      W.put_u64 buf (Int64.of_int table.plan.anchor_epoch);
      W.put_string buf old_head_hash;
      W.put_string buf table.plan.anchor_state_root;
      W.put_u64 buf (Int64.of_int table.plan.activation_epoch);
      W.put_string buf table.digest;
      W.put_string buf ready_config_hash;
      W.put_string buf money_profile_hash;
      W.put_bool buf encrypt;
      W.put_bool buf decrypt) in
    let digest = if renew then Octra_net.Hash_domain.hash_hex "octra:wallet_renewal" digest else digest in
    if digest <> continuation_hash then Error "balance continuation hash differs"
    else
      let* () = Result.map_error fault_message (verify_anchor t.root_at table.plan) in
      let outputs = Option.map (fun first -> {head_hash = old_head_hash; height = table.plan.anchor_epoch; first}) table.first_output in
      let* imported = match table.opening, head with
        | None, _ -> Ok None
        | Some row, Some raw when String.length raw <= Head_manifest.max_record_bytes
          && Digestif.SHA256.(to_hex (digest_string raw)) = old_head_hash ->
          begin try
            let old = Head_record.of_json raw in
            if old.epoch_id = table.plan.anchor_epoch && old.state_root = table.plan.anchor_state_root
            then Ok (Some (old, row)) else Error "opening ledger HEAD differs"
          with Failure _ | Invalid_argument _ | Yojson.Json_error _ | Yojson.Safe.Util.Type_error _ -> Error "opening ledger HEAD differs" end
        | Some _, _ -> Error "opening ledger HEAD differs" in
      let balance = Some {record_hash = digest; head_hash = old_head_hash; money_profile_hash; profile; imported; outputs; encrypt; decrypt; renew} in
      Ok {t with balance; ready_config_hash = Some ready_config_hash}