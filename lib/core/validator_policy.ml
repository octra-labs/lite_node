(* SPDX-License-Identifier: BSD-3-Clause *)
(* Copyright (c) 2023-2026 Octra Labs <dev@octra.org> *)

type active = {
  activation_epoch : int;
  parameters : Validator_entry.parameters;
  snapshot_interval : int64;
  evidence_epochs : int64;
  exit_wait : int64;
  exit_window : int64;
}

type t =
  | Inactive
  | Bonded of active

let env_name = "OCTRA_VALIDATOR_ADMISSION_ACTIVATION_EPOCH"
let standard_name = "bonded_stake"
let min_bond = Z.of_int 1_000_000
let max_validators = 64
let activation_delay = 64L
let snapshot_interval = 64L
let evidence_epochs = 86_400L
let unbonding_epochs = Int64.mul evidence_epochs 2L

let parameters = {
  Validator_entry.min_bond;
  max_validators;
  activation_delay;
  unbonding_epochs;
}

let exit_window = 4_096L
let exit_wait = Int64.mul exit_window 2L

let exit_parameters mode (value : Validator_entry.parameters) =
  match mode with
  | Rule_graph.Prior -> value
  | Rule_graph.Active -> { value with unbonding_epochs = exit_wait }

let evidence_age mode prior =
  match mode with
  | Rule_graph.Prior -> prior
  | Rule_graph.Active -> exit_window

let terms = Set_terms.{min_bond; max_validators; exit_wait; exit_window; fold = Set_fold.participating}

let withdraw_parameters mode (value : active) =
  match mode with
  | Rule_graph.Prior -> value.parameters
  | Rule_graph.Active -> { value.parameters with unbonding_epochs = value.exit_wait }

let evidence_window mode (value : active) =
  match mode with
  | Rule_graph.Prior -> value.evidence_epochs
  | Rule_graph.Active -> value.exit_window

let exit_id =
  String.concat ":" [Int64.to_string exit_wait; Int64.to_string exit_window]

let standard activation_epoch = {activation_epoch; parameters; snapshot_interval; evidence_epochs; exit_wait; exit_window}

let of_terms activation_epoch (terms : Set_terms.t) = {activation_epoch;
  parameters = {Validator_entry.min_bond = terms.min_bond; max_validators = terms.max_validators;
    activation_delay = terms.fold.delay; unbonding_epochs = terms.exit_wait};
  snapshot_interval = terms.fold.cadence; evidence_epochs = terms.exit_window;
  exit_wait = terms.exit_wait; exit_window = terms.exit_window}

let enrollment plan terms = match plan with
  | None -> Ok Inactive
  | Some (plan : Rule_graph.activation) ->
    Result.map (fun terms -> Bonded (Option.fold ~none:(standard plan.activation_epoch)
      ~some:(of_terms plan.activation_epoch) terms)) terms

let opening_at graph ~epoch = enrollment (Rule_graph.bonded_plan graph) (Set_terms.at graph ~epoch)

let min_bond_at graph epoch =
  if not (Rule_graph.table_started graph ~epoch) then min_bond else
  match Set_terms.at graph ~epoch:(Int64.to_int epoch) with
  | Ok (Some (terms : Set_terms.t)) -> terms.min_bond
  | Ok None -> min_bond
  | Error reason -> invalid_arg reason

let parse_activation raw =
  try
    let epoch = int_of_string raw in
    if epoch < Int64.to_int activation_delay then
      Error "validator admission activation precedes snapshot delay"
    else
      Ok epoch
  with _ ->
    Error "invalid validator admission activation epoch"

let bonded activation_epoch = Bonded (standard activation_epoch)

let opening graph =
  match enrollment (Rule_graph.bonded_plan graph) (Set_terms.read graph) with
  | Ok value -> value
  | Error reason -> invalid_arg reason

let assignment rules = Option.bind rules (fun graph ->
  if Rule_graph.has_table graph then Some (opening graph) else None)

let assigned_set rules ~chain_id = match rules with
  | Some graph when Rule_graph.chain_id graph <> chain_id -> invalid_arg "membership network differs"
  | Some graph when Option.is_some (Rule_graph.bonded_plan graph) -> Some graph
  | _ -> None

let voting rules ~chain_id = Option.bind (assigned_set rules ~chain_id) Rule_graph.table_quorum

let seatless rules ~chain_id ~epoch = match assigned_set rules ~chain_id with
  | None -> Rule_graph.seatless_at ~chain_id ~epoch
  | Some graph -> match Rule_graph.seatless graph ~epoch with
    | Ok mode -> mode | Error fault -> invalid_arg (Rule_graph.fault_message fault)

let at rules ~chain_id ~epoch prior =
  let ( let* ) = Result.bind in
  let* graph = Rule_graph.table_at ?rules ~chain_id (Int64.of_int epoch) in
  match graph with
  | None -> Ok prior
  | Some graph ->
    let* mode = Result.map_error Rule_graph.fault_message (Rule_graph.bonded_entry graph ~epoch) in
    match mode with Rule_graph.Active -> opening_at graph ~epoch | Rule_graph.Prior -> Ok Inactive

let withdraw_epoch ~rules ~chain_id ~epoch entry =
  let ( let* ) = Result.bind in
  let* graph = Rule_graph.table_at ?rules ~chain_id (Int64.of_int epoch) in
  let* mode, plan = match graph with
    | None -> Ok (Rule_graph.exit_at ~chain_id ~epoch, Rule_graph.exit_activation_for_chain chain_id)
    | Some graph ->
      let* mode = Result.map_error Rule_graph.fault_message (Rule_graph.exit graph ~epoch) in
      Ok (mode, Rule_graph.exit_activation graph) in
  let requested = Option.fold ~none:epoch ~some:Int64.to_int entry.Validator_entry.exit_epoch in
  let terms epoch = Result.map (function Bonded value -> Some value | Inactive -> None) (at rules ~chain_id ~epoch Inactive) in
  let* asked = terms requested in
  let* current = terms epoch in
  let value = match asked, current with
    | Some value, _ | None, Some value -> value
    | None, None -> standard 0 in
  Validator_entry.withdraw_epoch (withdraw_parameters mode value) entry
  |> Result.map (fun due ->
    match mode, plan with
    | Rule_graph.Active, Some plan -> Int64.max due (Int64.of_int plan.activation_epoch)
    | _ -> due)

let of_env getenv =
  match getenv env_name with
  | None
  | Some "" -> Ok Inactive
  | Some raw ->
    Result.map bonded (parse_activation raw)

let of_env_exn getenv =
  match of_env getenv with
  | Ok value -> value
  | Error error -> failwith error

let configured policy getenv = match policy with Some value -> Ok value | None -> of_env getenv

let historical rules getenv =
  if Option.fold ~none:false ~some:Rule_graph.has_table rules then Inactive else of_env_exn getenv

let activation_epoch = function
  | Inactive -> None
  | Bonded value -> Some value.activation_epoch

let consensus_id = function
  | Inactive -> "inactive"
  | Bonded value ->
    String.concat ":" [
      standard_name;
      string_of_int value.activation_epoch;
      Z.to_string value.parameters.min_bond;
      string_of_int value.parameters.max_validators;
      Int64.to_string value.parameters.activation_delay;
      Int64.to_string value.snapshot_interval;
      Int64.to_string value.parameters.unbonding_epochs;
      Int64.to_string value.evidence_epochs;
    ]

let exit_id_of = function
  | Inactive -> exit_id
  | Bonded value -> String.concat ":" [Int64.to_string value.exit_wait; Int64.to_string value.exit_window]

let lifecycle_enabled = function
  | Inactive -> false
  | Bonded _ -> true

let snapshot_activation policy ~source_epoch =
  match policy with
  | Inactive -> None
  | Bonded value ->
    let activation = Int64.of_int value.activation_epoch in
    let first_source =
      Int64.sub activation value.parameters.activation_delay
    in
    if Int64.compare source_epoch first_source < 0 then
      None
    else
      let elapsed = Int64.sub source_epoch first_source in
      if Int64.rem elapsed value.snapshot_interval <> 0L then
        None
      else
        Some (Int64.add source_epoch value.parameters.activation_delay)

let snapshot_at policy ~source_epoch ~cadence ~delay =
  match policy with
  | Inactive -> None
  | Bonded value ->
    let activation = Int64.of_int value.activation_epoch in
    let first_source = Int64.sub activation delay in
    if Int64.compare source_epoch first_source < 0 then
      None
    else
      let elapsed = Int64.sub source_epoch first_source in
      if Int64.rem elapsed cadence <> 0L then
        None
      else
        Some (Int64.add source_epoch delay)