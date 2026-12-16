(* SPDX-License-Identifier: BSD-3-Clause *)
(* Copyright (c) 2023-2026 Octra Labs <dev@octra.org> *)

module Tx = Transaction

type entry = Rule_graph.t * int64
type ingress = Transaction.t list -> (entry option, string) result

let ( let* ) = Result.bind

let decode ~size ~field text =
  if String.length text > ((size + 2) / 3) * 4 then
    Error ("tx_too_large", field ^ " encoding is too long")
  else
    match Base64.decode text with
    | Ok raw when String.length raw = size -> Ok raw
    | _ -> Error ("invalid_signature", field ^ " encoding is invalid")

let scalar_order = Z.(add (shift_left one 252)
  (of_string "27742317777372353535851937790883648493"))

let normalize ~sender_pk (tx : _ Tx.body) =
  let* () = match tx.public_key with
    | Some key when String.length key > 44 ->
      Error ("tx_too_large", "public key encoding is too long")
    | _ -> Ok () in
  let* key = match sender_pk with
    | None -> Error ("invalid_signature", "sender public key is missing")
    | Some key -> decode ~size:32 ~field:"public key" key in
  let public_key = Base64.encode_exn key in
  let* () =
    if Crypto.Address.verify_address_pubkey tx.from public_key then Ok ()
    else Error ("invalid_address", "sender public key does not match address") in
  let* () = match tx.op_type, tx.public_key with
    | Tx.ValidatorBond, Some carried ->
      let* raw = decode ~size:32 ~field:"bond public key" carried in
      if String.equal raw key then Ok ()
      else Error ("invalid_signature", "bond public key differs from sender key")
    | Tx.ValidatorBond, None ->
      Error ("invalid_signature", "bond public key is missing")
    | _ -> Ok () in
  let* raw = decode ~size:64 ~field:"signature" tx.signature in
  let scalar = Z.of_bits (String.sub raw 32 32) in
  if Z.compare scalar scalar_order >= 0 then
    Error ("invalid_signature", "signature scalar is out of range")
  else Ok {tx with signature = Base64.encode_exn raw; public_key = Some public_key}

let consensus_id = "sender_key32_signature64_base64_scalar_unique_nonce"

module Nonces = Set.Make (struct
  type t = string * int
  let compare = Stdlib.compare
end)

let check tx =
  let* prepared = normalize ~sender_pk:tx.Tx.public_key tx
    |> Result.map_error snd in
  if tx.signature <> prepared.signature then Error "signature encoding is not normalized"
  else if tx.public_key <> prepared.public_key then Error "public key encoding is not normalized"
  else Ok ()

let checked_position tx =
  let* () = check tx in
  Ok (tx.Tx.from, tx.nonce)

let check_positions mode position txs =
  match mode with
  | Rule_graph.Prior -> Ok ()
  | Rule_graph.Active ->
    let rec loop seen = function
      | [] -> Ok ()
      | tx :: rest ->
        let* key = position tx in
        if Nonces.mem key seen then Error "duplicate sender nonce"
        else loop (Nonces.add key seen) rest in
    loop Nonces.empty txs

let compute_modes rules ~epoch =
  let* compute = Rule_graph.vm_bytes rules ~epoch |> Result.map_error Rule_graph.fault_message in
  let* settle = Rule_graph.settle rules ~epoch |> Result.map_error Rule_graph.fault_message in
  Ok (compute, settle)

let compute_op ~settle mode = function
  | Tx.ComputeFund | Tx.ComputeReturn | Tx.ComputeSettle when mode = Rule_graph.Prior -> Error "compute transfers not active"
  | Tx.ComputeSettle when settle = Rule_graph.Prior -> Error "compute settlement not active"
  | _ -> Ok ()

let check_compute ~settle mode txs =
  let rec check = function
    | [] -> Ok ()
    | tx :: rest ->
      let* () = compute_op ~settle mode tx.Tx.op_type in
      check rest in
  if mode = Rule_graph.Active && settle = Rule_graph.Active then Ok () else check txs

let output_op = function Tx.StealthOp | Tx.ClaimOp -> true | _ -> false

let wallet_payment rules ~epoch tx =
  if output_op tx.Tx.op_type then Option.is_some (Option.bind rules (fun graph -> Rule_graph.wallet_outputs graph ~epoch))
  else if Tx.enters_wallet tx then
    Option.fold ~none:false ~some:(fun graph -> Rule_graph.wallet_entry graph ~epoch = Ok Rule_graph.Active) rules
  else Tx.balance_op tx.op_type || Tx.renews_wallet tx &&
    Option.fold ~none:false ~some:(fun graph -> Rule_graph.balance_mode graph ~epoch `Renew = Rule_graph.Active) rules

let check_private ?(payment = fun tx -> Tx.balance_op tx.Tx.op_type) ~chain_id ~keyed txs =
  if chain_id <> "octra-mainnet" || not (List.exists payment txs) then Ok () else
  let* mode = keyed () in
  match mode with
  | Rule_graph.Prior -> Error "private transfers not active"
  | Rule_graph.Active -> Ok ()

let height epoch =
  Int64.to_int (Int64.max (Int64.of_int min_int) (Int64.min (Int64.of_int max_int) epoch))

let unassigned ~chain_id txs =
  if List.exists (fun tx -> tx.Tx.op_type = Tx.Burn) txs then Error "burn is not active"
  else if List.exists (fun tx -> Code_owner.operation tx.Tx.op_type) txs then Error "owner change is not active"
  else check_private ~chain_id ~keyed:(fun () -> Ok Rule_graph.Prior) txs

let program_call graph epoch =
  let* mode = Rule_graph.program_calls graph ~epoch |> Result.map_error Rule_graph.fault_message in
  if mode = Rule_graph.Active then Ok () else Error "program calls not assigned"

let program_image graph ~epoch address =
  let* () = program_call graph epoch in
  Rule_graph.stored_program graph ~epoch address |> Result.map_error Rule_graph.fault_message

let program_destination graph ~epoch op address =
  let* mode = program_image graph ~epoch address in
  match op, mode with
  | Tx.ProgramExec, _ | Tx.LegacyCall, Rule_graph.Active -> Ok mode
  | Tx.LegacyCall, Rule_graph.Prior ->
    let* factory = Rule_graph.factory_key graph ~epoch |> Result.map_error Rule_graph.fault_message in
    if Option.is_some factory then Ok mode else Error "call target absent from opening"
  | _ -> Error "not a direct Program call"

let program_target graph ~epoch (tx : _ Tx.body) = program_destination graph ~epoch tx.op_type tx.to_

let batch_targets (tx : _ Tx.body) =
  let target = function
    | `Assoc fields -> (match List.assoc_opt "to" fields with Some (`String address) -> [address] | _ -> [])
    | _ -> [] in
  let calls = function
    | `List items -> items
    | `Assoc fields -> (match List.assoc_opt "calls" fields with Some (`List items) -> items | _ -> [])
    | _ -> [] in
  match tx.message with
  | None -> []
  | Some raw ->
    try List.concat_map target (calls (Json_tree.read raw)) with
    | (Out_of_memory | Stack_overflow) as error -> raise error
    | _ -> []

let batch_rule graph ~epoch =
  if not (Rule_graph.table_started graph ~epoch) then Ok false
  else Result.map (( <> ) Resource_lanes.Declared) (Fee_opening.call_rate ~rules:graph ~chain_id:(Rule_graph.chain_id graph) epoch)

let batch_check graph ~epoch tx =
  List.fold_left (fun checked address -> Result.bind checked (fun () ->
    Result.map ignore (program_destination graph ~epoch Tx.LegacyCall address))) (program_call graph epoch) (batch_targets tx)

let table_at = Rule_graph.table_at
let quorum_at = Rule_graph.quorum_at

let balance rules ~epoch op =
  let mode = match op with
    | Tx.EncryptOp -> Rule_graph.balance_mode rules ~epoch `Encrypt
    | Tx.DecryptOp -> Rule_graph.balance_mode rules ~epoch `Decrypt
    | Tx.StealthOp | Tx.ClaimOp when Option.is_some (Rule_graph.wallet_outputs rules ~epoch) -> Rule_graph.Active
    | _ -> Rule_graph.Prior in
  match mode with
  | Rule_graph.Prior -> Error "private transfers not active"
  | Rule_graph.Active -> Ok ()

let private_op = function
  | Tx.PrivateOp | Tx.RecryptOp -> true
  | op -> Tx.bft_crypto_op op

let circle_code_op = function Tx.CircleDeploy | Tx.CircleProgramUpdate -> true | _ -> false

let circle_right graph ~epoch op =
  let check rule reason =
    let* mode = rule graph ~epoch:(height epoch) |> Result.map_error (fun fault -> `Rule fault) in
    if mode = Rule_graph.Active then Ok () else Error (`Denied reason) in
  if op = Tx.CircleCall then Some (check Rule_graph.circle_calls "circle calls not active")
  else if Tx.is_circle_noncall op && Rule_graph.table_started graph ~epoch then
    Some (if circle_code_op op then check Rule_graph.circle_code "circle code changes not active"
      else check (fun graph -> Rule_graph.circle_write graph (Tx.op_type_to_string op)) "circle operation not assigned")
  else None

let right_reason = function `Rule fault -> Rule_graph.fault_message fault | `Denied reason -> reason

let circle_permission graph ~epoch op =
  Option.map (Result.map_error right_reason) (circle_right graph ~epoch op)

let child_fees graph ~epoch =
  let* calls = Rule_graph.circle_calls graph ~epoch in
  if calls = Rule_graph.Prior then Ok false else
  Result.map (( = ) Rule_graph.Active) (Rule_graph.program_result graph ~epoch)

let image_refused = Error "circle image is not explicitly public"

let image_fields json =
  let rec fields privacy image = function
    | [] ->
      begin match privacy, image with
      | Some (`String name), (None | Some `Null) when Result.is_ok (Circles.privacy_class_of_string name) -> Ok ()
      | Some (`String name), Some (`String _) when Circles.privacy_class_of_string name = Ok Circles.Public -> Ok ()
      | _ -> image_refused
      end
    | ("privacy_class", value) :: rest ->
      if Option.is_some privacy then image_refused else fields (Some value) image rest
    | ("code_b64", value) :: rest ->
      if Option.is_some image then image_refused else fields privacy (Some value) rest
    | _ :: rest -> fields privacy image rest in
  match json with `Assoc entries -> fields None None entries | _ -> image_refused

let circle_image graph ~epoch =
  Option.map (Result.map (fun () -> image_fields))
    (circle_right graph ~epoch Tx.CircleDeploy)

let child_image at =
  match Option.bind at (fun (graph, epoch) -> circle_image graph ~epoch) with
  | None -> Ok None
  | Some check -> Result.map Option.some check

let circle_record graph ~epoch tx =
  if tx.Tx.op_type <> Tx.CircleDeploy then circle_permission graph ~epoch tx.op_type
  else Option.map (fun right -> Result.bind (Result.map_error right_reason right) (fun check -> match tx.message with
    | None -> image_refused
    | Some raw -> (try check (Json_tree.read_plain raw) with Yojson.Json_error _ -> image_refused)))
    (circle_image graph ~epoch)

let circle_write rules ~epoch tx =
  match Option.bind rules (fun graph -> circle_record graph ~epoch:(Int64.of_int epoch) tx) with
  | Some (Error reason) -> Error ("unsupported_operation", reason)
  | Some (Ok ()) | None -> Ok ()

let allowed ~admits ?rules ~chain_id ~epoch op =
  match table_at ?rules ~chain_id epoch with
  | Error _ -> false
  | Ok table when op = Tx.Burn ->
    Option.fold ~none:false ~some:(fun graph ->
      Rule_graph.table_started graph ~epoch && Rule_graph.epoch_time graph ~epoch:(height epoch) = Ok Rule_graph.Active
      && Option.is_some (Rule_graph.prices_at graph ~epoch:(height epoch))) table
  | Ok (Some graph) when op = Tx.ProgramExec -> Result.is_ok (program_call graph (height epoch))
  | Ok (Some graph) when op = Tx.LegacyCall && Rule_graph.table_started graph ~epoch -> false
  | Ok None when Resource_lanes.direct_program op && chain_id = "octra-mainnet" -> false
  | Ok (Some graph) when op = Tx.ComputeSettle || op = Tx.ComputeReturn || op = Tx.ComputeFund ->
    begin match compute_modes graph ~epoch:(height epoch) with
    | Error _ -> false
    | Ok (mode, settle) ->
      Result.is_ok (compute_op ~settle mode op) && (op <> Tx.ComputeFund
        || settle = Rule_graph.Active || admits op)
    end
  | Ok (Some graph) when op = Tx.ProgramUpgrade ->
    Rule_graph.scalar_work graph ~epoch:(height epoch) = Ok Rule_graph.Active &&
    (match Rule_graph.deploy_capacity ~rules:graph ~chain_id (height epoch) with
     | Ok (Some _) -> true | Ok None -> admits Tx.ProgramDeploy | Error _ -> false)
  | Ok None when op = Tx.ProgramUpgrade -> false
  | Ok table when Code_owner.operation op ->
    Option.fold ~none:false ~some:(fun graph -> Code_owner.active graph ~epoch:(height epoch) op = Ok true) table
  | Ok (Some graph) when op = Tx.ProgramDeploy ->
    begin match Rule_graph.deploy_capacity ~rules:graph ~chain_id (height epoch) with
    | Ok (Some _) -> true | Ok None -> admits op | Error _ -> false
    end
  | Ok (Some graph) when op = Tx.MultiExec && Rule_graph.table_started graph ~epoch ->
    (match batch_rule graph ~epoch with
     | Ok true -> Result.is_ok (program_call graph (height epoch))
     | Ok false -> admits op
     | Error _ -> false)
  | Ok (Some graph) when private_op op -> Result.is_ok (balance graph ~epoch:(height epoch) op)
  | Ok (Some graph) ->
    (match circle_permission graph ~epoch op with
     | Some permission -> Result.is_ok permission
     | None -> admits op)
  | Ok None when chain_id = "octra-mainnet" && (op = Tx.EncryptOp || op = Tx.DecryptOp) -> false
  | Ok _ -> admits op

let permits ?rules ~chain_id ~epoch op = allowed ~admits:Tx.bft_consensus_admits_op ?rules ~chain_id ~epoch op

let wallet_scope tx =
  if tx.Tx.from = tx.to_ && Z.equal tx.amount Z.zero && Option.is_some tx.encrypted_data
  then Ok () else if Tx.enters_wallet tx then Error "wallet entry fields differ" else Error "wallet renewal fields differ"

let output_scope rules ~epoch tx =
  match Rule_graph.wallet_outputs rules ~epoch with
  | None -> Error "private transfers not active"
  | Some _ when not (Z.equal tx.Tx.amount Z.zero) || Option.is_none tx.encrypted_data ->
    Error "wallet output fields differ"
  | Some _ when tx.op_type = Tx.ClaimOp && tx.from <> tx.to_ || tx.op_type = Tx.StealthOp && tx.to_ <> "stealth" ->
    Error "wallet output target differs"
  | Some origin when tx.Tx.op_type = Tx.ClaimOp ->
    let* id = Private_ledger.output_number tx.encrypted_data in
    if id < origin.first then Error "claim predates wallet opening" else Ok ()
  | Some _ -> Ok ()

let permits_tx ?rules ~chain_id ~epoch tx =
  if Resource_lanes.direct_program tx.Tx.op_type then
    (match table_at ?rules ~chain_id epoch with
     | Ok (Some graph) when Rule_graph.table_started graph ~epoch ->
       Result.is_ok (program_target graph ~epoch:(height epoch) tx)
     | Error _ -> false
     | Ok _ -> permits ?rules ~chain_id ~epoch tx.op_type)
  else if tx.Tx.op_type = Tx.LegacyUpgrade && Program_message.publishes tx.message then
    (match table_at ?rules ~chain_id epoch with
     | Ok (Some graph) when Rule_graph.scalar_work graph ~epoch:(height epoch) = Ok Rule_graph.Active ->
       Rule_graph.program_records graph ~epoch:(height epoch) = Ok Rule_graph.Active
     | Error _ -> false
     | Ok _ -> permits ?rules ~chain_id ~epoch tx.op_type)
  else if tx.Tx.op_type = Tx.MultiExec then
    (match table_at ?rules ~chain_id epoch with
     | Error _ -> false
     | Ok (Some graph) ->
       (match batch_rule graph ~epoch with
        | Ok true -> Result.is_ok (batch_check graph ~epoch:(height epoch) tx)
        | Ok false -> permits ?rules ~chain_id ~epoch tx.op_type
        | Error _ -> false)
     | Ok None -> permits ?rules ~chain_id ~epoch tx.op_type)
  else if tx.Tx.op_type = Tx.CircleDeploy then
    (match table_at ?rules ~chain_id epoch with
    | Error _ -> false
    | Ok table ->
      match Option.bind table (fun graph -> circle_record graph ~epoch tx) with
      | Some result -> Result.is_ok result
      | None -> Tx.bft_consensus_admits_op tx.op_type)
  else if output_op tx.op_type then
    (match table_at ?rules ~chain_id epoch with
    | Ok (Some graph) -> Result.is_ok (output_scope graph ~epoch:(height epoch) tx)
    | Ok None -> permits ?rules ~chain_id ~epoch tx.op_type
    | Error _ -> false)
  else if (Tx.renews_wallet tx || Tx.enters_wallet tx) && wallet_payment rules ~epoch:(height epoch) tx then
    match table_at ?rules ~chain_id epoch with
    | Ok (Some _) -> Result.is_ok (wallet_scope tx)
    | _ -> false
  else permits ?rules ~chain_id ~epoch tx.Tx.op_type

let lane_ops graph ~epoch =
  let chain_id = Rule_graph.chain_id graph and at = height epoch in
  let keyed = Rule_graph.wallet_entry graph ~epoch:at = Ok Rule_graph.Active
    || Rule_graph.balance_mode graph ~epoch:at `Renew = Rule_graph.Active in
  let admitted op = allowed ~admits:Tx.bft_base_op ~rules:graph ~chain_id ~epoch op in
  List.filter (fun op -> admitted op || op = Tx.KeySwitch && keyed) Tx.all_ops

let table_ops graph ~epoch = List.filter (fun op -> not (Resource_lanes.program_op op)) (lane_ops graph ~epoch)

let work_ops graph ~epoch = List.filter Resource_lanes.program_op (lane_ops graph ~epoch)

let check_time ~active txs =
  if not active && List.exists Tx_payload.timed_message txs then Error "timed rewards not active" else Ok ()

let check_balance ?rules ~chain_id ~epoch txs =
  let* table = table_at ?rules ~chain_id (Int64.of_int epoch) in
  match table with
    | None -> unassigned ~chain_id txs
    | Some graph ->
      let rec loop = function
        | [] -> Ok ()
        | tx :: rest ->
          let* () = if (Tx.renews_wallet tx || Tx.enters_wallet tx) && wallet_payment table ~epoch tx then wallet_scope tx
            else if tx.op_type = Tx.Burn then
              if permits ~rules:graph ~chain_id ~epoch:(Int64.of_int epoch) Tx.Burn then Ledger.check_burn tx
              else Error "burn is not active"
            else if Code_owner.operation tx.op_type then
              let* active = Code_owner.active graph ~epoch tx.op_type |> Result.map_error Rule_graph.fault_message in
              if active then Result.map ignore (Code_owner.parse tx) else Error "owner change is not active"
            else if Resource_lanes.direct_program tx.op_type && Rule_graph.table_started graph ~epoch:(Int64.of_int epoch) then
              Result.map ignore (program_target graph ~epoch tx)
            else if tx.op_type = Tx.MultiExec then
              Result.bind (batch_rule graph ~epoch:(Int64.of_int epoch)) (fun signed -> if signed then batch_check graph ~epoch tx else Ok ())
            else if output_op tx.op_type then output_scope graph ~epoch tx
            else if private_op tx.op_type then balance graph ~epoch tx.op_type
            else Option.value (circle_record graph ~epoch:(Int64.of_int epoch) tx) ~default:(Ok ()) in
          loop rest in
      loop txs

let compute_rule rules ~epoch txs =
  let* compute, settle = compute_modes rules ~epoch in
  check_compute ~settle compute txs

let check_payment_rules ?rules ~chain_id ~epoch txs =
  let* () = check_balance ?rules ~chain_id ~epoch txs in
  if chain_id <> "octra-mainnet" || not (List.exists (wallet_payment rules ~epoch) txs) then Ok () else
  let* timed = Reward_profile.active rules ~chain_id ~epoch in
  if timed then Ok () else Error "private transfers not active"

let block_payments ?rules ~deploys ~chain_id ~epoch txs =
  let* () = check_payment_rules ?rules ~chain_id ~epoch txs in
  match rules with
  | None -> Ok ()
  | Some graph ->
    let* () = if Rule_graph.has_table graph && List.exists (fun tx -> tx.Tx.op_type = Tx.CircleCall) txs then
      let* mode = Rule_graph.shared_calls graph ~epoch |> Result.map_error Rule_graph.fault_message in
      if mode <> Rule_graph.Active then Ok () else
      let* rate = Fee_opening.call_rate ~rules:graph ~chain_id (Int64.of_int epoch) in
      let* enhanced_update = Rule_graph.circle_update graph ~epoch
        |> Result.map_error Rule_graph.fault_message in
      Resource_lanes.circle_work ~enhanced_update ~rate txs
    else Ok () in
    let* cap = Rule_graph.deploy_capacity ~rules:graph ~chain_id epoch in
    if Option.is_none cap then Ok () else
    let count = List.fold_left (fun n tx -> if Tx.compiles_program tx.Tx.op_type then n + 1 else n) deploys txs in
    if count <= (Resource_lanes.default_budget Program_deploy).max_txs then Ok () else Error "program deployment lane full"

let check_block_payments ?rules ~chain_id ~epoch txs =
  block_payments ?rules ~deploys:0 ~chain_id ~epoch txs

let check_ops rules ~epoch txs =
  let* () = check_payment_rules ~rules ~chain_id:(Rule_graph.chain_id rules) ~epoch txs in
  compute_rule rules ~epoch txs

let table_inputs ?timed rules ~epoch ~deploys ~positions txs =
  let chain_id = Rule_graph.chain_id rules in
  let* () = block_payments ~rules ~deploys ~chain_id ~epoch txs in
  let* active = Reward_profile.active ?timed (Some rules) ~chain_id ~epoch in
  let* () = check_time ~active txs in
  let* () = compute_rule rules ~epoch txs in
  let* mode = Rule_graph.tx_envelope rules ~epoch
    |> Result.map_error Rule_graph.fault_message in
  let* () = positions mode in
  let* signing = Tx_signature.assigned (Some rules) ~chain_id ~epoch:(Int64.of_int epoch) in
  Tx_signature.check_active signing txs

let check_rule ?timed rules ~epoch txs =
  table_inputs ?timed rules ~epoch ~deploys:0 ~positions:(fun mode -> check_positions mode checked_position txs) txs

let check_requests ?timed rules ~epoch inputs =
  let* table = table_at ~rules ~chain_id:(Rule_graph.chain_id rules) epoch in
  let* graph = Option.to_result ~none:"priced inputs require an assigned table" table in
  let exact, deploys = List.fold_left (fun (exact, count) -> function
    | Tx.Exact tx -> tx :: exact, count
    | Budgeted tx -> exact, (if Tx.compiles_program tx.op_type then count + 1 else count)) ([], 0) inputs in
  let position = function Tx.Exact tx -> checked_position tx | Budgeted tx -> checked_position tx in
  table_inputs ?timed graph ~epoch:(height epoch) ~deploys ~positions:(fun mode -> check_positions mode position inputs) (List.rev exact)

let check_epoch ?rules ?timed ~chain_id ~epoch txs =
  let* table = table_at ?rules ~chain_id epoch in
  let at = height epoch in
  match table with
  | Some graph -> check_rule ?timed graph ~epoch:at txs
  | None ->
    let* () = unassigned ~chain_id txs in
    let* active = Reward_profile.active ?timed None ~chain_id ~epoch:at in
    let* () = check_time ~active txs in
    let* () = check_compute ~settle:(Rule_graph.settle_at ~chain_id ~epoch:at)
      (Rule_graph.vm_bytes_at ~chain_id ~epoch:at) txs in
    let* () = check_positions (Rule_graph.tx_envelope_at ~chain_id ~epoch) checked_position txs in
    Tx_signature.check_active (Tx_signature.Network chain_id) txs

let charged_operation ~compute ~program ~error_type = function
  | Tx.ComputeFund | Tx.ComputeReturn | Tx.ComputeSettle -> compute = Rule_graph.Active
  | Tx.ProgramExec -> program = Rule_graph.Active && error_type = "program_exec_failed"
  | Tx.CircleCall -> program = Rule_graph.Active && error_type = "circle_call_failed"
  | _ -> false

let charged_tx ?at ~pays ~compute ~program ~error_type (tx : _ Tx.body) =
  let op = match tx.op_type, at with
    | Tx.LegacyCall, Some (graph, epoch) when Result.is_ok (program_target graph ~epoch tx) -> Tx.ProgramExec
    | op, _ -> op in
  if Code_owner.operation op then
    error_type = Code_owner.state_refusal &&
    Option.fold ~none:false ~some:(fun (graph, epoch) -> Code_owner.active graph ~epoch op = Ok true) at
  else charged_operation ~compute ~program ~error_type op || pays tx.op_type

let uncharged rows = List.for_all (fun (row : _ Tx_outcome.refused) -> not row.charged) rows

let check_charges accepts rejections =
  if List.for_all (fun (item : _ Tx_outcome.refused) ->
    not item.charged || accepts ~error_type:item.error_type item.tx) rejections then Ok ()
  else Error "charged outcome not active"

let check_charged ?at ~program mode rows =
  if uncharged rows then Ok () else
  let* pays = Fee_opening.pays_at (Option.map (fun (graph, epoch) -> graph, Int64.of_int epoch) at) in
  check_charges (charged_tx ?at ~pays ~compute:mode ~program) rows

let check_signed_charges rules ~epoch rows =
  if uncharged rows then Ok () else
  let* pays = Fee_opening.pays_at (Some (rules, epoch)) in
  let epoch = height epoch in
  let* compute = Rule_graph.vm_bytes rules ~epoch |> Result.map_error Rule_graph.fault_message in
  let* program = Rule_graph.program_result rules ~epoch |> Result.map_error Rule_graph.fault_message in
  check_charges (fun ~error_type -> function
    | Tx.Exact tx -> charged_tx ~at:(rules, epoch) ~pays ~compute ~program ~error_type tx
    | Budgeted tx -> charged_tx ~at:(rules, epoch) ~pays ~compute ~program ~error_type tx) rows

let update_refusal = "circle_target_refused", "circle update requires a public target"

let omit_update rules ~epoch op error_type =
  op = Tx.CircleProgramUpdate && error_type = fst update_refusal
  && Option.fold ~none:false ~some:(fun graph -> Rule_graph.table_started graph ~epoch) rules

let check_updates rules ~epoch rejections =
  if List.exists (fun (row : Tx_outcome.rejection) ->
    omit_update rules ~epoch row.tx.op_type row.error_type) rejections
  then Error (snd update_refusal) else Ok ()

let historical_outcome ?rules ~chain_id ~epoch ~receipts txs =
  match Rule_graph.tx_envelope_at ~chain_id ~epoch with
  | Rule_graph.Prior when chain_id = "octra-mainnet" ->
    let* partition = Tx_outcome.decode_final ~confirmed:txs receipts in
    let* () = check_updates rules ~epoch partition.rejections in
    let* inputs = Tx_outcome.merge ~confirmed:txs ~rejections:partition.rejections in
    let at = height epoch in
    let* () = check_block_payments ?rules ~chain_id ~epoch:at inputs in
    let* active = Reward_profile.active rules ~chain_id ~epoch:at in
    check_time ~active inputs
  | Rule_graph.Prior -> Ok ()
  | Rule_graph.Active ->
    let* partition = Tx_outcome.decode_final ~confirmed:txs receipts in
    let* () = check_updates rules ~epoch partition.rejections in
    let height = Int64.to_int (Int64.min (Int64.of_int max_int) epoch) in
    let* () = check_charged (Rule_graph.vm_bytes_at ~chain_id ~epoch:height)
      ~program:(Rule_graph.program_result_at ~chain_id ~epoch:height)
      partition.rejections in
    let* inputs = Tx_outcome.merge ~confirmed:txs ~rejections:partition.rejections in
    check_epoch ~chain_id ~epoch inputs

let check_outcome ?rules ~chain_id ~epoch ~receipts txs =
  let* table = table_at ?rules ~chain_id epoch in
  match table with
  | None -> historical_outcome ~chain_id ~epoch ~receipts txs
  | Some graph ->
    let at = height epoch in
    let* active = Rule_graph.program_inputs graph ~epoch:at |> Result.map_error Rule_graph.fault_message in
    if active = Rule_graph.Prior then historical_outcome ~rules:graph ~chain_id ~epoch ~receipts txs else
    let* partition = Tx_outcome.decode_final ~confirmed:txs receipts in
    let* () = check_updates table ~epoch partition.rejections in
    let* compute = Rule_graph.vm_bytes graph ~epoch:at |> Result.map_error Rule_graph.fault_message in
    let* program = Rule_graph.program_result graph ~epoch:at |> Result.map_error Rule_graph.fault_message in
    let* () = check_charged ~at:(graph, at) ~program compute partition.rejections in
    let* inputs = Tx_outcome.merge ~confirmed:txs ~rejections:partition.rejections in
    check_rule graph ~epoch:at inputs