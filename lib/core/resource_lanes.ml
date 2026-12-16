(* SPDX-License-Identifier: BSD-3-Clause *)
(* Copyright (c) 2023-2026 Octra Labs <dev@octra.org> *)

type lane =
  | Standard
  | Program_deploy
  | Program
  | Circle_compute
  | Circle_metadata
  | Circle_assets
  | Pvac
  | Fhe

type budget = {
  max_txs : int;
  max_bytes : int;
  max_ou : Z.t;
  max_proof : int;
}

type used = {
  txs : int;
  bytes : int;
  ou : Z.t;
  proof : int;
}

type verdict =
  | Accept of used
  | Reject of string

let zero = {
  txs = 0;
  bytes = 0;
  ou = Z.zero;
  proof = 0;
}

let to_string = function
  | Standard -> "standard"
  | Program_deploy -> "program_deploy"
  | Program -> "program"
  | Circle_compute -> "circle_compute"
  | Circle_metadata -> "circle_metadata"
  | Circle_assets -> "circle_assets"
  | Pvac -> "pvac"
  | Fhe -> "fhe"

let all = [
  Standard;
  Program_deploy;
  Program;
  Circle_compute;
  Circle_metadata;
  Circle_assets;
  Pvac;
  Fhe;
]

let preverify_lanes = [Circle_compute; Pvac; Fhe]

let preverify_managed lane =
  List.mem lane preverify_lanes

let preverify_queue_limit = function
  | Circle_compute -> 1
  | Pvac
  | Fhe -> 6
  | Standard
  | Program_deploy
  | Program
  | Circle_metadata
  | Circle_assets -> 0

let preverify_required_burst = 4

let of_op = function
  | Transaction.Standard
  | Transaction.ValidatorSetUpdate
  | Transaction.ValidatorReady
  | Transaction.ValidatorBond
  | Transaction.ValidatorExit
  | Transaction.ValidatorWithdraw
  | Transaction.ValidatorEvidence
  | Transaction.ComputeReturn
  | Transaction.Op01Burn | Transaction.Burn -> Standard
  | Transaction.ComputeFund
  | Transaction.ComputeSettle
  | Transaction.LegacyDeploy
  | Transaction.LegacyCall
  | Transaction.ProgramExec
  | Transaction.MultiExec
  | Transaction.LegacyUpgrade -> Program
  | Transaction.ProgramDeploy | Transaction.ProgramUpgrade -> Program_deploy
  | Transaction.CircleCall -> Circle_compute
  | Transaction.CircleAssetPut
  | Transaction.CircleAssetPutEncrypted
  | Transaction.CircleSealedSlotPut -> Circle_assets
  | Transaction.CircleBalanceCellPut
  | Transaction.CircleRegisterCellPut
  | Transaction.RecryptOp
  | Transaction.KeySwitch -> Fhe
  | Transaction.EncryptOp
  | Transaction.DecryptOp
  | Transaction.PrivateOp
  | Transaction.StealthOp
  | Transaction.ClaimOp -> Pvac
  | Transaction.CircleDeploy
  | Transaction.CircleProgramUpdate
  | Transaction.CircleSlotPolicyPut
  | Transaction.CircleStateDescriptorPut
  | Transaction.CircleTransportPolicyPut
  | Transaction.CircleHfhePolicyPut
  | Transaction.CircleKeyPolicyPut
  | Transaction.CircleKeyGrant
  | Transaction.CircleKeyExtend
  | Transaction.CircleKeyRevoke
  | Transaction.ProgramOwner
  | Transaction.CircleOwner
  | Transaction.CircleKeyErase
  | Transaction.CircleOutboxOpen
  | Transaction.CircleRelayClaim
  | Transaction.CircleRelayCancel
  | Transaction.CircleIngressCommit -> Circle_metadata

let program_op op = List.mem (of_op op) [Program; Program_deploy]

let direct_program = function Transaction.ProgramExec | Transaction.LegacyCall -> true | _ -> false

let rated op = direct_program op || op = Transaction.MultiExec

let check_call op = rated op || op = Transaction.CircleCall

let vm_op = function
  | Transaction.LegacyDeploy | Transaction.ProgramDeploy | Transaction.ProgramUpgrade | Transaction.LegacyCall | Transaction.ProgramExec
  | Transaction.MultiExec | Transaction.LegacyUpgrade -> true
  | _ -> false

let default_budget = function
  | Standard -> {
    max_txs = 2_048;
    max_bytes = 8 * 1_024 * 1_024;
    max_ou = Z.of_int 2_000_000;
    max_proof = 0;
  }
  | Program_deploy -> {
    max_txs = 1;
    max_bytes = 4 * 1_024 * 1_024;
    max_ou = Z.of_int 5_000_000;
    max_proof = 0;
  }
  | Program -> {
    max_txs = 128;
    max_bytes = 4 * 1_024 * 1_024;
    max_ou = Z.of_int 10_000_000;
    max_proof = 16;
  }
  | Circle_compute -> {
    max_txs = 1;
    max_bytes = 4 * 1_024 * 1_024;
    max_ou = Z.of_int 20_000_000;
    max_proof = 1;
  }
  | Circle_metadata -> {
    max_txs = 256;
    max_bytes = 2 * 1_024 * 1_024;
    max_ou = Z.of_int 5_000_000;
    max_proof = 0;
  }
  | Circle_assets -> {
    max_txs = 16;
    max_bytes = 64 * 1_024 * 1_024;
    max_ou = Z.of_int 10_000_000;
    max_proof = 0;
  }
  | Pvac -> {
    max_txs = 64;
    max_bytes = 16 * 1_024 * 1_024;
    max_ou = Z.of_int Rule_graph.pvac_capacity;
    max_proof = 64;
  }
  | Fhe -> {
    max_txs = 32;
    max_bytes = 16 * 1_024 * 1_024;
    max_ou = Z.of_int 20_000_000;
    max_proof = 32;
  }

let circle_update_max_ou = Z.of_int 154_000_000

let circle_code_limit = Z.to_int (default_budget Circle_compute).max_ou

let circle_budget ~enhanced_update =
  let budget = default_budget Circle_compute in
  if enhanced_update then {budget with max_ou = circle_update_max_ou} else budget

let preverify_required_queue_limit = 128

let preverify_speculative_queue_limit =
  List.fold_left
    (fun limit lane -> max limit (preverify_queue_limit lane))
    1
    preverify_lanes

let proof_cost op =
  match op with
  | Transaction.CircleCall -> 1
  | _ ->
    match of_op op with
  | Pvac | Fhe -> 1
  | Standard
  | Program_deploy
  | Program
  | Circle_compute
  | Circle_metadata
  | Circle_assets -> 0

let tx_bytes tx =
  tx
  |> Transaction.to_yojson
  |> Yojson.Safe.to_string
  |> String.length

let private_unit = function Transaction.PrivateOp | Transaction.StealthOp -> true | _ -> false

let assigned_ou private_work op =
  if private_unit op then Option.map Z.of_int private_work else None

let proposal_ou ?private_work tx =
  match assigned_ou private_work tx.Transaction.op_type with
  | Some ou -> ou
  | None -> Transaction.ou_cost tx

let circle_source_write (tx : _ Transaction.body) = match tx.op_type, tx.message with
  | (Transaction.CircleDeploy | Transaction.CircleProgramUpdate), Some raw ->
    begin match Json_tree.read raw with
    | `Assoc fields ->
      begin match List.assoc_opt "code_b64" fields with
      | Some (`String encoded) -> Circles.source_package_header encoded
      | _ -> false
      end
    | _ -> false
    | exception (Yojson.Json_error _ | Yojson.End_of_input | Yojson.End_of_object | Yojson.End_of_array) -> false
    end
  | _ -> false

let compute_ou ?private_work tx =
  match of_op tx.Transaction.op_type with
  | Program | Circle_compute -> tx.ou
  | Circle_metadata when circle_source_write tx -> Z.max tx.ou (proposal_ou ?private_work tx)
  | _ -> proposal_ou ?private_work tx

let cost ?private_work tx = {
  txs = 1;
  bytes = tx_bytes tx;
  ou = compute_ou ?private_work tx;
  proof = proof_cost tx.Transaction.op_type;
}

let vm_floor = Rule_graph.vm_floor

let circle_slots work =
  Z.to_int (Z.min (Z.of_int 20) (Z.div work (Z.of_int vm_floor)))

let block_budget ?(enhanced_update = false) calls lane =
  let cap = if lane = Circle_compute then circle_budget ~enhanced_update else default_budget lane in
  match calls, lane with
  | Rule_graph.Active, Circle_compute ->
    let slots = circle_slots cap.max_ou in
    {cap with max_txs = slots; max_proof = slots}
  | _ -> cap

let vm_reserve ou = Z.max (Z.of_int vm_floor) ou

let vm_limit ou =
  max vm_floor
    (try Z.to_int ou with
     | (Stack_overflow | Out_of_memory) as error -> raise error
     | _ -> vm_floor)

type call_rate = Declared | Signed of { capacity : int option }

let work_rate = Z.div (Z.of_int vm_floor) Transaction.call_minimum

let check_work = 148_201

let rate_id = "signed_ou_rate:direct_calls:batch_calls:stored_batch_route:circle_calls:program_lane_cap:circle_lane_cap:source_capacity_from_minimum:deploy_capacity_from_minimum"

let program_max = (default_budget Program).max_ou

let deploy_max = (default_budget Program_deploy).max_ou

let granted ?(enhanced_update = false) lane ou =
  let cap = if lane = Circle_compute then circle_budget ~enhanced_update else default_budget lane in
  Z.min cap.max_ou (Z.max (Z.of_int vm_floor) (Z.mul work_rate ou))

let circle_reserve ?(enhanced_update = false) rate ou = match rate with
  | Signed _ -> granted ~enhanced_update Circle_compute ou
  | Declared -> vm_reserve ou

let source_fields = function
  | `Assoc fields when List.mem_assoc "program_create" fields -> Some fields
  | _ -> None

let source_call (tx : _ Transaction.body) = match tx.op_type, tx.message with
  | Transaction.ProgramExec, Some raw ->
    begin try Option.is_some (source_fields (Json_tree.read raw)) with
    | (Out_of_memory | Stack_overflow) as error -> raise error
    | _ -> false
    end
  | _ -> false

let call_work rate (tx : Transaction.t) = match rate, tx.op_type with
  | Signed { capacity }, Transaction.ProgramExec when source_call tx && Z.geq tx.ou Transaction.source_minimum ->
    Z.min program_max (Z.of_int (Option.value capacity ~default:vm_floor))
  | Signed _, op when rated op -> granted Program tx.ou
  | _ -> vm_reserve tx.ou

let rate_terms ?(enhanced_update = false) lane = function
  | Signed _ ->
    let cap = if lane = Circle_compute then circle_budget ~enhanced_update else default_budget lane in
    ["work_per_raw", Z.to_string work_rate; "work_cap", Z.to_string cap.max_ou]
  | Declared -> ["work_per_raw", "1"]

let deploy_grant rate ~ou ~minimum = match rate with
  | Signed { capacity = Some capacity } when Z.geq ou minimum -> Some (Z.min deploy_max (Z.of_int capacity))
  | _ -> None

let deploy_work rate (tx : Transaction.t) = match tx.op_type with
  | op when Transaction.compiles_program op -> deploy_grant rate ~ou:tx.ou ~minimum:(Transaction.ou_cost tx)
  | _ -> None

let deploy_fits = function
  | Signed { capacity = Some capacity } -> Z.leq (Z.of_int capacity) deploy_max
  | _ -> true

let work ?private_work ?(rate = Declared) ?(enhanced_update = false) tx =
  let declared = cost ?private_work tx in
  let ou = match of_op tx.Transaction.op_type with
    | Program -> call_work rate tx
    | Program_deploy -> Option.value (deploy_work rate tx) ~default:(vm_reserve declared.ou)
    | Circle_compute -> circle_reserve ~enhanced_update rate declared.ou
    | Standard | Circle_metadata | Circle_assets | Pvac | Fhe -> Z.max Z.zero declared.ou in
  {declared with ou}

let circle_work ?(enhanced_update = false) ~rate txs =
  let rec take left = function
    | [] -> Ok ()
    | tx :: rest when tx.Transaction.op_type = Transaction.CircleCall ->
      let left = Z.sub left (circle_reserve ~enhanced_update rate tx.ou) in
      if Z.sign left < 0 then Error "circle work exceeds block budget" else take left rest
    | _ :: rest -> take left rest in
  take (circle_budget ~enhanced_update).max_ou txs

let add a b = {
  txs = a.txs + b.txs;
  bytes = a.bytes + b.bytes;
  ou = Z.add a.ou b.ou;
  proof = a.proof + b.proof;
}

let over b u =
  if u.txs > b.max_txs then Some "tx_count"
  else if u.bytes > b.max_bytes then Some "bytes"
  else if Z.gt u.ou b.max_ou then Some "ou"
  else if u.proof > b.max_proof then Some "proof"
  else None

let within b u =
  over b u = None

let circle_check ?(enhanced_update = false) ~rate tx =
  if tx.Transaction.op_type <> Transaction.CircleCall then Ok ()
  else match over (circle_budget ~enhanced_update) (work ~rate ~enhanced_update tx) with
    | None -> Ok ()
    | Some reason -> Error ("circle resource limit: " ^ reason)

let queue_mode rules ~chain_id epoch =
  let at = Option.value epoch ~default:0L in
  Result.bind (Rule_graph.table_at ?rules ~chain_id at) (function
    | Some _ when Option.is_none epoch -> Error "proof queue head unavailable"
    | Some graph -> Rule_graph.proof_exec graph ~epoch:(Int64.to_int at)
      |> Result.map_error Rule_graph.fault_message
    | None when Option.is_none epoch || at < 0L || at > Int64.of_int max_int -> Ok Rule_graph.Prior
    | None -> Ok (Rule_graph.proof_exec_at ~chain_id ~epoch:(Int64.to_int at)))

let queue_after rules ~chain_id head =
  let next = Option.bind head (fun height ->
    if height < 0L || height >= Int64.of_int max_int then None else Some (Int64.succ height)) in
  queue_mode rules ~chain_id next

let queue_check ?(enhanced_update = false) ~mode ~rate tx =
  match mode, of_op tx.Transaction.op_type with
  | Rule_graph.Active, ((Program | Program_deploy | Circle_metadata) as lane) ->
    begin match over (default_budget lane) (work ~rate ~enhanced_update tx) with
    | None -> Ok ()
    | Some reason -> Error (to_string lane ^ " resource limit: " ^ reason)
    end
  | _ -> circle_check ~enhanced_update ~rate tx

let admit b u tx =
  let next = add u (cost tx) in
  match over b next with
  | None -> Accept next
  | Some reason -> Reject reason