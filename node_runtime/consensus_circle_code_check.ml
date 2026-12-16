(* SPDX-License-Identifier: BSD-3-Clause *)
(* Copyright (c) 2023-2026 Octra Labs <dev@octra.org> *)

module Circles = Octra_core.Circles
module Epoch_exec = Octra_core.Epoch_exec
module Transaction = Octra_core.Transaction

let reject reason =
  Error ("circle_program_invalid", reason)

let wasm_work ~scalar_work ~limit code =
  not scalar_work || Z.leq (Octra_vm.Scalar_work.load (String.length code)) limit

let source_limit at scalar (tx : Transaction.t) =
  if not scalar then tx.ou else
  let module L = Octra_core.Resource_lanes in
  let capacity = match at with
    | None -> None
    | Some (graph, epoch) ->
      let module G = Octra_core.Rule_graph in
      match G.deploy_capacity ~rules:graph ~chain_id:(G.chain_id graph) epoch with
      | Ok n -> n
      | Error why -> raise (Local_fault.Policy_unavailable why) in
  let cap = Z.of_int (Option.value capacity ~default:L.vm_floor) in
  Z.min tx.ou (Z.min cap (L.default_budget L.Program_deploy).max_ou)

let admit_octb ?at ~fold ~scalar_work ~point_ops tx package =
  let ( let+ ) work next = Lwt.map (Octra_core.Exec_resource.protect next) work in
  let module P = Octra_vm.Program_package in
  let limit = source_limit at scalar_work tx in
  let refused () = Lwt.return (reject "circle creation work refused") in
  if not (Circles.source_package_header package) then Lwt.return (reject "Circle source package required")
  else if scalar_work && Z.gt (Octra_vm.Scalar_work.load (String.length package)) limit then refused ()
  else
  let source = P.scalar_cost package in
  if Option.is_none source && Result.is_error (P.validate_base64 package) then
    Lwt.return (reject "Circle source package required")
  else if scalar_work && not (Option.fold ~none:false ~some:(fun n -> Z.leq n limit) source) then refused ()
  else match Lazy.force fold with
  | Error why -> Lwt.return (reject why)
  | Ok (f : Epoch_exec.fold_ctx) ->
    let+ admitted = Consensus_epoch_vm_shell.prepare_program_package
      ~slots:f.slots ~metered:f.registered ~preview:f.fhe_work ~proof_exec:f.proof_exec
      ~records:f.program_records ~overlap:f.program_overlap ~program_mode:f.program_mode
      ~point_ops {tx with encrypted_data = Some package} in
    match admitted with
    | Error why -> reject why
    | Ok (image : P.admitted) ->
      let envelope = image.envelope in
      let priced = not scalar_work ||
        (match source, Octra_vm.Code_check.scalar_cost envelope with
         | Some source, Some code -> Z.leq (Z.add source code) limit
         | _ -> false) in
      if not priced then reject "circle creation work refused"
      else Ok (Some Octra_core.Circle_deploy.{package; envelope; slots = f.slots})

let check_fee (backend : Epoch_exec.backend) (tx : Transaction.t) =
  match Octra_core.Fee_state.due backend.prices tx with
  | Error why -> failwith why
  | Ok due ->
    match backend.ops.find_opt tx.from with
    | None -> Error ("insufficient_balance", "Sender not found")
    | Some account when Z.lt account.balance due.charge -> Error ("insufficient_balance", "Insufficient balance")
    | Some account when tx.nonce <> account.nonce + 1 -> Error ("insufficient_balance", "Invalid nonce")
    | Some _ -> Ok ()

let deploy_ready (backend : Epoch_exec.backend) (tx : Transaction.t) payload =
  let open Lwt.Syntax in
  let target = Circles.circle_id_of_deploy ~deployer:tx.from ~nonce:tx.nonce payload in
  if target <> tx.to_ then Lwt.return_error ("circle_id_mismatch", "recipient does not match derived circle id")
  else match Circles.validate_limits payload.limits with
  | Error why -> Lwt.return_error ("circle_limits_invalid", why)
  | Ok () when payload.resource_mode = Circles.Sealed_read && payload.browser_mode <> Circles.Native_sealed ->
    Lwt.return_error ("circle_mode_invalid", "sealed_read circles require native_sealed browser mode")
  | Ok () ->
    let+ exists = Octra_core.Store_irmin.circle_exists backend.store target in
    if exists then Error ("circle_exists", "circle already exists") else check_fee backend tx

let admit_deploy ?at ?backend ~fold ~scalar_work ~resource_errors ~point_ops tx =
  match Epoch_exec.parse_circle_deploy_payload ~resource_errors tx with
  | Error error -> Lwt.return_error error
  | Ok { Circles.runtime = Circles.Wasm; code_b64 = Some code; _ } ->
    Lwt.return (if wasm_work ~scalar_work ~limit:tx.Transaction.ou code
      then Ok None else reject "circle creation work refused")
  | Ok { code_b64 = None; _ } ->
    Lwt.return_ok None
  | Ok ({ runtime = Circles.Octb; code_b64 = Some code_b64; _ } as payload) ->
    let open Lwt.Syntax in
    let* ready = Option.fold ~none:(Lwt.return_ok ()) ~some:(fun b -> deploy_ready b tx payload) backend in
    match ready with
    | Error e -> Lwt.return_error e
    | Ok () -> admit_octb ?at ~fold ~scalar_work ~point_ops tx code_b64

let admit_update ?at ?backend ~fold ~scalar_work ~resource_errors ~point_ops store tx =
  let open Lwt.Syntax in
  let* input = Epoch_exec.circle_update_input ?at ~resource_errors store tx in
  match input with
  | Error error -> Lwt.return_error error
  | Ok (payload, info) ->
    begin
      match info with
      | None ->
        Lwt.return_ok None
      | Some { Circles.runtime = Circles.Wasm; _ } ->
        Lwt.return (if wasm_work ~scalar_work ~limit:tx.Transaction.ou payload.Circles.code_b64
          then Ok None else reject "circle creation work refused")
      | Some { runtime = Circles.Octb; owner; _ } when owner <> tx.Transaction.from ->
        Lwt.return_error ("circle_access_denied", "only the owner can update circle code")
      | Some { runtime = Circles.Octb; _ } ->
        match Option.fold ~none:(Ok ()) ~some:(fun b -> check_fee b tx) backend with
        | Error e -> Lwt.return_error e
        | Ok () -> admit_octb ?at ~fold ~scalar_work ~point_ops tx payload.Circles.code_b64
    end

let check ?at ?fold ?backend ?(scalar_work = false) ?(resource_errors = false) ~store ~point_ops tx =
  let fold = lazy (match fold, at with
    | Some active, _ -> Ok active
    | None, None -> Epoch_exec.prior_fold 0
    | None, Some (rules, epoch) -> Set_rule.resolve rules
      ~chain_id:(Octra_core.Rule_graph.chain_id rules) ~parent:None epoch) in
  let right = match at with
    | Some (graph, epoch) when Octra_core.Tx_envelope.circle_code_op tx.Transaction.op_type ->
      Octra_core.Tx_envelope.circle_write (Some graph) ~epoch tx
    | _ -> Ok () in
  match right with
  | Error error -> Lwt.return_error error
  | Ok () ->
  match tx.Transaction.op_type with
  | Transaction.CircleDeploy ->
    admit_deploy ?at ?backend ~fold ~scalar_work ~resource_errors ~point_ops tx
  | Transaction.CircleProgramUpdate ->
    admit_update ?at ?backend ~fold ~scalar_work ~resource_errors ~point_ops store tx
  | _ ->
    Lwt.return_ok None

let prepare ?at ?fold ?scalar_work ?resource_errors ~(backend : Epoch_exec.backend) ~point_ops tx =
  check ?at ?fold ?scalar_work ?resource_errors ~backend ~store:backend.store ~point_ops tx

let admit ?at ?scalar_work ?resource_errors ~store ~program_trust:_ ~point_ops tx =
  Lwt.map (Result.map ignore) (check ?at ?scalar_work ?resource_errors ~store ~point_ops tx)