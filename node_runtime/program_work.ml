(* SPDX-License-Identifier: BSD-3-Clause *)
(* Copyright (c) 2023-2026 Octra Labs <dev@octra.org> *)

module C = Octra_core
module R = C.Rule_graph
module V = Octra_vm

let ( let* ) = Result.bind

let bad text = Error (C.Rpc.invalid_params text)

let input = function
  | `Assoc ["ou", `String text; "params", `List params]
  | `Assoc ["params", `List params; "ou", `String text] ->
    let limit = C.Denomination.max_supply in
    if text = "" || String.length text > String.length (Z.to_string limit)
      || (String.length text > 1 && text.[0] = '0')
      || not (String.for_all (fun c -> c >= '0' && c <= '9') text)
    then bad "Invalid declared OU"
    else
      let fee = Z.of_string text in
      if Z.gt fee limit then bad "Invalid declared OU"
      else if Option.is_none (V.Scalar_work.json_cost params) then bad "Invalid constructor inputs"
      else Ok (fee, params)
  | _ -> bad "Expected OU and constructor inputs"

let request = function
  | Some (`Assoc rows) ->
    let rec read found = function
      | [] -> Ok found
      | ("deploy_work", value) :: rest ->
        if Option.is_some found then bad "Repeated deployment work"
        else let* item = input value in read (Some item) rest
      | _ :: rest -> read found rest in
    read None rows
  | _ -> Ok None

let policy ?rules ~chain_id epoch =
  let mode = match rules with
    | Some table when R.has_table table ->
      Result.map_error R.fault_message (R.scalar_work table ~epoch)
    | _ -> Ok (R.scalar_work_at ~chain_id ~epoch) in
  let* mode = mode in
  if mode <> R.Active then Error "Program scalar work is not active"
  else R.deploy_capacity ?rules ~chain_id epoch
    |> Result.map (Option.value ~default:C.Resource_lanes.vm_floor)

let grant_limit ~capacity scalar ~ou grant =
  match grant with
  | Some work when scalar -> Z.to_int work
  | _ -> V.Scalar_work.allowance scalar ou (if scalar then capacity else C.Resource_lanes.vm_floor)

let deployment_limit ?capacity ?(rate = C.Resource_lanes.Declared) scalar (tx : C.Transaction.t) =
  match tx.op_type with
  | op when C.Transaction.compiles_program op ->
    grant_limit ~capacity:(Option.value capacity ~default:C.Resource_lanes.vm_floor) scalar ~ou:tx.ou
      (C.Resource_lanes.deploy_work rate tx)
  | _ -> V.Scalar_work.allowance scalar tx.ou C.Resource_lanes.vm_floor

let report ~chain_id ~epoch ~stamp ~capacity ~rate (fee, params) = function
  | `Assoc fields ->
    begin match List.assoc_opt "deploy_payload" fields, List.assoc_opt "program_envelope" fields with
    | Some (`String package), Some (`String image) ->
      let* raw = Base64.decode image |> Result.map_error (fun _ -> C.Rpc.err (-32000) "Invalid compiled Program" None) in
      begin match V.Program_package.scalar_cost package, V.Program.creation_work true max_int raw params with
      | Some prep, Some create ->
        let minimum = C.Transaction.program_deploy_min_ou_from_wire_len (String.length package) in
        let ceiling = grant_limit ~capacity true ~ou:fee (C.Resource_lanes.deploy_grant rate ~ou:fee ~minimum) |> Z.of_int in
        let creation = Z.of_int create in
        let total = Z.add prep creation in
        let stage = if Z.gt prep ceiling then "preparation_refused"
          else if Z.gt total ceiling then "creation_refused"
          else "constructor_unchecked" in
        let number n = `String (Z.to_string n) in
        let work = `Assoc ["chain", `String chain_id; "epoch", `Int epoch; "table_hash", stamp;
          "declared_ou", number fee; "capacity", number (Z.of_int capacity); "allowance", number ceiling;
          "preparation_work", number prep; "creation_work", number creation; "before_constructor", number total;
          "remaining_work", number (Z.max Z.zero (Z.sub ceiling total)); "stage", `String stage] in
        Ok (`Assoc (fields @ ["deploy_work", work]))
      | _ -> Error (C.Rpc.err (-32000) "Program work could not be measured" None)
      end
    | _ -> bad "Program source package required"
    end
  | _ -> Error (C.Rpc.err (-32000) "Invalid compiler result" None)

let with_report ?rules ~chain_id ~epoch ~json compile =
  match request json with
  | Error reason -> Lwt.return_error reason
  | Ok None -> compile ()
  | Ok (Some offer) ->
    match policy ?rules ~chain_id epoch with
    | Error reason -> Lwt.return_error (C.Rpc.err (-32000) reason None)
    | Ok capacity ->
      match C.Fee_opening.call_rate ?rules ~chain_id (Int64.of_int epoch) with
      | Error reason -> Lwt.return_error (C.Rpc.err (-32000) reason None)
      | Ok rate ->
        let stamp = match Option.bind rules (fun graph -> R.table_hash_at graph ~epoch) with Some s -> `String s | None -> `Null in
        Lwt.map (fun result -> Result.bind result (report ~chain_id ~epoch ~stamp ~capacity ~rate offer)) (compile ())