(* SPDX-License-Identifier: BSD-3-Clause *)
(* Copyright (c) 2023-2026 Octra Labs <dev@octra.org> *)

module K = Octra_core
module F = K.Fee_policy
module T = K.Transaction
module R = K.Rpc

let method_op = function
  | `List [] -> Ok T.Standard
  | `List (`String name :: _) -> T.op_type_of_string name
  | _ -> Error "expected an operation name"

let wire_size op params =
  let cell = match op with T.CircleBalanceCellPut | T.CircleRegisterCellPut -> true | _ -> false in
  if not (F.sized op || T.compiles_program op) then Ok 0 else
  let size = match params with
    | `List [_; `Assoc [("asset_wire_bytes" | "encrypted_data_len"), value]] -> Rest_view.read_nonnegative_int value
    | `List [_; value] -> Rest_view.read_nonnegative_int value
    | _ -> None in
  match size with
  | Some n when n <= T.circle_asset_max_encrypted_data_len -> Ok n
  | _ -> Error (if cell then "expected cell payload wire size" else "expected payload wire size")

let response (parent : K.Head_record.t) (tariff : F.tariff) (fee : F.quote) =
  let required = `String (Z.to_string fee.required) in
  `Assoc ["minimum", required; "recommended", required; "fast", required;
    "base_fee", `String (Z.to_string fee.minimum_fee); "surcharge", `String (Z.to_string fee.surcharge);
    "parent_epoch", `Int parent.epoch_id; "parent_root", `String parent.state_root;
    "lane", `String (K.Resource_lanes.to_string tariff.priced.lane)]

let levels (parent : K.Head_record.t) op basis (base, surcharge) (minimum, recommended, fast, limit) =
  let raw n = `String (Z.to_string n) in
  `Assoc ["minimum", raw minimum; "recommended", raw recommended; "fast", raw fast;
    "limit", raw limit; "charge", `String (F.basis_label basis);
    "base_fee", raw base; "surcharge", raw surcharge;
    "parent_epoch", `Int parent.epoch_id; "parent_root", `String parent.state_root;
    "lane", `String (K.Resource_lanes.to_string (K.Resource_lanes.of_op op))]

let rate_fields ?(enhanced_update = false) lane rate =
  List.map (fun (name, value) -> name, `String value)
    (K.Resource_lanes.rate_terms ~enhanced_update lane rate)

let terms op rate = function
  | `Assoc fields when K.Resource_lanes.rated op -> `Assoc (fields @ rate_fields K.Resource_lanes.Program rate)
  | json -> json

let circle_terms ~enhanced_update rate json = match rate, json with
  | K.Resource_lanes.Signed _, `Assoc fields ->
    `Assoc (fields @ rate_fields ~enhanced_update K.Resource_lanes.Circle_compute rate)
  | _ -> json

let deploy_terms op rate least = function
  | `Assoc fields when T.compiles_program op ->
    let cap = K.Resource_lanes.deploy_grant rate ~ou:least ~minimum:least in
    `Assoc (fields @ Option.fold ~none:[] ~some:(fun work -> ["work_cap", `String (Z.to_string work)]) cap)
  | json -> json

let parent_of head fields =
  match List.assoc_opt "parent_epoch" fields, List.assoc_opt "ledger_root" fields, head () with
  | Some (`Intlit epoch), Some (`String root), Some (parent : K.Head_record.t)
    when Int64.of_string_opt epoch = Some (Int64.of_int parent.epoch_id)
      && K.Head_record.checked_ledger_root parent = Ok root -> Some parent
  | _ -> None

let with_parent root fields =
  List.concat_map (fun (name, value) ->
    if name = "ledger_root" then [name, value; "parent_root", `String root] else [name, value]) fields

let check_fields store rules (parent : K.Head_record.t) = function
  | K.Resource_lanes.Declared -> Lwt.return_ok []
  | K.Resource_lanes.Signed _ ->
    match K.Fee_opening.at rules ~epoch:(parent.epoch_id + 1) with
    | Ok (Some book) ->
      Lwt.map (fun found -> Result.bind found (fun block -> match K.Fee_state.check_price (Some block) with
        | Some price -> Ok ["check_price", `String (Z.to_string price);
            "check_work", `String (string_of_int K.Resource_lanes.check_work)]
        | None -> Error "program check price unavailable")) (K.Fee_state.block store book ~parent)
    | Ok None | Error _ -> Lwt.return_error "verification prices unavailable"

let call_floor prices (ask : Work_estimate.ask) = match ask.op with
  | T.CircleCall ->
    K.Fee_state.ladder prices T.CircleCall ~wire_len:0
    |> Result.map (fun (fee : K.Fee_state.ladder) -> fee.minimum.required)
    |> Result.map_error (fun reason -> R.err 110 "service unavailable" (Some (`String reason)))
  | _ -> Ok T.call_minimum

let estimate ~opening_fees ~trust ~validator ~head ~rules ~store ~ledger (parent : K.Head_record.t) ask =
  let ( let* ) = Lwt_result.bind in
  let current found = if head () = Some parent then found else Error R.service_unavailable in
  Lwt.map current (
    let* book = Lwt.return (match K.Fee_opening.at rules ~epoch:(parent.epoch_id + 1) with
      | Ok (Some book) when parent.epoch_id > book.K.Fee_opening.plan.anchor_epoch -> Ok book
      | Ok (Some _) -> Error (R.err 110 "service unavailable" (Some (`String "work estimate starts after the opening block")))
      | Ok None | Error _ -> Error R.service_unavailable) in
    let* prices = Lwt_result.map_error (fun _ -> R.service_unavailable)
      (K.Fee_state.block ?opening:(opening_fees ()) store book ~parent) in
    let* floor = Lwt.return (call_floor prices ask) in
    Lwt.map Work_estimate.reply
      (Work_estimate.run ~rules ~store ~ledger ~trust ~validator:(validator ()) ~floor ~parent ~prices ask))

let call_rate rules (parent : K.Head_record.t) =
  K.Fee_opening.call_rate ~rules ~chain_id:(K.Rule_graph.chain_id rules) (Int64.of_int (parent.epoch_id + 1))

let circle_update rules (parent : K.Head_record.t) =
  K.Rule_graph.circle_update rules ~epoch:(parent.epoch_id + 1)

let program_info ~opening_fees ~trust ~validator ~head ~rules ~store ~ledger params =
  let open Lwt.Syntax in
  let* reply = Octra_vm.Program_rpc.program_info_params ~rules ~store ~ledger params in
  match reply with
  | Ok (`Assoc fields) when R.param_json params 1 = Some (`String "call_work") ->
    begin match Option.map (fun parent -> parent, call_rate rules parent) (parent_of head fields) with
    | Some (parent, Ok rate) ->
      let* checks = check_fields store rules parent rate in
      let measured = match rate, R.param_string params 0 with
        | K.Resource_lanes.Signed _, Some target when Work_estimate.asks params -> Some target
        | _ -> None in
      begin match checks, measured with
      | Ok checks, Some target when head () = Some parent ->
        let answer = with_parent parent.state_root fields @ rate_fields K.Resource_lanes.Program rate @ checks in
        begin match Work_estimate.ask T.ProgramExec ~target params with
        | Error error -> Lwt.return_error error
        | Ok ask -> Lwt_result.map (fun (cost, ou) -> `Assoc (answer @ Work_estimate.fields ask ou cost))
          (estimate ~opening_fees ~trust ~validator ~head ~rules ~store ~ledger parent ask)
        end
      | Ok checks, None when head () = Some parent ->
        Lwt.return_ok (`Assoc (with_parent parent.state_root fields @ rate_fields K.Resource_lanes.Program rate @ checks))
      | Error reason, _ when head () = Some parent -> Lwt.return_error (R.err 110 reason None)
      | _ -> Lwt.return_error R.service_unavailable
      end
    | _ -> Lwt.return_error R.service_unavailable
    end
  | reply -> Lwt.return reply

let circle_info ~opening_fees ~trust ~validator ~head ~rules ~store ~ledger ~prior params =
  let open Lwt.Syntax in
  match R.param_json params 1, R.param_string params 0, head () with
  | Some (`String "call_work"), Some circle_id, Some parent when Work_estimate.asks params ->
    begin match call_rate rules parent, circle_update rules parent with
    | Ok (K.Resource_lanes.Signed _ as rate), Ok enhanced_update ->
      let* info = K.Store_irmin.get_circle_info store circle_id in
      begin match info, Work_estimate.ask T.CircleCall ~target:circle_id params with
      | Some info, Ok ask when Circle_auth.public_info_allowed info ->
        let* checks = check_fields store rules parent rate in
        begin match checks with
        | Error reason -> Lwt.return_error (R.err 110 reason None)
        | Ok checks ->
          let+ found = estimate ~opening_fees ~trust ~validator ~head ~rules ~store ~ledger parent ask in
          Result.map (fun (cost, ou) -> `Assoc (["circle_id", `String circle_id] @ Work_estimate.fields ask ou cost
            @ ["amount", `String (Z.to_string ask.amount); "parent_epoch", `Int parent.epoch_id;
              "parent_root", `String parent.state_root]
            @ rate_fields ~enhanced_update K.Resource_lanes.Circle_compute rate @ checks)) found
        end
      | Some info, Error error when Circle_auth.public_info_allowed info -> Lwt.return_error error
      | _ -> prior params
      end
    | Ok K.Resource_lanes.Declared, Ok _ -> prior params
    | _ -> Lwt.return_error R.service_unavailable
    end
  | _ -> prior params

let signed_levels ~rules (parent : K.Head_record.t) book op params ~wire_len =
  match K.Fee_opening.book_rate ~rules ~chain_id:(K.Rule_graph.chain_id rules) (Int64.of_int (parent.epoch_id + 1)) (Some book) with
  | Error _ -> Error R.service_unavailable
  | Ok rate ->
    Rest_view.signed_fee params op (Some wire_len)
    |> Result.map (fun least -> levels parent op (F.basis op) (least, Z.zero) (least, least, least, least)
      |> terms op rate |> deploy_terms op rate least)
    |> Result.map_error R.invalid_params

let read_levels ~opening_fees ~head store book parent op ~wire_len =
  let open Lwt.Syntax in
  let+ block = K.Fee_state.block ?opening:(opening_fees ()) store book ~parent in
  match block with
  | Error _ -> Error R.service_unavailable
  | Ok _ when head () <> Some parent -> Error R.service_unavailable
  | Ok block -> K.Fee_state.ladder block op ~wire_len
    |> Result.map (fun (fee : K.Fee_state.ladder) -> levels parent op fee.basis (fee.minimum.minimum_fee, fee.minimum.surcharge)
      (fee.minimum.required, fee.recommended, fee.fast, fee.limit))
    |> Result.map_error R.invalid_params

let circle_levels ~rules ~opening_fees ~head store book (parent : K.Head_record.t) op ~wire_len =
  match K.Fee_opening.book_rate ~rules ~chain_id:(K.Rule_graph.chain_id rules)
      (Int64.of_int (parent.epoch_id + 1)) (Some book), circle_update rules parent with
  | Ok rate, Ok enhanced_update ->
    Lwt.map (Result.map (circle_terms ~enhanced_update rate))
      (read_levels ~opening_fees ~head store book parent op ~wire_len)
  | _ -> Lwt.return_error R.service_unavailable

let program_budget op params =
  let read target n =
    if String.length n > 0 && String.length n <= String.length (string_of_int max_int)
      && n.[0] <> '0' && String.for_all (function '0'..'9' -> true | _ -> false) n
    then Ok (target, Z.of_string n) else Error "expected positive decimal Program vm_budget" in
  match params with
  | `List [_; `Assoc ["vm_budget", `String n]] -> read None n
  | `List [_; `Assoc (["vm_budget", `String n; "to_", `String target] | ["to_", `String target; "vm_budget", `String n])]
    when op = T.LegacyCall -> read (Some target) n
  | _ -> Error "expected positive decimal Program vm_budget"

let asks_work = function
  | `List (_ :: rest) -> List.exists (function `Assoc fields -> List.mem_assoc "vm_budget" fields | _ -> false) rest
  | _ -> false

let old_quote prior params =
  if asks_work params then Lwt.return_error (R.invalid_params "Program work price is not assigned") else prior params

let program_response (parent : K.Head_record.t) op (offer : F.reserve) =
  let raw n = `String (Z.to_string n) in
  `Assoc ["fee_format", `String "measured_program"; "operation", `String (T.op_type_to_string op);
    "vm_budget", raw offer.work; "operation_floor_raw", raw offer.minimum; "unit_price_raw", raw offer.price;
    "reservation_raw", raw offer.held; "parent_epoch", `Int parent.epoch_id; "parent_root", `String parent.state_root]

let read_program ~rules ~opening_fees ~head store book parent op params =
  match program_budget op params with
  | Error why -> Lwt.return_error (R.invalid_params why)
  | Ok (target, work) ->
    let ( let* ) = Lwt_result.bind in
    let* block = Lwt_result.map_error (fun _ -> R.service_unavailable)
      (K.Fee_state.block ?opening:(opening_fees ()) store book ~parent) in
    let* same = Lwt_result.ok (K.Fee_state.at_tip store block) in
    if not same || head () <> Some parent then Lwt.return_error R.service_unavailable else
    Lwt.return (K.Fee_state.program_offer ?target block ~rules op ~work |> Result.map (program_response parent op)
      |> Result.map_error R.invalid_params)

let create ?(opening_fees = fun () -> None) ~rules ~chain_id store ~head ~prior =
  let quoted = old_quote prior in
  let prior params = match method_op params with
    | Ok op -> Lwt_result.map (terms op K.Resource_lanes.Declared) (quoted params)
    | Error _ -> quoted params in
  if K.Rule_graph.chain_id rules <> chain_id then Error "fee reader network differs" else
  Result.map (function
    | None -> prior
    | Some held -> fun params ->
      let unavailable () = Lwt.return_error R.service_unavailable in
      let invalid reason = Lwt.return_error (R.invalid_params reason) in
      match head () with
      | None -> unavailable ()
      | Some (parent : K.Head_record.t) when parent.epoch_id >= 0 && parent.epoch_id < held.K.Fee_opening.plan.anchor_epoch -> prior params
      | Some parent ->
        match K.Fee_opening.at ~book:held rules ~epoch:(parent.epoch_id + 1) with
        | Error _ -> unavailable ()
        | Ok None -> prior params
        | Ok (Some book) ->
        begin match method_op params with
        | Error reason -> invalid reason
        | Ok op when asks_work params && not (K.Fee_opening.metered book op) -> invalid "Program work price is not assigned"
        | Ok op when K.Fee_opening.full book && not (K.Fee_opening.metered book op) ->
          begin match K.Fee_opening.after book parent, wire_size op params with
          | Ok true, Ok wire_len when K.Fee_opening.signed book op -> Lwt.return (signed_levels ~rules parent book op params ~wire_len)
          | Ok true, Ok wire_len when op = T.CircleCall -> circle_levels ~rules ~opening_fees ~head store book parent op ~wire_len
          | Ok true, Ok wire_len -> read_levels ~opening_fees ~head store book parent op ~wire_len
          | Ok true, Error reason -> invalid reason
          | Ok false, _ -> prior params
          | Error _, _ -> unavailable () end
        | Ok op ->
          match K.Fee_opening.select book parent op with
          | Error _ -> unavailable ()
          | Ok None when K.Fee_opening.metered book op ->
            begin match K.Fee_opening.after book parent with
            | Ok true -> read_program ~rules ~opening_fees ~head store book parent op params
            | Ok false -> prior params | Error _ -> unavailable () end
          | Ok None -> prior params
          | Ok (Some tariff) ->
            match wire_size op params with
            | Error reason -> invalid reason
            | Ok wire_len ->
              let open Lwt.Syntax in
              let+ price = K.Fee_state.price ?opening:(opening_fees ()) ~book store tariff.priced ~parent in
              match price with
              | Error _ -> Error R.service_unavailable
              | Ok _ when head () <> Some parent -> Error R.service_unavailable
              | Ok price -> Result.map (response parent tariff) (F.quote_size tariff ~price op ~wire_len)
                |> Result.map_error R.invalid_params
        end) (K.Fee_opening.hold rules)