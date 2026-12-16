(* SPDX-License-Identifier: BSD-3-Clause *)
(* Copyright (c) 2023-2026 Octra Labs <dev@octra.org> *)

module K = Octra_core
module T = K.Transaction
module L = K.Resource_lanes
module X = K.Epoch_exec
module G = K.Rule_graph
module R = K.Rpc
module J = Yojson.Safe

type ask = {op : T.op_type; target : string; method_name : string; message : string; caller : string; amount : Z.t}

type cost = {work : int; checks : int}

type answer = Measured of {cost : cost; ou : Z.t} | Refused of string | Unavailable of string | Limited

let validator_reason = "work estimate needs a node outside the validator set"

let checks_room op = if L.check_call op then K.Private_slots.pvac_units else 0

let probe ~price ~balance ~enhanced_update (ask : ask) =
  let budget = if ask.op = T.CircleCall then L.circle_budget ~enhanced_update else L.default_budget (L.of_op ask.op) in
  let cap = Z.cdiv budget.max_ou L.work_rate in
  let full = Z.add cap (Z.mul (Z.of_int (checks_room ask.op)) price) in
  Z.max T.call_minimum (Z.min full (Z.sub balance ask.amount))

let needed ~price ~floor {work; checks} =
  let raw = if work <= L.vm_floor then Z.zero else Z.cdiv (Z.of_int work) L.work_rate in
  Z.max (Z.max T.call_minimum floor) (Z.add (Z.mul (Z.of_int checks) price) raw)

let settle ~price ~floor ~ou cost =
  if Z.leq (needed ~price ~floor cost) ou then Measured {cost; ou}
  else Refused "estimate_differs:call work at the estimated ou exceeds it"

let request (ask : ask) ~nonce ~ts ou =
  {T.from = ask.caller; to_ = ask.target; public_key = None; amount = ask.amount; nonce; ou; timestamp = ts;
    signature = ""; op_type = ask.op; message = Some ask.message; encrypted_data = Some ask.method_name}

let number name raw = match J.Util.member name (J.from_string raw) with
  | `Int value -> Some value
  | _ -> None
  | exception (Yojson.Json_error _ | J.Util.Type_error _) -> None

let read_run outcome receipt = match outcome, receipt with
  | Ok (X.Confirmed _), Some raw ->
    Option.fold ~none:(Error "receipt_work_missing:confirmed call without receipt work")
      ~some:(fun work -> Ok {work; checks = Option.value (number "checks" raw) ~default:0}) (number "effort" raw)
  | Ok (X.Confirmed _), None -> Error "receipt_missing:confirmed call without receipt"
  | Ok (X.Rejected_after_fee row), _ -> Error (row.error_type ^ ":" ^ row.reason)
  | Error (kind, why), _ -> Error (kind ^ ":" ^ why)

let digits text = text <> "" && String.length text <= T.network_number_chars
  && String.for_all (function '0'..'9' -> true | _ -> false) text

let message = function
  | None -> Ok "[]"
  | Some (`List _ as items) -> Ok (J.to_string items)
  | Some (`String text) -> Ok text
  | Some _ -> Error (R.invalid_params "expected method params as a list or its text")

let amount = function
  | None -> Ok Z.zero
  | Some (`String text) when digits text -> Ok (Z.of_string text)
  | Some (`Int value) when value >= 0 -> Ok (Z.of_int value)
  | Some _ -> Error (R.invalid_params "expected amount as a decimal string")

let asks params = Option.is_some (R.param_json params 2)

let ask op ~target params =
  let ( let* ) = Result.bind in
  let* method_name = R.require_string params 2 "method" in
  let* message = message (R.param_json params 3) in
  let* caller = R.require_address params 4 "caller" in
  let* amount = amount (R.param_json params 5) in
  if String.length message > Octra_vm.Program_rpc.view_params_limit then Error (R.invalid_params "method params exceed limit")
  else Ok {op; target; method_name; message; caller; amount}

let fields (ask : ask) ou {work; checks} =
  ["method", `String ask.method_name; "caller", `String ask.caller; "work", `String (string_of_int work)]
  @ (if L.check_call ask.op then ["checks", `Int checks] else [])
  @ ["ou_needed", `String (Z.to_string ou)]

let reply = function
  | Measured {cost; ou} -> Ok (cost, ou)
  | Refused reason -> Error (R.err 118 "preview refused" (Some (`String reason)))
  | Unavailable reason -> Error (R.err 110 "service unavailable" (Some (`String reason)))
  | Limited -> Error Rpc_dispatch.read_limit

let modes rules ~epoch =
  match G.circle rules ~epoch, G.wasm_compute rules ~epoch, G.object_cost rules ~epoch with
  | Ok circle, Ok wasm, Ok cost -> Ok (circle, wasm, cost = G.Active)
  | Error fault, _, _ | _, Error fault, _ | _, _, Error fault -> Error (G.fault_message fault)

let once ~chain_id ~trust ~modes:(circle_mode, wasm_compute_mode, object_cost) ~(policy : X.fold_ctx) ~prices
    ~(parent : K.Head_record.t) (backend : X.backend) ledger ask ou =
  let open Lwt.Syntax in
  let backend = {backend with X.ledger; ops = X.ledger_ops ledger; prices = Some prices} in
  let nonce = 1 + Option.fold ~none:0 ~some:(fun (account : K.Ledger_types.account) -> account.nonce)
    (K.Ledger.find_opt ledger ask.caller) in
  let saved = ref None and used = ref 0 in
  let take () = if !used < checks_room ask.op then (incr used; true) else false in
  let slot lane = lane <> L.Pvac || take () in
  let env = {X.chain_id; epoch_id = parent.epoch_id + 1; proposer_addr = "";
    validator_addrs = []; validator_pubkeys = []; prev_state_root = parent.state_root; epoch_ts = parent.ts;
    ready_state_root_at = None; ready_max_lag = -1} in
  let* () = backend.begin_batch policy.account_mode in
  Lwt.finalize (fun () ->
    Lwt.catch (fun () ->
      let+ outcome = Consensus_vm_transition.process_tx ~slot ~save_receipt_raw:(fun ~tx_hash:_ ~json -> saved := Some json)
        ~backend ~env ~circle_mode ~wasm_compute_mode ~program_trust:trust ~object_cost (request ask ~nonce ~ts:parent.ts ou) in
      Result.map_error (fun reason -> Refused reason) (read_run outcome !saved))
      (function
        | K.Private_slots.Full -> Lwt.return_error (Refused "private_slots:call checks exceed block units")
        | error -> Lwt.fail error))
    (fun () -> K.Store_irmin.abort_epoch_batch backend.store; Lwt.return_unit)

let measured ~rules ~store ~ledger ~trust ~floor ~(parent : K.Head_record.t) ~prices ask =
  let open Lwt.Syntax in
  let epoch = parent.epoch_id + 1 and chain_id = G.chain_id rules in
  let price = Option.value (K.Fee_state.check_price (Some prices)) ~default:Z.zero in
  let update = if ask.op = T.CircleCall then G.circle_update rules ~epoch else Ok false in
  match Set_rule.execution rules ~chain_id ~epoch, modes rules ~epoch, update with
  | Error reason, _, _ | _, Error reason, _ -> Lwt.return (Unavailable reason)
  | _, _, Error fault -> Lwt.return (Unavailable (G.fault_message fault))
  | Ok fold, Ok modes, Ok enhanced_update ->
    match fold epoch with
    | Error reason -> Lwt.return (Unavailable reason)
    | Ok policy ->
      let+ found = K.State_preview.with_preview ~rules ~base_store:store ~base_ledger:ledger ~proof_mode:policy.standard_mode
        ~math:policy.math ~fold ~epoch_id:epoch ~proposal_id:"work_estimate"
        ~expected_prev_root:(K.Head_record.ledger_state_root parent) (fun backend ->
          match K.Ledger.freeze backend.X.ledger with
          | Error reason -> Lwt.return_error reason
          | Ok snap ->
            let attempt = once ~chain_id ~trust ~modes ~policy ~prices ~parent backend in
            let balance = Option.fold ~none:Z.zero ~some:(fun (account : K.Ledger_types.account) -> account.balance)
              (K.Ledger.find_opt backend.ledger ask.caller) in
            let* first = attempt backend.ledger ask (probe ~price ~balance ~enhanced_update ask) in
            match first with
            | Error answer -> Lwt.return_ok answer
            | Ok first ->
              let ou = needed ~price ~floor first in
              let+ second = attempt (K.Ledger.thaw backend.store snap) ask ou in
              Ok (Result.fold ~ok:(settle ~price ~floor ~ou) ~error:Fun.id second)) in
      Result.fold ~ok:Fun.id ~error:(fun reason -> Unavailable reason) found

let failed = function
  | K.Exec_resource.Unavailable _ | K.Exec_resource.Exhausted _ | Out_of_memory | Stack_overflow ->
    Some (Unavailable "work estimate resources unavailable")
  | Local_fault.Policy_unavailable reason -> Some (Unavailable reason)
  | _ -> None

let run ~rules ~store ~ledger ~trust ~validator ~floor ~parent ~prices (ask : ask) =
  let open Lwt.Syntax in
  let limit = Octra_vm.Program_rpc.view_seconds *. float_of_int (1 + checks_room ask.op) in
  let selected () = Lwt.catch (fun () ->
    K.Exec_resource.select ~limit ~running:(fun () -> true) (fun () ->
      K.Exec_resource.run ~hash:"work-estimate" (fun () -> measured ~rules ~store ~ledger ~trust ~floor ~parent ~prices ask)))
    (function
      | Lwt.Canceled -> Lwt.fail Lwt.Canceled
      | error ->
        match failed error with
        | Some answer -> Lwt.return answer
        | None ->
          Log.warn "rpc" "event = work_estimate_failed reason = %s" (Printexc.to_string error);
          Lwt.return (Unavailable "work estimate failed")) in
  let timer () =
    let* () = Lwt_unix.sleep limit in
    Lwt.return (Unavailable "work estimate time limit exceeded") in
  if validator then Lwt.return (Unavailable validator_reason)
  else if not (Rpc_dispatch.take_read ()) then Lwt.return Limited
  else K.Rpc_work.run ~busy:(fun () -> Lwt.return (Unavailable "work estimate is busy"))
    (fun () -> Lwt.pick [selected (); timer ()])