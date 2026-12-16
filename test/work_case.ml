(* SPDX-License-Identifier: BSD-3-Clause *)
(* Copyright (c) 2023-2026 Octra Labs <dev@octra.org> *)

module K = Octra_core
module T = K.Transaction
module X = K.Epoch_exec
module E = Octra_node_runtime.Work_estimate
module J = Yojson.Safe

let need = Opening_payment.require
let z = Z.of_int
let price = z 3000
let caller = "oct" ^ String.make 44 '1'
let target = "oct" ^ String.make 44 '2'
let plenty = z 1_000_000_000

let asked ?(amount = Z.zero) op = {E.op; target; method_name = "m"; message = "[]"; caller; amount}

let needed ?(floor = T.call_minimum) work checks = Z.to_int (E.needed ~price ~floor {E.work; checks})

let probe ?amount op balance = Z.to_int (E.probe ~price ~balance:(z balance) ~enhanced_update:false (asked ?amount op))

let read outcome receipt = match E.read_run outcome receipt with
  | Ok {E.work; checks} -> Printf.sprintf "work = %d checks = %d" work checks
  | Error reason -> reason

let parsed rest = E.ask T.CircleCall ~target (`List ([`String target; `String "call_work"] @ rest))

let shape = function
  | Ok (found : E.ask) -> Printf.sprintf "method = %s message = %s caller = %s amount = %s" found.method_name found.message
    found.caller (Z.to_string found.amount)
  | Error (error : K.Rpc.rpc_error) -> Printf.sprintf "code = %d" error.code

let answer = function
  | Ok (({work; checks} : E.cost), ou) -> Printf.sprintf "work = %d checks = %d ou = %s" work checks (Z.to_string ou)
  | Error (error : K.Rpc.rpc_error) ->
    Printf.sprintf "code = %d data = %s" error.code (Option.fold ~none:"none" ~some:J.to_string error.data)

let check () =
  need "needed differs" (needed 1_000_000 0 = 1000 && needed 1_000_000 2 = 6000 && needed 1_000_001 0 = 1001
    && needed 1_000_001 1 = 4001 && needed 500_000 2 = 6000 && needed 0 0 = 1000
    && needed ~floor:(z 1500) 1_283_671 0 = 1500 && needed ~floor:(z 1500) 1_600_000 0 = 1600);
  need "room differs" (E.checks_room T.ProgramExec = 2 && E.checks_room T.CircleCall = 2);
  need "probe differs" (probe T.CircleCall 1_000_000_000 = 26_000 && probe T.ProgramExec 1_000_000_000 = 16_000
    && probe T.ProgramExec 5000 = 5000 && probe ~amount:(z 2000) T.CircleCall 7000 = 5000 && probe T.CircleCall 300 = 1000
    && probe ~amount:(z 9000) T.ProgramExec 3000 = 1000
    && Z.equal (E.probe ~price ~balance:plenty ~enhanced_update:false (asked T.CircleCall)) (z 26_000)
    && Z.equal (E.probe ~price ~balance:plenty ~enhanced_update:true (asked T.CircleCall))
      (Z.add (Z.cdiv (K.Resource_lanes.circle_budget ~enhanced_update:true).max_ou K.Resource_lanes.work_rate) (z 6000)));
  let cost = {E.work = 1_000_001; checks = 0} in
  need "settle differs" (E.settle ~price ~floor:T.call_minimum ~ou:(z 1000) cost
      = E.Refused "estimate_differs:call work at the estimated ou exceeds it"
    && E.settle ~price ~floor:T.call_minimum ~ou:(z 1001) cost = E.Measured {cost; ou = z 1001}
    && E.settle ~price ~floor:(z 1500) ~ou:(z 1001) cost = E.Refused "estimate_differs:call work at the estimated ou exceeds it");
  let refused = Ok (X.Rejected_after_fee {fee = z 1000; error_type = "circle_call_failed"; reason = "execution reverted"}) in
  let confirmed = Ok (X.Confirmed (z 1000)) in
  need "receipt read differs" (read refused (Some "{\"effort\":5}") = "circle_call_failed:execution reverted"
    && read confirmed None = "receipt_missing:confirmed call without receipt"
    && read confirmed (Some "{\"success\":true}") = "receipt_work_missing:confirmed call without receipt work"
    && read confirmed (Some "{\"effort\":31013,\"checks\":2}") = "work = 31013 checks = 2"
    && read confirmed (Some "{\"effort\":5}") = "work = 5 checks = 0"
    && read confirmed (Some "[") = "receipt_work_missing:confirmed call without receipt work"
    && read (Error ("program_exec_failed", "program check fee exceeds ou")) None = "program_exec_failed:program check fee exceeds ou");
  let full = String.make T.network_number_chars '1' in
  let long = String.make (Octra_vm.Program_rpc.view_params_limit + 1) '1' in
  need "ask differs" (shape (parsed [`String "m"; `List [`Int 1]; `String caller]) = "method = m message = [1] caller = " ^ caller ^ " amount = 0"
    && shape (parsed [`String "m"; `String "[2]"; `String caller; `String "007"]) = "method = m message = [2] caller = " ^ caller ^ " amount = 7"
    && shape (parsed [`String "m"; `List []; `String caller; `Int 5]) = "method = m message = [] caller = " ^ caller ^ " amount = 5"
    && shape (parsed [`String "m"; `List []; `String caller; `String full]) = "method = m message = [] caller = " ^ caller ^ " amount = " ^ full
    && shape (parsed [`String "m"; `List []; `String caller; `Int (-1)]) = "code = -32602"
    && shape (parsed [`String "m"; `List []; `String caller; `String "7a"]) = "code = -32602"
    && shape (parsed [`String "m"; `List []; `String caller; `String ""]) = "code = -32602"
    && shape (parsed [`String "m"; `List []; `String caller; `String (full ^ "1")]) = "code = -32602"
    && shape (parsed [`String "m"; `Assoc []; `String caller]) = "code = -32602"
    && shape (parsed [`String "m"; `String long; `String caller]) = "code = -32602"
    && shape (parsed [`String "m"; `List []; `String "oct0"]) = "code = 109"
    && shape (parsed []) = "code = -32602");
  let fields op = List.map fst (E.fields (asked op) (z 1284) {E.work = 1_283_671; checks = 0}) in
  need "fields differ" (fields T.CircleCall = ["method"; "caller"; "work"; "checks"; "ou_needed"]
    && fields T.ProgramExec = ["method"; "caller"; "work"; "checks"; "ou_needed"]);
  need "reply differs" (answer (E.reply (E.Measured {cost; ou = z 1001})) = "work = 1000001 checks = 0 ou = 1001"
    && answer (E.reply (E.Refused "circle_call_failed:execution reverted")) = "code = 118 data = \"circle_call_failed:execution reverted\""
    && answer (E.reply (E.Unavailable "preview_state_changed")) = "code = 110 data = \"preview_state_changed\""
    && answer (E.reply E.Limited) = "code = 107 data = none"
    && E.validator_reason = "work estimate needs a node outside the validator set");
  print_endline "event = work_case status = passed"