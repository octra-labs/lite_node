(* SPDX-License-Identifier: BSD-3-Clause *)
(* Copyright (c) 2023-2026 Octra Labs <dev@octra.org> *)

type t = { context : Reward_ready.context; policy : Reward_cycle.policy }

let key = Reward_wait.profile_key
let ( let* ) = Result.bind

let encode profile =
  Yojson.Safe.to_string (`List [
    `String (Reward_time.encode_schedule profile.context.clock);
    `String (Reward_cycle.encode_policy profile.policy);
    `String (Octra_consensus.C_codec.encode_validator_set profile.context.validators |> Base64.encode_exn);
  ])

let decode ~chain_id raw =
  try
    if String.length raw > 1048576 then Error "reward profile exceeds limit" else
    match Yojson.Safe.from_string raw with
    | `List [`String clock; `String policy; `String members] ->
      let* clock = Reward_time.decode_schedule clock in
      let* policy = Reward_cycle.decode_policy ~clock policy in
      let validators = Base64.decode_exn members |> Octra_consensus.C_codec.decode_validator_set in
      let* validators = Octra_consensus.C_types.validate_validator_set_shape validators
        |> Result.map_error Octra_consensus.C_types.set_error_message in
      let* _ = Reward_time.create clock ~period:0L ~first:0 ~opening:(String.make 64 '0') ~validators in
      let profile = {context = {clock; validators}; policy} in
      if Reward_time.chain_id clock <> chain_id then Error "reward profile chain differs"
      else if encode profile <> raw then Error "reward profile encoding differs"
      else if chain_id = "octra-mainnet" && not (Reward_time.uses_finalized_clock clock) then
        Error "mainnet reward clock requires finalized membership"
      else Ok profile
    | _ -> Error "invalid reward profile"
  with _ -> Error "invalid reward profile"

let active ?timed rules ~chain_id ~epoch =
  let* table = Rule_graph.table_at ?rules ~chain_id (Int64.of_int epoch) in
  match table with
  | None -> Ok (match timed with
    | Some value -> value
    | None -> chain_id = "octra-mainnet" && Octra_consensus.C_epoch_time_policy.rule_for_epoch
      ~chain_id ~epoch_id:(Int64.of_int epoch) = Octra_consensus.Epoch_time.Ready)
  | Some graph -> Rule_graph.epoch_time graph ~epoch
    |> Result.map ((=) Rule_graph.Active) |> Result.map_error Rule_graph.fault_message

let decode_at rules ~chain_id ~epoch raw =
  let* profile = decode ~chain_id raw in
  let pin = Option.bind rules (fun graph -> match Rule_graph.epoch_time_activation graph with
    | Some plan when epoch = plan.activation_epoch -> Rule_graph.balance_profile graph
    | _ -> None) in
  match pin with
  | Some hash when Digestif.SHA256.(to_hex (digest_string raw)) <> hash -> Error "private opening profile differs"
  | _ -> Ok profile

let select ~active ~chain_id raw =
  if not active then Ok None else
  match raw with
  | None -> Error "reward profile is missing"
  | Some raw -> Result.map Option.some (decode ~chain_id raw)

let load ~rules ~read ~chain_id ~epoch =
  let open Lwt_result.Syntax in
  let* active = Lwt.return (active rules ~chain_id ~epoch) in
  if not active then Lwt.return_ok None else
  let* raw = Lwt_result.ok (read key) in
  match raw with
  | None -> Lwt.return_error "reward profile is missing"
  | Some bytes -> Lwt.return (Result.map Option.some (decode_at rules ~chain_id ~epoch bytes))

let pending_with ?authority ?signing ~least ~work ~context ~time ~epoch tx =
  let chain_id = Reward_time.chain_id context.Reward_ready.clock in
  let* () = Reward_ready.check_envelope ~context ~chain_id ~least
    ~signing:(Option.value signing ~default:(Tx_signature.at ~chain_id ~epoch)) tx in
  if Reward_close.is_close tx.Transaction.message then
    Reward_close.pending ?authority ~state:time ~votes:[] tx |> Result.map (fun _ -> ())
  else
    let* mark = Reward_ready.decode tx.message in
    if mark.period <> Reward_time.period_id time || mark.head.height >= epoch then
      Error "reward period or head differs"
    else
      let* validators = work mark.window in
      Reward_time.note ~validators time ~window:mark.window ~head:mark.head
        {signer = tx.from; bytes = mark.signature} |> Result.map (fun _ -> ())