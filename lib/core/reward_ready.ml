(* SPDX-License-Identifier: BSD-3-Clause *)
(* Copyright (c) 2023-2026 Octra Labs <dev@octra.org> *)

type context = {
  clock : Reward_time.schedule;
  validators : Octra_consensus.C_types.validator_set;
}

type mark = {
  period : int64;
  window : int;
  head : Reward_time.head;
  signature : string;
}

let meta_key = Reward_wait.time_key
let unopened = "[\"reward_unopened\"]"
let awaiting_bonds = Reward_wait.marker
let ( let* ) = Result.bind

let encode mark =
  Yojson.Safe.to_string (`Assoc ["reward_window", `List [
    `String (Int64.to_string mark.period); `Int mark.window;
    `String (Int64.to_string mark.head.height); `String mark.head.root;
    `String (Base64.encode_exn mark.signature)]])

let decode = function
  | None -> Error "reward ready message is missing"
  | Some raw when String.length raw > 1024 -> Error "reward ready message too large"
  | Some raw ->
    try match Yojson.Safe.from_string raw with
    | `Assoc ["reward_window", `List [`String period; `Int window;
        `String height; `String root; `String signature]] ->
      let period_id = Int64.of_string period in
      let head_id = Int64.of_string height in
      let signature_raw = Base64.decode_exn signature in
      if period_id < 0L || head_id < 0L || window < 0
        || Int64.to_string period_id <> period || Int64.to_string head_id <> height
        || String.length signature_raw <> 64 || Base64.encode_exn signature_raw <> signature then
        Error "invalid reward ready fields"
      else Ok {period = period_id; window; head = {height = head_id; root}; signature = signature_raw}
    | _ -> Error "invalid reward ready fields"
    with Yojson.Json_error _ | Failure _ | Invalid_argument _ -> Error "invalid reward ready encoding"

let load context = function
  | None -> Error "reward time state is missing"
  | Some raw when raw = unopened -> Error "reward opening is not sealed"
  | Some raw -> Reward_time.decode context.clock ~validators:context.validators raw

let lookup fetch =
  Lwt.catch (fun () -> Lwt.map (fun (_, set) -> Ok set) (fetch ())) (function
    | Failure reason | Invalid_argument reason -> Lwt.return_error reason
    | error -> Lwt.fail error)

let load_saved decode context = function
  | None -> Lwt.return_error "reward time state is missing"
  | Some raw when raw = unopened -> Lwt.return_error "reward opening is not sealed"
  | Some raw -> decode context.clock ~validators:context.validators raw

let load_using ~lookup = load_saved (Reward_time.decode_using ~lookup)

let load_at store ~epoch context =
  let read = Reward_assignment.in_epoch store ~clock:context.clock ~epoch in
  load_using ~lookup:(fun slot -> lookup (fun () -> read ~slot)) context

let prepare_work validators ~state ~key ~address ~now_ms ~head =
  let* window = Reward_time.due ?validators state ~signer:address ~now_ms in
  match window with
  | None -> Ok None
  | Some window ->
    let* signed = Reward_time.sign_work ?validators state ~key ~now_ms ~window ~head in
    if signed.signer <> address then Error "reward ready signing address differs"
    else Ok (Some (encode {period = Reward_time.period_id state; window; head; signature = signed.bytes}))

let prepare = prepare_work None
let prepare_with ~validators = prepare_work (Some validators)

let check_envelope ~context ~chain_id ~signing ~least tx =
  if Reward_time.chain_id context.clock <> chain_id then Error "reward ready network differs"
  else if tx.Transaction.op_type <> Transaction.ValidatorReady
    || tx.from <> tx.to_ || not (Z.equal tx.amount Z.zero)
    || tx.encrypted_data <> None then Error "invalid reward ready operation"
  else if Z.lt tx.ou least then Error "reward ready fee is insufficient"
  else Tx_signature.check signing tx

let check_head ~state ~epoch ~root mark =
  if mark.period <> Reward_time.period_id state then Error "reward ready period differs"
  else if mark.head.height >= epoch || root <> Some mark.head.root then Error "reward ready finalized root differs"
  else Reward_time.work_slot state mark.window