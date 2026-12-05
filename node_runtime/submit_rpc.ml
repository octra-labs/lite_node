(* SPDX-License-Identifier: BSD-3-Clause *)
(* Copyright (c) 2023-2026 Octra Labs <dev@octra.org> *)

module Rpc = Octra_core.Rpc
module Transaction = Octra_core.Transaction

type rpc_result = (Yojson.Safe.t, Rpc.rpc_error) result

type validate =
  Transaction.t ->
  (string, string * string) result Lwt.t

let ok_lwt v =
  Lwt.return (Ok v)

let err_lwt e =
  Lwt.return (Error e)

type program = Transaction.fee_order -> (string, string * string) result Lwt.t

type accept = Transaction.t -> (string * Tx_view.price option, string * string) result Lwt.t

let unpinned validate tx = Lwt_result.map (fun hash -> hash, None) (validate tx)

let admit ~program ~accept = function
  | Transaction.Exact tx -> accept tx
  | Budgeted order -> match program with
    | Some stage -> unpinned stage order
    | None -> Lwt.return_error ("unsupported_operation", "fee order requires metered execution")

let unpriced _ = Lwt.return Tx_view.Unpriced

let pinned ?program ?(required = unpriced) ~accept params =
  match Tx_view.submit_member ~metered:(Option.is_some program) params with
  | Error e ->
    err_lwt e
  | Ok member ->
    let open Lwt.Syntax in
    let* result = admit ~program ~accept member in
    match result, member with
    | Error ("fee_too_low", ("verification fee is insufficient" as reason)), Exact tx ->
      let+ price = required tx in
      Error (match price with
        | Tx_view.Required {required; _} -> Tx_view.fee_short ~required reason
        | Unpriced | Unread -> Tx_view.submit_rpc_error "fee_too_low" reason)
    | Error (etype, reason), _ ->
      err_lwt (Tx_view.submit_rpc_error etype reason)
    | Ok (tx_hash, pin), Exact tx ->
      let+ price = Option.fold ~none:(required tx) ~some:Lwt.return pin in
      Ok (Tx_view.submit_accepted ~price ~tx_hash tx)
    | Ok (tx_hash, _), Budgeted order ->
      ok_lwt (`Assoc ["tx_hash", `String tx_hash; "status", `String "accepted";
            "nonce", `Int order.nonce; "max_fee", `String (Z.to_string order.ou.max_fee);
            "vm_budget", `String (Z.to_string order.ou.vm_budget)])

let submit ?program ?required ~validate params = pinned ?program ?required ~accept:(unpinned validate) params

let batch ?program ~accept params =
  match Tx_view.submit_batch_params params with
  | Error e ->
    err_lwt e
  | Ok txs_json ->
    let open Lwt.Syntax in
    let* results =
      Lwt_list.map_s
        (fun tx_json ->
          match Tx_view.decode_submit_member ~metered:(Option.is_some program) ~error:"invalid tx" tx_json with
          | Error e ->
            Lwt.return (Tx_view.submit_batch_decode_error e)
          | Ok member ->
            let* result = admit ~program ~accept member in
            let nonce = match member with Exact tx -> tx.nonce | Budgeted tx -> tx.nonce in
            Lwt.return (match result with
              | Ok (tx_hash, _) -> Rpc_view.submit_batch_accepted ~tx_hash ~nonce
              | Error (_, reason) -> Rpc_view.submit_batch_rejected ~reason ~nonce))
        txs_json
    in
    ok_lwt (Rpc_view.submit_batch results)

let submit_batch ?program ~validate params = batch ?program ~accept:(unpinned validate) params

let staging_remove ~notify params =
  match Tx_view.staging_remove_params params with
  | Error e ->
    err_lwt e
  | Ok req ->
    let tx_hash = req.Tx_view.staging_remove_hash in
    match Octra_core.Tx_staging.find_member tx_hash with
    | None ->
      err_lwt (Rpc.not_found "tx not in staging")
    | Some member ->
      match Tx_view.staging_remove_request_auth ~sender:(fst (Transaction.request_position member)) req with
      | Error reason ->
        err_lwt (Rpc.err (-32000) reason None)
      | Ok () ->
        if Octra_core.Tx_staging.remove_by_hash tx_hash then begin
          notify ();
          ok_lwt (Rest_view.staging_removed_response ~tx_hash)
        end else
          err_lwt (Rpc.not_found "tx not in staging")

let private_transfer_tx_json = function
  | `List ((`Assoc _ as tx_json) :: _) ->
    Some (Ok tx_json)
  | `List [`String raw] ->
    Some (Result.map (fun () -> try Yojson.Safe.from_string raw with _ -> `Null) (Octra_net.Json_depth.check raw))
  | _ ->
    None

let private_transfer ~validate params =
  match private_transfer_tx_json params with
  | None ->
    err_lwt (Rpc.malformed_tx "expected [tx_json]")
  | Some tx_json ->
    match Result.bind tx_json Tx_view.decode_network_tx with
    | Error e ->
      err_lwt (Rpc.malformed_tx e)
    | Ok tx ->
      let open Lwt.Syntax in
      let* result = validate tx in
      match result with
      | Ok tx_hash ->
        ok_lwt (Rpc_view.private_transfer_pending ~tx_hash)
      | Error (etype, reason) ->
        err_lwt (Rpc.err (-32000) (etype ^ ": " ^ reason) None)