(* SPDX-License-Identifier: BSD-3-Clause *)
(* Copyright (c) 2023-2026 Octra Labs <dev@octra.org> *)

module C = Octra_core
module G = C.Rule_graph
module H = C.Head_record
module S = C.Store_irmin
module M = C.Wallet_material

let unavailable = "pre_verify_unavailable: wallet key"

let assigned at tx =
  match at with
  | Some (rules, epoch) when M.payment tx.C.Transaction.op_type && G.chain_id rules = "octra-mainnet"
    && G.table_started rules ~epoch -> Some (rules, epoch)
  | _ -> None

let table_pin rules epoch =
  if epoch <= 0L || epoch > Int64.of_int32 Int32.max_int then None else
  let height = Int64.to_int epoch in
  Option.map (fun digest (graph, at) ->
    at = epoch && G.table_hash_at graph ~epoch:height = Some digest) (G.table_hash_at rules ~epoch:height)

let pin ?frame store ~head ~rules ~epoch address =
  let open Lwt_result.Syntax in
  let height = Int64.to_int epoch in
  let inspect tree =
    match M.reader (Some rules) ~epoch:height store with
    | None -> Lwt.return_error unavailable
    | Some reader ->
      let open Lwt.Syntax in
      let+ result = M.check ~tree ~priority:Speculative reader address in
      Ok (Result.map_error (fun why -> if why = M.absent then "wallet public key not registered" else snd why) result) in
  let read parent =
    match G.opening_ledger rules with
    | Some (old, _) when old.H.epoch_id = parent.H.epoch_id ->
      (match frame with
      | Some frame when old = parent ->
        let* tree = Lwt_result.ok (Opening_frame.wallet_tree frame ~rules ~head store) in
        (match tree with Some tree -> inspect tree | None -> Lwt.return_error unavailable)
      | _ -> Lwt.return_error unavailable)
    | _ ->
      let* snap = S.capture_read_snapshot_at ?index_root:parent.epoch_index_root store
        ~epoch_id:(Int64.pred epoch) ~state_root:parent.state_root |> Lwt_result.map_error (fun _ -> unavailable) in
      if Some snap.commit_hash <> parent.irmin_commit || snap.state_root <> H.ledger_state_root parent
      then Lwt.return_error unavailable else inspect snap.tree in
  match head (), table_pin rules epoch with
  | Some parent, Some matches when Int64.of_int parent.H.epoch_id = Int64.pred epoch ->
    let current row = matches row && head () = Some parent in
    Lwt.catch (fun () ->
      let* result = read parent in
      if current (rules, epoch) then Lwt.return (Result.map (fun () -> current) result) else Lwt.return_error unavailable)
      (function (Out_of_memory | Stack_overflow | Sys.Break | Lwt.Canceled) as exn -> Lwt.fail exn
        | _ -> Lwt.return_error unavailable)
  | _ -> Lwt.return_error unavailable