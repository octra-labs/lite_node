(* SPDX-License-Identifier: BSD-3-Clause *)
(* Copyright (c) 2023-2026 Octra Labs <dev@octra.org> *)

module K = Octra_core
module D = K.Store_chaindata
module S = K.Store_irmin

let require reason value = if not value then failwith reason
let get value = Result.fold ~ok:Fun.id ~error:failwith value
let cap = Z.of_string "1000000000000000"

type state = {root : string; supply : Z.t; reserve : Z.t; clock : string * int64 * int}
type counts = {empty : int; paid : int; fees : Z.t; burn : Z.t}

let read ledger db height =
  let header = D.get_epoch_header db height |> Option.get in
  let index = D.get_epoch_index_commitment db height |> snd |> Option.get in
  let value key =
    let path = ["meta"; key] in
    let page = Lwt_main.run (S.merkle_proof_at_epoch ledger height path) |> get in
    let ledger_state_root = page.ledger_state_root in
    let folded = K.Epoch_index_commitment.folded_state_root ~ledger_state_root ~epoch_index_root:index in
    require "money proof root differs" (folded = header.state_root);
    S.verify_merkle_proof_det ~ledger_state_root ~path ~proof:page.proof |> get |> Option.get in
  let supply = Z.of_string (value "total_supply") and reserve = Z.of_string (value "emission_remaining") in
  let clock = match Yojson.Safe.from_string (value K.Reward_ready.meta_key) with
    | `List [`String schedule; _; _; `String id; _; `Int closed; _] -> schedule, Int64.of_string id, closed
    | _ -> failwith "money clock record differs" in
  require "certified supply and reserve differ" (Z.sign supply >= 0 && Z.sign reserve >= 0 && Z.add supply reserve = cap);
  {root = header.state_root; supply; reserve; clock}

let zero = {empty = 0; paid = 0; fees = Z.zero; burn = Z.zero}

let image ~address ledger db height =
  let state = read ledger db height in
  let commit = Lwt_main.run (S.Store.Branch.find ledger.S.repo ("epoch_" ^ string_of_int height)) |> Option.get in
  let view = K.State_preview.view ledger (Lwt_main.run (S.Store.of_commit commit)) in
  let index = Option.get (snd (D.get_epoch_index_commitment db height)) in
  let root = K.Epoch_index_commitment.folded_state_root ~ledger_state_root:(Lwt_main.run (S.state_hash view)) ~epoch_index_root:index in
  require "wallet ledger root differs" (root = state.root);
  let read who = match Lwt_main.run (S.get_account view who) with
    | None -> failwith "wallet account missing"
    | Some row -> `List [`String (Z.to_string row.balance); `Int row.nonce] in
  let holders = List.map address [0; 1; 2; 3; 4; 12] @ [Proof_request.circle; K.Reward_payout.escrow; K.Validator_registry.escrow_address] in
  let _, period, closed = state.clock in
  let pool = Option.get (Lwt_main.run (S.get_meta view K.Reward_epoch.pool_key)) in
  let data = `Assoc ["height", `Int height; "wallets", `Assoc (List.map (fun who -> who, read who) holders);
    "escrow", `String K.Reward_payout.escrow; "pool", `String pool; "period", `String (Int64.to_string period);
    "closed", `Int closed; "supply", `String (Z.to_string state.supply); "reserve", `String (Z.to_string state.reserve);
    "public", `String (Z.to_string (Lwt_main.run (S.sum_balances view)))] in
  print_endline (Yojson.Safe.to_string data)

let block ~fast before after (header : K.Epochlog.epoch_header) charges acc =
  if before.clock <> after.clock then acc else
  let fees = List.fold_left Z.add Z.zero charges in
  let burn = List.fold_left (fun sum fee ->
    require "system charge not positive" (Z.sign fee > 0);
    Z.add sum (Z.cdiv fee (Z.of_int 5))) Z.zero charges in
  require "open window fee differs" (Z.of_string header.fees_total = fees && Z.of_string header.fees_burned = burn);
  require "fast block changed issuance" (after.supply = Z.sub before.supply burn
    && after.reserve = Z.add before.reserve burn && Z.of_string header.base_reward = Z.zero);
  if not fast then acc else
  {empty = acc.empty + Bool.to_int (charges = []); paid = acc.paid + Bool.to_int (charges <> []);
    fees = Z.add acc.fees fees; burn = Z.add acc.burn burn}

let finish acc =
  require "missing fast open window fee comparison" (acc.empty > 0 && acc.paid > 0);
  Printf.printf "fast_empty = %d fast_paid = %d fees = %s burn = %s\n%!"
    acc.empty acc.paid (Z.to_string acc.fees) (Z.to_string acc.burn)