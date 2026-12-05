(* SPDX-License-Identifier: BSD-3-Clause *)
(* Copyright (c) 2023-2026 Octra Labs <dev@octra.org> *)

module Senders = Set.Make (String)

type limits = { fhe : int; stealth : int }
type t = { left : limits; keys : int option; debits : Senders.t }

exception Full

let pvac_units = 2

let fhe_units = 1

let limits ~rate graph ~epoch =
  if Rule_graph.chain_id graph <> "octra-mainnet" || not (Rule_graph.has_table graph) then Ok None
  else Result.map (function
  | Rule_graph.Prior -> None
  | Rule_graph.Active ->
    match rate with
    | Resource_lanes.Signed _ -> Some ({fhe = pvac_units; stealth = pvac_units}, Some fhe_units)
    | Resource_lanes.Declared ->
      let proof lane =
        let budget = Resource_lanes.default_budget lane in
        min budget.max_txs budget.max_proof in
      let pvac = proof Resource_lanes.Pvac in
      Some ({fhe = pvac + proof Resource_lanes.Fhe; stealth = pvac}, None)) (Rule_graph.epoch_time graph ~epoch)

let assigned graph ~epoch =
  if Rule_graph.chain_id graph <> "octra-mainnet" || not (Rule_graph.has_table graph) then Ok None
  else
    let chain_id = Rule_graph.chain_id graph in
    Result.bind (Fee_opening.call_rate ~rules:graph ~chain_id (Int64.of_int epoch)) (fun rate ->
      Result.map_error Rule_graph.fault_message (limits ~rate graph ~epoch))

let create ?keys limits =
  { left = {fhe = max 0 limits.fhe; stealth = max 0 limits.stealth}; keys = Option.map (max 0) keys;
    debits = Senders.empty }

let units keys (op : Transaction.op_type) = match op, keys with
  | (KeySwitch | CircleBalanceCellPut | CircleRegisterCellPut), Some _ -> false, false, false, true
  | (EncryptOp | ClaimOp | KeySwitch), _ -> true, false, false, false
  | DecryptOp, _ -> true, false, true, false
  | StealthOp, _ -> true, true, true, false
  | _ -> false, false, false, false

let reserve t (tx : Transaction.t) =
  let fhe, stealth, debit, key = units t.keys tx.op_type in
  if (fhe && t.left.fhe = 0)
     || (stealth && t.left.stealth = 0)
     || (key && t.keys = Some 0)
     || (debit && Senders.mem tx.from t.debits)
  then None
  else Some {
    left = {
      fhe = t.left.fhe - (if fhe then 1 else 0);
      stealth = t.left.stealth - (if stealth then 1 else 0);
    };
    keys = Option.map (fun left -> if key then left - 1 else left) t.keys;
    debits = if debit then Senders.add tx.from t.debits else t.debits;
  }

let choose ~keys ~limits ~inputs ~ready =
  let verified = List.fold_left (fun set tx ->
    Senders.add (Transaction.hash tx) set) Senders.empty ready in
  let rec next slots blocked selected = function
    | [] -> List.rev selected
    | (tx : Transaction.t) :: rest ->
      if Senders.mem tx.from blocked then next slots blocked selected rest
      else if not (Senders.mem (Transaction.hash tx) verified) then
        next slots (Senders.add tx.from blocked) selected rest
      else match reserve slots tx with
        | None -> next slots (Senders.add tx.from blocked) selected rest
        | Some slots -> next slots blocked (tx :: selected) rest in
  next (create ?keys limits) Senders.empty [] inputs

let select ~limits ~inputs ~ready = choose ~keys:None ~limits ~inputs ~ready