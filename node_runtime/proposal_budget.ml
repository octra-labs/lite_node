(* SPDX-License-Identifier: BSD-3-Clause *)
(* Copyright (c) 2023-2026 Octra Labs <dev@octra.org> *)

module T = Octra_core.Transaction
module Senders = Set.Make (String)

type limits = {max_txs : int; max_bytes : int; max_ou : Z.t}
type totals = {count : int; bytes : int; ou : Z.t}

let zero = {count = 0; bytes = 0; ou = Z.zero}

let wire_size request = String.length (T.request_bytes request)

let work private_work = function
  | T.Exact tx -> Octra_core.Resource_lanes.proposal_ou ?private_work tx
  | Budgeted tx -> tx.ou.vm_budget

let add private_work used request bytes = {
  count = used.count + 1;
  bytes = used.bytes + bytes;
  ou = Z.add used.ou (work private_work request);
}

let totals ?private_work ~member =
  List.fold_left (fun used tx -> let request = member tx in
    add private_work used request (wire_size request)) zero

let fits limits used =
  used.count <= limits.max_txs && used.bytes <= limits.max_bytes && Z.leq used.ou limits.max_ou

let too_long room (tx : _ T.body) =
  let exceeds = function Some s -> String.length s > room | None -> false in
  exceeds tx.encrypted_data || exceeds tx.message

let select ?private_work ~limits ~member txs =
  let finish used kept skipped = List.rev kept, skipped, used in
  let rec loop used kept skipped blocked = function
    | [] -> finish used kept skipped
    | rest when used.count >= limits.max_txs || used.bytes >= limits.max_bytes ->
      finish used kept (skipped + List.length rest)
    | tx :: rest ->
      let request = member tx in
      let sender, _ = T.request_position request in
      if Senders.mem sender blocked then loop used kept (skipped + 1) blocked rest else
      let skip () = loop used kept (skipped + 1) (Senders.add sender blocked) rest in
      let room = limits.max_bytes - used.bytes in
      if (match request with T.Exact body -> too_long room body | Budgeted body -> too_long room body) then skip ()
      else let bytes = wire_size request in
        if bytes > room then skip () else
        let next = add private_work used request bytes in
        if fits limits next then loop next (tx :: kept) skipped blocked rest else skip () in
  loop zero [] 0 Senders.empty txs