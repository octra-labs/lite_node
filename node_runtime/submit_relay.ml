(* SPDX-License-Identifier: BSD-3-Clause *)
(* Copyright (c) 2023-2026 Octra Labs <dev@octra.org> *)

type route = {
  mode : unit -> Consensus_mode.t;
  available : unit -> bool;
  offer : string -> unit;
}

let following ~recovery ~quarantine ~head ~finalized ~queued ~linked =
  not recovery && not quarantine && Option.fold ~none:false ~some:(fun h ->
    let next = Int64.succ (Int64.of_int h) in
    (h = 0 || finalized > 0) && Int64.of_int finalized <= next &&
    Option.fold ~none:true ~some:((>=) next) queued && linked ()) head

module Pool = Octra_core.Tx_staging
module Guard = Octra_net.P2p_tx_gossip_guard

let limits = {Guard.default with max_msgs = Guard.default.max_msgs / 4;
  max_bytes = Guard.default.max_bytes / 4}

let access ?(capacity = limits) ~rpc ~available role =
  if not role.Consensus_mode.observer_enabled then Ok ()
  else if not rpc then Error ("read_only_observer", "observer node is read-only")
  else if role.label = "recovery" || not (available ()) ||
    not (Pool.Notices.room ~count:capacity.max_msgs ~bytes:capacity.max_bytes) then
    Error ("pre_verify_unavailable", "validator relay unavailable")
  else Ok ()

let reply_budget () =
  let guard = Guard.create () in
  fun ~voter ~peer ~now ~hash ~bytes ->
    match Guard.admit ~cfg:limits guard ~now ~peer ~bytes with
    | Guard.Drop _ ->
      if voter then Pool.Notices.withheld ~until:(Guard.retry_at ~cfg:limits guard ~peer ~now) hash;
      false
    | Guard.Accept -> if voter then Pool.Notices.wanted hash; true

let body_batch ~heavy_bytes hashes =
  let module Conn = Octra_net.P2p_conn in
  let keep ((left, room, kept) as state) hash =
    match heavy_bytes hash with
    | None -> left, room, hash :: kept
    | Some bytes when left > 0 && bytes <= room -> left - 1, room - bytes, hash :: kept
    | Some _ -> state in
  let _, _, kept = List.fold_left keep (Conn.tx_input_count, Conn.tx_input_limit, []) hashes in
  List.rev kept

let heavy_body hash =
  let module G = Octra_net.P2p_tx_gossip in
  match Pool.relay_body hash with
  | Some (op, size) ->
    let bytes = G.body_overhead + size in
    if bytes <= G.light_limit && G.parse_kind (Octra_core.Transaction.op_type_to_string op) = Some G.Direct
    then None else Some bytes
  | None -> None

let run ~available ~now ~sleep ~send ~drift ~duty ~confirmed =
  let open Lwt.Syntax in
  let limit = min Guard.default.max_get_reply Guard.default.max_inv_request in
  let rec loop cursor scan_at =
    let* () = sleep 1. in
    if not (available ()) then loop cursor scan_at else
    let stamp = now () in
    let point = lazy (duty stamp) in
    let duty tx = (Lazy.force point) tx in
    let cursor, scan_at = if stamp < scan_at then cursor, scan_at else
      let next, page = Pool.relay_page ~after:cursor ~now:stamp ~drift ~duty ~limit in
      List.iter (Pool.Notices.submit ~confirmed) page;
      next, (if Option.is_none next then stamp +. 60. else stamp +. 1.) in
    let due = Pool.Notices.due ~now:stamp ~limit in
    let current, expired = List.partition (Pool.Notices.current ~now:stamp ~drift ~duty ~confirmed) due in
    List.iter Pool.Notices.stop expired;
    List.iter (Pool.Notices.submit ~confirmed) current;
    let hashes = body_batch ~heavy_bytes:heavy_body current in
    let* reached = if hashes = [] then Lwt.return_true else send hashes in
    if reached then List.iter (Pool.Notices.record ~now:stamp) hashes;
    if not reached then Log.warn "p2p" "event = submit_relay peers = 0 pending = %d" (List.length hashes);
    loop cursor scan_at in
  loop None 0.