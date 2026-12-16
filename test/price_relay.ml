(* SPDX-License-Identifier: BSD-3-Clause *)
(* Copyright (c) 2023-2026 Octra Labs <dev@octra.org> *)

module K = Octra_core
module T = K.Transaction
module N = Octra_node_runtime
module P = N.P2p_tx_handler
module G = Octra_net.P2p_tx_gossip
module F = Octra_net.P2p_frame
module Net = N.P2p_swarm_lifecycle
module Guard = Octra_net.P2p_tx_gossip_guard

let need reason condition = if not condition then failwith reason
let run = Lwt_main.run

let read payload =
  let left, right = Lwt_unix.socketpair Unix.PF_UNIX Unix.SOCK_STREAM 0 in
  run (Lwt.finalize (fun () ->
    Lwt.map snd (Lwt.both (F.write_frame left F.{msg_type = msg_tx_gossip; payload}) (F.read_frame right)))
    (fun () -> Lwt.join [Lwt_unix.close left; Lwt_unix.close right]))

let check ~scope ~stage ~headless order =
  let member = T.Budgeted order in
  let hash = T.request_id member and wire = T.request_wire member in
  let bytes = Yojson.Safe.to_string wire in
  let find id = match K.Tx_staging.find_member id with Some (T.Budgeted value) -> Some value | _ -> None in
  let pool = P.{stage; find} in
  let origin = ref [] in
  let submit = N.Submit_rpc.submit ~program:(P.submit_order (fun msg -> origin := msg :: !origin) pool)
    ~validate:(fun _ -> failwith "order reached exact submission") in
  (match run (submit (`List [wire])) with
  | Ok fields -> need "wallet received a different order id" (Yojson.Safe.Util.member "tx_hash" fields = `String hash)
  | Error error -> failwith error.K.Rpc.message);
  let inv = match !origin with [msg] when G.decode msg = G.Inv [hash] -> msg | _ -> failwith "wallet order not announced" in
  let frame ?orders ?(guard = Guard.create ()) payload =
    let sent = ref [] and shared = ref [] in
    let push value = sent := value :: !sent in
    let unused _ = failwith "order reached exact registration" in
    let tx = Net.{guard; has_tx = (fun _ -> false); find_tx = (fun _ -> None);
      now = (fun () -> order.timestamp); max_drift = 300.; timed = (fun () -> false); signing = (fun () -> scope);
      sender_pk = unused; find_account = unused; add_tx = unused} in
    let transport = Net.{send_tx_gossip = push; send_batch = List.iter (fun build -> Option.iter (fun (_, p) -> push p) (build ()));
      broadcast_tx_gossip = (fun value -> shared := value :: !shared); report_bad_peer = unused; close_peer = unused} in
    run (Net.handle_frame_with_transport ?orders ~bft_mode:true ~observer:false ~peer_id:"payment-peer" ~tx
      ~transport ~on_consensus:unused ~on_resource_compute:unused (read payload));
    List.rev !sent, List.rev !shared in
  let empty = {pool with find = (fun _ -> None)} in
  let get = match frame ~orders:empty inv with
    | [msg], [] when G.decode msg = G.Get [hash] -> msg | _ -> failwith "missing order not requested" in
  let reply = match frame ~orders:pool get with
    | [msg], [] when G.decode msg = G.Tx {hash; tx_json = bytes} -> msg
    | _ -> failwith "sender changed signed order bytes" in
  need "disabled price table served order" (frame get = ([], []));
  K.Tx_staging.clear ();
  let blank () = K.Tx_staging.staging_size () = 0 && find hash = None in
  need "second queue already has order" (blank ());
  let broken = {order with T.signature = Base64.encode_exn (String.make 64 's')} in
  let changed = T.Budgeted broken in
  let bad = G.encode (G.Tx {hash = T.request_id changed; tx_json = Yojson.Safe.to_string (T.request_wire changed)}) in
  need "unpriced peer queued a paid order" (frame reply = ([], []) && blank ());
  need "missing fee parent allowed relay" (frame ~orders:{pool with stage = headless} reply = ([], []) && blank ());
  let guard = Guard.create () in
  need "other signature relayed" (frame ~orders:pool ~guard bad = ([], []) && blank ());
  need "checked order not announced" (frame ~orders:pool ~guard reply = ([], [inv]) && find hash = Some order);
  need "duplicate order announced" (frame ~orders:pool ~guard reply = ([], []) && K.Tx_staging.staging_size () = 1);
  Printf.printf "event = program_relay op = %s stock_rpc = 1 peer_order = 1 peer_announcements = 1 duplicate_announcements = 0\n%!"
    (T.op_type_to_string order.op_type)