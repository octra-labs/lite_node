(* SPDX-License-Identifier: BSD-3-Clause *)
(* Copyright (c) 2023-2026 Octra Labs <dev@octra.org> *)

type tx_callbacks = {
  guard : Octra_net.P2p_tx_gossip_guard.t;
  has_tx : string -> bool;
  find_tx : string -> Octra_core.Transaction.t option;
  sender_pk : Octra_core.Transaction.t -> string option;
  find_account : string -> Octra_core.Ledger.account option;
  add_tx : Octra_core.Transaction.t -> (string, string) result Lwt.t;
  now : unit -> float;
  max_drift : float;
  timed : unit -> bool;
  signing : unit -> Octra_core.Tx_signature.t;
}

type transport = {
  send_tx_gossip : string -> unit;
  send_batch : (unit -> (string * string) option) list -> unit;
  broadcast_tx_gossip : string -> unit;
  report_bad_peer : string -> unit;
  close_peer : unit -> unit;
}

type deps = {
  observer : bool;
  tx : tx_callbacks;
  on_consensus : Octra_net.P2p_conn.t -> Octra_net.P2p_frame.frame -> unit Lwt.t;
  on_resource_compute : Octra_net.P2p_conn.t -> Octra_net.P2p_frame.frame -> unit;
}

type node_deps = {
  observer : bool;
  guard : Octra_net.P2p_tx_gossip_guard.t;
  find_tx : string -> Octra_core.Transaction.t option;
  find_account : string -> Octra_core.Ledger.account option;
  add_tx : Octra_core.Transaction.t -> (string, string) result Lwt.t;
  now : unit -> float;
  max_drift : float;
  timed : unit -> bool;
  signing : unit -> Octra_core.Tx_signature.t;
  driver_ref : Octra_consensus.C_driver.t option ref;
  resource_compute : Resource_compute_service.t option;
}

let frame_tx_gossip payload =
  Octra_net.P2p_frame.{
    msg_type = msg_tx_gossip;
    payload;
  }

let transport_of_peer swarm conn =
  {
    send_tx_gossip = (fun payload ->
      Lwt.async (fun () ->
        Octra_net.P2p_conn.send_tx conn (frame_tx_gossip payload)));
    send_batch = (fun builders -> Lwt.async (fun () ->
      Octra_net.P2p_conn.send_batch conn ~msg_type:Octra_net.P2p_frame.msg_tx_gossip builders));
    broadcast_tx_gossip = (fun payload ->
      Lwt.async (fun () ->
        Octra_net.P2p_swarm.broadcast_except swarm
          ~except:conn.Octra_net.P2p_conn.peer_id
          (frame_tx_gossip payload)));
    report_bad_peer = (fun reason ->
      Octra_net.P2p_swarm.report_bad_peer swarm conn ~reason);
    close_peer = (fun () ->
      Lwt.async (fun () -> Octra_net.P2p_conn.close conn));
  }

let dispatch_tx_deps
    (tx : tx_callbacks)
    (transport : transport) : P2p_swarm_dispatch.tx_deps =
  P2p_swarm_dispatch.{
    guard = tx.guard;
    has_tx = tx.has_tx;
    find_tx = tx.find_tx;
    sender_pk = tx.sender_pk;
    find_account = tx.find_account;
    add_tx = tx.add_tx;
    send_payload = transport.send_tx_gossip;
    send_batch = transport.send_batch;
    broadcast_payload = transport.broadcast_tx_gossip;
    report_bad_peer = transport.report_bad_peer;
    close_peer = transport.close_peer;
    now = tx.now;
    max_drift = tx.max_drift;
    timed = tx.timed;
    signing = tx.signing;
  }

let handle_frame_with_transport
    ?duty_head
    ?reply ?known ?orders ?ingress ?bft_mode
    ~observer
    ~peer_id
    ~(tx : tx_callbacks)
    ~(transport : transport)
    ~on_consensus
    ~on_resource_compute
    frame =
  P2p_swarm_dispatch.handle_frame
    ?duty_head
    ?reply ?known ?orders ?ingress ?bft_mode
    {
      observer;
      peer_id;
      tx = dispatch_tx_deps tx transport;
      on_consensus;
      on_resource_compute;
    }
    frame

let handle_frame ?duty_head ?relay ?orders ?ingress ?bft_mode (deps : deps) swarm conn frame =
  let open Lwt.Syntax in
  let voter = Option.is_some relay && Octra_net.P2p_swarm.voter_link swarm conn in
  let known = if voter then Some Octra_core.Tx_staging.Notices.stop else None in
  let transport = transport_of_peer swarm conn in
  let reply, orders, transport, tx = match relay with
    | None -> None, orders, transport, deps.tx
    | Some (budget, incoming) ->
      let received hash = Option.iter (fun f -> f hash) known; hash in
      let orders = if voter then Option.map (fun (pool : P2p_tx_handler.orders) ->
        {pool with stage = (fun order -> Lwt_result.map received (pool.stage order))}) incoming
        else orders in
      let tx = {deps.tx with add_tx = (fun tx -> Lwt_result.map received (deps.tx.add_tx tx))} in
      Some (budget ~voter), orders, {transport with broadcast_tx_gossip = ignore}, tx in
  let* _ = Octra_net.P2p_conn.until_closed conn (handle_frame_with_transport
    ?duty_head
    ?reply ?known ?orders ?ingress ?bft_mode
    ~observer:deps.observer
    ~peer_id:conn.Octra_net.P2p_conn.peer_id
    ~tx
    ~transport
    ~on_consensus:(fun () -> deps.on_consensus conn frame)
    ~on_resource_compute:(fun () -> deps.on_resource_compute conn frame)
    frame) in
  Lwt.return_unit

let start ?duty_head ?relay ?orders ?ingress ?bft_mode deps swarm =
  Octra_net.P2p_swarm.start swarm ~on_message:(handle_frame ?duty_head ?relay ?orders ?ingress ?bft_mode deps swarm)

let node_tx_callbacks (deps : node_deps) =
  {
    guard = deps.guard;
    has_tx = (fun hash -> deps.find_tx hash <> None);
    find_tx = deps.find_tx;
    sender_pk = (fun tx ->
      Tx_sender_key.resolve
        ~find_account:deps.find_account
        tx);
    find_account = deps.find_account;
    add_tx = deps.add_tx;
    now = deps.now;
    max_drift = deps.max_drift;
    timed = deps.timed;
    signing = deps.signing;
  }

let forward_consensus driver_ref conn frame =
  match !driver_ref with
  | Some driver -> Octra_consensus.C_driver.on_p2p_message driver conn frame
  | None -> Lwt.return_unit

let forward_resource_compute service conn frame =
  match service with
  | Some actor ->
    Lwt.async (fun () ->
      Resource_compute_service.on_message
        actor
        ~source:conn.Octra_net.P2p_conn.peer_id
        frame.Octra_net.P2p_frame.payload)
  | None -> ()

let node_lifecycle_deps (deps : node_deps) =
  {
    observer = deps.observer;
    tx = node_tx_callbacks deps;
    on_consensus = forward_consensus deps.driver_ref;
    on_resource_compute = forward_resource_compute deps.resource_compute;
  }

let node_task ?duty_head ?relay ?orders ?ingress ?bft_mode ~swarm deps =
  Option.map (start ?duty_head ?relay ?orders ?ingress ?bft_mode (node_lifecycle_deps deps)) swarm