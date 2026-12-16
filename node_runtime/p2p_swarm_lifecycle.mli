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

val node_tx_callbacks :
  node_deps ->
  tx_callbacks

val node_lifecycle_deps :
  node_deps ->
  deps

val handle_frame_with_transport :
  ?duty_head:(unit -> (int64 * Octra_core.Rule_graph.mode) option) ->
  ?reply:P2p_tx_handler.reply ->
  ?known:(string -> unit) ->
  ?orders:P2p_tx_handler.orders ->
  ?ingress:Octra_core.Tx_envelope.ingress ->
  ?bft_mode:bool ->
  observer:bool ->
  peer_id:string ->
  tx:tx_callbacks ->
  transport:transport ->
  on_consensus:(unit -> unit Lwt.t) ->
  on_resource_compute:(unit -> unit) ->
  Octra_net.P2p_frame.frame ->
  unit Lwt.t

val start :
  ?duty_head:(unit -> (int64 * Octra_core.Rule_graph.mode) option) ->
  ?relay:((voter:bool -> P2p_tx_handler.reply) * P2p_tx_handler.orders option) ->
  ?orders:P2p_tx_handler.orders ->
  ?ingress:Octra_core.Tx_envelope.ingress ->
  ?bft_mode:bool ->
  deps ->
  Octra_net.P2p_swarm.t ->
  unit Lwt.t

val handle_frame :
  ?duty_head:(unit -> (int64 * Octra_core.Rule_graph.mode) option) ->
  ?relay:((voter:bool -> P2p_tx_handler.reply) * P2p_tx_handler.orders option) ->
  ?orders:P2p_tx_handler.orders ->
  ?ingress:Octra_core.Tx_envelope.ingress ->
  ?bft_mode:bool ->
  deps -> Octra_net.P2p_swarm.t -> Octra_net.P2p_conn.t -> Octra_net.P2p_frame.frame -> unit Lwt.t

val node_task :
  ?duty_head:(unit -> (int64 * Octra_core.Rule_graph.mode) option) ->
  ?relay:((voter:bool -> P2p_tx_handler.reply) * P2p_tx_handler.orders option) ->
  ?orders:P2p_tx_handler.orders ->
  ?ingress:Octra_core.Tx_envelope.ingress ->
  ?bft_mode:bool ->
  swarm:Octra_net.P2p_swarm.t option ->
  node_deps ->
  unit Lwt.t option