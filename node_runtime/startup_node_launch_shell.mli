(* SPDX-License-Identifier: BSD-3-Clause *)
(* Copyright (c) 2023-2026 Octra Labs <dev@octra.org> *)

type deps = {
  p2p_port : int;
  rpc : unit -> unit Lwt.t;
  services : (unit -> unit Lwt.t) list;
  observer : bool;
  follow : bool;
  tick_loop : unit -> unit Lwt.t;
  swarm : Octra_net.P2p_swarm.t option;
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
  exit_fatal : unit -> unit;
}

val run :
  ?duty_head:(unit -> (int64 * Octra_core.Rule_graph.mode) option) ->
  ?relay:((voter:bool -> P2p_tx_handler.reply) * P2p_tx_handler.orders option) ->
  ?orders:P2p_tx_handler.orders ->
  ?ingress:Octra_core.Tx_envelope.ingress ->
  ?bft_mode:bool ->
  ?exit_refused:(unit -> unit) ->
  ?shutdown:(unit -> unit Lwt.t) ->
  deps ->
  unit