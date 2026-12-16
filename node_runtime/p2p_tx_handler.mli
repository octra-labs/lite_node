(* SPDX-License-Identifier: BSD-3-Clause *)
(* Copyright (c) 2023-2026 Octra Labs <dev@octra.org> *)

type reply = peer:string -> now:float -> hash:string -> bytes:int -> bool

type orders = {
  find : string -> Octra_core.Transaction.fee_order option;
  stage : Submit_rpc.program;
}

type io = {
  timed : unit -> bool;
  signing : unit -> Octra_core.Tx_signature.t;
  guard : Octra_net.P2p_tx_gossip_guard.t;
  payload : string;
  peer_id : string;
  has_tx : string -> bool;
  find_tx : string -> Octra_core.Transaction.t option;
  sender_pk : Octra_core.Transaction.t -> string option;
  find_account : string -> Octra_core.Ledger.account option;
  add_tx : Octra_core.Transaction.t -> (string, string) result Lwt.t;
  send_payload : string -> unit;
  send_batch : (unit -> (string * string) option) list -> unit;
  broadcast_payload : string -> unit;
  report_bad_peer : string -> unit;
  close_peer : unit -> unit;
  now : unit -> float;
  max_drift : float;
}

val submit_order : (string -> unit) -> orders -> Submit_rpc.program

val handle_tx :
  ?duty:(int64 * Octra_core.Rule_graph.mode) option ->
  ?ingress:Octra_core.Tx_envelope.ingress ->
  ?bft_mode:bool -> io -> Octra_core.Transaction.t -> unit Lwt.t

val handle_legacy :
  ?duty:(int64 * Octra_core.Rule_graph.mode) option ->
  ?ingress:Octra_core.Tx_envelope.ingress ->
  ?bft_mode:bool -> io -> unit Lwt.t

val handle_plan :
  ?reply:reply ->
  ?known:(string -> unit) ->
  ?orders:orders ->
  ?duty:(int64 * Octra_core.Rule_graph.mode) option ->
  ?ingress:Octra_core.Tx_envelope.ingress ->
  ?bft_mode:bool -> io -> unit Lwt.t

val handle :
  ?reply:reply ->
  ?known:(string -> unit) ->
  ?orders:orders ->
  ?duty:(int64 * Octra_core.Rule_graph.mode) option ->
  ?ingress:Octra_core.Tx_envelope.ingress ->
  ?bft_mode:bool -> io -> unit Lwt.t