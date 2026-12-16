(* SPDX-License-Identifier: BSD-3-Clause *)
(* Copyright (c) 2023-2026 Octra Labs <dev@octra.org> *)

val role_tasks :
  observer:bool ->
  observer_loop:(unit -> 'a) ->
  tick_loop:(unit -> 'a) ->
  'a list

val optional_task :
  'a option ->
  'a list

val task_plan :
  base_tasks:'a list ->
  observer:bool ->
  observer_loop:(unit -> 'a) ->
  tick_loop:(unit -> 'a) ->
  optional:'a option ->
  'a list

val transport_tasks :
  p2p:(unit -> 'a) ->
  rpc:(unit -> 'a) ->
  swarm:'b option ->
  'a list

val node_tasks :
  p2p_task:'a ->
  rpc_task:'a ->
  observer:bool ->
  observer_loop:(unit -> 'a) ->
  tick_loop:(unit -> 'a) ->
  swarm_task:'a option ->
  'a list

type 'a launch_tasks = {
  p2p : unit -> 'a;
  rpc : unit -> 'a;
  swarm : unit -> 'a option;
  observer : bool;
  observer_loop : unit -> 'a;
  tick_loop : unit -> 'a;
}

type node_launch_deps = {
  p2p : unit -> unit Lwt.t;
  rpc : unit -> unit Lwt.t;
  services : (unit -> unit Lwt.t) list;
  observer : bool;
  follow : bool;
  tick_loop : unit -> unit Lwt.t;
  swarm : Octra_net.P2p_swarm.t option;
  swarm_deps : P2p_swarm_lifecycle.node_deps;
}

type node_launch_runtime = {
  p2p : unit -> unit Lwt.t;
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

type join_log = {
  fatal : string -> unit;
  warn : string -> unit;
}

val make_node_swarm_deps :
  observer:bool ->
  guard:Octra_net.P2p_tx_gossip_guard.t ->
  find_tx:(string -> Octra_core.Transaction.t option) ->
  find_account:(string -> Octra_core.Ledger.account option) ->
  add_tx:(Octra_core.Transaction.t -> (string, string) result Lwt.t) ->
  now:(unit -> float) ->
  max_drift:float ->
  timed:(unit -> bool) ->
  signing:(unit -> Octra_core.Tx_signature.t) ->
  driver_ref:Octra_consensus.C_driver.t option ref ->
  resource_compute:Resource_compute_service.t option ->
  P2p_swarm_lifecycle.node_deps

val make_node_launch_deps :
  p2p:(unit -> unit Lwt.t) ->
  rpc:(unit -> unit Lwt.t) ->
  services:(unit -> unit Lwt.t) list ->
  observer:bool ->
  follow:bool ->
  tick_loop:(unit -> unit Lwt.t) ->
  swarm:Octra_net.P2p_swarm.t option ->
  swarm_deps:P2p_swarm_lifecycle.node_deps ->
  node_launch_deps

val make_node_launch_deps_with_swarm :
  p2p:(unit -> unit Lwt.t) ->
  rpc:(unit -> unit Lwt.t) ->
  services:(unit -> unit Lwt.t) list ->
  observer:bool ->
  follow:bool ->
  tick_loop:(unit -> unit Lwt.t) ->
  swarm:Octra_net.P2p_swarm.t option ->
  guard:Octra_net.P2p_tx_gossip_guard.t ->
  find_tx:(string -> Octra_core.Transaction.t option) ->
  find_account:(string -> Octra_core.Ledger.account option) ->
  add_tx:(Octra_core.Transaction.t -> (string, string) result Lwt.t) ->
  now:(unit -> float) ->
  max_drift:float ->
  timed:(unit -> bool) ->
  signing:(unit -> Octra_core.Tx_signature.t) ->
  driver_ref:Octra_consensus.C_driver.t option ref ->
  resource_compute:Resource_compute_service.t option ->
  node_launch_deps

val launch_tasks :
  'a launch_tasks ->
  'a list

val optional_ref_async :
  'a option ref ->
  dispatch:('a -> 'b -> 'c -> unit Lwt.t) ->
  'b ->
  'c ->
  unit

val p2p_swarm_task :
  swarm:Octra_net.P2p_swarm.t option ->
  deps:P2p_swarm_lifecycle.deps ->
  unit Lwt.t option

val node_swarm_task :
  swarm:Octra_net.P2p_swarm.t option ->
  deps:P2p_swarm_lifecycle.node_deps ->
  unit Lwt.t option

val p2p_listen_task :
  listen:(port:int -> callback:('a -> unit Lwt.t) -> unit Lwt.t) ->
  port:int ->
  unit ->
  unit Lwt.t

val node_launch_tasks :
  ?duty_head:(unit -> (int64 * Octra_core.Rule_graph.mode) option) ->
  ?relay:((voter:bool -> P2p_tx_handler.reply) * P2p_tx_handler.orders option) ->
  ?orders:P2p_tx_handler.orders ->
  ?ingress:Octra_core.Tx_envelope.ingress ->
  ?bft_mode:bool ->
  node_launch_deps ->
  unit Lwt.t list

val observer_loop :
  unit ->
  unit Lwt.t

val idle :
  observer:bool ->
  follow:bool ->
  bool

val default_join_log :
  join_log

val exit_fatal : unit -> 'a
val exit_store : ?code:int -> ?exit:(int -> 'a) -> Octra_core.Store_irmin.t -> unit -> 'a
val require_sync : data_dir:string -> chain:string -> store:Octra_core.Store_irmin.t ->
  Sync_need.t -> 'a

val run_join :
  log:join_log ->
  tasks:unit Lwt.t list ->
  exit_fatal:(unit -> unit) ->
  exit_refused:(unit -> unit) ->
  unit Lwt.t

val run_launch_tasks :
  ?exit_refused:(unit -> unit) ->
  unit Lwt.t launch_tasks ->
  exit_fatal:(unit -> unit) ->
  unit Lwt.t

val run_node_launch_tasks :
  ?duty_head:(unit -> (int64 * Octra_core.Rule_graph.mode) option) ->
  ?relay:((voter:bool -> P2p_tx_handler.reply) * P2p_tx_handler.orders option) ->
  ?orders:P2p_tx_handler.orders ->
  ?ingress:Octra_core.Tx_envelope.ingress ->
  ?bft_mode:bool ->
  ?exit_refused:(unit -> unit) ->
  node_launch_deps ->
  exit_fatal:(unit -> unit) ->
  unit Lwt.t

val run_node_runtime :
  ?duty_head:(unit -> (int64 * Octra_core.Rule_graph.mode) option) ->
  ?relay:((voter:bool -> P2p_tx_handler.reply) * P2p_tx_handler.orders option) ->
  ?orders:P2p_tx_handler.orders ->
  ?ingress:Octra_core.Tx_envelope.ingress ->
  ?bft_mode:bool ->
  ?exit_refused:(unit -> unit) ->
  node_launch_runtime ->
  unit Lwt.t