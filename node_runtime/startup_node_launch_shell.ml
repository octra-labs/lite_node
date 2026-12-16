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

let p2p p2p_port =
  Startup_run_shell.p2p_listen_task
    ~listen:Octra_core.P2p.listen
    ~port:p2p_port

let log_observer_mode observer =
  if observer then
    Log.info "init" "event = observer_mode epoch_production = false p2p_shadow = true"

let run ?duty_head ?relay ?orders ?ingress ?bft_mode ?exit_refused ?(shutdown = fun () -> Lwt.return_unit) deps =
  log_observer_mode deps.observer;
  Lwt_main.run (Lwt.finalize (fun () ->
    Startup_run_shell.run_node_runtime
      ?duty_head
      ?relay ?orders ?ingress ?bft_mode
      ?exit_refused
      Startup_run_shell.{
        p2p = p2p deps.p2p_port;
        rpc = deps.rpc;
        services = deps.services;
        observer = deps.observer;
        follow = deps.follow;
        tick_loop = deps.tick_loop;
        swarm = deps.swarm;
        guard = deps.guard;
        find_tx = deps.find_tx;
        find_account = deps.find_account;
        add_tx = deps.add_tx;
        now = deps.now;
        max_drift = deps.max_drift;
        timed = deps.timed;
        signing = deps.signing;
        driver_ref = deps.driver_ref;
        resource_compute = deps.resource_compute;
        exit_fatal = deps.exit_fatal;
      }) shutdown)