(* SPDX-License-Identifier: BSD-3-Clause *)
(* Copyright (c) 2023-2026 Octra Labs <dev@octra.org> *)

module C_types = Octra_consensus.C_types
module Log = Octra_log

type deps = {
  committed_head_epoch : unit -> int;
  catchup_active : unit -> bool;
  quarantine_active : unit -> bool;
  find_finalized :
    int ->
    (C_types.finalize * C_types.validator_set) option;
  read_local_root_raw : unit -> string Lwt.t;
  apply_finalized :
    validator_set:C_types.validator_set ->
    C_types.finalize ->
    unit Lwt.t;
}

type node_deps = {
  committed_head_epoch : unit -> int;
  catchup_active : unit -> bool;
  quarantine_active : unit -> bool;
  finality : Consensus_finality_state.callbacks;
  read_local_root_raw : unit -> string Lwt.t;
  apply_finalized :
    validator_set:C_types.validator_set ->
    C_types.finalize ->
    unit Lwt.t;
}

type runner = {
  drain_pending : unit -> unit Lwt.t;
  replay_stashed_while_safe : source:string -> unit Lwt.t;
}

let short_hex8 s =
  String.concat ""
    (List.init
       (min 8 (String.length s))
       (fun i -> Printf.sprintf "%02x" (Char.code s.[i])))

let drain (deps : deps) =
  let open Lwt.Syntax in
  let rec ceiling head =
    if head = max_int then head else
    match deps.find_finalized (head + 1) with
    | Some _ -> ceiling (head + 1)
    | None -> head in
  let through = ceiling (deps.committed_head_epoch ()) in
  let rec loop () =
    let head = deps.committed_head_epoch () in
    if head >= through then Lwt.return_unit else
    let epoch = head + 1 in
    match deps.find_finalized epoch with
    | Some (finalize, validator_set) ->
      Log.info "consensus" "replaying stashed finalized epoch = %d reason = drain" epoch;
      let* () = deps.apply_finalized ~validator_set finalize in
      if deps.committed_head_epoch () <= head then begin
        Log.warn "consensus"
          "event = stashed_replay_no_progress epoch = %d head = %d source = drain"
          epoch (deps.committed_head_epoch ());
        Lwt.return_unit
      end else loop ()
    | None -> Lwt.return_unit in
  loop ()

let rec replay_while_safe ~parent_root (deps : deps) ~source =
  let open Lwt.Syntax in
  if deps.catchup_active () then
    Lwt.return_unit
  else
    let head = deps.committed_head_epoch () in
    let epoch = head + 1 in
    match deps.find_finalized epoch with
    | None -> Lwt.return_unit
    | Some (finalize, validator_set) ->
      let* local_root = deps.read_local_root_raw () in
      if deps.catchup_active () || deps.committed_head_epoch () <> head then
        Lwt.return_unit
      else match parent_root validator_set finalize with
      | Error why ->
        Log.warn "consensus" "event = replay_parent_refused epoch = %d reason = %s" epoch why;
        Lwt.return_unit
      | Ok expected when expected <> local_root ->
        if deps.quarantine_active () then
          Log.info "consensus"
            "quarantine replay paused source = %s epoch = %d local_root = %s prev_root = %s"
            source epoch (short_hex8 local_root) (short_hex8 expected);
        Lwt.return_unit
      | Ok _ ->
        if deps.quarantine_active () then
          Log.warn "consensus"
            "quarantine replay applying stashed finalized epoch = %d source = %s"
            epoch source
        else
          Log.info "consensus"
            "event = stashed_replay_apply epoch = %d source = %s" epoch source;
        let* () = deps.apply_finalized ~validator_set finalize in
        if deps.committed_head_epoch () <= head then begin
          Log.warn "consensus"
            "event = stashed_replay_no_progress epoch = %d head = %d source = %s"
            epoch (deps.committed_head_epoch ()) source;
          Lwt.return_unit
        end else
          replay_while_safe ~parent_root deps ~source

let node_deps (deps : node_deps) =
  {
    committed_head_epoch = deps.committed_head_epoch;
    catchup_active = deps.catchup_active;
    quarantine_active = deps.quarantine_active;
    find_finalized = deps.finality.find_finalized_with_set;
    read_local_root_raw = deps.read_local_root_raw;
    apply_finalized = deps.apply_finalized;
  }

let node_runner ~parent_root (deps : node_deps) =
  let deps = node_deps deps in
  {
    drain_pending = (fun () ->
      drain deps);
    replay_stashed_while_safe = (fun ~source ->
      replay_while_safe ~parent_root deps ~source);
  }