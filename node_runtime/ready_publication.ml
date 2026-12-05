(* SPDX-License-Identifier: BSD-3-Clause *)
(* Copyright (c) 2023-2026 Octra Labs <dev@octra.org> *)

module Head = Octra_core.Head_manifest

type parent = {same : bool; current : unit -> bool; verify : unit -> (unit, string) result}
type witness = {absent : unit -> bool; parent : unit -> (parent, string) result}
type ticket = {
  hash : string; head : Head.t; base : string; marked : bool Atomic.t;
  notify : Lwt_unix.notification; event : unit Lwt.t; wake : unit Lwt.u; signal : bool Lwt.t;
  mutable gossip : bool; mutable rpc : bool;
}
type pool = {mutable entries : ticket list}

let create () = {entries = []}
let observe : (pool -> string -> Head.t -> witness -> unit) Lwt.key = Lwt.new_key ()
let reader : (unit -> unit) Lwt.key = Lwt.new_key ()
let missing pool base head check =
  Option.iter (fun note -> note pool base head check) (Lwt.get observe)

let watches = Atomic.make []
let notify = lazy (Lwt_unix.make_notification (fun () ->
  List.iter (fun t -> if Atomic.get t.marked && Lwt.is_sleeping t.event then
    Lwt.wakeup_later t.wake ()) (Atomic.get watches)))

let mark t =
  if Atomic.compare_and_set t.marked false true then Lwt_unix.send_notification t.notify

let publish base height =
  List.iter (fun t ->
    if t.base = base && Int64.of_int t.head.epoch_id = height then mark t) (Atomic.get watches)

exception Duplicate

let receive handle =
  let free, wake = Lwt.task () in
  let release () = if Lwt.is_sleeping free then Lwt.wakeup_later wake () in
  let work = Lwt.with_value reader (Some release) (fun () ->
    Lwt.catch handle (function Duplicate -> Lwt.return_unit | exn -> Lwt.fail exn)) in
  Lwt.on_failure work (fun exn ->
    if Lwt.state free = Lwt.Return () && exn <> Lwt.Canceled then
      Log.warn "p2p" "event = ready_receive_failed reason = %s" (Printexc.to_string exn));
  Lwt.choose [work; free]

let reserve pool base head hash =
  match List.find_opt (fun t -> t.head = head && t.hash = hash) pool.entries with
  | Some t -> Some t
  | None when List.length pool.entries >= Octra_core.Validator_policy.max_validators -> None
  | None ->
    let event, wake = Lwt.task () in
    let timeout = Lwt_unix.sleep Octra_net.P2p_conn.read_idle_timeout_s in
    let signal = Lwt.pick [Lwt.map (fun () -> true) event; Lwt.map (fun () -> false) timeout] in
    let t = {base; head; hash; marked = Atomic.make false; notify = Lazy.force notify;
      event; signal; wake; rpc = false; gossip = false} in
    pool.entries <- t :: pool.entries;
    Atomic.set watches (t :: Atomic.get watches);
    Some t

let drop pool t gossip =
  if gossip then t.gossip <- false else t.rpc <- false;
  if not (t.gossip || t.rpc) then begin
    pool.entries <- List.filter ((!=) t) pool.entries;
    Atomic.set watches (List.filter ((!=) t) (Atomic.get watches));
    Lwt.cancel t.signal
  end

let stage ~hash attempt =
  let open Lwt.Syntax in
  let held = ref None and refusal = ref None and duplicate = ref false in
  let release = Lwt.get reader in
  let gossip = Option.is_some release in
  let note pool base head check =
    if Option.is_none !held then match reserve pool base head (hash ()) with
    | None -> refusal := Some "validator ready publication queue is full"
    | Some t when gossip && t.gossip -> duplicate := true
    | Some t when not gossip && t.rpc -> refusal := Some "validator ready publication already awaited"
    | Some t ->
      if gossip then t.gossip <- true else t.rpc <- true;
      held := Some (pool, t, check);
      if not (check.absent ()) then mark t in
  Lwt.finalize (fun () ->
    let* first = Lwt.with_value observe (Some note) (fun () -> attempt None) in
    if !duplicate then Lwt.fail Duplicate else match first, !held, !refusal with
    | Error _, Some (_, t, check), _ ->
      Option.iter (fun free -> free ()) release;
      let* published = Lwt.protected t.signal in
      if not published then Lwt.return_error "validator ready publication wait expired" else
      let* () = Lwt.pause () in
      (match check.parent () with Error why -> Lwt.return_error why | Ok parent -> attempt (Some parent))
    | Error _, None, Some why -> Lwt.return_error why
    | _ -> Lwt.return first)
    (fun () -> Option.iter (fun (pool, t, _) -> drop pool t gossip) !held; Lwt.return_unit)