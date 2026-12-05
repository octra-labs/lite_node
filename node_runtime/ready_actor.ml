(* SPDX-License-Identifier: BSD-3-Clause *)
(* Copyright (c) 2023-2026 Octra Labs <dev@octra.org> *)

type status = Current | Occupied | Consumed | Expired
type activity = Handling | Waiting | Retrying | Halted
type 'a deps = {
  load : unit -> ('a option, string) result Lwt.t;
  restore : unit -> ('a option, string) result Lwt.t;
  save : 'a option -> unit Lwt.t;
  status : 'a -> status Lwt.t;
  send : 'a -> (unit, string) result Lwt.t;
  wait : float -> unit Lwt.t;
  warn : string -> unit;
}
type t = { wake : unit Lwt_mvar.t; stop : unit Lwt.t; halt : unit Lwt.u; done_ : unit Lwt.t; view : activity ref }
type 'a operation = Restore | Load | Save of 'a option
  | Check of 'a | Send of 'a | Retire | Wait | Delay of int
type 'a answer = Restored of ('a option, string) result
  | Loaded of ('a option, string) result | Saved
  | Checked of status | Sent of (unit, string) result | Superseded of string | Tick | Failed of string
type 'a message = Stop | Reply of int * 'a answer
type 'a phase = Working of 'a operation | Sleeping of 'a operation | Stopped
type 'a state = { generation : int; phase : 'a phase; pending : 'a option; retry_s : int }
type 'a effect = Run of int * 'a operation | Warn of string

let initial = {generation = 0; phase = Working Restore; pending = None; retry_s = 0}

let next state phase operation =
  if state.generation = max_int then {state with phase = Stopped}, [Warn "reward actor generation exhausted"]
  else let generation = state.generation + 1 in
    {state with generation; phase}, [Run (generation, operation)]

let work state operation = next state (Working operation) operation
let pause state operation = next state (Sleeping operation) Wait
let pending state = match state.pending with None -> Load | Some tx -> Check tx

let retry state operation reason =
  let retry_s = min 24 (max 3 (2 * state.retry_s)) in
  let state, effects = next {state with retry_s} (Sleeping operation) (Delay retry_s) in
  state, Warn reason :: effects

let delta state = function
  | Stop -> {state with phase = Stopped}, []
  | Reply (generation, _) when generation <> state.generation -> state, []
  | Reply (_, answer) ->
    match state.phase, answer with
    | Stopped, _ -> state, []
    | Working (Send tx), (Failed reason | Sent (Error reason)) -> retry state (Check tx) reason
    | Working (Send _), Superseded reason ->
      let state, effects = work state Retire in state, Warn reason :: effects
    | (Working operation | Sleeping operation), Failed reason -> retry state operation reason
    | Working Restore, Restored (Error reason) -> {state with phase = Stopped}, [Warn reason]
    | Working Restore, Restored (Ok item) ->
      let state = {state with pending = item} in work state (pending state)
    | Working Load, Loaded (Error reason) -> retry state Load reason
    | Working Load, Loaded (Ok None) -> pause {state with retry_s = 0} Load
    | Working Load, Loaded (Ok (Some tx)) -> work {state with pending = Some tx} (Save (Some tx))
    | Working (Save None), Saved -> pause {state with pending = None; retry_s = 0} Load
    | Working Retire, Saved -> work {state with pending = None; retry_s = 0} Load
    | Working (Save (Some tx)), Saved -> work state (Check tx)
    | Working (Check tx), Checked Current -> work state (Send tx)
    | Working (Check tx), Checked Occupied -> pause {state with retry_s = 0} (Check tx)
    | Working (Check _), Checked (Consumed | Expired) -> work state (Save None)
    | Working (Send tx), Sent (Ok ()) -> pause {state with retry_s = 0} (Check tx)
    | Sleeping operation, Tick -> work state operation
    | (Working _ | Sleeping _), (Restored _ | Loaded _ | Saved | Checked _ | Sent _ | Superseded _ | Tick) -> state, []

let create deps =
  let open Lwt.Syntax in
  let wake = Lwt_mvar.create_empty () in
  let stop, halt = Lwt.wait () in
  let execute = function
    | Restore -> Lwt.map (fun value -> Restored value) (deps.restore ())
    | Load -> Lwt.map (fun value -> Loaded value) (deps.load ())
    | Save tx -> Lwt.map (fun () -> Saved) (deps.save tx)
    | Check tx -> Lwt.map (fun value -> Checked value) (deps.status tx)
    | Retire -> Lwt.map (fun () -> Saved) (deps.save None)
    | Send tx ->
      let* reply = deps.send tx in
      (match reply with
       | Ok () -> Lwt.return (Sent reply)
       | Error reason ->
         let+ local = deps.status tx in
         match local with
         | Expired | Consumed -> Superseded reason
         | Current | Occupied -> Sent reply)
    | Wait -> Lwt.map (fun () -> Tick) (Lwt.pick [Lwt_mvar.take wake; deps.wait 3.])
    | Delay seconds ->
      let+ () = deps.wait (float_of_int seconds) in
      ignore (Lwt_mvar.take_available wake); Tick in
  let receive generation operation =
    let response = Lwt.catch (fun () -> execute operation) (function
      | Lwt.Canceled -> Lwt.fail Lwt.Canceled
      | error -> Lwt.return (Failed (Printexc.to_string error))) in
    let response = Lwt.map (fun answer -> Reply (generation, answer)) response in
    let jobs = [(let* () = Lwt.protected stop in Lwt.return Stop); response] in
    let jobs = match operation with Wait | Delay _ -> jobs | _ ->
      (let* () = deps.wait 5. in Lwt.return (Reply (generation, Failed "reward actor request expired"))) :: jobs in
    Lwt.pick jobs in
  let view = ref Handling in
  let rec loop state = function
    | [] -> Lwt.return_unit
    | Warn reason :: effects -> deps.warn reason; loop state effects
    | Run (generation, operation) :: effects ->
      if not (Lwt.is_sleeping stop) then Lwt.return_unit else
      let* message = receive generation operation in
      let state, next = delta state message in
      view := (match state.phase with
        | Stopped -> Halted
        | _ when state.retry_s > 0 -> Retrying
        | Sleeping _ -> Waiting
        | Working _ -> Handling);
      loop state (next @ effects) in
  let done_ = loop initial [Run (initial.generation, Restore)] in
  {wake; stop; halt; done_; view}

let running actor = Lwt.is_sleeping actor.stop && Lwt.is_sleeping actor.done_

let activity actor = if running actor then !(actor.view) else Halted

let wake actor =
  if not (Lwt.is_sleeping actor.stop) || not (Lwt.is_sleeping actor.done_)
    || not (Lwt_mvar.is_empty actor.wake) then false
  else begin ignore (Lwt_mvar.put actor.wake ()); true end

let shutdown actor =
  if Lwt.is_sleeping actor.stop then Lwt.wakeup_later actor.halt ();
  Lwt.protected actor.done_