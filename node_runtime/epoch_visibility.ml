(* SPDX-License-Identifier: BSD-3-Clause *)
(* Copyright (c) 2023-2026 Octra Labs <dev@octra.org> *)

type phase =
  | Stable of int
  | Applying of int
  | Finishing of int
  | Stopped of int

type 'a attempt =
  | Applied of 'a
  | Busy

type t = {
  mutable phase : phase;
  changed : unit Lwt_condition.t;
}

let create () = {
  phase = Stable 0;
  changed = Lwt_condition.create ();
}

let begin_apply t =
  match t.phase with
  | Applying _ -> Error "epoch visibility transition is already active"
  | Finishing _ | Stopped _ -> Error "epoch writes are stopping"
  | Stable generation ->
    t.phase <- Applying (generation + 1);
    Ok ()

let finish_apply t =
  let advance next =
    t.phase <- next;
    Lwt_condition.broadcast t.changed ();
    Ok () in
  match t.phase with
  | Stable _ | Stopped _ -> Error "epoch visibility transition is not active"
  | Applying generation -> advance (Stable (generation + 1))
  | Finishing generation -> advance (Stopped (generation + 1))

let rec await_stable t =
  match t.phase with
  | Stable generation | Stopped generation -> Lwt.return generation
  | Applying _ | Finishing _ ->
    let open Lwt.Syntax in
    let* () = Lwt_condition.wait t.changed in
    await_stable t

let with_term t run =
  let signal, wake = Lwt.wait () in
  let handle _ =
    match t.phase with
    | Finishing _ | Stopped _ -> ()
    | Stable generation -> t.phase <- Stopped generation; Lwt.wakeup_later wake ()
    | Applying generation -> t.phase <- Finishing generation; Lwt.wakeup_later wake () in
  let listen signum action =
    let id = Lwt_unix.on_signal signum handle in
    Fun.protect ~finally:(fun () -> Lwt_unix.disable_signal_handler id) action in
  listen Sys.sigterm (fun () -> listen Sys.sigint (fun () ->
    run (fun () ->
      let open Lwt.Syntax in
      let* () = Lwt.protected signal in
      let+ _ = await_stable t in ())))

let stopped t = match t.phase with Stopped _ -> true | _ -> false

let try_apply t apply =
  match begin_apply t with
  | Error _ ->
    let open Lwt.Syntax in
    let+ _ = await_stable t in
    Busy
  | Ok () ->
    Lwt.finalize
      (fun () ->
        let open Lwt.Syntax in
        let+ value = apply () in
        Applied value)
      (fun () ->
        match finish_apply t with
        | Ok () -> Lwt.return_unit
        | Error error -> Lwt.fail_with error)

let same_generation t generation =
  match t.phase with
  | Stable current -> current = generation
  | Applying _ | Finishing _ | Stopped _ -> false

let read ?(retries=2) t read_value =
  let rec attempt remaining =
    match t.phase with
    | Applying _ | Finishing _ | Stopped _ -> Lwt.return_none
    | Stable generation ->
      let open Lwt.Syntax in
      let* value = read_value () in
      if same_generation t generation then
        Lwt.return_some value
      else if remaining <= 0 then
        Lwt.return_none
      else
        attempt (remaining - 1)
  in
  attempt retries

let is_applying t =
  match t.phase with
  | Stable _ | Stopped _ -> false
  | Applying _ | Finishing _ -> true