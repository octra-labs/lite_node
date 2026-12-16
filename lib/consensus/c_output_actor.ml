(* SPDX-License-Identifier: BSD-3-Clause *)
(* Copyright (c) 2023-2026 Octra Labs <dev@octra.org> *)

type t =
  | Idle
  | Running
  | Requested

type request =
  | Start
  | Join

type completion =
  | Continue
  | Stop

let idle = Idle

let request = function
  | Idle -> Running, Start
  | Running
  | Requested -> Requested, Join

let complete = function
  | Requested -> Running, Continue
  | Running -> Idle, Stop
  | Idle -> Idle, Stop

let fail _ = Idle

let is_idle = function
  | Idle -> true
  | Running
  | Requested -> false

let drain ~step ~fail =
  let open Lwt.Syntax in
  let turn () =
    let+ completion = step () in
    match completion with
    | Stop -> C_loop.Stop
    | Continue -> C_loop.Next ()
  in
  Lwt.no_cancel (Lwt.catch
    (fun () -> C_loop.run turn ())
    (fun exn ->
      fail exn;
      Lwt.fail exn))