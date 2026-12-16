(* SPDX-License-Identifier: BSD-3-Clause *)
(* Copyright (c) 2023-2026 Octra Labs <dev@octra.org> *)

type key = {gen : int; height : int64; round : int}

type t = {mutex : Lwt_mutex.t; mutable window : (key * (float * float)) option}

let current = Lwt.new_key ()

let window () = Lwt.get current

let start gate ~key ~delay ~duration =
  let now = Int64.to_float (Mtime_clock.elapsed_ns ()) /. 1e9 in
  gate.window <- Some (key, (now +. delay, duration))

let create () =
  {mutex = Lwt_mutex.create (); window = None}

let run gate ~key ~relevant work =
  Lwt_mutex.with_lock gate.mutex (fun () ->
    if not (relevant ()) then Lwt.return_none
    else
      let window = match gate.window with
        | Some (opened, window) when opened = key -> Some window
        | _ -> None
      in
      Lwt.with_value current window work)