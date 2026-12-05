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
type t
type 'a operation = Restore | Load | Save of 'a option
  | Check of 'a | Send of 'a | Retire | Wait | Delay of int
type 'a answer = Restored of ('a option, string) result
  | Loaded of ('a option, string) result | Saved
  | Checked of status | Sent of (unit, string) result | Superseded of string | Tick | Failed of string
type 'a message = Stop | Reply of int * 'a answer
type 'a phase = Working of 'a operation | Sleeping of 'a operation | Stopped
type 'a state = private { generation : int; phase : 'a phase; pending : 'a option; retry_s : int }
type 'a effect = Run of int * 'a operation | Warn of string
val initial : 'a state
val delta : 'a state -> 'a message -> 'a state * 'a effect list
val create : 'a deps -> t
val wake : t -> bool
val running : t -> bool
val activity : t -> activity
val shutdown : t -> unit Lwt.t