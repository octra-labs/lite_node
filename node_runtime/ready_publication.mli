(* SPDX-License-Identifier: BSD-3-Clause *)
(* Copyright (c) 2023-2026 Octra Labs <dev@octra.org> *)

type pool
type parent = {same : bool; current : unit -> bool; verify : unit -> (unit, string) result}
type witness = {absent : unit -> bool; parent : unit -> (parent, string) result}

val create : unit -> pool
val missing : pool -> string -> Octra_core.Head_manifest.t -> witness -> unit
val publish : string -> int64 -> unit
val receive : (unit -> unit Lwt.t) -> unit Lwt.t
val stage : hash:(unit -> string) -> (parent option -> ('a, string) result Lwt.t) -> ('a, string) result Lwt.t