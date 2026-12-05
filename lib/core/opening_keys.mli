(* SPDX-License-Identifier: BSD-3-Clause *)
(* Copyright (c) 2023-2026 Octra Labs <dev@octra.org> *)

type t

val read : Yojson.Safe.t -> (t, string) result
val install : Store_irmin.t -> t -> unit Lwt.t