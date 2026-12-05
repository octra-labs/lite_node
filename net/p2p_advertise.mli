(* SPDX-License-Identifier: BSD-3-Clause *)
(* Copyright (c) 2023-2026 Octra Labs <dev@octra.org> *)

type t

val read : env:(string -> string option) -> listen_port:int -> (t, string) result Lwt.t
val endpoint : t -> P2p_endpoint.t