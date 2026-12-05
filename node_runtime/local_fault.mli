(* SPDX-License-Identifier: BSD-3-Clause *)
(* Copyright (c) 2023-2026 Octra Labs <dev@octra.org> *)

exception Policy_unavailable of string

val mem : exn -> bool
val named : exn -> bool
val rule : ('a, Octra_core.Rule_graph.fault) result -> 'a